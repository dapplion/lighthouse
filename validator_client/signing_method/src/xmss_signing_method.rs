use crate::vrf_key::VrfKey;
use crate::web3signer::{ForkInfo, ForkName, SigningRequest, Web3SignerObject};
use crate::{Error, SignableMessage, SigningContext};
use futures::future::join_all;
use lockfile::Lockfile;
use parking_lot::Mutex;
use reqwest::Client;
use slashing_protection::{SlashingDatabase, XmssRecord, XmssRequest, XmssReservation, XmssSafe};
use std::sync::Arc;
use task_executor::{RayonPoolType, TaskExecutor};
use types::{AbstractExecPayload, ChainSpec, EthSpec, FullPayload, Hash256, Slot, VrfProof};
use url::Url;
use xmss::{XMSS_MESSAGE_BYTES_LEN, XmssPublicKey, XmssSecretKey, XmssSignature};
use xmss_leaf_counter::KeyLeaves;

/// A method used by a validator to sign messages with its XMSS key. See `SigningMethod` for BLS.
pub enum XmssSigningMethod {
    /// A key that is defined by an ERC-8519 keystore on the local filesystem.
    LocalKeystore {
        key: Arc<XmssSigningKey>,
        /// Makes the RANDAO reveals. Its seed comes from the same keystore.
        vrf_key: Arc<VrfKey>,
        lockfile: Mutex<Option<Lockfile>>,
    },
    /// A key on a remote signer, which picks the leaves and keeps their history.
    ///
    /// See: https://github.com/ethereum/remote-signing-api/pull/40
    Web3Signer {
        signing_url: Url,
        http_client: Client,
        voting_public_key: XmssPublicKey,
    },
}

/// A message to sign with an XMSS key.
pub struct XmssMessage<'a, E: EthSpec, Payload: AbstractExecPayload<E> = FullPayload<E>> {
    pub method: Arc<XmssSigningMethod>,
    pub message: SignableMessage<'a, E, Payload>,
    pub context: SigningContext,
}

/// Signs a batch of messages with XMSS keys, such as all the votes of a slot. A block, or any
/// other single message, is a batch of one.
///
/// This is the only place that takes leaves. First, one transaction checks and records the whole
/// batch and reserves its leaves. Once that is on disk, the keys sign in parallel. So a crash can
/// waste a leaf but never reuse one. A message that is already recorded is refused, as for BLS.
///
/// Returns a result for each message, in order. If the transaction fails, or if a message is of a
/// fork before Izar, the whole batch fails and signs nothing.
///
/// For remote keys, `enable_web3signer_slashing_protection` turns our check and record on.
/// The caller must check doppelganger protection first.
pub async fn sign_xmss_batch<E: EthSpec, Payload: AbstractExecPayload<E>>(
    batch: Vec<XmssMessage<'_, E, Payload>>,
    slashing_protection: &SlashingDatabase,
    enable_web3signer_slashing_protection: bool,
    spec: &ChainSpec,
    executor: &TaskExecutor,
) -> Result<Vec<Result<XmssSignature, Error>>, Error> {
    let requests = batch
        .iter()
        .map(|message| message.request(enable_web3signer_slashing_protection, spec))
        .collect::<Result<Vec<_>, _>>()?;
    let slashing_protection = slashing_protection.clone();
    let reserved = executor
        .spawn_blocking_handle(
            move || slashing_protection.reserve_xmss_batch(&requests),
            "reserve_xmss_batch",
        )
        .ok_or(Error::ShuttingDown)?
        .await
        .map_err(|e| Error::TokioJoin(e.to_string()))?
        .map_err(Error::NotSafe)?;

    let signatures = batch
        .into_iter()
        .zip(reserved)
        .map(|(message, reserved)| async move {
            match reserved.map_err(Error::NotSafe)? {
                XmssSafe::Valid(reservation) => message.sign(reservation, executor).await,
                XmssSafe::SameData => Err(Error::SameData),
            }
        });
    Ok(join_all(signatures).await)
}

impl<E: EthSpec, Payload: AbstractExecPayload<E>> XmssMessage<'_, E, Payload> {
    /// What the slashing protection database must do before the message is signed.
    fn request(
        &self,
        enable_web3signer_slashing_protection: bool,
        spec: &ChainSpec,
    ) -> Result<XmssRequest, Error> {
        let fork_name = spec.fork_name_at_epoch(self.context.epoch);
        if !fork_name.izar_enabled() {
            return Err(Error::WrongKeyTypeAtFork(fork_name));
        }
        let record = slashing_record(&self.message)?;
        let signing_root = self.message.signing_root(self.context.domain_hash(spec));
        Ok(match self.method.as_ref() {
            XmssSigningMethod::LocalKeystore { key, .. } => XmssRequest {
                key: key.0.public_key(),
                signing_root,
                record,
                leaves: Some(KeyLeaves(u64::from(*key.0.leaf_indices().end()) + 1)),
            },
            XmssSigningMethod::Web3Signer {
                voting_public_key, ..
            } => XmssRequest {
                key: *voting_public_key,
                signing_root,
                record: record.filter(|_| enable_web3signer_slashing_protection),
                leaves: None,
            },
        })
    }

    async fn sign(
        self,
        reservation: XmssReservation,
        executor: &TaskExecutor,
    ) -> Result<XmssSignature, Error> {
        match self.method.as_ref() {
            XmssSigningMethod::LocalKeystore { key, .. } => {
                let _timer = validator_metrics::start_timer_vec(
                    &validator_metrics::SIGNING_TIMES,
                    &[validator_metrics::LOCAL_KEYSTORE],
                );
                let key = key.clone();
                executor
                    .spawn_blocking_with_rayon_async(RayonPoolType::HighPriority, move || {
                        key.sign(reservation)
                    })
                    .await
                    .map_err(|_| Error::ShuttingDown)?
            }
            XmssSigningMethod::Web3Signer {
                signing_url,
                http_client,
                ..
            } => {
                let _timer = validator_metrics::start_timer_vec(
                    &validator_metrics::SIGNING_TIMES,
                    &[validator_metrics::WEB3SIGNER],
                );
                let object = Web3SignerObject::new(self.message, ForkName::Izar)?;
                let request = SigningRequest {
                    message_type: object.message_type(),
                    fork_info: Some(ForkInfo {
                        fork: self.context.fork,
                        genesis_validators_root: self.context.genesis_validators_root,
                    }),
                    signing_root: None,
                    object,
                };
                let signature: XmssSignature = request.send(http_client, signing_url).await?;
                let (key, signing_root, _) = reservation.into_parts();
                if !xmss::verify(&key, &xmss_message(signing_root), &signature) {
                    return Err(Error::InvalidXmssSignature);
                }
                // The check that the signer did not use this leaf for another message comes here.
                Ok(signature)
            }
        }
    }
}

impl XmssSigningMethod {
    /// The RANDAO reveal of a block at `slot`. It uses no leaf, and is the same each time.
    pub async fn vrf_proof(&self, slot: Slot, executor: &TaskExecutor) -> Result<VrfProof, Error> {
        match self {
            XmssSigningMethod::LocalKeystore { vrf_key, .. } => {
                let vrf_key = vrf_key.clone();
                executor
                    .spawn_blocking_handle(move || vrf_key.proof(slot), "vrf_proof")
                    .ok_or(Error::ShuttingDown)?
                    .await
                    .map_err(|e| Error::TokioJoin(e.to_string()))?
                    .map_err(|e| Error::VrfProofFailed(format!("{e:?}")))
            }
            XmssSigningMethod::Web3Signer { .. } => Err(Error::RemoteVrfProofNotSupported),
        }
    }
}

/// A key that signs only what the slashing protection database reserved a leaf for.
pub struct XmssSigningKey(XmssSecretKey);

impl From<XmssSecretKey> for XmssSigningKey {
    fn from(key: XmssSecretKey) -> Self {
        Self(key)
    }
}

impl XmssSigningKey {
    fn sign(&self, reservation: XmssReservation) -> Result<XmssSignature, Error> {
        let (key, signing_root, leaf) = reservation.into_parts();
        match leaf {
            Some(leaf) if key == self.0.public_key() => self
                .0
                .sign(&xmss_message(signing_root), leaf)
                .map_err(Error::XmssSigningFailed),
            Some(_) | None => Err(Error::NoXmssLeaf),
        }
    }
}

/// What the slashing protection database keeps of `message`: `None` if it can't be slashed.
fn slashing_record<E: EthSpec, Payload: AbstractExecPayload<E>>(
    message: &SignableMessage<'_, E, Payload>,
) -> Result<Option<XmssRecord>, Error> {
    match message {
        SignableMessage::BeaconBlock(block) => Ok(Some(XmssRecord::Block { slot: block.slot() })),
        SignableMessage::AttestationData(data) => Ok(Some(XmssRecord::Attestation {
            source: data.source.epoch,
            target: data.target.epoch,
        })),
        SignableMessage::ExecutionPayloadEnvelope(_)
        | SignableMessage::PayloadAttestationData(_)
        | SignableMessage::ProposerPreferences(_) => Ok(None),
        // Izar has no such message, or does not sign it with XMSS.
        SignableMessage::RandaoReveal(_)
        | SignableMessage::SignedAggregateAndProof(_)
        | SignableMessage::SelectionProof(_)
        | SignableMessage::SyncSelectionProof(_)
        | SignableMessage::SyncCommitteeSignature { .. }
        | SignableMessage::SignedContributionAndProof(_)
        | SignableMessage::ValidatorRegistration(_)
        | SignableMessage::VoluntaryExit(_)
        | SignableMessage::RequestAuth(_) => Err(Error::UnsupportedXmssMessage),
    }
}

/// The spec pads the signing root with zeros to the length of an XMSS message.
fn xmss_message(signing_root: Hash256) -> [u8; XMSS_MESSAGE_BYTES_LEN] {
    std::array::from_fn(|i| signing_root.get(i).copied().unwrap_or(0))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_reservation_signs_only_with_its_key() {
        let dir = tempfile::tempdir().unwrap();
        let slashing_protection = SlashingDatabase::create(&dir.path().join("db")).unwrap();
        let [key, other_key] = [1, 2].map(|seed| {
            let key = XmssSecretKey::from_seed_pruned(&[seed; 32], 3).unwrap();
            XmssSigningKey(key)
        });
        let public_key = key.0.public_key();
        slashing_protection
            .register_xmss_key(&public_key, 5)
            .unwrap();
        let reserve = |leaves| {
            let request = XmssRequest {
                key: public_key,
                signing_root: Hash256::repeat_byte(1),
                record: None,
                leaves,
            };
            let mut reserved = slashing_protection.reserve_xmss_batch(&[request]).unwrap();
            let Some(Ok(XmssSafe::Valid(reservation))) = reserved.pop() else {
                panic!("not reserved");
            };
            reservation
        };

        let leaves = Some(KeyLeaves(8));
        let refused = other_key.sign(reserve(leaves));
        assert_eq!(refused, Err(Error::NoXmssLeaf));
        assert_eq!(key.sign(reserve(None)), Err(Error::NoXmssLeaf));
        assert_eq!(key.sign(reserve(leaves)).unwrap().leaf_index(), 6);
    }
}
