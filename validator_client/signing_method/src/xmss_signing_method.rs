use crate::{Error, SignableMessage, SigningContext};
use lockfile::Lockfile;
use parking_lot::Mutex;
use slashing_protection::{Safe, SlashingDatabase, Transaction};
use std::sync::Arc;
use task_executor::TaskExecutor;
use types::{AbstractExecPayload, ChainSpec, Epoch, EthSpec, Hash256, Slot};
use xmss::{XMSS_MESSAGE_BYTES_LEN, XmssPublicKey, XmssSecretKey, XmssSignature};
use xmss_leaf_counter::KeyLeaves;

/// XMSS leaves below this one are for one-off messages, such as the registration, and never sign
/// duties. This is a placeholder: clients must agree on the value before mainnet keys exist.
pub const FIRST_DUTY_LEAF: u64 = 2;

/// A method used by a validator to sign messages with its XMSS key. See `SigningMethod` for BLS.
pub enum XmssSigningMethod {
    /// A key that is defined by an ERC-8519 keystore on the local filesystem.
    LocalKeystore {
        key: Arc<XmssSigningKey>,
        lockfile: Mutex<Option<Lockfile>>,
    },
}

impl XmssSigningMethod {
    /// Checks `message` against the slashing protection history of the key, records it, then signs
    /// it. A message that is already recorded is refused, as for BLS.
    ///
    /// The caller must check doppelganger protection first.
    pub async fn get_signature<E: EthSpec, Payload: AbstractExecPayload<E>>(
        &self,
        message: SignableMessage<'_, E, Payload>,
        signing_context: SigningContext,
        slashing_protection: &SlashingDatabase,
        spec: &ChainSpec,
        executor: &TaskExecutor,
    ) -> Result<XmssSignature, Error> {
        let record = SlashingRecord::new(&message)?;
        let signing_root = message.signing_root(signing_context.domain_hash(spec));
        let slashing_protection = slashing_protection.clone();
        match self {
            XmssSigningMethod::LocalKeystore { key, .. } => {
                let key = key.clone();
                spawn_blocking(executor, move || {
                    key.sign(&slashing_protection, record, signing_root)
                })
                .await
            }
        }
    }
}

/// A key that signs only through `XmssSigningMethod::get_signature`, so each leaf signs once.
pub struct XmssSigningKey(XmssSecretKey);

impl From<XmssSecretKey> for XmssSigningKey {
    fn from(key: XmssSecretKey) -> Self {
        Self(key)
    }
}

impl XmssSigningKey {
    /// Signs only after the record and the leaf are on disk, so a crash can waste a leaf but never
    /// reuse one. A refused message uses no leaf.
    fn sign(
        &self,
        slashing_protection: &SlashingDatabase,
        record: SlashingRecord,
        signing_root: Hash256,
    ) -> Result<XmssSignature, Error> {
        let public_key = self.0.public_key();
        let leaves = KeyLeaves(u64::from(*self.0.leaf_indices().end()) + 1);
        let leaf = slashing_protection.with_transaction(|txn| {
            record.check_and_insert(slashing_protection, txn, &public_key, signing_root)?;
            // The import of a key with no used leaves sets its counter to 0.
            slashing_protection.raise_xmss_leaf_counter_in_txn(
                txn,
                &public_key,
                FIRST_DUTY_LEAF,
            )?;
            slashing_protection
                .reserve_xmss_leaf_in_txn(txn, &public_key, leaves)
                .map_err(Error::NotSafe)
        })?;
        self.0
            .sign(&xmss_message(signing_root), leaf)
            .map_err(Error::XmssSigningFailed)
    }
}

/// What the slashing protection database keeps of a message, next to its signing root.
enum SlashingRecord {
    Block { slot: Slot },
    Attestation { source: Epoch, target: Epoch },
}

impl SlashingRecord {
    fn new<E: EthSpec, Payload: AbstractExecPayload<E>>(
        message: &SignableMessage<'_, E, Payload>,
    ) -> Result<Self, Error> {
        match message {
            SignableMessage::BeaconBlock(block) => Ok(Self::Block { slot: block.slot() }),
            SignableMessage::AttestationData(data) => Ok(Self::Attestation {
                source: data.source.epoch,
                target: data.target.epoch,
            }),
            SignableMessage::RandaoReveal(_)
            | SignableMessage::SignedAggregateAndProof(_)
            | SignableMessage::SelectionProof(_)
            | SignableMessage::SyncSelectionProof(_)
            | SignableMessage::SyncCommitteeSignature { .. }
            | SignableMessage::SignedContributionAndProof(_)
            | SignableMessage::ValidatorRegistration(_)
            | SignableMessage::VoluntaryExit(_)
            | SignableMessage::ExecutionPayloadEnvelope(_)
            | SignableMessage::PayloadAttestationData(_)
            | SignableMessage::ProposerPreferences(_)
            | SignableMessage::RequestAuth(_) => Err(Error::UnsupportedXmssMessage),
        }
    }

    fn check_and_insert(
        &self,
        slashing_protection: &SlashingDatabase,
        txn: &Transaction,
        public_key: &XmssPublicKey,
        signing_root: Hash256,
    ) -> Result<(), Error> {
        let root = signing_root.into();
        let safe = match *self {
            Self::Block { slot } => slashing_protection
                .check_and_insert_block_signing_root_txn(public_key, slot, root, txn)?,
            Self::Attestation { source, target } => slashing_protection
                .check_and_insert_attestation_signing_root(public_key, source, target, root, txn)?,
        };
        match safe {
            Safe::Valid => Ok(()),
            Safe::SameData => Err(Error::SameData),
        }
    }
}

/// The spec pads the signing root with zeros to the length of an XMSS message.
fn xmss_message(signing_root: Hash256) -> [u8; XMSS_MESSAGE_BYTES_LEN] {
    std::array::from_fn(|i| signing_root.get(i).copied().unwrap_or(0))
}

/// The database and a local key would block the async executor.
async fn spawn_blocking<T: Send + 'static>(
    executor: &TaskExecutor,
    task: impl FnOnce() -> Result<T, Error> + Send + 'static,
) -> Result<T, Error> {
    executor
        .spawn_blocking_handle(task, "xmss_signing")
        .ok_or(Error::ShuttingDown)?
        .await
        .map_err(|e| Error::TokioJoin(e.to_string()))?
}
