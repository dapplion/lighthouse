//! Signs signing roots with the XMSS keys of the validators.

use super::*;
use signing_method::{XmssSigner, sign_reserved_leaves};
use slashing_protection::XmssKeyToLoad;
use std::cmp::max;
use std::collections::HashMap;
use std::num::NonZeroUsize;
use std::thread::available_parallelism;
use tokio::sync::oneshot;
use xmss::XmssSignature;
use xmss_leaf_counter::Window;

/// Leaf 0 of a key signs its registration, which the validator client does not make.
const FIRST_LEAF: u64 = 1;

pub(crate) type XmssSigners = HashMap<PublicKeyBytes, Arc<XmssSigner>>;

fn threads() -> usize {
    available_parallelism().map_or(1, NonZeroUsize::get)
}

impl<T: SlotClock + 'static, E: EthSpec> LighthouseValidatorStore<T, E> {
    /// Gives validators their XMSS keys, and prepares each key's next signature. A key signs only
    /// if the slashing protection database has its leaf counter: `floor` starts the counters that
    /// are missing, and raises the lower ones. Blocking.
    pub fn load_xmss_signers(
        &self,
        signers: Vec<(PublicKeyBytes, XmssSigner)>,
        floor: Option<u64>,
    ) -> Result<(), NotSafe> {
        let database = &self.slashing_protection;
        if let Some(floor) = floor {
            let keys: Vec<_> = signers
                .iter()
                .map(|(validator, signer)| (*validator, signer.public_key()))
                .collect();
            database.raise_xmss_leaf_counters(&keys, floor)?;
        }
        let keys: Vec<_> = signers
            .iter()
            .map(|(validator, signer)| XmssKeyToLoad {
                validator: *validator,
                xmss_public_key: signer.public_key(),
                seed_id: signer.seed_id(),
                window: Window {
                    first: FIRST_LEAF,
                    limit: u64::from(signer.last_leaf()) + 1,
                },
            })
            .collect();
        let next_leaves = database.load_xmss_keys(&keys)?;
        for (xmss_public_key, error) in database.write_xmss_leaves()? {
            error!(%xmss_public_key, ?error, "XMSS key cannot sign");
        }

        let to_prepare: Vec<_> = signers
            .iter()
            .map(|(_, signer)| signer)
            .zip(next_leaves)
            .collect();
        prepare_xmss_signers(&to_prepare, current_epoch::<T, E>(&self.slot_clock));
        self.xmss_signers.write().extend(
            signers
                .into_iter()
                .map(|(validator, signer)| (validator, Arc::new(signer))),
        );
        Ok(())
    }

    /// The XMSS key of a validator that may sign. A validator under doppelganger protection does
    /// not: a second client with its key would sign at the same leaves.
    fn xmss_signer(&self, validator_pubkey: PublicKeyBytes) -> Result<Arc<XmssSigner>, Error> {
        self.doppelganger_checked_signing_method(validator_pubkey)?;
        self.xmss_signers
            .read()
            .get(&validator_pubkey)
            .cloned()
            .ok_or(Error::SpecificError(SigningError::NoXmssKey))
    }

    pub(crate) async fn sign_with_xmss_keys(
        &self,
        messages: Vec<(PublicKeyBytes, Hash256)>,
    ) -> Vec<Result<XmssSignature, Error>> {
        let count = messages.len();
        let signers: Vec<_> = messages
            .iter()
            .map(|(validator, _)| self.xmss_signer(*validator))
            .collect();
        let database = self.slashing_protection.clone();
        let slot_clock = self.slot_clock.clone();
        let (results_tx, results_rx) = oneshot::channel();
        self.task_executor.spawn_blocking(
            move || {
                let to_reserve: Vec<_> = messages
                    .iter()
                    .zip(&signers)
                    .filter_map(|((_, signing_root), signer)| {
                        Some((signer.as_ref().ok()?.public_key(), *signing_root))
                    })
                    .collect();
                let mut leaves = database.reserve_xmss_leaves(&to_reserve).into_iter();

                let mut jobs = vec![];
                let mut next_leaves = HashMap::new();
                let reserved: Vec<Result<(), Error>> = signers
                    .into_iter()
                    .map(|signer| {
                        let signer = signer?;
                        let leaf = leaves.next().ok_or(Error::ExecutorError)?;
                        let leaf = leaf.map_err(Error::Slashable)?;
                        let (_, next_leaf) = next_leaves
                            .entry(signer.public_key())
                            .or_insert_with(|| (signer.clone(), 0));
                        *next_leaf = max(*next_leaf, u64::from(leaf.leaf_index()) + 1);
                        jobs.push((signer, leaf));
                        Ok(())
                    })
                    .collect();
                let mut signatures = sign_reserved_leaves(jobs, threads()).into_iter();
                let results = reserved
                    .into_iter()
                    .map(|reserved| {
                        reserved?;
                        let signature = signatures.next().flatten();
                        signature.ok_or(Error::SpecificError(SigningError::XmssSigningFailed))
                    })
                    .collect();
                let _ = results_tx.send(results);

                // The signatures are on their way. The rest makes the next ones as fast.
                if let Err(error) = database.write_xmss_leaves() {
                    warn!(?error, "Failed to reserve XMSS leaves ahead");
                }
                let to_prepare: Vec<_> = next_leaves
                    .values()
                    .map(|(signer, next_leaf)| (signer.as_ref(), *next_leaf))
                    .collect();
                prepare_xmss_signers(&to_prepare, current_epoch::<T, E>(&slot_clock));
            },
            "xmss_signing",
        );
        results_rx
            .await
            .unwrap_or_else(|_| (0..count).map(|_| Err(Error::ExecutorError)).collect())
    }
}

/// The epoch of the slot clock, to save the keys' traversal states once in each. 0 before genesis.
fn current_epoch<T: SlotClock, E: EthSpec>(slot_clock: &T) -> u64 {
    slot_clock
        .now()
        .map_or(0, |slot| slot.epoch(E::slots_per_epoch()).as_u64())
}

/// Prepares each key at its next leaf and saves its traversal state, the keys split over every
/// thread: the first save of an epoch syncs a file for each key, which one thread would do one
/// after another.
fn prepare_xmss_signers(signers: &[(&XmssSigner, u64)], epoch: u64) {
    let per_thread = signers.len().div_ceil(threads()).max(1);
    std::thread::scope(|scope| {
        for part in signers.chunks(per_thread) {
            scope.spawn(move || {
                for (signer, next_leaf) in part {
                    prepare_xmss_signer(signer, *next_leaf, epoch);
                }
            });
        }
    });
}

fn prepare_xmss_signer(signer: &XmssSigner, next_leaf: u64, epoch: u64) {
    if let Ok(next_leaf) = next_leaf.try_into() {
        signer.prepare(next_leaf);
    }
    if let Err(error) = signer.save_frontier(epoch) {
        warn!(%error, "Failed to save the traversal state of an XMSS key");
    }
}
