//! The one place where a message to sign with an XMSS key gets its slashing check and its leaf.

use crate::{NotSafe, Safe, SlashingDatabase};
use rusqlite::Transaction;
use types::{Epoch, Hash256, Slot};
use xmss::XmssPublicKey;
use xmss_leaf_counter::{KeyLeaves, LeafIndex};

/// XMSS leaves below this one are for one-off messages, such as the registration, and never sign
/// duties. This is a placeholder: clients must agree on the value before mainnet keys exist.
pub const FIRST_DUTY_LEAF: u64 = 2;

/// A message to sign with an XMSS key.
#[derive(Debug, Clone)]
pub struct XmssRequest {
    pub key: XmssPublicKey,
    pub signing_root: Hash256,
    /// `None` if the message can't be slashed, or if a remote signer checks it alone.
    pub record: Option<XmssRecord>,
    /// The size of a local key. `None` for a remote key: its signer picks the leaves.
    pub leaves: Option<KeyLeaves>,
}

/// What the database keeps of a slashable message, next to its signing root.
#[derive(Debug, Clone, Copy)]
pub enum XmssRecord {
    Block { slot: Slot },
    Attestation { source: Epoch, target: Epoch },
}

/// As `Safe`, for an `XmssRequest`.
#[derive(Debug)]
pub enum XmssSafe {
    /// The same message is already recorded. It gets no second leaf.
    SameData,
    Valid(XmssReservation),
}

/// The permission to sign one message with one key. If the key is local, it holds the leaf, which
/// the database on disk already counts as used.
///
/// Only `reserve_xmss_batch` makes one, after its commit. It is not `Clone`: it signs once.
#[derive(Debug)]
pub struct XmssReservation {
    key: XmssPublicKey,
    signing_root: Hash256,
    leaf: Option<LeafIndex>,
}

impl XmssReservation {
    pub fn into_parts(self) -> (XmssPublicKey, Hash256, Option<LeafIndex>) {
        (self.key, self.signing_root, self.leaf)
    }
}

impl SlashingDatabase {
    /// Checks and records a batch of messages, and reserves their leaves, in one transaction.
    ///
    /// Returns a result for each request, in order. A refused message uses no leaf and does not
    /// undo the others. If the transaction fails, no message may be signed.
    pub fn reserve_xmss_batch(
        &self,
        requests: &[XmssRequest],
    ) -> Result<Vec<Result<XmssSafe, NotSafe>>, NotSafe> {
        let checked = self.with_transaction(|txn| {
            let checked = requests
                .iter()
                .map(|request| self.check_xmss_request(txn, request));
            Ok::<_, NotSafe>(checked.collect::<Vec<_>>())
        })?;

        // The commit is on disk. Only from here can a key sign.
        let reserved = requests
            .iter()
            .zip(checked)
            .map(|(request, checked)| match checked? {
                (Safe::SameData, _) => Ok(XmssSafe::SameData),
                (Safe::Valid, leaf) => Ok(XmssSafe::Valid(XmssReservation {
                    key: request.key,
                    signing_root: request.signing_root,
                    leaf,
                })),
            });
        Ok(reserved.collect())
    }

    fn check_xmss_request(
        &self,
        txn: &Transaction,
        request: &XmssRequest,
    ) -> Result<(Safe, Option<LeafIndex>), NotSafe> {
        let key = &request.key;
        let root = request.signing_root.into();
        let safe = match request.record {
            None => Safe::Valid,
            Some(XmssRecord::Block { slot }) => {
                self.check_and_insert_block_signing_root_txn(key, slot, root, txn)?
            }
            Some(XmssRecord::Attestation { source, target }) => {
                self.check_and_insert_attestation_signing_root(key, source, target, root, txn)?
            }
        };
        let leaf = match (&safe, request.leaves) {
            (Safe::Valid, Some(leaves)) => {
                // The import of a key with no used leaves sets its counter to 0.
                self.raise_xmss_leaf_counter_in_txn(txn, key, FIRST_DUTY_LEAF)?;
                Some(self.reserve_xmss_leaf_in_txn(txn, key, leaves)?)
            }
            (Safe::Valid, None) | (Safe::SameData, _) => None,
        };
        Ok((safe, leaf))
    }
}
