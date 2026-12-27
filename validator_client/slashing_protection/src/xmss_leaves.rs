//! Ties the XMSS leaf counters of the slashing protection database to validators and signing roots.
//! A leaf that signs two messages lets anyone forge signatures with it.

use crate::NotSafe;
use crate::slashing_database::SlashingDatabase;
use bls::PublicKeyBytes;
use rusqlite::{OptionalExtension, Transaction, params};
use types::Hash256;
use xmss::{LeafIndex, XmssPublicKey};
use xmss_leaf_counter::KeyLeaves;

/// Leaf 0 of a key signs its registration, which the validator client does not make.
const FIRST_LEAF: u64 = 1;
/// One past the last leaf of a full key.
const LEAF_LIMIT: u64 = 1 << 32;

/// The right to sign `signing_root`, and nothing else, at a leaf of one key, whose reservation is
/// on disk. Only [`SlashingDatabase::reserve_xmss_leaf_for_root`] makes one, and signing consumes it:
///
/// ```compile_fail,E0451
/// use slashing_protection::ReservedLeaf;
/// let xmss_public_key = xmss::XmssPublicKey::empty();
/// let signing_root = types::Hash256::ZERO;
/// ReservedLeaf { xmss_public_key, leaf_index: 1, signing_root };
/// ```
///
/// ```compile_fail,E0599
/// fn twice(leaf: slashing_protection::ReservedLeaf) {
///     leaf.clone();
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct ReservedLeaf {
    xmss_public_key: XmssPublicKey,
    leaf_index: LeafIndex,
    signing_root: Hash256,
}

impl ReservedLeaf {
    pub fn xmss_public_key(&self) -> &XmssPublicKey {
        &self.xmss_public_key
    }

    pub fn leaf_index(&self) -> LeafIndex {
        self.leaf_index
    }

    pub fn signing_root(&self) -> Hash256 {
        self.signing_root
    }
}

/// An XMSS key, the validator it signs for, and the leaves it has.
#[derive(Debug, Clone)]
pub struct XmssKey {
    pub validator: PublicKeyBytes,
    pub xmss_public_key: XmssPublicKey,
    pub leaves: KeyLeaves,
}

fn from_sql(counter: i64) -> Result<u64, NotSafe> {
    u64::try_from(counter).map_err(|_| NotSafe::ConsistencyError)
}

impl SlashingDatabase {
    /// Reserves the next leaf of `key` for `signing_root`, if the key may sign. The leaf is spent,
    /// whether it is signed at or not. Blocks on a write to disk.
    pub fn reserve_xmss_leaf_for_root(
        &self,
        key: &XmssKey,
        signing_root: Hash256,
    ) -> Result<ReservedLeaf, NotSafe> {
        let leaf_index = self
            .with_transaction(|txn| {
                self.check_xmss_key_in_txn(txn, key)?;
                self.reserve_xmss_leaf_in_txn(txn, &key.xmss_public_key, key.leaves)
            })?
            .ok_or(NotSafe::XmssLeavesExhausted(key.xmss_public_key))?;
        Ok(ReservedLeaf {
            xmss_public_key: key.xmss_public_key,
            leaf_index,
            signing_root,
        })
    }

    /// The validator is enabled, and has the key and its counter, which is not stale.
    fn check_xmss_key_in_txn(&self, txn: &Transaction, key: &XmssKey) -> Result<(), NotSafe> {
        let validator_id = self.get_validator_id_in_txn(txn, &key.validator)?;
        let (owner, stale, counter): (Option<i64>, bool, i64) = txn
            .prepare_cached(
                "SELECT validator_id, stale, counter FROM xmss_leaf_counters WHERE public_key = ?1",
            )?
            .query_row(params![key.xmss_public_key.as_bytes().as_slice()], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?))
            })
            .optional()?
            .ok_or(NotSafe::UnregisteredXmssKey(key.xmss_public_key))?;
        if owner != Some(validator_id) {
            return Err(NotSafe::XmssKeyOfAnotherValidator(key.xmss_public_key));
        }
        if stale {
            let counter = from_sql(counter)?;
            return Err(NotSafe::StaleXmssLeafCounter(key.xmss_public_key, counter));
        }
        Ok(())
    }

    /// Fails if a key may have signed at leaves that the database does not know.
    pub fn check_xmss_keys(&self, keys: &[XmssKey]) -> Result<(), NotSafe> {
        self.with_transaction(|txn| {
            keys.iter()
                .try_for_each(|key| self.check_xmss_key_in_txn(txn, key))
        })
    }

    /// Moves every counter up to `floor`. Starts these keys there if they have no counter, and
    /// ties each to its validator.
    /// `floor` must be past every leaf the keys ever signed at: only the operator can know that,
    /// for a key that is new here or a database restored from a copy.
    pub fn raise_xmss_leaf_counters(&self, keys: &[XmssKey], floor: u64) -> Result<(), NotSafe> {
        let sql_floor = floor.clamp(FIRST_LEAF, LEAF_LIMIT) as i64;
        self.with_transaction(|txn| {
            for key in keys {
                // A floor that does not raise a stale counter was meant for another key, such as 1
                // for a new one.
                let still_stale: Option<i64> = txn
                    .prepare_cached(
                        "SELECT counter FROM xmss_leaf_counters
                         WHERE public_key = ?1 AND stale AND counter >= ?2",
                    )?
                    .query_row(
                        params![key.xmss_public_key.as_bytes().as_slice(), sql_floor],
                        |row| row.get(0),
                    )
                    .optional()?;
                if let Some(counter) = still_stale {
                    let counter = from_sql(counter)?;
                    return Err(NotSafe::StaleXmssLeafCounter(key.xmss_public_key, counter));
                }
                self.import_xmss_leaf_counter_in_txn(
                    txn,
                    &key.validator,
                    &key.xmss_public_key,
                    floor,
                )?;
            }
            // The keys that are not loaded now, such as those of a disabled validator, too.
            txn.execute(
                "UPDATE xmss_leaf_counters SET counter = MAX(counter, ?1)",
                params![sql_floor],
            )?;
            Ok(())
        })
    }

    /// Ties a key to its validator. Never lowers its counter. A stale one stays stale if `counter`
    /// is below it.
    pub(crate) fn import_xmss_leaf_counter_in_txn(
        &self,
        txn: &Transaction,
        validator: &PublicKeyBytes,
        xmss_public_key: &XmssPublicKey,
        counter: u64,
    ) -> Result<(), NotSafe> {
        let validator_id = self.get_validator_id_ignoring_status(txn, validator)?;
        txn.execute(
            "INSERT INTO xmss_leaf_counters (public_key, validator_id, counter)
             VALUES (?1, ?2, ?3)
             ON CONFLICT (public_key)
             DO UPDATE SET validator_id = excluded.validator_id,
                 stale = stale AND counter > excluded.counter,
                 counter = MAX(counter, excluded.counter)",
            params![
                xmss_public_key.as_bytes().as_slice(),
                validator_id,
                counter.clamp(FIRST_LEAF, LEAF_LIMIT) as i64
            ],
        )?;
        Ok(())
    }

    /// For a validator that was removed and is added again: its keys do not sign until an import
    /// or a floor tells their counters.
    pub(crate) fn mark_xmss_leaf_counters_stale(
        txn: &Transaction,
        validator_id: i64,
    ) -> Result<(), NotSafe> {
        txn.execute(
            "UPDATE xmss_leaf_counters SET stale = TRUE WHERE validator_id = ?1",
            params![validator_id],
        )?;
        Ok(())
    }

    /// The keys of a validator and their counters, without the stale ones.
    pub(crate) fn xmss_leaf_counters_of_validator(
        txn: &Transaction,
        validator_id: i64,
    ) -> Result<Vec<(XmssPublicKey, u64)>, NotSafe> {
        txn.prepare(
            "SELECT public_key, counter FROM xmss_leaf_counters
             WHERE validator_id = ?1 AND NOT stale ORDER BY public_key",
        )?
        .query_and_then(params![validator_id], |row| {
            let xmss_public_key: [u8; xmss::XMSS_PUBLIC_KEY_BYTES_LEN] = row.get(0)?;
            Ok((xmss_public_key.into(), from_sql(row.get(1)?)?))
        })?
        .collect()
    }
}

#[cfg(test)]
mod tests;
