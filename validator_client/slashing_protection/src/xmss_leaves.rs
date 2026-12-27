//! Hands out the leaves of XMSS keys. A leaf that signs two messages lets anyone forge signatures
//! with it, so a leaf is handed out once, for one signing root, after the write that reserves it.
//!
//! The database holds a counter for each key: no leaf from the counter on was ever handed out.
//! [`SlashingDatabase::reserve_xmss_leaf`] moves the counter past one leaf, and hands that leaf out
//! once the transaction is committed. No leaf is kept in memory, and none is given back. A signing
//! root that is signed again gets a new leaf.

use crate::NotSafe;
use crate::slashing_database::SlashingDatabase;
use bls::PublicKeyBytes;
use rusqlite::{OptionalExtension, Transaction, params};
use types::Hash256;
use xmss::{LeafIndex, XmssPublicKey};
use xmss_leaf_counter::{
    Reservation, Window, commit, empty_batch, load_batch, next_leaf, reserve_batch,
};

/// One past the last leaf of a full key.
const LEAF_LIMIT: u64 = 1 << 32;

/// The right to sign `signing_root`, and nothing else, at a leaf of one key, whose reservation is
/// on disk. Only [`SlashingDatabase::reserve_xmss_leaf`] makes one, and signing consumes it:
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
    pub window: Window,
}

fn sql_leaf(leaf: u64) -> Result<i64, NotSafe> {
    i64::try_from(leaf).map_err(|_| NotSafe::ConsistencyError)
}

fn leaf_from_sql(leaf: i64) -> Result<u64, NotSafe> {
    u64::try_from(leaf).map_err(|_| NotSafe::ConsistencyError)
}

impl SlashingDatabase {
    pub(crate) fn create_xmss_table(txn: &Transaction) -> Result<(), NotSafe> {
        // No leaf from `next_leaf` on was ever handed out. A key without a row does not sign.
        txn.execute(
            "CREATE TABLE IF NOT EXISTS xmss_leaf_counters (
                xmss_public_key BLOB PRIMARY KEY CHECK(length(xmss_public_key) = 40),
                validator_id INTEGER NOT NULL,
                next_leaf INTEGER NOT NULL,
                FOREIGN KEY(validator_id) REFERENCES validators(id)
            )",
            params![],
        )?;
        Ok(())
    }

    /// Reserves the next leaf of `key` for `signing_root`, in a transaction that also checks that
    /// the validator is enabled. The leaf is spent, whether it is signed at or not. Blocks on a
    /// write to disk.
    pub fn reserve_xmss_leaf(
        &self,
        key: &XmssKey,
        signing_root: Hash256,
    ) -> Result<ReservedLeaf, NotSafe> {
        let (counter, committed) =
            commit(|| self.with_transaction(|txn| self.reserve_xmss_leaf_in_txn(txn, key)))?;
        let mut batch = load_batch(&empty_batch(counter), counter, committed, &key.window);
        Ok(ReservedLeaf {
            xmss_public_key: key.xmss_public_key,
            leaf_index: next_leaf(&mut batch).ok_or(NotSafe::ConsistencyError)?,
            signing_root,
        })
    }

    /// Returns the counter before the reservation, which is on disk only once `txn` is committed.
    fn reserve_xmss_leaf_in_txn(
        &self,
        txn: &Transaction,
        key: &XmssKey,
    ) -> Result<(u64, Reservation), NotSafe> {
        let counter = self.xmss_leaf_counter(txn, key)?;
        let reservation = reserve_batch(counter, 1, &key.window)
            .ok_or(NotSafe::XmssLeavesExhausted(key.xmss_public_key))?;
        let updated = txn
            .prepare_cached(
                "UPDATE xmss_leaf_counters SET next_leaf = ?1
                 WHERE xmss_public_key = ?2 AND next_leaf < ?1",
            )?
            .execute(params![
                sql_leaf(reservation.counter())?,
                key.xmss_public_key.as_bytes().as_slice()
            ])?;
        if updated != 1 {
            return Err(NotSafe::ConsistencyError);
        }
        Ok((counter, reservation))
    }

    /// The counter of a key that may sign: its validator is enabled, and has the counter.
    fn xmss_leaf_counter(&self, txn: &Transaction, key: &XmssKey) -> Result<u64, NotSafe> {
        let validator_id = self.get_validator_id_in_txn(txn, &key.validator)?;
        let (owner, next_leaf): (i64, i64) = txn
            .prepare_cached(
                "SELECT validator_id, next_leaf FROM xmss_leaf_counters WHERE xmss_public_key = ?1",
            )?
            .query_row(params![key.xmss_public_key.as_bytes().as_slice()], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .optional()?
            .ok_or(NotSafe::XmssLeafCounterNotStarted(key.xmss_public_key))?;
        if owner != validator_id {
            return Err(NotSafe::XmssKeyOfAnotherValidator(key.xmss_public_key));
        }
        leaf_from_sql(next_leaf)
    }

    /// Fails if one of the keys may not sign. A key without a counter may have signed before.
    pub fn check_xmss_leaf_counters(&self, keys: &[XmssKey]) -> Result<(), NotSafe> {
        self.with_transaction(|txn| {
            keys.iter()
                .try_for_each(|key| self.xmss_leaf_counter(txn, key).map(|_| ()))
        })
    }

    /// Moves the counters of these keys up to `floor`, starts them there if they have none, and
    /// ties each key to its validator.
    /// `floor` must be past every leaf the keys ever signed at: only the operator can know that,
    /// for a key that is new here or a database restored from a copy.
    pub fn raise_xmss_leaf_counters(&self, keys: &[XmssKey], floor: u64) -> Result<(), NotSafe> {
        self.with_transaction(|txn| {
            keys.iter().try_for_each(|key| {
                self.raise_xmss_leaf_counter_in_txn(
                    txn,
                    &key.validator,
                    &key.xmss_public_key,
                    floor,
                )
            })
        })
    }

    /// Never lowers a counter.
    pub(crate) fn raise_xmss_leaf_counter_in_txn(
        &self,
        txn: &Transaction,
        validator: &PublicKeyBytes,
        xmss_public_key: &XmssPublicKey,
        floor: u64,
    ) -> Result<(), NotSafe> {
        let validator_id = self.get_validator_id_ignoring_status(txn, validator)?;
        txn.execute(
            "INSERT INTO xmss_leaf_counters (xmss_public_key, validator_id, next_leaf)
             VALUES (?1, ?2, ?3)
             ON CONFLICT (xmss_public_key)
             DO UPDATE SET validator_id = excluded.validator_id,
                 next_leaf = MAX(next_leaf, excluded.next_leaf)",
            params![
                xmss_public_key.as_bytes().as_slice(),
                validator_id,
                sql_leaf(floor.min(LEAF_LIMIT))?
            ],
        )?;
        Ok(())
    }

    /// The keys of a validator and their counters.
    pub(crate) fn xmss_leaf_counters_of_validator(
        txn: &Transaction,
        validator_id: i64,
    ) -> Result<Vec<(XmssPublicKey, u64)>, NotSafe> {
        txn.prepare(
            "SELECT xmss_public_key, next_leaf FROM xmss_leaf_counters WHERE validator_id = ?1
             ORDER BY xmss_public_key",
        )?
        .query_and_then(params![validator_id], |row| {
            let xmss_public_key: [u8; xmss::XMSS_PUBLIC_KEY_BYTES_LEN] = row.get(0)?;
            Ok((xmss_public_key.into(), leaf_from_sql(row.get(1)?)?))
        })?
        .collect()
    }
}
