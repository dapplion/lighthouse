//! Hands out the leaves of XMSS keys. A leaf that signs two messages lets anyone forge signatures
//! with it, so a leaf is handed out once, for one signing root, after the write that reserves it.
//!
//! The database holds a counter for each key: no leaf from the counter on was ever handed out.
//! [`SlashingDatabase::reserve_xmss_leaves`] hands out leaves below it from memory, and first moves
//! the counter up, in a committed transaction, when none is left. A crash wastes the leaves in
//! memory.
//!
//! A key also remembers the last signing roots it was given leaves for: a message that is signed
//! again gets the same leaf, so the same signature. These records follow the signature
//! ([`SlashingDatabase::write_xmss_leaves`]): one lost in a crash costs the retry a new leaf.

use crate::slashing_database::SlashingDatabase;
use crate::{NotSafe, signing_root_from_row};
use bls::PublicKeyBytes;
use parking_lot::Mutex;
use rusqlite::{OptionalExtension, Transaction, params};
use std::collections::{HashMap, VecDeque};
use types::Hash256;
use xmss::{LeafIndex, XmssPublicKey};
use xmss_leaf_counter::{
    Batch, Window, commit, empty_batch, load_batch, next_leaf, raise_counter, reserve_batch,
};

/// The leaves that one write reserves for a key.
pub const XMSS_LEAVES_PER_WRITE: u64 = 32;
/// The signed leaves that a key remembers.
const REMEMBERED_LEAVES: usize = 128;
/// One past the last leaf of a full key.
const LEAF_LIMIT: u64 = 1 << 32;

/// The right to sign `signing_root`, and nothing else, at a leaf of one key, whose reservation is
/// on disk. Only [`SlashingDatabase::reserve_xmss_leaves`] makes one, and signing consumes it:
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

/// The leaves in memory, shared by the clones of a [`SlashingDatabase`].
#[derive(Debug, Default)]
pub(crate) struct XmssLeaves {
    /// Held from before a transaction on the counters until its leaves are in `keys`, so that an
    /// import cannot run in between. Locked before `keys`.
    counters: Mutex<()>,
    keys: Mutex<HashMap<XmssPublicKey, KeyLeaves>>,
}

#[derive(Debug)]
struct KeyLeaves {
    validator: PublicKeyBytes,
    window: Window,
    /// Reserved on disk and not handed out, lowest first.
    batches: VecDeque<Batch>,
    /// The last leaves handed out, oldest first.
    signed: VecDeque<(LeafIndex, Hash256)>,
    /// The leaves handed out that `signed_leaves` does not hold yet.
    unrecorded: Vec<(LeafIndex, Hash256)>,
}

impl KeyLeaves {
    /// The leaf for `signing_root`: the one it had, or the next. `None` if none is reserved.
    fn leaf_for(&mut self, signing_root: Hash256) -> Option<LeafIndex> {
        if let Some((leaf, _)) = self.signed.iter().find(|(_, root)| *root == signing_root) {
            return Some(*leaf);
        }
        while let Some(batch) = self.batches.front_mut() {
            if let Some(leaf) = next_leaf(batch) {
                self.remember(leaf, signing_root);
                self.unrecorded.push((leaf, signing_root));
                return Some(leaf);
            }
            self.batches.pop_front();
        }
        None
    }

    fn remember(&mut self, leaf: LeafIndex, signing_root: Hash256) {
        if self.signed.len() == REMEMBERED_LEAVES {
            self.signed.pop_front();
        }
        self.signed.push_back((leaf, signing_root));
    }

    fn runs_low(&self) -> bool {
        self.batches.iter().map(Batch::remaining).sum::<u64>() < XMSS_LEAVES_PER_WRITE / 2
    }
}

fn sql_leaf(leaf: u64) -> Result<i64, NotSafe> {
    i64::try_from(leaf).map_err(|_| NotSafe::ConsistencyError)
}

/// An XMSS key to sign with, the validator it signs for, and the leaves it has.
pub struct XmssKeyToLoad {
    pub validator: PublicKeyBytes,
    pub xmss_public_key: XmssPublicKey,
    /// The fingerprint of the key's seed. A seed signs with one key only.
    pub seed_id: [u8; 32],
    pub window: Window,
}

impl SlashingDatabase {
    pub(crate) fn create_xmss_tables(txn: &Transaction) -> Result<(), NotSafe> {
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
        txn.execute(
            "CREATE TABLE IF NOT EXISTS signed_leaves (
                xmss_public_key BLOB NOT NULL CHECK(length(xmss_public_key) = 40),
                leaf_index INTEGER NOT NULL,
                signing_root BLOB NOT NULL,
                PRIMARY KEY (xmss_public_key, leaf_index)
            ) WITHOUT ROWID",
            params![],
        )?;
        // The one key that each seed signs with. Keys of one seed share leaves whatever their
        // leaf counts, and each has its own counter.
        txn.execute(
            "CREATE TABLE IF NOT EXISTS xmss_seeds (
                seed_id BLOB PRIMARY KEY CHECK(length(seed_id) = 32),
                xmss_public_key BLOB NOT NULL CHECK(length(xmss_public_key) = 40)
            ) WITHOUT ROWID",
            params![],
        )?;
        Ok(())
    }

    /// Moves the counters of these keys up to `floor`, starts them there if they have none, and
    /// ties each key to the validator beside it.
    /// `floor` must be past every leaf the keys ever signed at: only the operator can know that,
    /// for a key that is new here or a database restored from a copy.
    pub fn raise_xmss_leaf_counters(
        &self,
        keys: &[(PublicKeyBytes, XmssPublicKey)],
        floor: u64,
    ) -> Result<(), NotSafe> {
        self.change_xmss_counters(|| {
            self.with_transaction(|txn| {
                keys.iter().try_for_each(|(validator, key)| {
                    self.raise_xmss_leaf_counter_in_txn(txn, validator, key, floor)
                })
            })
        })
    }

    pub(crate) fn raise_xmss_leaf_counter_in_txn(
        &self,
        txn: &Transaction,
        validator: &PublicKeyBytes,
        xmss_public_key: &XmssPublicKey,
        floor: u64,
    ) -> Result<(), NotSafe> {
        let validator_id = self.get_validator_id_ignoring_status(txn, validator)?;
        let counter = Self::xmss_leaf_counter(txn, xmss_public_key)?.map_or(0, |(_, next)| next);
        let next_leaf = raise_counter(counter, floor.min(LEAF_LIMIT));
        txn.execute(
            "INSERT INTO xmss_leaf_counters (xmss_public_key, validator_id, next_leaf)
             VALUES (?1, ?2, ?3)
             ON CONFLICT (xmss_public_key)
             DO UPDATE SET validator_id = excluded.validator_id,
                 next_leaf = MAX(next_leaf, excluded.next_leaf)",
            params![
                xmss_public_key.as_bytes().as_slice(),
                validator_id,
                sql_leaf(next_leaf)?
            ],
        )?;
        Ok(())
    }

    /// Runs `transaction`, which may raise any counter, while no leaf can be handed out, and
    /// drops the leaves in memory: they may be below a new counter.
    pub(crate) fn change_xmss_counters<T, E>(
        &self,
        transaction: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        let _counters = self.xmss_leaves.counters.lock();
        let mut keys = self.xmss_leaves.keys.lock();
        let result = transaction();
        keys.values_mut().for_each(|key| key.batches.clear());
        result
    }

    /// The validator and the counter of a key, past every leaf in `signed_leaves`.
    fn xmss_leaf_counter(
        txn: &Transaction,
        xmss_public_key: &XmssPublicKey,
    ) -> Result<Option<(i64, u64)>, NotSafe> {
        let key = xmss_public_key.as_bytes().as_slice();
        let counter: Option<(i64, i64)> = txn
            .prepare_cached(
                "SELECT validator_id, next_leaf FROM xmss_leaf_counters
                 WHERE xmss_public_key = ?1",
            )?
            .query_row(params![key], |row| Ok((row.get(0)?, row.get(1)?)))
            .optional()?;
        let last_signed: Option<LeafIndex> = txn
            .prepare_cached("SELECT MAX(leaf_index) FROM signed_leaves WHERE xmss_public_key = ?1")?
            .query_row(params![key], |row| row.get(0))?;
        let Some((validator_id, next_leaf)) = counter else {
            return Ok(None);
        };
        let next_leaf = u64::try_from(next_leaf).map_err(|_| NotSafe::ConsistencyError)?;
        let past_signed = last_signed.map_or(0, |leaf| u64::from(leaf) + 1);
        Ok(Some((validator_id, raise_counter(next_leaf, past_signed))))
    }

    /// The keys of a validator and their counters.
    pub(crate) fn xmss_leaf_counters_of_validator(
        txn: &Transaction,
        validator_id: i64,
    ) -> Result<Vec<(XmssPublicKey, u64)>, NotSafe> {
        let keys = txn
            .prepare_cached(
                "SELECT xmss_public_key FROM xmss_leaf_counters WHERE validator_id = ?1
                 ORDER BY xmss_public_key",
            )?
            .query_map(params![validator_id], |row| row.get(0))?
            .collect::<Result<Vec<[u8; xmss::XMSS_PUBLIC_KEY_BYTES_LEN]>, _>>()?;
        let mut counters = vec![];
        for key in keys {
            let key = XmssPublicKey::from(key);
            if let Some((_, next_leaf)) = Self::xmss_leaf_counter(txn, &key)? {
                counters.push((key, next_leaf));
            }
        }
        Ok(counters)
    }

    /// Lets these keys sign, from their counters on, and returns the next leaf of each. Fails if
    /// a key has no counter: it may have signed before. Fails if a key's seed is the seed of
    /// another key that the database knows; otherwise the seed is the key's from then on.
    pub fn load_xmss_keys(&self, keys: &[XmssKeyToLoad]) -> Result<Vec<u64>, NotSafe> {
        let _counters = self.xmss_leaves.counters.lock();
        let loaded = self.with_transaction(|txn| {
            keys.iter()
                .map(|key| {
                    let xmss_public_key = key.xmss_public_key.as_bytes().as_slice();
                    txn.execute(
                        "INSERT OR IGNORE INTO xmss_seeds (seed_id, xmss_public_key)
                         VALUES (?1, ?2)",
                        params![key.seed_id.as_slice(), xmss_public_key],
                    )?;
                    let seed_key: Vec<u8> = txn
                        .prepare_cached(
                            "SELECT xmss_public_key FROM xmss_seeds WHERE seed_id = ?1",
                        )?
                        .query_row(params![key.seed_id.as_slice()], |row| row.get(0))?;
                    if seed_key != xmss_public_key {
                        return Err(NotSafe::XmssSeedOfAnotherKey(key.xmss_public_key));
                    }
                    let validator_id = self.get_validator_id_in_txn(txn, &key.validator)?;
                    let (owner, counter) = Self::xmss_leaf_counter(txn, &key.xmss_public_key)?
                        .ok_or(NotSafe::XmssLeafCounterNotStarted(key.xmss_public_key))?;
                    if owner != validator_id {
                        return Err(NotSafe::XmssKeyOfAnotherValidator(key.xmss_public_key));
                    }
                    let mut signed = txn
                        .prepare_cached(
                            "SELECT leaf_index, signing_root FROM signed_leaves
                             WHERE xmss_public_key = ?1 ORDER BY leaf_index DESC LIMIT ?2",
                        )?
                        .query_map(
                            params![
                                key.xmss_public_key.as_bytes().as_slice(),
                                REMEMBERED_LEAVES as i64
                            ],
                            |row| Ok((row.get(0)?, signing_root_from_row(1, row)?.into())),
                        )?
                        .collect::<Result<VecDeque<(LeafIndex, Hash256)>, _>>()?;
                    signed.make_contiguous().reverse();
                    Ok::<_, NotSafe>((signed, raise_counter(counter, key.window.first)))
                })
                .collect::<Result<Vec<_>, _>>()
        })?;

        let mut in_memory = self.xmss_leaves.keys.lock();
        Ok(keys
            .iter()
            .zip(loaded)
            .map(|(key, (signed, next_leaf))| {
                let leaves = KeyLeaves {
                    validator: key.validator,
                    window: key.window,
                    batches: VecDeque::new(),
                    signed,
                    unrecorded: vec![],
                };
                in_memory.insert(key.xmss_public_key, leaves);
                next_leaf
            })
            .collect())
    }

    /// A leaf for each signing root and the key that is to sign it. Blocks on a write to disk
    /// only if a key has no reserved leaf left. A leaf handed out is never handed out again for
    /// another signing root, whether it is signed at or not.
    pub fn reserve_xmss_leaves(
        &self,
        messages: &[(XmssPublicKey, Hash256)],
    ) -> Vec<Result<ReservedLeaf, NotSafe>> {
        let mut leaves: Vec<Option<Result<ReservedLeaf, NotSafe>>> = vec![];
        leaves.resize_with(messages.len(), || None);
        loop {
            let mut without_leaf = vec![];
            let mut keys = self.xmss_leaves.keys.lock();
            for ((xmss_public_key, signing_root), leaf) in messages.iter().zip(&mut leaves) {
                if leaf.is_some() {
                    continue;
                }
                *leaf = match keys.get_mut(xmss_public_key) {
                    Some(key) => key.leaf_for(*signing_root).map(|leaf_index| {
                        Ok(ReservedLeaf {
                            xmss_public_key: *xmss_public_key,
                            leaf_index,
                            signing_root: *signing_root,
                        })
                    }),
                    None => Some(Err(NotSafe::XmssLeafCounterNotStarted(*xmss_public_key))),
                };
                if leaf.is_none() {
                    without_leaf.push(*xmss_public_key);
                }
            }
            drop(keys);
            if without_leaf.is_empty() {
                return leaves.into_iter().flatten().collect();
            }

            let refused = match self.write_xmss_leaves() {
                Ok(refused) => refused,
                Err(error) => without_leaf
                    .into_iter()
                    .map(|key| (key, error.clone()))
                    .collect(),
            };
            for ((xmss_public_key, _), leaf) in messages.iter().zip(&mut leaves) {
                if leaf.is_none()
                    && let Some(error) = refused.get(xmss_public_key)
                {
                    *leaf = Some(Err(error.clone()));
                }
            }
        }
    }

    /// Reserves leaves for the keys that run low, and records the leaves handed out, in one
    /// transaction. Call it after signing, so that the next signature need not wait for it.
    /// Returns the keys that get no more leaves, and why.
    pub fn write_xmss_leaves(&self) -> Result<HashMap<XmssPublicKey, NotSafe>, NotSafe> {
        let _counters = self.xmss_leaves.counters.lock();
        let mut low = vec![];
        let mut unrecorded = vec![];
        for (xmss_public_key, key) in self.xmss_leaves.keys.lock().iter() {
            if key.runs_low() {
                low.push((*xmss_public_key, key.validator, key.window));
            }
            if !key.unrecorded.is_empty() {
                unrecorded.push((*xmss_public_key, key.unrecorded.clone()));
            }
        }

        let mut refused = HashMap::new();
        if low.is_empty() && unrecorded.is_empty() {
            return Ok(refused);
        }
        let committed = commit(|| {
            self.with_transaction(|txn| {
                for (xmss_public_key, leaves) in &unrecorded {
                    Self::record_signed_leaves(txn, xmss_public_key, leaves)?;
                }
                let mut reservations = vec![];
                for (xmss_public_key, validator, window) in low {
                    if let Err(error) = self.get_validator_id_in_txn(txn, &validator) {
                        refused.insert(xmss_public_key, error);
                        continue;
                    }
                    let Some((_, counter)) = Self::xmss_leaf_counter(txn, &xmss_public_key)? else {
                        let error = NotSafe::XmssLeafCounterNotStarted(xmss_public_key);
                        refused.insert(xmss_public_key, error);
                        continue;
                    };
                    let Some(reservation) = reserve_batch(counter, XMSS_LEAVES_PER_WRITE, &window)
                    else {
                        let error = NotSafe::XmssLeavesExhausted(xmss_public_key);
                        refused.insert(xmss_public_key, error);
                        continue;
                    };
                    let updated = txn
                        .prepare_cached(
                            "UPDATE xmss_leaf_counters SET next_leaf = ?1
                             WHERE xmss_public_key = ?2 AND next_leaf < ?1",
                        )?
                        .execute(params![
                            sql_leaf(reservation.counter())?,
                            xmss_public_key.as_bytes().as_slice()
                        ])?;
                    if updated != 1 {
                        return Err(NotSafe::ConsistencyError);
                    }
                    reservations.push(((xmss_public_key, counter), reservation));
                }
                Ok::<_, NotSafe>(reservations)
            })
        })?;

        let mut keys = self.xmss_leaves.keys.lock();
        for (xmss_public_key, leaves) in unrecorded {
            if let Some(key) = keys.get_mut(&xmss_public_key) {
                key.unrecorded.drain(..leaves.len());
            }
        }
        for ((xmss_public_key, counter), committed) in committed {
            if let Some(key) = keys.get_mut(&xmss_public_key) {
                let batch = load_batch(&empty_batch(counter), counter, committed, &key.window);
                key.batches.push_back(batch);
            }
        }
        Ok(refused)
    }

    /// Records leaves handed out, and forgets the oldest: the counter is past them.
    fn record_signed_leaves(
        txn: &Transaction,
        xmss_public_key: &XmssPublicKey,
        leaves: &[(LeafIndex, Hash256)],
    ) -> Result<(), NotSafe> {
        let key = xmss_public_key.as_bytes().as_slice();
        let mut insert = txn.prepare_cached(
            "INSERT OR IGNORE INTO signed_leaves (xmss_public_key, leaf_index, signing_root)
             VALUES (?1, ?2, ?3)",
        )?;
        for (leaf_index, signing_root) in leaves {
            insert.execute(params![key, leaf_index, signing_root.as_slice()])?;
        }
        txn.prepare_cached(
            "DELETE FROM signed_leaves WHERE xmss_public_key = ?1 AND leaf_index <=
                (SELECT MAX(leaf_index) FROM signed_leaves WHERE xmss_public_key = ?1) - ?2",
        )?
        .execute(params![key, REMEMBERED_LEAVES as i64])?;
        Ok(())
    }
}
