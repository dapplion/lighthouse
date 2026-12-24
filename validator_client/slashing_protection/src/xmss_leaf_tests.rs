//! Tests of the leaf counters of XMSS keys.
#![cfg(test)]

use crate::test_utils::pubkey;
use crate::*;
use rayon::prelude::*;
use std::ops::RangeInclusive;
use tempfile::tempdir;
use types::Slot;
use xmss::XmssPublicKey;

/// The leaves of a key that signs its registration at leaf 0.
const LEAVES: RangeInclusive<u32> = 1..=(1 << 15) - 1;

fn xmss_key(byte: u8) -> XmssPublicKey {
    XmssPublicKey::from([byte; 40])
}

fn start_counter(db: &SlashingDatabase, key: &XmssPublicKey, first_leaf: u32) {
    db.with_transaction(|txn| db.start_xmss_leaf_counter(txn, key, first_leaf))
        .unwrap();
}

fn next_leaf(
    db: &SlashingDatabase,
    key: &XmssPublicKey,
    leaves: RangeInclusive<u32>,
) -> Result<u32, NotSafe> {
    db.with_transaction(|txn| db.next_xmss_leaf(txn, key, leaves))
}

#[test]
fn the_counter_stays_inside_the_leaves_of_the_key() {
    let dir = tempdir().unwrap();
    let db = SlashingDatabase::create(&dir.path().join("slashing_protection.sqlite")).unwrap();
    let key = xmss_key(1);
    start_counter(&db, &key, 1);
    start_counter(&db, &xmss_key(2), 1);

    let leaves = u32::MAX - 1..=u32::MAX;
    assert_eq!(next_leaf(&db, &key, leaves.clone()), Ok(u32::MAX - 1));
    assert_eq!(next_leaf(&db, &key, leaves.clone()), Ok(u32::MAX));
    for _ in 0..2 {
        assert_eq!(
            next_leaf(&db, &key, leaves.clone()),
            Err(NotSafe::XmssLeavesExhausted {
                last_leaf: u32::MAX
            })
        );
    }

    // Another key has its own counter.
    assert_eq!(next_leaf(&db, &xmss_key(2), LEAVES), Ok(1));
}

#[test]
fn a_key_signs_only_once_its_counter_is_started() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("slashing_protection.sqlite");
    let db = SlashingDatabase::create(&path).unwrap();
    let key = xmss_key(1);

    for _ in 0..2 {
        assert_eq!(
            next_leaf(&db, &key, LEAVES),
            Err(NotSafe::XmssLeafCounterNotStarted)
        );
    }
    start_counter(&db, &key, 100);
    assert_eq!(next_leaf(&db, &key, LEAVES), Ok(100));

    // Starting it again raises it, and never lowers it.
    start_counter(&db, &key, 5);
    assert_eq!(next_leaf(&db, &key, LEAVES), Ok(101));
    start_counter(&db, &key, 200);
    assert_eq!(next_leaf(&db, &key, LEAVES), Ok(200));

    // The counter is kept when the database is opened again.
    drop(db);
    let db = SlashingDatabase::open(&path).unwrap();
    assert_eq!(next_leaf(&db, &key, LEAVES), Ok(201));
}

#[test]
fn messages_signed_at_the_same_time_get_different_leaves() {
    let dir = tempdir().unwrap();
    let db = SlashingDatabase::create(&dir.path().join("slashing_protection.sqlite")).unwrap();
    let key = xmss_key(1);
    start_counter(&db, &key, 1);

    let mut used = (0..10)
        .into_par_iter()
        .map(|_| next_leaf(&db, &key, LEAVES).unwrap())
        .collect::<Vec<_>>();
    used.sort_unstable();
    assert_eq!(used, (1..=10).collect::<Vec<_>>());
}

#[test]
fn block_and_leaf_reservations_commit_together_before_signing() {
    let dir = tempdir().unwrap();
    let path = dir.path().join("slashing_protection.sqlite");
    let db = SlashingDatabase::create(&path).unwrap();
    let validator = pubkey(0);
    let key = xmss_key(1);
    db.register_validator(validator).unwrap();
    let reserve = |db: &SlashingDatabase, slot: u64, root: u8| {
        db.with_transaction(|txn| {
            let root = Hash256::repeat_byte(root).into();
            db.check_and_insert_block_signing_root_txn(&validator, Slot::new(slot), root, txn)?;
            db.next_xmss_leaf(txn, &key, LEAVES)
        })
    };
    // Missing counter rolls back the block too.
    assert_eq!(reserve(&db, 2, 1), Err(NotSafe::XmssLeafCounterNotStarted));
    start_counter(&db, &key, 1);
    assert_eq!(reserve(&db, 2, 2), Ok(1));
    // Restart before the signer receives the reserved leaf.
    drop(db);
    let db = SlashingDatabase::open(&path).unwrap();
    // A refused block takes no leaf.
    let Err(NotSafe::InvalidBlock(_)) = reserve(&db, 2, 3) else {
        panic!("a double block proposal must be refused");
    };
    assert_eq!(reserve(&db, 3, 4), Ok(2));
}
