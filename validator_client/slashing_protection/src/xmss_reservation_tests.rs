//! Tests for batches of XMSS messages.
#![cfg(test)]

use crate::*;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use tempfile::{TempDir, tempdir};
use types::Epoch;
use xmss_leaf_counter::KeyLeaves;

const START: u64 = 5;

fn key(i: u8) -> XmssPublicKey {
    XmssPublicKey::from([i; 40])
}

/// A DB where keys 0, 1 and 2 are registered and have used the leaves below `START`.
fn new_db() -> (SlashingDatabase, TempDir) {
    let dir = tempdir().unwrap();
    let db = SlashingDatabase::create(&dir.path().join("db.sqlite")).unwrap();
    for i in 0..3 {
        db.register_xmss_key(&key(i), START).unwrap();
    }
    (db, dir)
}

/// A vote of key `i` for `root` in epoch 1.
fn vote(i: u8, root: u8) -> XmssRequest {
    XmssRequest {
        key: key(i),
        signing_root: Hash256::repeat_byte(root),
        record: Some(XmssRecord::Attestation {
            source: Epoch::new(0),
            target: Epoch::new(1),
        }),
        leaves: Some(KeyLeaves(1 << 32)),
    }
}

fn counter(db: &SlashingDatabase, i: u8) -> u64 {
    db.with_transaction(|txn| db.get_xmss_leaf_counter_in_txn(txn, &key(i)))
        .unwrap()
}

/// The leaf of a safe message. Checks that it is tied to `request`.
fn leaf(request: &XmssRequest, result: Result<XmssSafe, NotSafe>) -> Option<u64> {
    let Ok(XmssSafe::Valid(reservation)) = result else {
        panic!("{result:?}");
    };
    let (key, signing_root, leaf) = reservation.into_parts();
    assert_eq!((key, signing_root), (request.key, request.signing_root));
    leaf.map(u64::from)
}

#[test]
fn a_refused_vote_uses_no_leaf_and_keeps_the_others() {
    let (db, _dir) = new_db();
    db.reserve_xmss_batch(&[vote(1, 1)]).unwrap();
    assert_eq!(counter(&db, 1), START + 1);

    // Key 1 votes again for another root, and the last vote repeats the first.
    let batch = [vote(0, 2), vote(1, 2), vote(2, 2), vote(0, 2)];
    let results = db.reserve_xmss_batch(&batch).unwrap();
    let [first, refused, third, same]: [_; 4] = results.try_into().unwrap();
    assert_eq!(leaf(&batch[0], first), Some(START));
    assert_eq!(leaf(&batch[2], third), Some(START));
    assert!(format!("{refused:?}").contains("DoubleVote"));
    assert!(format!("{same:?}").contains("SameData"));

    for i in 0..3 {
        assert_eq!(counter(&db, i), START + 1);
    }
}

#[test]
fn a_batch_makes_one_commit() {
    let (db, _dir) = new_db();
    let commits = Arc::new(AtomicUsize::new(0));
    let hook_commits = commits.clone();
    let hook = move || {
        hook_commits.fetch_add(1, Ordering::Relaxed);
        false
    };
    db.conn_pool.get().unwrap().commit_hook(Some(hook)).unwrap();

    let batch = [vote(0, 1), vote(1, 1), vote(2, 1)];
    let results = db.reserve_xmss_batch(&batch).unwrap();
    for (request, result) in batch.iter().zip(results) {
        leaf(request, result);
    }
    assert_eq!(commits.load(Ordering::Relaxed), 1);
}

#[test]
fn a_failed_commit_gives_nothing() {
    let (db, _dir) = new_db();
    db.conn_pool
        .get()
        .unwrap()
        .commit_hook(Some(|| true))
        .unwrap();
    let batch = [vote(0, 1), vote(1, 1), vote(2, 1)];
    let failed = db.reserve_xmss_batch(&batch);
    assert!(format!("{failed:?}").starts_with("Err(SQLError"));

    db.conn_pool
        .get()
        .unwrap()
        .commit_hook(None::<fn() -> bool>)
        .unwrap();
    // It left no record and used no leaf: other votes in the same epoch pass.
    let batch = [vote(0, 2), vote(1, 2), vote(2, 2)];
    let results = db.reserve_xmss_batch(&batch).unwrap();
    for (request, result) in batch.iter().zip(results) {
        assert_eq!(leaf(request, result), Some(START));
    }
}

#[test]
fn only_a_local_key_gets_a_leaf() {
    let (db, _dir) = new_db();
    let remote = |root| XmssRequest {
        leaves: None,
        ..vote(0, root)
    };
    let results = db.reserve_xmss_batch(&[remote(1), remote(2)]).unwrap();
    let [first, refused]: [_; 2] = results.try_into().unwrap();
    assert_eq!(leaf(&remote(1), first), None);
    assert!(format!("{refused:?}").contains("DoubleVote"));
    assert_eq!(counter(&db, 0), START);
}

#[test]
fn duties_start_at_the_first_duty_leaf() {
    let (db, _dir) = new_db();
    db.register_xmss_key(&key(3), 0).unwrap();
    // A message that can't be slashed.
    let request = XmssRequest {
        record: None,
        ..vote(3, 1)
    };
    for expected in [FIRST_DUTY_LEAF, FIRST_DUTY_LEAF + 1] {
        let [result] = db
            .reserve_xmss_batch(std::slice::from_ref(&request))
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(leaf(&request, result), Some(expected));
    }
}
