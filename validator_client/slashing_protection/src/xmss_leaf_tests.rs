//! No leaf of an XMSS key is handed out for two signing roots.
#![cfg(test)]

use crate::interchange::{Interchange, XmssLeafCounter};
use crate::test_utils::{DEFAULT_GENESIS_VALIDATORS_ROOT, pubkey};
use crate::*;
use rusqlite::params;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use tempfile::{TempDir, tempdir};
use xmss::LeafIndex;
use xmss_leaf_counter::Window;

const FIRST_LEAF: u64 = 1;
const WINDOW: Window = Window {
    first: FIRST_LEAF,
    limit: 1 << 32,
};

fn key(byte: u8) -> XmssPublicKey {
    XmssPublicKey::from([byte; 40])
}

fn root(i: u64) -> Hash256 {
    let mut root = Hash256::repeat_byte(0xaa);
    root[..8].copy_from_slice(&i.to_le_bytes());
    root
}

fn path(dir: &TempDir) -> PathBuf {
    dir.path().join("slashing_protection.sqlite")
}

fn load(db: &SlashingDatabase, byte: u8, window: Window) -> Result<Vec<u64>, NotSafe> {
    db.load_xmss_keys(&[XmssKeyToLoad {
        validator: pubkey(byte.into()),
        xmss_public_key: key(byte),
        seed_id: [byte; 32],
        window,
    }])
}

/// A database in which key 1 may sign from `FIRST_LEAF` on.
fn database(dir: &TempDir) -> SlashingDatabase {
    let db = SlashingDatabase::create(&path(dir)).unwrap();
    db.register_validator(pubkey(1)).unwrap();
    db.raise_xmss_leaf_counters(&[(pubkey(1), key(1))], FIRST_LEAF)
        .unwrap();
    load(&db, 1, WINDOW).unwrap();
    db
}

fn reopen(path: &std::path::Path) -> SlashingDatabase {
    let db = SlashingDatabase::open(path).unwrap();
    load(&db, 1, WINDOW).unwrap();
    db
}

fn reserve(db: &SlashingDatabase, roots: impl IntoIterator<Item = u64>) -> Vec<LeafIndex> {
    let messages: Vec<_> = roots.into_iter().map(|i| (key(1), root(i))).collect();
    db.reserve_xmss_leaves(&messages)
        .into_iter()
        .map(|leaf| leaf.unwrap().leaf_index())
        .collect()
}

fn refusal(db: &SlashingDatabase, i: u64) -> NotSafe {
    db.reserve_xmss_leaves(&[(key(1), root(i))])
        .pop()
        .unwrap()
        .unwrap_err()
}

fn counter_on_disk(db: &SlashingDatabase) -> i64 {
    db.with_transaction(|txn| {
        txn.query_row("SELECT next_leaf FROM xmss_leaf_counters", [], |row| {
            row.get(0)
        })
        .map_err(NotSafe::from)
    })
    .unwrap()
}

fn export(db: &SlashingDatabase) -> Interchange {
    db.export_all_interchange_info(DEFAULT_GENESIS_VALIDATORS_ROOT)
        .unwrap()
}

fn import_counter(db: &SlashingDatabase, next_leaf: u64) {
    let mut interchange = export(db);
    interchange.xmss_leaf_counters = vec![XmssLeafCounter {
        pubkey: pubkey(1),
        xmss_public_key: key(1),
        next_leaf,
    }];
    db.import_interchange_info(interchange, DEFAULT_GENESIS_VALIDATORS_ROOT)
        .unwrap();
}

#[test]
fn a_key_without_a_counter_does_not_sign() {
    let dir = tempdir().unwrap();
    let db = SlashingDatabase::create(&path(&dir)).unwrap();
    let not_started = NotSafe::XmssLeafCounterNotStarted(key(1));
    assert_eq!(
        load(&db, 1, WINDOW).unwrap_err(),
        NotSafe::UnregisteredValidator(pubkey(1))
    );
    db.register_validator(pubkey(1)).unwrap();
    assert_eq!(load(&db, 1, WINDOW).unwrap_err(), not_started);
    assert_eq!(refusal(&db, 1), not_started);

    db.raise_xmss_leaf_counters(&[(pubkey(1), key(1))], 7)
        .unwrap();
    assert_eq!(load(&db, 1, WINDOW), Ok(vec![7]));
    assert_eq!(reserve(&db, 1..3), vec![7, 8]);

    // Nor does a key for a validator other than its own.
    db.register_validator(pubkey(2)).unwrap();
    let other = XmssKeyToLoad {
        validator: pubkey(2),
        xmss_public_key: key(1),
        seed_id: [1; 32],
        window: WINDOW,
    };
    assert_eq!(
        db.load_xmss_keys(std::slice::from_ref(&other)).unwrap_err(),
        NotSafe::XmssKeyOfAnotherValidator(key(1))
    );
    db.raise_xmss_leaf_counters(&[(pubkey(2), key(1))], 1)
        .unwrap();
    assert_eq!(db.load_xmss_keys(&[other]), Ok(vec![39]));
}

/// A seed signs with one key: keys of one seed with different leaf counts share leaves, and each
/// has its own counter. A second key of a known seed does not load, before or after a restart, and
/// a load with two keys of one new seed loads neither.
#[test]
fn a_second_key_of_one_seed_does_not_load() {
    let dir = tempdir().unwrap();
    let db = database(&dir);
    for i in 2..=4 {
        db.register_validator(pubkey(i)).unwrap();
        db.raise_xmss_leaf_counters(&[(pubkey(i), key(i as u8))], FIRST_LEAF)
            .unwrap();
    }
    let key_of_seed = |i: u8, seed: u8| XmssKeyToLoad {
        validator: pubkey(i.into()),
        xmss_public_key: key(i),
        seed_id: [seed; 32],
        window: WINDOW,
    };
    let refused = |i: u8| Err(NotSafe::XmssSeedOfAnotherKey(key(i)));
    assert_eq!(db.load_xmss_keys(&[key_of_seed(2, 1)]), refused(2));
    drop(db);
    let db = SlashingDatabase::open(&path(&dir)).unwrap();
    assert_eq!(db.load_xmss_keys(&[key_of_seed(2, 1)]), refused(2));
    assert!(load(&db, 1, WINDOW).is_ok());
    assert!(load(&db, 2, WINDOW).is_ok());

    assert_eq!(
        db.load_xmss_keys(&[key_of_seed(3, 3), key_of_seed(4, 3)]),
        refused(4)
    );
    assert!(db.load_xmss_keys(&[key_of_seed(4, 3)]).is_ok());
    assert_eq!(db.load_xmss_keys(&[key_of_seed(3, 3)]), refused(3));
}

#[test]
fn each_root_gets_one_leaf() {
    let dir = tempdir().unwrap();
    let db = database(&dir);
    // More than one write reserves, with a root that comes twice.
    let leaves = reserve(&db, (0..100).chain([3]));
    assert_eq!(leaves[..100], (1..=100).collect::<Vec<_>>());
    assert_eq!(leaves[100], leaves[3]);
    assert_eq!(reserve(&db, [50, 1000]), vec![51, 101]);
}

/// The file as a process killed right after a leaf is handed out leaves it.
#[test]
fn a_leaf_is_handed_out_after_its_reservation_is_written() {
    let dir = tempdir().unwrap();
    let db = database(&dir);
    for i in 0..100 {
        let leaf = reserve(&db, [i])[0];
        let copy = dir.path().join(format!("{i}.sqlite"));
        std::fs::copy(path(&dir), &copy).unwrap();
        let after_crash = reserve(&reopen(&copy), [1000])[0];
        assert!(after_crash > leaf, "leaf {leaf}, then {after_crash}");
    }
}

#[test]
fn a_restart_keeps_the_counter_and_the_signed_leaves() {
    let dir = tempdir().unwrap();
    let db = database(&dir);
    assert_eq!(reserve(&db, [1, 2]), vec![1, 2]);
    db.write_xmss_leaves().unwrap();
    assert_eq!(reserve(&db, [3]), vec![3]);
    let reserved = counter_on_disk(&db);
    drop(db);

    // Roots 1 and 2 were recorded. Root 3 was not: it gets a new leaf.
    let db = reopen(&path(&dir));
    assert_eq!(reserve(&db, [1, 2]), vec![1, 2]);
    assert_eq!(i64::from(reserve(&db, [3])[0]), reserved);
}

#[test]
fn a_restart_goes_past_every_signed_leaf() {
    let dir = tempdir().unwrap();
    let db = database(&dir);
    db.with_transaction(|txn| {
        txn.execute(
            "INSERT INTO signed_leaves VALUES (?1, 500, ?2)",
            params![key(1).as_bytes().as_slice(), root(1).as_slice()],
        )
        .map_err(NotSafe::from)
    })
    .unwrap();
    drop(db);
    let db = reopen(&path(&dir));
    assert_eq!(reserve(&db, [1, 2]), vec![500, 501]);
    assert_eq!(export(&db).xmss_leaf_counters[0].next_leaf, 533);
}

#[test]
fn old_records_are_forgotten_and_their_leaves_are_not_reused() {
    let dir = tempdir().unwrap();
    let db = database(&dir);
    reserve(&db, 0..300);
    db.write_xmss_leaves().unwrap();
    let records: i64 = db
        .with_transaction(|txn| {
            txn.query_row("SELECT COUNT(*) FROM signed_leaves", [], |row| row.get(0))
                .map_err(NotSafe::from)
        })
        .unwrap();
    assert_eq!(records, 128);
    assert!(reserve(&db, [0])[0] > 300);
    drop(db);
    let db = reopen(&path(&dir));
    assert_eq!(reserve(&db, [299]), vec![300]);
    assert!(reserve(&db, [1])[0] > 300);
}

#[test]
fn a_failed_write_hands_out_no_leaf() {
    let dir = tempdir().unwrap();
    let db = database(&dir);
    let execute = |sql: &str| {
        db.with_transaction(|txn| txn.execute(sql, []).map_err(NotSafe::from))
            .unwrap()
    };
    execute(
        "CREATE TRIGGER full BEFORE UPDATE ON xmss_leaf_counters
         BEGIN SELECT RAISE(ABORT, 'disk full'); END",
    );
    assert_eq!(refusal(&db, 1), NotSafe::SQLError("disk full".into()));
    assert_eq!(counter_on_disk(&db), 1);
    execute("DROP TRIGGER full");
    assert_eq!(reserve(&db, [1, 2]), vec![1, 2]);
}

#[test]
fn a_key_out_of_leaves_does_not_sign() {
    let dir = tempdir().unwrap();
    let db = database(&dir);
    load(
        &db,
        1,
        Window {
            first: 1,
            limit: 40,
        },
    )
    .unwrap();
    assert_eq!(reserve(&db, 1..40), (1..40).collect::<Vec<_>>());
    assert_eq!(refusal(&db, 40), NotSafe::XmssLeavesExhausted(key(1)));
    // A message it signed is still signed again.
    assert_eq!(reserve(&db, [39]), vec![39]);

    import_counter(&db, u64::MAX);
    assert_eq!(counter_on_disk(&db), 1 << 32);
    load(&db, 1, WINDOW).unwrap();
    assert_eq!(refusal(&db, 41), NotSafe::XmssLeavesExhausted(key(1)));
}

/// What the keymanager API does to a key that moves to another client.
#[test]
fn an_exported_counter_is_past_every_leaf_of_a_disabled_validator() {
    let dir = tempdir().unwrap();
    let db = database(&dir);
    reserve(&db, [0]);
    db.with_transaction(|txn| {
        let id = db.get_validator_id_in_txn(txn, &pubkey(1))?;
        db.update_validator_status(txn, id, false)
    })
    .unwrap();
    let exported = export(&db);
    let mut i = 1;
    let refused = loop {
        match db.reserve_xmss_leaves(&[(key(1), root(i))]).pop().unwrap() {
            Ok(leaf) => {
                assert!(u64::from(leaf.leaf_index()) < exported.xmss_leaf_counters[0].next_leaf)
            }
            Err(error) => break error,
        }
        i += 1;
    };
    assert_eq!(refused, NotSafe::DisabledValidator(pubkey(1)));

    let other_dir = tempdir().unwrap();
    let other = SlashingDatabase::create(&path(&other_dir)).unwrap();
    other
        .import_interchange_info(exported.clone(), DEFAULT_GENESIS_VALIDATORS_ROOT)
        .unwrap();
    assert_eq!(
        load(&other, 1, WINDOW),
        Ok(vec![exported.xmss_leaf_counters[0].next_leaf])
    );
}

#[test]
fn an_import_only_raises_a_counter() {
    let dir = tempdir().unwrap();
    let db = database(&dir);
    assert_eq!(reserve(&db, [1]), vec![1]);

    // Raised under a running key, which has leaves below the new counter in memory.
    import_counter(&db, 1000);
    assert_eq!(reserve(&db, [2]), vec![1000]);
    let counter = counter_on_disk(&db);
    import_counter(&db, 5);
    assert_eq!(counter_on_disk(&db), counter);

    // An interchange of a client without XMSS keys, and one that is refused.
    let mut without = export(&db);
    without.xmss_leaf_counters.clear();
    db.import_interchange_info(without, DEFAULT_GENESIS_VALIDATORS_ROOT)
        .unwrap();
    let mut refused = export(&db);
    refused.xmss_leaf_counters[0].next_leaf = 1 << 20;
    db.import_interchange_info(refused, Hash256::repeat_byte(9))
        .unwrap_err();
    assert_eq!(counter_on_disk(&db), counter);
    assert!(i64::from(reserve(&db, [3])[0]) >= counter);
}

#[test]
fn an_imported_counter_does_not_register_or_enable_a_validator() {
    let dir = tempdir().unwrap();
    let db = database(&dir);
    let counter_only = |validator| {
        let mut interchange = export(&db);
        interchange.data.clear();
        interchange.xmss_leaf_counters = vec![XmssLeafCounter {
            pubkey: validator,
            xmss_public_key: key(1),
            next_leaf: 1000,
        }];
        db.import_interchange_info(interchange, DEFAULT_GENESIS_VALIDATORS_ROOT)
    };
    counter_only(pubkey(2)).unwrap_err();
    assert_eq!(counter_on_disk(&db), 1);
    let unregistered = NotSafe::UnregisteredValidator(pubkey(2));
    assert_eq!(db.get_validator_id(&pubkey(2)), Err(unregistered));

    db.with_transaction(|txn| {
        let id = db.get_validator_id_in_txn(txn, &pubkey(1))?;
        db.update_validator_status(txn, id, false)
    })
    .unwrap();
    counter_only(pubkey(1)).unwrap();
    assert_eq!(counter_on_disk(&db), 1000);
    assert_eq!(refusal(&db, 1), NotSafe::DisabledValidator(pubkey(1)));
}

/// A database put back from a copy cannot tell that it is old: only a floor protects the key.
#[test]
fn a_restored_copy_reuses_leaves_without_a_floor() {
    let dir = tempdir().unwrap();
    let copy = dir.path().join("backup.sqlite");
    let db = database(&dir);
    std::fs::copy(path(&dir), &copy).unwrap();
    let last = reserve(&db, 0..100)[99];

    let restored = reopen(&copy);
    assert!(reserve(&restored, [1000])[0] <= last);
    restored
        .raise_xmss_leaf_counters(&[(pubkey(1), key(1))], u64::from(last) + 1)
        .unwrap();
    assert_eq!(reserve(&restored, [1001]), vec![last + 1]);
}

/// File locks belong to a process, so only another process can show that they are held.
#[test]
fn a_second_process_cannot_open_the_database() {
    let refused_in_another_process = |path: PathBuf| {
        std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--ignored", "--exact", "xmss_leaf_tests::open_is_refused"])
            .env("LOCKED_DATABASE", path)
            .status()
            .unwrap()
            .success()
    };
    let dir = tempdir().unwrap();
    let created = database(&dir);
    assert!(refused_in_another_process(path(&dir)), "after create");
    drop(created);
    let _opened = reopen(&path(&dir));
    assert!(refused_in_another_process(path(&dir)), "after open");
}

#[test]
#[ignore = "run by a_second_process_cannot_open_the_database, in another process"]
fn open_is_refused() {
    let path = PathBuf::from(std::env::var_os("LOCKED_DATABASE").unwrap());
    assert!(SlashingDatabase::open(&path).is_err());
}

/// Threads sign new roots and roots of each other, while others write and import.
#[test]
fn concurrent_reservations_never_share_a_leaf() {
    let dir = tempdir().unwrap();
    let db = database(&dir);
    let done = AtomicBool::new(false);
    let handed_out: Vec<(Hash256, LeafIndex)> = std::thread::scope(|scope| {
        let signers: Vec<_> = (0..8u64)
            .map(|thread| {
                let db = db.clone();
                scope.spawn(move || {
                    let mut leaves = vec![];
                    for i in 0..100 {
                        // Two threads sign each root, and each call signs a batch.
                        let roots = (0..4).map(|j| root(1000 * (thread / 2) + 4 * i + j));
                        let messages: Vec<_> = roots.map(|root| (key(1), root)).collect();
                        for leaf in db.reserve_xmss_leaves(&messages) {
                            let leaf = leaf.unwrap();
                            leaves.push((leaf.signing_root(), leaf.leaf_index()));
                        }
                    }
                    leaves
                })
            })
            .collect();
        scope.spawn(|| {
            while !done.load(Ordering::Relaxed) {
                db.write_xmss_leaves().unwrap();
            }
        });
        scope.spawn(|| {
            let mut floor = 0;
            while !done.load(Ordering::Relaxed) {
                floor += 100;
                import_counter(&db, floor);
                let next = reserve(&db, [1_000_000 + floor])[0];
                assert!(u64::from(next) >= floor);
            }
        });
        let leaves = signers.into_iter().flat_map(|s| s.join().unwrap());
        let leaves = leaves.collect();
        done.store(true, Ordering::Relaxed);
        leaves
    });

    assert_eq!(handed_out.len(), 8 * 400);
    let mut roots: HashMap<LeafIndex, Hash256> = HashMap::new();
    for (root, leaf) in handed_out {
        assert_eq!(*roots.entry(leaf).or_insert(root), root, "leaf {leaf}");
    }
}
