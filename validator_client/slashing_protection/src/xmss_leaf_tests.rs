//! No leaf of an XMSS key is handed out twice.
#![cfg(test)]

use crate::interchange::{Interchange, InterchangeMetadata, XmssLeafCounter};
use crate::test_utils::{DEFAULT_GENESIS_VALIDATORS_ROOT, pubkey};
use crate::*;
use std::collections::HashSet;
use std::path::PathBuf;
use tempfile::{TempDir, tempdir};
use xmss::LeafIndex;
use xmss_leaf_counter::Window;

fn path(dir: &TempDir) -> PathBuf {
    dir.path().join("slashing_protection.sqlite")
}

/// The XMSS key 1 with leaves `1..limit`, of a validator.
fn key_of(validator: usize, limit: u64) -> XmssKey {
    XmssKey {
        validator: pubkey(validator),
        xmss_public_key: XmssPublicKey::from([1; 40]),
        window: Window { first: 1, limit },
    }
}

fn key() -> XmssKey {
    key_of(1, 1 << 32)
}

/// A database in which the key may sign from leaf 1 on.
fn database(dir: &TempDir) -> SlashingDatabase {
    let db = SlashingDatabase::create(&path(dir)).unwrap();
    db.register_validator(pubkey(1)).unwrap();
    db.raise_xmss_leaf_counters(&[key()], 1).unwrap();
    db
}

fn try_reserve(db: &SlashingDatabase, key: &XmssKey) -> Result<LeafIndex, NotSafe> {
    db.reserve_xmss_leaf(key, Hash256::ZERO)
        .map(|leaf| leaf.leaf_index())
}

fn reserve(db: &SlashingDatabase) -> LeafIndex {
    try_reserve(db, &key()).unwrap()
}

#[test]
fn a_key_without_a_counter_does_not_sign() {
    let dir = tempdir().unwrap();
    let db = SlashingDatabase::create(&path(&dir)).unwrap();
    let refused_with = |key: XmssKey, error: NotSafe| {
        assert_eq!(try_reserve(&db, &key), Err(error.clone()));
        assert_eq!(db.check_xmss_leaf_counters(&[key]), Err(error));
    };
    refused_with(key(), NotSafe::UnregisteredValidator(pubkey(1)));
    db.register_validator(pubkey(1)).unwrap();
    let xmss_public_key = key().xmss_public_key;
    refused_with(key(), NotSafe::XmssLeafCounterUnknown(xmss_public_key));

    db.raise_xmss_leaf_counters(&[key()], 7).unwrap();
    db.check_xmss_leaf_counters(&[key()]).unwrap();
    assert_eq!([reserve(&db), reserve(&db)], [7, 8]);

    // Nor does a key for a validator other than its own.
    db.register_validator(pubkey(2)).unwrap();
    let other = key_of(2, 1 << 32);
    refused_with(
        other.clone(),
        NotSafe::XmssKeyOfAnotherValidator(xmss_public_key),
    );
    db.raise_xmss_leaf_counters(std::slice::from_ref(&other), 1)
        .unwrap();
    assert_eq!(try_reserve(&db, &other), Ok(9));
}

/// The file as a process killed right after a leaf is handed out leaves it.
#[test]
fn a_leaf_is_handed_out_after_its_reservation_is_written() {
    let dir = tempdir().unwrap();
    let db = database(&dir);
    for expected in 1..20 {
        assert_eq!(reserve(&db), expected);
        let copy = dir.path().join(format!("{expected}.sqlite"));
        std::fs::copy(path(&dir), &copy).unwrap();
        let after_crash = SlashingDatabase::open(&copy).unwrap();
        assert_eq!(reserve(&after_crash), expected + 1);
    }
}

#[test]
fn a_restart_keeps_the_counter() {
    let dir = tempdir().unwrap();
    let db = database(&dir);
    assert_eq!([reserve(&db), reserve(&db)], [1, 2]);
    drop(db);
    let db = SlashingDatabase::open(&path(&dir)).unwrap();
    assert_eq!(reserve(&db), 3);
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
        "CREATE TABLE late (id INTEGER REFERENCES validators(id) DEFERRABLE INITIALLY DEFERRED)",
    );
    for (trigger, error) in [
        (
            "BEFORE UPDATE ON xmss_leaf_counters BEGIN SELECT RAISE(ABORT, 'disk full'); END",
            "disk full",
        ),
        // The update passes, and the commit fails.
        (
            "AFTER UPDATE ON xmss_leaf_counters BEGIN INSERT INTO late VALUES (999); END",
            "FOREIGN KEY constraint failed",
        ),
    ] {
        execute(&format!("CREATE TRIGGER failure {trigger}"));
        let failed = Err(NotSafe::SQLError(error.into()));
        assert_eq!(try_reserve(&db, &key()), failed);
        execute("DROP TRIGGER failure");
    }
    assert_eq!(reserve(&db), 1);
}

#[test]
fn a_key_out_of_leaves_does_not_sign() {
    let dir = tempdir().unwrap();
    let db = database(&dir);
    let exhausted = || Err(NotSafe::XmssLeavesExhausted(key().xmss_public_key));
    let small = key_of(1, 4);
    let leaves = [(); 4].map(|()| try_reserve(&db, &small));
    assert_eq!(leaves, [Ok(1), Ok(2), Ok(3), exhausted()]);

    db.raise_xmss_leaf_counters(&[key()], LeafIndex::MAX.into())
        .unwrap();
    assert_eq!(reserve(&db), LeafIndex::MAX);
    assert_eq!(try_reserve(&db, &key()), exhausted());
    db.raise_xmss_leaf_counters(&[key()], u64::MAX).unwrap();
    assert_eq!(try_reserve(&db, &key()), exhausted());
}

/// A database put back from a copy cannot tell that it is old: only a floor protects the key.
#[test]
fn a_restored_copy_reuses_leaves_without_a_floor() {
    let dir = tempdir().unwrap();
    let copy = dir.path().join("backup.sqlite");
    let db = database(&dir);
    std::fs::copy(path(&dir), &copy).unwrap();
    let last = [(); 5].map(|()| reserve(&db))[4];

    let restored = SlashingDatabase::open(&copy).unwrap();
    assert!(reserve(&restored) <= last);
    restored
        .raise_xmss_leaf_counters(&[key()], u64::from(last) + 1)
        .unwrap();
    assert_eq!(reserve(&restored), last + 1);
}

/// The operator gives the floor for one run: it must reach a key that is not loaded then, such as
/// that of a disabled validator.
#[test]
fn a_floor_raises_the_counters_of_all_keys() {
    let dir = tempdir().unwrap();
    let db = database(&dir);
    let loaded = XmssKey {
        xmss_public_key: XmssPublicKey::from([2; 40]),
        ..key()
    };
    db.raise_xmss_leaf_counters(&[loaded], 100).unwrap();
    assert_eq!(reserve(&db), 100);
}

/// Threads reserve leaves while another raises the counter. All share one connection, and a thread that waits
/// too long for it gets no leaf.
#[test]
fn concurrent_reservations_never_share_a_leaf() {
    let dir = tempdir().unwrap();
    let db = database(&dir);
    let reserve_or_time_out = || match db.reserve_xmss_leaf(&key(), Hash256::ZERO) {
        Ok(leaf) => Some(leaf.leaf_index()),
        Err(NotSafe::SQLPoolError(_)) => None,
        Err(error) => panic!("{error:?}"),
    };
    let leaves: Vec<LeafIndex> = std::thread::scope(|scope| {
        let signers = [(); 8].map(|()| scope.spawn(|| [(); 8].map(|()| reserve_or_time_out())));
        scope.spawn(|| {
            for floor in [100, 200, 300, 400] {
                if db.raise_xmss_leaf_counters(&[key()], floor).is_ok()
                    && let Some(leaf) = reserve_or_time_out()
                {
                    assert!(u64::from(leaf) >= floor);
                }
            }
        });
        let leaves = signers.into_iter().flat_map(|s| s.join().unwrap());
        leaves.flatten().collect()
    });
    assert!(!leaves.is_empty());
    assert_eq!(leaves.iter().collect::<HashSet<_>>().len(), leaves.len());
}

fn counter_on_disk(db: &SlashingDatabase) -> u64 {
    export(db).xmss_leaf_counters[0].next_leaf
}

fn export(db: &SlashingDatabase) -> Interchange {
    db.export_all_interchange_info(DEFAULT_GENESIS_VALIDATORS_ROOT)
        .unwrap()
}

fn import_counter(
    db: &SlashingDatabase,
    validator: usize,
    next_leaf: u64,
) -> Result<(), InterchangeError> {
    let interchange = Interchange {
        metadata: InterchangeMetadata {
            interchange_format_version: SUPPORTED_INTERCHANGE_FORMAT_VERSION,
            genesis_validators_root: DEFAULT_GENESIS_VALIDATORS_ROOT,
        },
        data: vec![],
        xmss_leaf_counters: vec![XmssLeafCounter {
            pubkey: pubkey(validator),
            xmss_public_key: key().xmss_public_key,
            next_leaf,
        }],
    };
    db.import_interchange_info(interchange, DEFAULT_GENESIS_VALIDATORS_ROOT)
        .map(|_| ())
}

fn disable_validator(db: &SlashingDatabase) {
    db.with_transaction(|txn| {
        let id = db.get_validator_id_in_txn(txn, &pubkey(1))?;
        db.update_validator_status(txn, id, false)
    })
    .unwrap();
}

/// What the keymanager API does to a key that moves to another client.
#[test]
fn an_exported_counter_is_past_every_leaf_of_a_disabled_validator() {
    let dir = tempdir().unwrap();
    let db = database(&dir);
    let last = reserve(&db);
    disable_validator(&db);
    let exported = export(&db);
    let disabled = NotSafe::DisabledValidator(pubkey(1));
    assert_eq!(try_reserve(&db, &key()), Err(disabled));

    let other_dir = tempdir().unwrap();
    let other = SlashingDatabase::create(&path(&other_dir)).unwrap();
    other
        .import_interchange_info(exported, DEFAULT_GENESIS_VALIDATORS_ROOT)
        .unwrap();
    assert_eq!(reserve(&other), last + 1);
}

#[test]
fn an_import_only_raises_a_counter() {
    let dir = tempdir().unwrap();
    let db = database(&dir);
    assert_eq!(reserve(&db), 1);
    import_counter(&db, 1, 1000).unwrap();
    assert_eq!(reserve(&db), 1000);
    import_counter(&db, 1, 5).unwrap();
    assert_eq!(reserve(&db), 1001);

    // An interchange of a client without XMSS keys, and one that is refused.
    let mut without = export(&db);
    without.xmss_leaf_counters.clear();
    db.import_interchange_info(without, DEFAULT_GENESIS_VALIDATORS_ROOT)
        .unwrap();
    let mut refused = export(&db);
    refused.xmss_leaf_counters[0].next_leaf = 1 << 20;
    db.import_interchange_info(refused, Hash256::repeat_byte(9))
        .unwrap_err();
    assert_eq!(reserve(&db), 1002);
}

#[test]
fn an_imported_counter_does_not_register_or_enable_a_validator() {
    let dir = tempdir().unwrap();
    let db = database(&dir);
    import_counter(&db, 2, 1000).unwrap_err();
    assert_eq!(counter_on_disk(&db), 1);
    let unregistered = NotSafe::UnregisteredValidator(pubkey(2));
    assert_eq!(db.get_validator_id(&pubkey(2)), Err(unregistered));

    disable_validator(&db);
    import_counter(&db, 1, 1000).unwrap();
    assert_eq!(counter_on_disk(&db), 1000);
    let disabled = NotSafe::DisabledValidator(pubkey(1));
    assert_eq!(try_reserve(&db, &key()), Err(disabled));
}

/// The validator moves to another client, which signs with its key, and back.
#[test]
fn a_validator_added_again_does_not_sign_without_a_new_counter() {
    let dir = tempdir().unwrap();
    let db = database(&dir);
    assert_eq!(reserve(&db), 1);
    let add_again = || {
        disable_validator(&db);
        db.register_validator(pubkey(1)).unwrap();
        let unknown = NotSafe::XmssLeafCounterUnknown(key().xmss_public_key);
        assert_eq!(try_reserve(&db, &key()), Err(unknown.clone()));
        assert_eq!(db.check_xmss_leaf_counters(&[key()]), Err(unknown));
        assert_eq!(export(&db).xmss_leaf_counters, vec![]);
    };
    add_again();
    db.raise_xmss_leaf_counters(&[key()], 5).unwrap();
    assert_eq!(reserve(&db), 5);
    add_again();
    import_counter(&db, 1, 50).unwrap();
    assert_eq!(reserve(&db), 50);

    // With an interchange that also has its record, and at a start, which registers it again.
    disable_validator(&db);
    db.import_interchange_info(export(&db), DEFAULT_GENESIS_VALIDATORS_ROOT)
        .unwrap();
    db.register_validator(pubkey(1)).unwrap();
    assert_eq!(reserve(&db), 51);

    // A floor or an import that tells nothing new: a flag that was left on, and an old file.
    add_again();
    let unknown = NotSafe::XmssLeafCounterUnknown(key().xmss_public_key);
    for floor in [1, 52] {
        let refused = db.raise_xmss_leaf_counters(&[key()], floor);
        assert_eq!(refused, Err(unknown.clone()));
    }
    import_counter(&db, 1, 51).unwrap();
    assert_eq!(try_reserve(&db, &key()), Err(unknown));
    db.raise_xmss_leaf_counters(&[key()], 53).unwrap();
    assert_eq!(reserve(&db), 53);
}
