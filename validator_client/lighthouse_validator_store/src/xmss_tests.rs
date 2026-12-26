//! Signing roots with real XMSS keys through the store, over restarts, races and failures.

use super::*;
use account_utils::validator_definitions::{SigningDefinition, Web3SignerDefinition};
use bls::{Keypair, SecretKey};
use futures::future::join_all;
use signing_method::{XmssSigner, verify_signing_root};
use slot_clock::TestingSlotClock;
use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;
use task_executor::test_utils::TestRuntime;
use tempfile::tempdir;
use types::Spec;
use xmss::{LeafIndex, XmssPublicKey, XmssSecretKey, signing_root_message};

type E = Spec;
type Store = LighthouseValidatorStore<TestingSlotClock, E>;

const LOG2_LEAVES: u32 = 11;

fn validator(i: u8) -> PublicKeyBytes {
    keypair(i).pk.into()
}

fn keypair(i: u8) -> Keypair {
    let mut secret = [0; 32];
    secret[31] = i;
    let sk = SecretKey::deserialize(&secret).unwrap();
    Keypair::from_components(sk.public_key(), sk)
}

fn xmss_key(i: u8, log2_leaves: u32) -> XmssSecretKey {
    XmssSecretKey::from_seed_pruned(&[i; 32], log2_leaves).unwrap()
}

fn signer(dir: &Path, i: u8) -> (PublicKeyBytes, XmssSigner) {
    let signer = XmssSigner::new(xmss_key(i, LOG2_LEAVES), dir.join(format!("{i}.frontier")));
    (validator(i), signer)
}

fn root(i: u64) -> Hash256 {
    let mut root = Hash256::repeat_byte(0xaa);
    root[..8].copy_from_slice(&i.to_le_bytes());
    root
}

/// A store with validators 1 to 4 and its database in `dir`.
async fn store(dir: &Path, doppelganger_protection: bool) -> (Arc<Store>, TestRuntime) {
    // A remote signer needs no keystore, and is never called.
    let definitions = (1..=4)
        .map(|i| ValidatorDefinition {
            enabled: true,
            voting_public_key: keypair(i).pk,
            graffiti: None,
            suggested_fee_recipient: None,
            gas_limit: None,
            builder_proposals: None,
            builder_boost_factor: None,
            prefer_builder_proposals: None,
            description: String::new(),
            signing_definition: SigningDefinition::Web3Signer(Web3SignerDefinition {
                url: "http://localhost".into(),
                root_certificate_path: None,
                request_timeout_ms: None,
                client_identity_path: None,
                client_identity_password: None,
            }),
        })
        .collect::<Vec<_>>();
    let validators =
        InitializedValidators::from_definitions(definitions.into(), dir.into(), Default::default())
            .await
            .unwrap();
    let database = SlashingDatabase::open_or_create(&dir.join("slashing.sqlite")).unwrap();
    database
        .register_validators((1..=4).map(validator).collect::<Vec<_>>().iter())
        .unwrap();
    let slot_clock = TestingSlotClock::new(
        Slot::new(0),
        Duration::from_secs(0),
        Duration::from_secs(12),
    );
    slot_clock.set_slot(1000);
    let runtime = TestRuntime::default();
    let store = LighthouseValidatorStore::new(
        validators,
        database,
        Hash256::ZERO,
        Arc::new(E::default_spec()),
        doppelganger_protection.then(Arc::default),
        slot_clock,
        &Config::default(),
        runtime.task_executor.clone(),
    );
    (Arc::new(store), runtime)
}

#[tokio::test]
async fn signs_as_the_key_does_and_a_root_again_the_same() {
    let dir = tempdir().unwrap();
    let (store, _runtime) = store(dir.path(), false).await;
    let signers = vec![signer(dir.path(), 1), signer(dir.path(), 2)];
    store.load_xmss_signers(signers, Some(1)).unwrap();

    // Leaves 1020 to 1030 are in two subtrees.
    let messages = |roots: std::ops::Range<u64>| -> Vec<_> {
        roots
            .flat_map(|i| [(validator(1), root(i)), (validator(2), root(i))])
            .collect()
    };
    store.sign_xmss_signing_roots(messages(1..1020)).await;
    let signatures = store.sign_xmss_signing_roots(messages(1020..1030)).await;
    let keys = [1, 2].map(|i| xmss_key(i, LOG2_LEAVES));
    for (n, signature) in signatures.iter().enumerate() {
        let leaf = 1020 + n as LeafIndex / 2;
        let key = &keys[n % 2];
        let message = signing_root_message(root(leaf.into()));
        assert_eq!(signature, &Ok(key.sign(&message, leaf).unwrap()));
    }
    let again = store.sign_xmss_signing_root(validator(2), root(1029)).await;
    assert_eq!(Some(&again), signatures.last());
}

#[tokio::test]
async fn refuses_without_spending_a_leaf() {
    let dir = tempdir().unwrap();
    let (store, _runtime) = store(dir.path(), false).await;
    let error = store.load_xmss_signers(vec![signer(dir.path(), 1)], None);
    let not_started = NotSafe::XmssLeafCounterNotStarted(signer(dir.path(), 1).1.public_key());
    assert_eq!(error, Err(not_started));
    store
        .load_xmss_signers(vec![signer(dir.path(), 1)], Some(1))
        .unwrap();

    let messages = [2, 1, 9].map(|i| (validator(i), root(1))).to_vec();
    let mut results = store.sign_xmss_signing_roots(messages).await.into_iter();
    let no_key = Error::SpecificError(SigningError::NoXmssKey);
    assert_eq!(results.next(), Some(Err(no_key)));
    assert_eq!(results.next().unwrap().unwrap().leaf_index(), 1);
    let unknown = Error::UnknownPubkey(validator(9));
    assert_eq!(results.next(), Some(Err(unknown)));
}

#[tokio::test]
async fn a_validator_under_doppelganger_protection_does_not_sign() {
    let dir = tempdir().unwrap();
    let (store, _runtime) = store(dir.path(), true).await;
    store
        .register_all_in_doppelganger_protection_if_enabled()
        .unwrap();
    store
        .load_xmss_signers(vec![signer(dir.path(), 1)], Some(1))
        .unwrap();
    assert_eq!(
        store.sign_xmss_signing_root(validator(1), root(1)).await,
        Err(Error::DoppelgangerProtected(validator(1)))
    );
}

#[tokio::test]
async fn a_restart_keeps_the_counter_and_the_frontier() {
    let dir = tempdir().unwrap();
    let last_leaf = {
        let (store, _runtime) = store(dir.path(), false).await;
        let signers = vec![signer(dir.path(), 1)];
        store.load_xmss_signers(signers, Some(1000)).unwrap();
        let messages = (0..40).map(|i| (validator(1), root(i))).collect();
        let signatures = store.sign_xmss_signing_roots(messages).await;
        // The database is locked until the work after the signatures is done.
        while Arc::strong_count(&store.xmss_signers.read()[&validator(1)]) > 1 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        signatures[39].as_ref().unwrap().leaf_index()
    };
    let frontier = std::fs::read(dir.path().join("1.frontier")).unwrap();
    let key = xmss_key(1, LOG2_LEAVES);
    key.prepare(last_leaf + 1);
    assert_eq!(Some(&frontier), key.frontier_to_bytes().as_ref());
    let (_, loaded) = signer(dir.path(), 1);
    std::fs::remove_file(dir.path().join("1.frontier")).unwrap();
    loaded.save_frontier().unwrap();
    assert!(!dir.path().join("1.frontier").exists(), "not loaded");

    let (store, _runtime) = store(dir.path(), false).await;
    let signers = vec![signer(dir.path(), 1)];
    store.load_xmss_signers(signers, None).unwrap();
    let signature = store.sign_xmss_signing_root(validator(1), root(41)).await;
    assert!(signature.unwrap().leaf_index() > last_leaf);
}

/// Calls that race, with roots in common, some dropped before they return.
#[tokio::test(flavor = "multi_thread")]
async fn concurrent_calls_never_sign_two_roots_at_a_leaf() {
    let dir = tempdir().unwrap();
    let (store, _runtime) = store(dir.path(), false).await;
    let signers = vec![signer(dir.path(), 1), signer(dir.path(), 2)];
    store.load_xmss_signers(signers, Some(1)).unwrap();
    let calls = (0..64u64).map(|call| {
        let store = store.clone();
        tokio::spawn(async move {
            let messages: Vec<_> = (0..6)
                .map(|j| (validator((j % 2) as u8 + 1), root(4 * (call / 2) + j)))
                .collect();
            let signing = store.sign_xmss_signing_roots(messages.clone());
            if call % 8 == 7 {
                let _ = tokio::time::timeout(Duration::from_millis(1), signing).await;
                return vec![];
            }
            let signatures = signing.await;
            messages.into_iter().zip(signatures).collect()
        })
    });
    let mut roots = HashMap::new();
    let mut signed = 0;
    for call in join_all(calls).await {
        for ((validator, root), signature) in call.unwrap() {
            let leaf = signature.unwrap().leaf_index();
            assert_eq!(*roots.entry((validator, leaf)).or_insert(root), root);
            signed += 1;
        }
    }
    assert_eq!(signed, 56 * 6);
}

/// Signs until it is killed, over and over on one database: run by
/// `scripts/tests/xmss_crash_test.py`, which checks what it released. It appends each signature
/// it is given to `released.log` in `XMSS_CRASH_DIR`, as "key leaf root", and the keys to `keys.txt`. The database is in
/// `XMSS_CRASH_DB_DIR`, if set. If `XMSS_CRASH_RAW_LOG` names a block device, each line is also
/// written there, in a sector of its own, and synced.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "run by xmss_crash_test.py, which kills it"]
async fn xmss_crash_worker() {
    use std::io::Write;
    use std::os::unix::fs::FileExt;

    let dir = PathBuf::from(std::env::var_os("XMSS_CRASH_DIR").unwrap());
    let db_dir = std::env::var_os("XMSS_CRASH_DB_DIR").map_or_else(|| dir.clone(), PathBuf::from);
    let signers = (1..=4u8)
        .map(|i| {
            let tree = dir.join(format!("{i}.tree"));
            let key = match std::fs::read(&tree) {
                Ok(bytes) => {
                    let (tree, public_key) = bytes.split_at(bytes.len() - 40);
                    let public_key = XmssPublicKey::from_bytes(public_key).unwrap();
                    XmssSecretKey::from_cache_bytes(&[i; 32], public_key, tree).unwrap()
                }
                Err(_) => {
                    let key = xmss_key(i, 17);
                    let mut bytes = key.cache_to_bytes();
                    bytes.extend(key.public_key().as_bytes());
                    std::fs::write(&tree, bytes).unwrap();
                    key
                }
            };
            let signer = XmssSigner::new(key, dir.join(format!("{i}.frontier")));
            (validator(i), signer)
        })
        .collect::<Vec<_>>();
    let public_keys: HashMap<_, _> = signers
        .iter()
        .enumerate()
        .map(|(i, (validator, signer))| (*validator, (i + 1, signer.public_key())))
        .collect();
    let keys: String = signers
        .iter()
        .map(|(_, signer)| format!("{}\n", signer.public_key()))
        .collect();
    std::fs::write(dir.join("keys.txt"), keys).unwrap();
    let new_database = !db_dir.join("slashing.sqlite").exists();
    let (store, _runtime) = store(&db_dir, false).await;
    store
        .load_xmss_signers(signers, new_database.then_some(1))
        .unwrap();

    let log = std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(dir.join("released.log"))
        .unwrap();
    let last_released: Option<Hash256> = std::fs::read_to_string(dir.join("released.log"))
        .unwrap()
        .lines()
        .last()
        .map(|line| line.split(' ').next_back().unwrap().parse().unwrap());
    let raw_log = std::env::var_os("XMSS_CRASH_RAW_LOG").map(|device| {
        std::fs::OpenOptions::new()
            .write(true)
            .open(device)
            .unwrap()
    });
    let raw_records = Mutex::new(0u64);
    let released = Arc::new(move |line: String| {
        let mut raw_records = raw_records.lock();
        (&log).write_all(line.as_bytes()).unwrap();
        if let Some(raw_log) = &raw_log {
            let mut record = [0u8; 512];
            record[..line.len()].copy_from_slice(line.as_bytes());
            raw_log.write_all_at(&record, *raw_records * 512).unwrap();
            raw_log.sync_data().unwrap();
            *raw_records += 1;
        }
    });
    let start = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    let public_keys = Arc::new(public_keys);
    let tasks = (0..3u64).map(|task| {
        let (store, released, public_keys) = (store.clone(), released.clone(), public_keys.clone());
        tokio::spawn(async move {
            let mut random = start ^ (task + 1).rotate_left(40);
            let mut last_root = last_released.unwrap_or(root(random));
            loop {
                random ^= random << 13;
                random ^= random >> 7;
                random ^= random << 17;
                // One root in four is signed again, by the same keys or others.
                let signing_root = if random.is_multiple_of(4) {
                    last_root
                } else {
                    root(random)
                };
                last_root = signing_root;
                let messages: Vec<_> = (0..1 + (random >> 8) % 4)
                    .map(|i| (validator(((random >> 16) + i) as u8 % 4 + 1), signing_root))
                    .collect();
                let signatures = store.sign_xmss_signing_roots(messages.clone()).await;
                for ((validator, signing_root), signature) in messages.iter().zip(signatures) {
                    let signature = signature.unwrap();
                    let (i, public_key) = &public_keys[validator];
                    assert!(verify_signing_root(public_key, *signing_root, &signature));
                    released(format!("{i} {} {signing_root:?}\n", signature.leaf_index()));
                }
                tokio::time::sleep(Duration::from_millis((random >> 24) % 20)).await;
            }
        })
    });
    // A task ends only on a failed check.
    futures::future::select_all(tasks).await.0.unwrap();
}
