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
    keypair_of(i.into())
}

fn keypair_of(i: u16) -> Keypair {
    let mut secret = [0; 32];
    secret[30..].copy_from_slice(&i.to_be_bytes());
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
    store_of(dir, doppelganger_protection, 4).await
}

/// A store with validators 1 to `count` and its database in `dir`.
async fn store_of(
    dir: &Path,
    doppelganger_protection: bool,
    count: u16,
) -> (Arc<Store>, TestRuntime) {
    // A remote signer needs no keystore, and is never called.
    let definitions = (1..=count)
        .map(|i| ValidatorDefinition {
            enabled: true,
            voting_public_key: keypair_of(i).pk,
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
    let voting_keys: Vec<PublicKeyBytes> = (1..=count).map(|i| keypair_of(i).pk.into()).collect();
    database.register_validators(voting_keys.iter()).unwrap();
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

/// A seed signs with one key. Two keys of one seed with different leaf counts share leaves, and
/// each would have its own counter, so the second does not load, in this start or a later one.
#[tokio::test]
async fn a_second_key_of_one_seed_does_not_load() {
    let dir = tempdir().unwrap();
    let (validator_1, large) = signer(dir.path(), 1);
    let small = || {
        let key = xmss_key(1, LOG2_LEAVES - 1);
        (
            validator(2),
            XmssSigner::new(key, dir.path().join("small.frontier")),
        )
    };
    assert_eq!(small().1.seed_id(), large.seed_id());
    assert_ne!(small().1.public_key(), large.public_key());
    assert_ne!(signer(dir.path(), 2).1.seed_id(), large.seed_id());
    let refused = Err(NotSafe::XmssSeedOfAnotherKey(small().1.public_key()));

    let (first, _runtime) = store(dir.path(), false).await;
    first
        .load_xmss_signers(vec![(validator_1, large)], Some(1))
        .unwrap();
    assert_eq!(first.load_xmss_signers(vec![small()], Some(1)), refused);
    drop(first);
    let (second, _runtime) = store(dir.path(), false).await;
    assert_eq!(second.load_xmss_signers(vec![small()], Some(1)), refused);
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

/// Waits for the work after the signatures, which holds the signer and the database.
async fn idle(store: &Store) {
    let signers: Vec<_> = store.xmss_signers.read().values().cloned().collect();
    for signer in signers {
        while Arc::strong_count(&signer) > 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

#[tokio::test]
async fn a_restart_keeps_the_counter_and_the_frontier() {
    let dir = tempdir().unwrap();
    let state_path = dir.path().join("1.frontier");
    let last_leaf = {
        let (store, _runtime) = store(dir.path(), false).await;
        let signers = vec![signer(dir.path(), 1)];
        store.load_xmss_signers(signers, Some(1000)).unwrap();
        let at_start = std::fs::read(&state_path).unwrap();
        let messages = (0..40).map(|i| (validator(1), root(i))).collect();
        store.sign_xmss_signing_roots(messages).await;
        idle(&store).await;
        // Once an epoch: the state of the start stays until the next epoch's signature.
        assert_eq!(std::fs::read(&state_path).unwrap(), at_start);
        store.slot_clock.set_slot(1000 + E::slots_per_epoch());
        let signature = store.sign_xmss_signing_root(validator(1), root(40)).await;
        idle(&store).await;
        assert_ne!(std::fs::read(&state_path).unwrap(), at_start);
        signature.unwrap().leaf_index()
    };
    // The key takes the state as it is, and signs on from it as a fresh key does.
    let state = std::fs::read(&state_path).unwrap();
    let key = xmss_key(1, LOG2_LEAVES);
    assert!(key.load_state(&state));
    assert_eq!(Some(&state), key.state_to_bytes().as_ref());
    let message = signing_root_message(root(41));
    let fresh = xmss_key(1, LOG2_LEAVES).sign(&message, last_leaf + 1);
    assert_eq!(key.sign(&message, last_leaf + 1), fresh);
    let (_, loaded) = signer(dir.path(), 1);
    std::fs::remove_file(&state_path).unwrap();
    loaded.save_frontier(0).unwrap();
    assert!(!state_path.exists(), "not loaded");
    std::fs::write(&state_path, &state).unwrap();

    let (store, _runtime) = store(dir.path(), false).await;
    let signers = vec![signer(dir.path(), 1)];
    store.load_xmss_signers(signers, None).unwrap();
    let signature = store.sign_xmss_signing_root(validator(1), root(41)).await;
    assert!(signature.unwrap().leaf_index() > last_leaf);
}

/// Each start goes past every leaf reserved before it: after a start that signs nothing, the next
/// one is 64 leaves past the first root's. The roots signed before both starts sign again with the
/// same signatures and without a rebuild of the key's traversal, with its state file and without.
/// The key has `2^18` leaves, so that a start moves on from the state, where a smaller key would
/// rebuild its traversal.
#[tokio::test]
async fn a_root_signed_before_two_restarts_signs_again_without_a_rebuild() {
    const LOG2_LEAVES: u32 = 18;
    let fresh = xmss_key(1, LOG2_LEAVES);
    let tree = fresh.cache_to_bytes();
    for with_state in [true, false] {
        let dir = tempdir().unwrap();
        let state_path = dir.path().join("1.frontier");
        let signer = || {
            let key = XmssSecretKey::from_cache_bytes(&[1; 32], fresh.public_key(), &tree).unwrap();
            vec![(validator(1), XmssSigner::new(key, state_path.clone()))]
        };
        let mut signatures = vec![];
        {
            let (store, _runtime) = store(dir.path(), false).await;
            store.load_xmss_signers(signer(), Some(1000)).unwrap();
            for i in 0..3 {
                let signature = store.sign_xmss_signing_root(validator(1), root(i)).await;
                signatures.push(signature.unwrap());
            }
            idle(&store).await;
        }
        for start in 0..2 {
            if !with_state {
                std::fs::remove_file(&state_path).unwrap();
            }
            let (store, _runtime) = store(dir.path(), false).await;
            store.load_xmss_signers(signer(), None).unwrap();
            if start == 1 {
                for (i, signature) in signatures.iter().enumerate() {
                    let again = store
                        .sign_xmss_signing_root(validator(1), root(i as u64))
                        .await;
                    assert_eq!(again.as_ref(), Ok(signature), "with a state: {with_state}");
                }
                let rebuilds = store.xmss_signers.read()[&validator(1)].key_rebuilds();
                assert_eq!(rebuilds, 0, "with a state: {with_state}");
            }
            idle(&store).await;
        }
    }
}

/// A state file that is old, ahead of the counter, another key's, damaged or of another format
/// costs the signer time at the next start, and nothing else: every signature released is the
/// fresh key's at a leaf after every leaf used before, and verifies. The keys have `2^18` leaves,
/// so that a start moves on from the state, where a smaller key would rebuild its traversal.
#[tokio::test]
async fn a_stale_or_damaged_state_file_gives_no_wrong_signature_and_no_used_leaf() {
    const LOG2_LEAVES: u32 = 18;
    let dir = tempdir().unwrap();
    let state_path = |i: u8| dir.path().join(format!("{i}.frontier"));
    let fresh = [1, 2].map(|i| xmss_key(i, LOG2_LEAVES));
    let open = |i: u8| {
        let (key, tree) = (
            &fresh[usize::from(i) - 1],
            fresh[usize::from(i) - 1].cache_to_bytes(),
        );
        XmssSecretKey::from_cache_bytes(&[i; 32], key.public_key(), &tree).unwrap()
    };
    let signer = |i: u8| (validator(i), XmssSigner::new(open(i), state_path(i)));
    let mut used = HashMap::new();
    let mut root_number = 0;
    let mut sign_and_check = async |floor: Option<u64>, epoch: u64| {
        let (store, _runtime) = store(dir.path(), false).await;
        store
            .slot_clock
            .set_slot(1000 + epoch * E::slots_per_epoch());
        store
            .load_xmss_signers(vec![signer(1), signer(2)], floor)
            .unwrap();
        for _ in 0..3 {
            let messages: Vec<_> = (0..5)
                .map(|j| (validator(j % 2 + 1), root(root_number + u64::from(j))))
                .collect();
            root_number += 5;
            let signatures = store.sign_xmss_signing_roots(messages.clone()).await;
            for ((validator_key, signing_root), signature) in messages.iter().zip(signatures) {
                let signature = signature.unwrap();
                let i = if *validator_key == validator(1) { 0 } else { 1 };
                let leaf = signature.leaf_index();
                let public_key = fresh[i].public_key();
                assert!(verify_signing_root(&public_key, *signing_root, &signature));
                let message = signing_root_message(*signing_root);
                assert_eq!(Ok(&signature), fresh[i].sign(&message, leaf).as_ref());
                let previous = used.insert((i, leaf), *signing_root);
                assert_eq!(previous, None, "leaf {leaf} of key {i} used again");
            }
            idle(&store).await;
        }
        store
            .slot_clock
            .set_slot(1000 + (epoch + 1) * E::slots_per_epoch());
        let last = store
            .sign_xmss_signing_root(validator(1), root(root_number))
            .await;
        root_number += 1;
        let leaf = last.unwrap().leaf_index();
        assert_eq!(used.insert((0, leaf), root(root_number - 1)), None);
        idle(&store).await;
    };
    sign_and_check(Some(1), 0).await;
    let mut previous = std::fs::read(state_path(1)).unwrap();
    sign_and_check(None, 2).await;

    // Each state is made from the files of the run before, so that the start would move on from
    // it if its tag were not checked: two runs' leaves behind at most.
    #[derive(Debug, Clone, Copy)]
    enum Change {
        Old,
        AheadOfTheCounter,
        AnotherKeys,
        APathByte,
        CutShort,
        Empty,
        OfAnotherFormat,
        APathByteAndAFloorFarAhead,
    }
    let changes = [
        Change::Old,
        Change::AheadOfTheCounter,
        Change::AnotherKeys,
        Change::APathByte,
        Change::CutShort,
        Change::Empty,
        Change::OfAnotherFormat,
        Change::APathByteAndAFloorFarAhead,
    ];
    for (n, what) in changes.into_iter().enumerate() {
        let good = std::fs::read(state_path(1)).unwrap();
        let mut path_changed = good.clone();
        // The state's bytes: the window's leaf count and first leaf, its nodes level by level, then
        // the BDS state's height, k and next leaf, then its path, whose top node changes once in
        // 2^17 leaves.
        let len = u64::from(u32::from_le_bytes(good[..4].try_into().unwrap()));
        let first = u64::from_le_bytes(good[4..12].try_into().unwrap());
        let window_nodes: u64 = (0..18)
            .map(|level| ((first + len - 1) >> level) - (first >> level) + 1)
            .sum();
        let bds = 12 + window_nodes as usize * 20;
        assert_eq!(good[bds..bds + 2], [18, 2], "the BDS state's height and k");
        let top_node = bds + 10 + 17 * 20;
        path_changed[top_node] ^= 1;
        let (bytes, floor) = match what {
            Change::Old => (previous.clone(), None),
            Change::AheadOfTheCounter => {
                let key = open(1);
                key.prepare(5000);
                (key.state_to_bytes().unwrap(), None)
            }
            Change::AnotherKeys => (std::fs::read(state_path(2)).unwrap(), None),
            Change::APathByte => (path_changed, None),
            Change::CutShort => (good[..good.len() - 7].to_vec(), None),
            Change::Empty => (vec![], None),
            Change::OfAnotherFormat => (vec![0x5a; 10_244], None),
            Change::APathByteAndAFloorFarAhead => (path_changed, Some(3000)),
        };
        previous = good;
        std::fs::write(state_path(1), &bytes).unwrap();
        sign_and_check(floor, 4 + 2 * n as u64).await;
        let saved = std::fs::read(state_path(1)).unwrap();
        assert!(open(1).load_state(&saved), "{what:?}: a good state saved");
    }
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

fn env_or(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |value| value.parse().unwrap())
}

fn resident_kib() -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").unwrap();
    let line = status
        .lines()
        .find(|line| line.starts_with("VmRSS:"))
        .unwrap();
    line.split_whitespace().nth(1).unwrap().parse().unwrap()
}

fn seconds(since: std::time::Instant) -> f64 {
    since.elapsed().as_secs_f64()
}

/// Full keys through the store: memory, one signature, a start without state files (an import),
/// a restart with them, a rebuild, a jump of the counter. The keys are stand-ins whose tree file
/// is made up but for its first node, so that they sign at their first `2^22` leaves without
/// hashing all `2^32`. `XMSS_NUMBERS_KEYS` (1 to 4, default 1) keys, `XMSS_NUMBERS_SIGNATURES`
/// signatures (default 200).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "minutes: numbers"]
async fn xmss_full_key_numbers() {
    use std::time::Instant;
    let dir = tempdir().unwrap();
    let keys = env_or("XMSS_NUMBERS_KEYS", 1) as u8;
    let started = Instant::now();
    let trees: Vec<_> = (1..=keys)
        .map(|i| {
            let key = XmssSecretKey::stand_in_full_key(&[i; 32]).unwrap();
            (key.public_key(), key.cache_to_bytes())
        })
        .collect();
    println!("{keys} stand-in full keys made: {:.1} s", seconds(started));
    println!("tree file: {} B", trees[0].1.len());
    let state_path = |i: u8| dir.path().join(format!("{i}.frontier"));
    let open = |i: u8| {
        let (public_key, tree) = &trees[usize::from(i) - 1];
        let key = XmssSecretKey::from_cache_bytes(&[i; 32], *public_key, tree).unwrap();
        (validator(i), XmssSigner::new(key, state_path(i)))
    };
    let start = async |floor: Option<u64>, what: &str| {
        let (store, runtime) = store(dir.path(), false).await;
        let resident = resident_kib();
        let started = Instant::now();
        let signers = (1..=keys).map(open).collect();
        store.load_xmss_signers(signers, floor).unwrap();
        println!(
            "{what}: {:.3} s for {keys} keys, resident +{} KiB",
            seconds(started),
            resident_kib().saturating_sub(resident)
        );
        (store, runtime)
    };

    let (store, runtime) = start(Some(1), "start without state files, at leaf 1").await;
    let heap = store.xmss_signers.read()[&validator(1)].key_heap_bytes();
    println!("memory a full key: {heap} B");
    let signatures = env_or("XMSS_NUMBERS_SIGNATURES", 200);
    let mut times = vec![];
    let public_key = trees[0].0;
    for r in 0..signatures {
        let started = Instant::now();
        let signature = store.sign_xmss_signing_root(validator(1), root(r)).await;
        times.push(seconds(started) * 1e3);
        assert!(verify_signing_root(
            &public_key,
            root(r),
            &signature.unwrap()
        ));
        idle(&store).await;
    }
    times.sort_by(f64::total_cmp);
    let mean = times.iter().sum::<f64>() / times.len() as f64;
    let at = |q: f64| times[((times.len() - 1) as f64 * q) as usize];
    println!(
        "one signature, {signatures} in a row, each prepared: mean {mean:.2} ms, median {:.2}, \
         p99 {:.2}, max {:.2}",
        at(0.5),
        at(0.99),
        at(1.0)
    );
    store.slot_clock.set_slot(1000 + E::slots_per_epoch());
    let last = store
        .sign_xmss_signing_root(validator(1), root(signatures))
        .await;
    let last = last.unwrap().leaf_index();
    idle(&store).await;
    drop((store, runtime));
    println!(
        "state file: {} B",
        std::fs::read(state_path(1)).unwrap().len()
    );

    let (store, runtime) = start(None, "restart with state files").await;
    let signature = store
        .sign_xmss_signing_root(validator(1), root(1 << 20))
        .await;
    assert!(signature.unwrap().leaf_index() > last);
    idle(&store).await;
    drop((store, runtime));

    for i in 1..=keys {
        std::fs::remove_file(state_path(i)).unwrap();
    }
    let (store, runtime) = start(None, "restart without state files (rebuilds)").await;
    let signature = store
        .sign_xmss_signing_root(validator(1), root(2 << 20))
        .await;
    let leaf = signature.unwrap().leaf_index();
    idle(&store).await;
    drop((store, runtime));

    let jump = env_or("XMSS_NUMBERS_JUMP", 20_000);
    let what = format!("restart with state files and a floor {jump} leaves ahead");
    let (store, runtime) = start(Some(u64::from(leaf) + jump), &what).await;
    let signature = store
        .sign_xmss_signing_root(validator(1), root(3 << 20))
        .await;
    assert!(u64::from(signature.unwrap().leaf_index()) >= u64::from(leaf) + jump);
    idle(&store).await;
    drop((store, runtime));
}

/// 1,024 keys of `2^XMSS_NUMBERS_LOG2` leaves (default 16) through the store: memory, batches of
/// one signature a key, a start without state files, a restart with them and one without.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "minutes: numbers"]
async fn xmss_1024_keys_numbers() {
    use std::time::Instant;
    let dir = tempdir().unwrap();
    let count = env_or("XMSS_NUMBERS_VALIDATORS", 1024) as u16;
    let log2_leaves = env_or("XMSS_NUMBERS_LOG2", 16) as u32;
    let seed = |i: u16| {
        let mut seed = [7; 32];
        seed[..2].copy_from_slice(&i.to_le_bytes());
        seed
    };
    let started = Instant::now();
    let trees: Vec<_> = (1..=count)
        .map(|i| {
            let key = XmssSecretKey::from_seed_pruned(&seed(i), log2_leaves).unwrap();
            (key.public_key(), key.cache_to_bytes())
        })
        .collect();
    println!(
        "{count} keys of 2^{log2_leaves} leaves made: {:.1} s",
        seconds(started)
    );
    let state_path = |i: u16| dir.path().join(format!("{i}.frontier"));
    let start = async |floor: Option<u64>, what: &str| {
        let (store, runtime) = store_of(dir.path(), false, count).await;
        let resident = resident_kib();
        let started = Instant::now();
        let signers = (1..=count)
            .map(|i| {
                let (public_key, tree) = &trees[usize::from(i) - 1];
                let key = XmssSecretKey::from_cache_bytes(&seed(i), *public_key, tree).unwrap();
                let voting_key: PublicKeyBytes = keypair_of(i).pk.into();
                (voting_key, XmssSigner::new(key, state_path(i)))
            })
            .collect();
        store.load_xmss_signers(signers, floor).unwrap();
        println!(
            "{what}: {:.3} s, resident +{} KiB",
            seconds(started),
            resident_kib().saturating_sub(resident)
        );
        (store, runtime)
    };
    let (store, runtime) = start(Some(1), "start without state files, at leaf 1").await;
    let heap: usize = store
        .xmss_signers
        .read()
        .values()
        .map(|signer| signer.key_heap_bytes())
        .sum();
    println!("memory of the {count} keys: {heap} B");
    // Two batches an epoch: the first saves every key's state after its signatures, the second
    // saves none.
    let batches = env_or("XMSS_NUMBERS_BATCHES", 8);
    let (mut times, mut after_saving, mut after_not_saving) = (vec![], vec![], vec![]);
    for batch in 0..batches {
        store
            .slot_clock
            .set_slot(1000 + batch / 2 * E::slots_per_epoch() + batch % 2);
        let messages: Vec<_> = (1..=count)
            .map(|i| (keypair_of(i).pk.into(), root(batch)))
            .collect();
        let started = Instant::now();
        let signatures = store.sign_xmss_signing_roots(messages).await;
        times.push(seconds(started));
        assert!(signatures.iter().all(Result::is_ok));
        let started = Instant::now();
        idle(&store).await;
        if batch % 2 == 0 {
            after_saving.push(seconds(started));
        } else {
            after_not_saving.push(seconds(started));
        }
    }
    let mean = |times: &[f64]| times.iter().sum::<f64>() / times.len() as f64;
    println!(
        "a batch of {count} signatures, one a key: mean {:.3} s, each {times:.3?}",
        mean(&times)
    );
    println!(
        "after a batch, preparing the keys and saving their states (first batch of an epoch): \
         mean {:.3} s, each {after_saving:.3?}; without saving: mean {:.3} s, each \
         {after_not_saving:.3?}",
        mean(&after_saving),
        mean(&after_not_saving)
    );
    drop((store, runtime));
    let (store, runtime) = start(None, "restart with state files").await;
    drop((store, runtime));
    for i in 1..=count {
        std::fs::remove_file(state_path(i)).unwrap();
    }
    let (store, runtime) = start(None, "restart without state files (rebuilds)").await;
    drop((store, runtime));
}
