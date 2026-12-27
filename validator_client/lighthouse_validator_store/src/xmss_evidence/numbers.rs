//! How long the signing path takes. The database is in a new directory under `XMSS_NUMBERS_DIR`,
//! the disk to measure, and the trees are cached in `XMSS_NUMBERS_TREES`. Run one at a time on a
//! quiet machine:
//!
//! `cargo test --release -p lighthouse_validator_store --lib numbers:: -- --ignored --nocapture --test-threads 1`

use super::*;
use account_utils::eth2_keystore::{PqAccountSeed, PqKdf, PqKeystore, Uuid};
use initialized_validators::{XMSS_DEFINITIONS_FILENAME, load_xmss_signers};
use signing_method::{XmssSigner, signing_root_message};
use slashing_protection::XmssKey;
use std::fmt::Write;
use std::time::Instant;
use tempfile::TempDir;
use xmss_leaf_counter::Window;

const LOG2_LEAVES: u32 = 16;

struct Setup {
    dir: TempDir,
    trees: PathBuf,
}

fn setup(name: &str) -> Setup {
    let dir = env_path("XMSS_NUMBERS_DIR").expect("XMSS_NUMBERS_DIR: the disk to measure");
    let trees = env_path("XMSS_NUMBERS_TREES").unwrap_or_else(|| dir.clone());
    println!("# {name}, load average {}", load_average());
    Setup {
        dir: tempfile::tempdir_in(dir).unwrap(),
        trees,
    }
}

fn load_average() -> String {
    let loads = std::fs::read_to_string("/proc/loadavg").unwrap();
    loads.split(' ').take(3).collect::<Vec<_>>().join(" ")
}

impl Drop for Setup {
    fn drop(&mut self) {
        println!("# load average after: {}\n", load_average());
    }
}

fn timed<T>(f: impl FnOnce() -> T) -> (Duration, T) {
    let start = Instant::now();
    let result = f();
    (start.elapsed(), result)
}

fn print_times(name: &str, mut times: Vec<Duration>) {
    times.sort();
    let ms = |percent: usize| times[((times.len() - 1) * percent + 50) / 100].as_secs_f64() * 1e3;
    println!(
        "{name}: median {:.3} ms, p10 {:.3}, p90 {:.3}, max {:.3} (n = {})",
        ms(50),
        ms(10),
        ms(90),
        ms(100),
        times.len()
    );
}

/// A store in the directory of `setup`, with cached keys for validators 1 to `validators`.
async fn store_with_keys(setup: &Setup, validators: u8) -> (Arc<Store>, TestRuntime) {
    let (store, runtime) = store(setup.dir.path(), validators).await;
    let signers = (1..=validators)
        .map(|i| {
            (
                validator(i),
                XmssSigner::new(cached_key(&setup.trees, i, LOG2_LEAVES)),
            )
        })
        .collect();
    store.load_xmss_signers(signers, Some(1)).unwrap();
    (store, runtime)
}

/// The key of validator 1 as the store reserves for it.
fn reserving_key(signer: &XmssSigner) -> XmssKey {
    XmssKey {
        validator: validator(1),
        xmss_public_key: signer.public_key(),
        window: Window {
            first: 1,
            limit: 1 << LOG2_LEAVES,
        },
    }
}

/// Signatures through the store, and between them the steps of one timed apart.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "timings"]
async fn one_signature() {
    let setup = setup("one signature");
    let (store, _runtime) = store_with_keys(&setup, 1).await;
    let signer = store.xmss_signers.read()[&validator(1)].clone();
    let key = reserving_key(&signer);
    for i in 0..10 {
        let signature = store.sign_xmss_signing_root(validator(1), root(i)).await;
        signature.unwrap();
    }
    let [
        mut whole,
        mut reserve,
        mut sign_and_verify,
        mut verify,
        mut sign,
    ] = [(); 5].map(|_| vec![]);
    for i in 0..300 {
        let start = Instant::now();
        let signature = store.sign_xmss_signing_root(validator(1), root(i)).await;
        whole.push(start.elapsed());
        signature.unwrap();

        let (time, leaf) = timed(|| store.slashing_protection.reserve_xmss_leaf(&key, root(i)));
        reserve.push(time);
        let (signing_time, signature) = timed(|| signer.sign(leaf.unwrap()).unwrap());
        let message = signing_root_message(root(i));
        let (time, ok) = timed(|| xmss::verify(&key.xmss_public_key, &message, &signature));
        assert!(ok);
        sign_and_verify.push(signing_time);
        verify.push(time);
        sign.push(signing_time.saturating_sub(time));
    }
    print_times("one signature through the store", whole);
    print_times("  reservation (one commit)", reserve);
    print_times("  signing and verification", sign_and_verify);
    print_times("  verification alone", verify);
    print_times("  signing, the difference", sign);
}

/// The leaves around the start of each subtree of 2^10 leaves.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "timings"]
async fn leaves_around_a_subtree_boundary() {
    let setup = setup("leaves around a subtree boundary");
    let (store, _runtime) = store_with_keys(&setup, 1).await;
    let signer = store.xmss_signers.read()[&validator(1)].clone();
    let key = reserving_key(&signer);
    let mut times: [Vec<Duration>; 4] = Default::default();
    for subtree in 1..64u64 {
        let first = 1024 * subtree - 2;
        store
            .slashing_protection
            .raise_xmss_leaf_counters(std::slice::from_ref(&key), first)
            .unwrap();
        for (i, times) in (0..).zip(&mut times) {
            let start = Instant::now();
            let signature = store.sign_xmss_signing_root(validator(1), root(i)).await;
            times.push(start.elapsed());
            assert_eq!(u64::from(signature.unwrap().leaf_index()), first + i);
        }
    }
    for (leaf, times) in [1022, 1023, 0, 1].iter().zip(times) {
        print_times(&format!("leaf {leaf} mod 1024"), times);
    }
}

/// One call for 64 validators, which signs for one after the other.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "timings"]
async fn one_call_for_64_validators() {
    let setup = setup("one call for 64 validators");
    let (store, _runtime) = store_with_keys(&setup, 64).await;
    let mut times = vec![];
    for i in 0..30 {
        let messages = (1..=64).map(|v| (validator(v), root(i))).collect();
        let start = Instant::now();
        let signatures = store.sign_xmss_signing_roots(messages).await;
        times.push(start.elapsed());
        assert!(signatures.iter().all(Result::is_ok));
    }
    let for_1024 = times.iter().map(|time| *time * 16).collect();
    print_times("one call for 64 validators", times);
    print_times(
        "  projected to 1,024 validators (x 16, not measured)",
        for_1024,
    );
}

/// Starts from keystores and tree files, as the validator client does, and the parts of a start.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "timings"]
async fn starts() {
    let setup = setup("starts");
    let mut hashing = vec![];
    let keys: Vec<_> = (1..=64u8)
        .map(|i| {
            let account_seed = PqAccountSeed::from_bytes([i; 32]);
            let seed = account_seed.xmss_seed().unwrap();
            let (time, key) =
                timed(|| XmssSecretKey::from_seed_pruned(&seed, LOG2_LEAVES).unwrap());
            hashing.push(time);
            (account_seed, key.public_key(), key.cache_to_bytes())
        })
        .collect();
    print_times("hash the tree of a new key", hashing);
    let loads = keys.iter().map(|(account_seed, public_key, tree)| {
        let seed = account_seed.xmss_seed().unwrap();
        timed(|| XmssSecretKey::from_cache_bytes(&seed, *public_key, tree).unwrap()).0
    });
    print_times("load a tree from memory", loads.collect());

    for kdf in [PqKdf::Pbkdf2, PqKdf::Scrypt] {
        for count in [1, 64] {
            let name = format!("{count} keys, {kdf:?}");
            let dir = setup.dir.path().join(&name);
            std::fs::create_dir_all(dir.join("xmss")).unwrap();
            std::fs::write(dir.join("password.txt"), "password").unwrap();
            let mut definitions = String::new();
            let mut decryption = vec![];
            for (i, (account_seed, public_key, tree)) in (1u8..).zip(&keys).take(count) {
                let keystore = PqKeystore::encrypt(
                    account_seed,
                    b"password",
                    public_key.to_bytes(),
                    None,
                    kdf,
                    [i; 32],
                    [i; 16],
                    Uuid::nil(),
                )
                .unwrap();
                decryption.push(timed(|| keystore.decrypt(b"password").unwrap()).0);
                let path = dir.join(format!("keystore-{i}.json"));
                std::fs::write(&path, keystore.to_json_string().unwrap()).unwrap();
                std::fs::write(dir.join(format!("xmss/{public_key}.tree")), tree).unwrap();
                writeln!(
                    definitions,
                    "- voting_public_key: '{}'\n  xmss_public_key: '{public_key}'\n  \
                     keystore_path: '{}'\n  keystore_password_path: '{}'\n  \
                     log2_leaves: {LOG2_LEAVES}",
                    keypair(i).pk.as_hex_string(),
                    path.display(),
                    dir.join("password.txt").display(),
                )
                .unwrap();
            }
            std::fs::write(dir.join(XMSS_DEFINITIONS_FILENAME), definitions).unwrap();
            let (store, _runtime) = store(&dir, count as u8).await;

            let start = |floor| {
                let (keys_time, signers) = timed(|| load_xmss_signers(&dir).unwrap());
                assert_eq!(signers.len(), count);
                let (counters_time, result) = timed(|| store.load_xmss_signers(signers, floor));
                result.unwrap();
                (keys_time, counters_time)
            };
            let first = start(Some(1));
            println!(
                "{name}: first start with a floor: keys {:?}, counters {:?}",
                first.0, first.1
            );
            let (keys_times, counters_times) = (0..3).map(|_| start(None)).unzip();
            print_times(&format!("{name}: open every key"), keys_times);
            print_times(&format!("{name}: check every counter"), counters_times);
            print_times(&format!("{name}: decrypt one keystore"), decryption);
        }
    }

    // A start without the tree file hashes the tree and writes it.
    let dir = setup.dir.path().join("1 keys, Pbkdf2");
    std::fs::remove_dir_all(dir.join("xmss")).unwrap();
    let (time, signers) = timed(|| load_xmss_signers(&dir).unwrap());
    assert_eq!(signers.len(), 1);
    println!("1 keys, Pbkdf2: a start without its tree file: {time:?}");
}
