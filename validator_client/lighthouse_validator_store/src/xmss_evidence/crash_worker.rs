//! The process that `scripts/tests/xmss_crash_test.py` kills.

use super::*;
use signing_method::{XmssSigner, signing_root_message};
use std::collections::HashMap;
use std::fs::File;
use std::io::Write;
use std::os::unix::fs::FileExt;

const KEYS: u8 = 4;
const LOG2_LEAVES: u32 = 17;
/// What one record of the raw log takes: a sector, so that no write of one tears another.
const RAW_RECORD_BYTES: usize = 512;

/// Signs until it is killed, over and over on one database. It appends each signature that the
/// store releases to `released.log` in `XMSS_CRASH_DIR`, as "key leaf root", and writes the public
/// keys to `keys.txt`. The database is in `XMSS_CRASH_DB_DIR`, if set. If `XMSS_CRASH_RAW_LOG` names
/// a block device, each line is also written there, in a sector of its own, and synced.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "run by xmss_crash_test.py, which kills it"]
async fn xmss_crash_worker() {
    let dir = env_path("XMSS_CRASH_DIR").unwrap();
    let db_dir = env_path("XMSS_CRASH_DB_DIR").unwrap_or_else(|| dir.clone());
    let signers: Vec<_> = (1..=KEYS)
        .map(|i| {
            (
                validator(i),
                XmssSigner::new(cached_key(&dir, i, LOG2_LEAVES)),
            )
        })
        .collect();
    let public_keys: Arc<HashMap<_, _>> = Arc::new(
        signers
            .iter()
            .enumerate()
            .map(|(i, (validator, signer))| (*validator, (i + 1, signer.public_key())))
            .collect(),
    );
    let keys: String = signers
        .iter()
        .map(|(_, signer)| format!("{}\n", signer.public_key()))
        .collect();
    std::fs::write(dir.join("keys.txt"), keys).unwrap();
    // Only a new database gets a floor: after a crash the counters must be the database's own.
    let new_database = !db_dir.join("slashing.sqlite").exists();
    let (store, _runtime) = store(&db_dir, KEYS).await;
    store
        .load_xmss_signers(signers, new_database.then_some(1))
        .unwrap();

    let log_path = dir.join("released.log");
    let log = File::options()
        .append(true)
        .create(true)
        .open(&log_path)
        .unwrap();
    // The first root signed after a crash is the last one released before it.
    let last_released: Option<Hash256> = std::fs::read_to_string(&log_path)
        .unwrap()
        .lines()
        .last()
        .map(|line| line.split(' ').next_back().unwrap().parse().unwrap());
    let raw_log = env_path("XMSS_CRASH_RAW_LOG")
        .map(|device| File::options().write(true).open(device).unwrap());
    let raw_records = Mutex::new(0u64);
    let released = Arc::new(move |line: String| {
        let mut raw_records = raw_records.lock();
        (&log).write_all(line.as_bytes()).unwrap();
        if let Some(raw_log) = &raw_log {
            let mut record = [0u8; RAW_RECORD_BYTES];
            record[..line.len()].copy_from_slice(line.as_bytes());
            raw_log
                .write_all_at(&record, *raw_records * RAW_RECORD_BYTES as u64)
                .unwrap();
            raw_log.sync_data().unwrap();
            *raw_records += 1;
        }
    });
    let start = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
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
                    .map(|i| {
                        (
                            validator(((random >> 16) + i) as u8 % KEYS + 1),
                            signing_root,
                        )
                    })
                    .collect();
                let signatures = store.sign_xmss_signing_roots(messages.clone()).await;
                for ((validator, signing_root), signature) in messages.iter().zip(signatures) {
                    let signature = signature.unwrap();
                    let (i, public_key) = &public_keys[validator];
                    let message = signing_root_message(*signing_root);
                    assert!(xmss::verify(public_key, &message, &signature));
                    released(format!("{i} {} {signing_root:?}\n", signature.leaf_index()));
                }
                tokio::time::sleep(Duration::from_millis((random >> 24) % 20)).await;
            }
        })
    });
    // A task ends only on a failed check.
    futures::future::select_all(tasks).await.0.unwrap();
}
