//! Evidence for the XMSS signing path that takes too long for the test suite, or needs a script:
//! crashes ([`crash_worker`]) and timings ([`numbers`]). Every test here is ignored.

mod crash_worker;
mod numbers;

use super::*;
use account_utils::validator_definitions::{SigningDefinition, Web3SignerDefinition};
use bls::{Keypair, SecretKey};
use slot_clock::TestingSlotClock;
use std::path::PathBuf;
use std::time::Duration;
use task_executor::test_utils::TestRuntime;
use types::Spec;
use xmss::{XmssPublicKey, XmssSecretKey};

type E = Spec;
type Store = LighthouseValidatorStore<TestingSlotClock, E>;

fn keypair(i: u8) -> Keypair {
    let mut secret = [0; 32];
    secret[31] = i;
    let sk = SecretKey::deserialize(&secret).unwrap();
    Keypair::from_components(sk.public_key(), sk)
}

fn validator(i: u8) -> PublicKeyBytes {
    keypair(i).pk.into()
}

fn root(i: u64) -> Hash256 {
    let mut root = Hash256::repeat_byte(0xaa);
    root[..8].copy_from_slice(&i.to_le_bytes());
    root
}

/// The key of seed `[i; 32]`. Its tree is hashed once, and then read from `dir`.
fn cached_key(dir: &Path, i: u8, log2_leaves: u32) -> XmssSecretKey {
    let path = dir.join(format!("{i}-{log2_leaves}.tree"));
    match std::fs::read(&path) {
        Ok(bytes) => {
            let (public_key, tree) = bytes.split_at(xmss::XMSS_PUBLIC_KEY_BYTES_LEN);
            let public_key = XmssPublicKey::from_bytes(public_key).unwrap();
            XmssSecretKey::from_cache_bytes(&[i; 32], public_key, tree).unwrap()
        }
        Err(_) => {
            let key = XmssSecretKey::from_seed_pruned(&[i; 32], log2_leaves).unwrap();
            let mut bytes = key.public_key().as_bytes().to_vec();
            bytes.extend(key.cache_to_bytes());
            std::fs::write(&path, bytes).unwrap();
            key
        }
    }
}

/// A store with validators 1 to `validators` and its database in `dir`.
async fn store(dir: &Path, validators: u8) -> (Arc<Store>, TestRuntime) {
    // A remote signer needs no keystore, and is never called.
    let definitions = (1..=validators)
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
    let initialized =
        InitializedValidators::from_definitions(definitions.into(), dir.into(), Default::default())
            .await
            .unwrap();
    let database = SlashingDatabase::open_or_create(&dir.join("slashing.sqlite")).unwrap();
    database
        .register_validators((1..=validators).map(validator).collect::<Vec<_>>().iter())
        .unwrap();
    let slot_clock = TestingSlotClock::new(
        Slot::new(0),
        Duration::from_secs(0),
        Duration::from_secs(12),
    );
    slot_clock.set_slot(1000);
    let runtime = TestRuntime::default();
    let store = LighthouseValidatorStore::new(
        initialized,
        database,
        Hash256::ZERO,
        Arc::new(E::default_spec()),
        None,
        slot_clock,
        &Config::default(),
        runtime.task_executor.clone(),
    );
    (Arc::new(store), runtime)
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name).map(PathBuf::from)
}
