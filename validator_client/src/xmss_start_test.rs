//! The start-up of a validator client that has an XMSS key, against a beacon node:
//!
//! `cargo test --release -p validator_client --lib xmss_start_test -- --ignored --nocapture`

use super::*;
use account_utils::eth2_keystore::{PqAccountSeed, PqKdf, PqKeystore, Uuid};
use environment::EnvironmentBuilder;
use initialized_validators::{XMSS_DEFINITIONS_FILENAME, XmssKeyDefinition};
use node_test_rig::{LocalBeaconNode, ValidatorFiles, testing_client_config};
use types::{Address, Spec, test_utils::generate_deterministic_keypair};
use xmss::XmssSecretKey;

const LOG2_LEAVES: u32 = 11;

/// The files of a validator client with validator 0 and its XMSS key, which never started.
fn new_files() -> ValidatorFiles {
    let files = ValidatorFiles::with_keystores(&[0]).unwrap();
    let dir = files.validator_dir.path();
    let account_seed = PqAccountSeed::from_bytes([7; 32]);
    let seed = account_seed.xmss_seed().unwrap();
    let public_key = XmssSecretKey::from_seed_pruned(&seed, LOG2_LEAVES)
        .unwrap()
        .public_key();
    let keystore = PqKeystore::encrypt(
        &account_seed,
        b"password",
        public_key.to_bytes(),
        None,
        PqKdf::Pbkdf2,
        [1; 32],
        [2; 16],
        Uuid::nil(),
    )
    .unwrap();
    let definition = XmssKeyDefinition {
        voting_public_key: generate_deterministic_keypair(0).pk.into(),
        xmss_public_key: public_key,
        keystore_path: dir.join("xmss.json"),
        keystore_password_path: dir.join("xmss.txt"),
        log2_leaves: LOG2_LEAVES,
    };
    std::fs::write(
        &definition.keystore_path,
        keystore.to_json_string().unwrap(),
    )
    .unwrap();
    std::fs::write(&definition.keystore_password_path, "password").unwrap();
    std::fs::write(
        dir.join(XMSS_DEFINITIONS_FILENAME),
        yaml_serde::to_string(&vec![definition]).unwrap(),
    )
    .unwrap();
    files
}

/// Starts both clients, signs once, and stops them. Returns the leaf of the signature.
fn start_and_sign(files: &ValidatorFiles, floor: Option<u64>) -> Result<u32, String> {
    let env = EnvironmentBuilder::mainnet()
        .multi_threaded_tokio_runtime()?
        .build()?;
    let context = env.core_context();
    env.runtime().block_on(async move {
        let node =
            LocalBeaconNode::<Spec>::production(context.clone(), testing_client_config()).await?;
        let url = node.client.http_api_listen_addr().unwrap();
        let mut config = Config {
            validator_dir: files.validator_dir.path().into(),
            secrets_dir: files.secrets_dir.path().into(),
            beacon_nodes: vec![SensitiveUrl::parse(&format!("http://{url}")).unwrap()],
            init_slashing_protection: true,
            xmss_leaf_counter_floor: floor,
            ..Config::default()
        };
        config.validator_store.fee_recipient = Some(Address::repeat_byte(1));
        let mut client = ProductionValidatorClient::new(context, config).await?;
        client.start_service().await?;
        let validator = generate_deterministic_keypair(0).pk.into();
        let signature = client
            .validator_store
            .sign_xmss_signing_root(validator, Hash256::repeat_byte(1))
            .await
            .unwrap();
        Ok(signature.leaf_index())
    })
}

#[test]
#[ignore = "starts a beacon node and a validator client five times"]
fn starts_with_an_xmss_key_only_if_its_leaf_counter_is_known() {
    let files = new_files();
    for database in ["new", "without the counter"] {
        let error = start_and_sign(&files, None).unwrap_err();
        println!("no floor, database {database}: {error}");
        assert!(error.contains("XmssLeafCounter"), "{error}");
    }
    for (floor, expected) in [(Some(1), 1), (None, 2), (Some(10), 10)] {
        let leaf = start_and_sign(&files, floor).unwrap();
        println!("floor {floor:?}: signed at leaf {leaf}");
        assert_eq!(leaf, expected);
    }
}
