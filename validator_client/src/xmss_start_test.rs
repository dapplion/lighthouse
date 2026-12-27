//! The start-up of a validator client that has an XMSS key, against a beacon node:
//!
//! `cargo test --release -p validator_client --lib xmss_start_test -- --ignored --nocapture`

use super::*;
use account_utils::eth2_keystore::{PqAccountSeed, PqKeystore};
use account_utils::validator_definitions::PasswordStorage;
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
    let seed = account_seed.xmss_seed();
    let public_key = XmssSecretKey::from_seed_pruned(&seed, LOG2_LEAVES)
        .unwrap()
        .public_key();
    let keystore = PqKeystore::encrypt(
        &account_seed,
        b"password",
        public_key.to_bytes(),
        String::new(),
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

/// Starts both clients, signs once, and stops them. Returns the leaf of the signature. With
/// `remove_and_add`, the validator is then removed and added again, which must stop its XMSS key.
fn start_and_sign(
    files: &ValidatorFiles,
    floor: Option<u64>,
    remove_and_add: bool,
) -> Result<u32, String> {
    let env = EnvironmentBuilder::mainnet()
        .multi_threaded_tokio_runtime()?
        .build()?;
    let context = env.core_context();
    env.runtime().block_on(async move {
        let mut node_config = testing_client_config();
        // The node writes the secret of its engine API there: by default, to the current directory.
        if let Some(execution_layer) = &mut node_config.execution_layer {
            execution_layer.default_datadir = files.secrets_dir.path().into();
        }
        let node = LocalBeaconNode::<Spec>::production(context.clone(), node_config).await?;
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
        let store = &client.validator_store;
        let validator = generate_deterministic_keypair(0).pk.compress();
        let root = Hash256::repeat_byte(1);
        let signature = store.sign_xmss_signing_root(validator, root).await.unwrap();
        if remove_and_add {
            remove_and_add_validator(files, store).await;
            let error = store.sign_xmss_signing_root(validator, root).await;
            let error = format!("{:?}", error.unwrap_err());
            println!("validator removed and added again: {error}");
            assert!(error.contains("StaleXmssLeafCounter"), "{error}");
        }
        Ok(signature.leaf_index())
    })
}

/// What the keymanager API does to delete a keystore, and to import it again without the slashing
/// protection data that the deletion returned.
// The keymanager API holds this lock in the same way.
#[allow(clippy::await_holding_lock)]
async fn remove_and_add_validator(files: &ValidatorFiles, store: &ValidatorStore<Spec>) {
    let voting_public_key = generate_deterministic_keypair(0).pk;
    let validator = voting_public_key.compress();
    let deleted = store
        .initialized_validators()
        .write()
        .delete_definition_and_keystore(&voting_public_key, true)
        .await
        .unwrap()
        .unwrap();
    let exported = store
        .export_slashing_protection_for_keys(&[validator])
        .unwrap();
    println!("exported: {:?}", exported.xmss_leaf_counters);
    assert_eq!(exported.xmss_leaf_counters.len(), 1);
    let removed = store
        .sign_xmss_signing_root(validator, Hash256::repeat_byte(1))
        .await;
    println!("validator removed: {:?}", removed.unwrap_err());

    let keystore_path = files.validator_dir.path().join("added-again.json");
    std::fs::write(&keystore_path, deleted.keystore.to_json_string().unwrap()).unwrap();
    let password = PasswordStorage::ValidatorDefinitions(deleted.password.unwrap());
    store
        .add_validator_keystore(
            keystore_path,
            password,
            true,
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .await
        .unwrap();
}

#[test]
#[ignore = "starts a beacon node and a validator client ten times"]
fn starts_with_an_xmss_key_only_if_its_leaf_counter_is_known() {
    let files = new_files();
    let refused = |floor, database, reason| {
        let error = start_and_sign(&files, floor, false).unwrap_err();
        println!("floor {floor:?}, {database}: refused to start: {error}");
        assert!(error.contains(reason), "{error}");
    };
    let signs_at = |floor, expected, remove_and_add| {
        let leaf = start_and_sign(&files, floor, remove_and_add).unwrap();
        println!("floor {floor:?}: signed at leaf {leaf}");
        assert_eq!(leaf, expected);
    };
    refused(None, "new database", "UnregisteredXmssKey");
    refused(None, "database without the counter", "UnregisteredXmssKey");
    signs_at(Some(1), 1, false);
    signs_at(None, 2, false);
    signs_at(Some(10), 10, true);
    // Its counter is 11: a floor that is not past it says nothing about this key.
    for floor in [None, Some(1), Some(11)] {
        refused(
            floor,
            "validator removed and added again",
            "StaleXmssLeafCounter",
        );
    }
    signs_at(Some(20), 20, false);
    signs_at(None, 21, false);
}
