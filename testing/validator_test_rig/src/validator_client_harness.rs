use account_utils::validator_definitions::{
    PasswordStorage, ValidatorDefinition, ValidatorDefinitions,
};
use beacon_node_fallback::{BeaconNodeFallback, CandidateBeaconNode, Config as BeaconNodeConfig};
use eth2_keystore::json_keystore::{Kdf, Scrypt};
use eth2_keystore::{DKLEN, KeystoreBuilder};
use initialized_validators::InitializedValidators;
pub use lighthouse_validator_store::{Config as ValidatorStoreConfig, LighthouseValidatorStore};
use slashing_protection::{SLASHING_PROTECTION_FILENAME, SlashingDatabase};
use slot_clock::{ManualSlotClock, SlotClock};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use task_executor::test_utils::TestRuntime;
use tempfile::{TempDir, tempdir};
use types::{
    ChainSpec, Epoch, EthSpec, Hash256, Slot, Spec, ValidatorPubkey,
    test_utils::generate_deterministic_keypair,
};
use validator_store::ValidatorStore;

use crate::mock_beacon_node::MockBeaconNode;
use crate::xmss_validator::write_xmss_validator;

pub type S = LighthouseValidatorStore<ManualSlotClock, E>;
type E = Spec;

/// The XMSS key of a harness has used the leaves below this one.
pub const FIRST_UNUSED_LEAF: u64 = 5;

pub struct ValidatorClientHarness {
    pub mock_beacon_node_1: MockBeaconNode<E>,
    pub mock_beacon_node_2: MockBeaconNode<E>,
    pub beacon_nodes: Arc<BeaconNodeFallback<ManualSlotClock>>,
    pub validator_store: Arc<S>,
    pub slot_clock: ManualSlotClock,
    pub pubkeys: Vec<ValidatorPubkey>,
    pub spec: Arc<ChainSpec>,
    pub test_runtime: TestRuntime,
    pub _validator_dir: TempDir,
}

impl ValidatorClientHarness {
    pub async fn new(num_validators: usize) -> Self {
        Self::new_with_config(num_validators, &Default::default()).await
    }

    pub async fn new_with_config(num_validators: usize, config: &ValidatorStoreConfig) -> Self {
        let mut default_spec = E::default_spec();
        default_spec.gloas_fork_epoch = Some(Epoch::new(0));
        Self::new_with_spec_and_config(num_validators, default_spec, config).await
    }

    pub async fn new_with_spec_and_config(
        num_validators: usize,
        spec: ChainSpec,
        config: &ValidatorStoreConfig,
    ) -> Self {
        let validator_dir = tempdir().unwrap();
        let definitions = write_bls_validators(validator_dir.path(), num_validators);
        Self::new_with_validators(validator_dir, definitions, spec, config).await
    }

    /// A harness with one validator, which has a local XMSS key.
    pub async fn new_with_xmss_key(spec: ChainSpec, config: &ValidatorStoreConfig) -> Self {
        let validator_dir = tempdir().unwrap();
        let definitions = write_xmss_validator(validator_dir.path());
        Self::new_with_validators(validator_dir, definitions, spec, config).await
    }

    async fn new_with_validators(
        validator_dir: TempDir,
        definitions: ValidatorDefinitions,
        spec: ChainSpec,
        config: &ValidatorStoreConfig,
    ) -> Self {
        let spec = Arc::new(spec);
        let test_runtime = TestRuntime::default();
        let executor = test_runtime.task_executor.clone();
        let slot_duration = spec.get_slot_duration();
        let slot_clock = ManualSlotClock::new(Slot::new(0), Duration::from_secs(0), slot_duration);

        let (validator_store, pubkeys) = create_validator_store(
            slot_clock.clone(),
            spec.clone(),
            executor.clone(),
            validator_dir.path(),
            definitions,
            config,
        )
        .await;

        let mock_beacon_node_1 = MockBeaconNode::<E>::new().await;
        let mock_beacon_node_2 = MockBeaconNode::<E>::new().await;

        let beacon_node_1 =
            CandidateBeaconNode::new(mock_beacon_node_1.beacon_api_client.clone(), 0);
        let beacon_node_2 =
            CandidateBeaconNode::new(mock_beacon_node_2.beacon_api_client.clone(), 1);

        let beacon_nodes = Arc::new(BeaconNodeFallback::new(
            vec![beacon_node_1, beacon_node_2],
            BeaconNodeConfig::default(),
            vec![],
            spec.clone(),
        ));

        Self {
            mock_beacon_node_1,
            mock_beacon_node_2,
            beacon_nodes,
            validator_store,
            slot_clock,
            pubkeys,
            spec,
            test_runtime,
            _validator_dir: validator_dir,
        }
    }
}

pub async fn create_validator_store(
    slot_clock: ManualSlotClock,
    spec: Arc<ChainSpec>,
    executor: task_executor::TaskExecutor,
    validator_dir: &Path,
    validator_definitions: ValidatorDefinitions,
    config: &ValidatorStoreConfig,
) -> (Arc<S>, Vec<ValidatorPubkey>) {
    let pubkeys = validator_definitions
        .as_slice()
        .iter()
        .map(|definition| definition.voting_public_key)
        .collect::<Vec<_>>();
    let initialized_validators = InitializedValidators::from_definitions(
        validator_definitions,
        validator_dir.into(),
        Default::default(),
    )
    .await
    .unwrap();

    let slashing_db_path = validator_dir.join(SLASHING_PROTECTION_FILENAME);
    let slashing_protection = SlashingDatabase::open_or_create(&slashing_db_path).unwrap();
    slashing_protection
        .register_validators(pubkeys.iter().filter_map(ValidatorPubkey::as_bls))
        .unwrap();
    for key in pubkeys.iter().filter_map(ValidatorPubkey::as_xmss) {
        slashing_protection
            .register_xmss_key(key, FIRST_UNUSED_LEAF)
            .unwrap();
    }

    let validator_store = Arc::new(LighthouseValidatorStore::<_, E>::new(
        initialized_validators,
        slashing_protection,
        Hash256::ZERO,
        spec,
        None,
        slot_clock,
        config,
        executor,
    ));

    for (i, pubkey) in pubkeys.iter().enumerate() {
        validator_store.set_validator_index(pubkey, i as u64);
    }

    (validator_store, pubkeys)
}

fn write_bls_validators(validator_dir: &Path, num_validators: usize) -> ValidatorDefinitions {
    let password = b"test";

    let mut validator_definitions = Vec::with_capacity(num_validators);

    for i in 0..num_validators {
        let keypair = generate_deterministic_keypair(i);
        let keystore = KeystoreBuilder::new(&keypair, password, "".into())
            .unwrap()
            .kdf(insecure_kdf())
            .build()
            .unwrap();
        let keystore_path = validator_dir.join(format!("voting-keystore-{i}.json"));
        keystore
            .to_json_writer(std::fs::File::create(&keystore_path).unwrap())
            .unwrap();

        let validator_definition = ValidatorDefinition::new_keystore_with_password(
            keystore_path,
            PasswordStorage::ValidatorDefinitions(
                String::from_utf8(password.to_vec()).unwrap().into(),
            ),
            None,
            None,
            None,
            None,
            None,
            None,
        )
        .unwrap();

        validator_definitions.push(validator_definition);
    }

    validator_definitions.into()
}

// Use a weak scrypt to speed up key generation process
// Copy from: lighthouse/common/validator_dir/src/insecure_keys.rs
fn insecure_kdf() -> Kdf {
    Kdf::Scrypt(Scrypt {
        dklen: DKLEN,
        // `n` is set very low, making it cheap to encrypt/decrypt keystores.
        //
        // This is very insecure, only use during testing.
        n: 2,
        p: 1,
        r: 8,
        salt: vec![1; 32].into(),
    })
}
