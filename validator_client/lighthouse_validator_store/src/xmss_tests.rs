//! Signing roots with real XMSS keys through the store, over restarts, races and failures.

use super::*;
use account_utils::validator_definitions::{SigningDefinition, Web3SignerDefinition};
use bls::{Keypair, SecretKey};
use futures::future::join_all;
use signing_method::{XmssSigner, signing_root_message};
use slot_clock::TestingSlotClock;
use std::collections::HashSet;
use std::time::Duration;
use task_executor::test_utils::TestRuntime;
use tempfile::tempdir;
use types::Spec;
use xmss::XmssSecretKey;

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

fn xmss_key(i: u8) -> XmssSecretKey {
    XmssSecretKey::from_seed_pruned(&[i; 32], 8).unwrap()
}

fn signer(i: u8) -> (PublicKeyBytes, XmssSigner) {
    (validator(i), XmssSigner::new(xmss_key(i)))
}

fn root(i: u8) -> Hash256 {
    Hash256::repeat_byte(i)
}

/// A store with validators 1 and 2 and its database in `dir`.
async fn store(dir: &Path, doppelganger_protection: bool) -> (Arc<Store>, TestRuntime) {
    // A remote signer needs no keystore, and is never called.
    let definitions = (1..=2)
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
        .register_validators([validator(1), validator(2)].iter())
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
async fn signs_each_root_at_the_next_leaf_over_a_restart() {
    let dir = tempdir().unwrap();
    let messages = [(1, 5), (2, 6), (1, 7), (1, 7)];
    let messages = messages.map(|(i, r)| (validator(i), root(r))).to_vec();
    let expected = |leaves: [(u8, u8, u32); 4]| {
        leaves.map(|(i, r, leaf)| {
            let message = signing_root_message(root(r));
            xmss_key(i).sign(&message, leaf).unwrap()
        })
    };
    {
        let (store, _runtime) = store(dir.path(), false).await;
        store
            .load_xmss_signers(vec![signer(1), signer(2)], Some(1))
            .unwrap();
        let signatures = store.sign_xmss_signing_roots(messages.clone()).await;
        let signatures: Vec<_> = signatures.into_iter().map(Result::unwrap).collect();
        assert_eq!(
            signatures,
            expected([(1, 5, 1), (2, 6, 1), (1, 7, 2), (1, 7, 3)])
        );
    }
    let (store, _runtime) = store(dir.path(), false).await;
    store
        .load_xmss_signers(vec![signer(1), signer(2)], None)
        .unwrap();
    let signatures = store.sign_xmss_signing_roots(messages).await;
    let signatures: Vec<_> = signatures.into_iter().map(Result::unwrap).collect();
    assert_eq!(
        signatures,
        expected([(1, 5, 4), (2, 6, 2), (1, 7, 5), (1, 7, 6)])
    );
}

#[tokio::test]
async fn refuses_without_a_counter_or_a_key() {
    let dir = tempdir().unwrap();
    let (store, _runtime) = store(dir.path(), false).await;
    let error = store.load_xmss_signers(vec![signer(1)], None);
    let unknown = NotSafe::UnregisteredXmssKey(signer(1).1.public_key());
    assert_eq!(error, Err(unknown));
    store.load_xmss_signers(vec![signer(1)], Some(1)).unwrap();

    let messages = [2, 9, 1].map(|i| (validator(i), root(1))).to_vec();
    let mut results = store.sign_xmss_signing_roots(messages).await.into_iter();
    let no_key = Error::SpecificError(SigningError::NoXmssKey);
    assert_eq!(results.next(), Some(Err(no_key)));
    let unknown = Error::UnknownPubkey(validator(9));
    assert_eq!(results.next(), Some(Err(unknown)));
    assert_eq!(results.next().unwrap().unwrap().leaf_index(), 1);
}

#[tokio::test]
async fn a_validator_under_doppelganger_protection_does_not_sign() {
    let dir = tempdir().unwrap();
    let (store, _runtime) = store(dir.path(), true).await;
    store
        .register_all_in_doppelganger_protection_if_enabled()
        .unwrap();
    store.load_xmss_signers(vec![signer(1)], Some(1)).unwrap();
    assert_eq!(
        store.sign_xmss_signing_root(validator(1), root(1)).await,
        Err(Error::DoppelgangerProtected(validator(1)))
    );
    let key = xmss_signing::xmss_key(validator(1), &signer(1).1);
    let leaf = store
        .slashing_protection
        .reserve_xmss_leaf_for_root(&key, root(1));
    assert_eq!(leaf.unwrap().leaf_index(), 1);
}

/// Calls that race, some dropped before they return.
#[tokio::test(flavor = "multi_thread")]
async fn concurrent_calls_never_sign_at_the_same_leaf() {
    let dir = tempdir().unwrap();
    let (store, _runtime) = store(dir.path(), false).await;
    store.load_xmss_signers(vec![signer(1)], Some(1)).unwrap();
    let calls = (0..16).map(|call| {
        let store = store.clone();
        tokio::spawn(async move {
            let signing = store.sign_xmss_signing_root(validator(1), root(call));
            if call % 4 == 3 {
                let _ = tokio::time::timeout(Duration::from_millis(1), signing).await;
                return None;
            }
            Some(signing.await.unwrap().leaf_index())
        })
    });
    let leaves: Vec<_> = join_all(calls)
        .await
        .into_iter()
        .filter_map(Result::unwrap)
        .collect();
    assert_eq!(leaves.len(), 12);
    assert_eq!(leaves.iter().collect::<HashSet<_>>().len(), 12);
}
