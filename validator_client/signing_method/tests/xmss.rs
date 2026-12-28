use mockito::{Matcher, Mock, Server, ServerGuard};
use parking_lot::Mutex;
use reqwest::Client;
use serde_json::json;
use signing_method::{Error, FIRST_DUTY_LEAF, SignableMessage, SigningContext, XmssSigningMethod};
use slashing_protection::{NotSafe, SlashingDatabase};
use std::sync::Arc;
use task_executor::test_utils::TestRuntime;
use tempfile::{TempDir, tempdir};
use types::*;
use xmss::{XmssPublicKey, XmssSecretKey, XmssSignature};

type E = MainnetEthSpec;

fn key() -> XmssSecretKey {
    XmssSecretKey::from_seed_pruned(&[7; 32], 3).unwrap()
}

fn vote(target: u64, block: u8) -> AttestationData {
    AttestationData {
        slot: Slot::new(32 * target),
        index: 0,
        beacon_block_root: Hash256::repeat_byte(block),
        source: Checkpoint::default(),
        target: Checkpoint {
            epoch: Epoch::new(target),
            root: Hash256::ZERO,
        },
    }
}

fn context() -> SigningContext {
    SigningContext {
        domain: Domain::BeaconAttester,
        epoch: Epoch::new(1),
        fork: Fork::default(),
        genesis_validators_root: Hash256::repeat_byte(1),
    }
}

fn message(vote: &AttestationData) -> [u8; 40] {
    let root = vote.signing_root(context().domain_hash(&E::default_spec()));
    let mut message = [0; 40];
    message[..32].copy_from_slice(root.as_slice());
    message
}

struct Harness {
    method: XmssSigningMethod,
    enable_web3signer_slashing_protection: bool,
    slashing_protection: SlashingDatabase,
    runtime: TestRuntime,
    _dir: TempDir,
}

impl Harness {
    fn new(method: XmssSigningMethod) -> Self {
        let dir = tempdir().unwrap();
        Self {
            method,
            enable_web3signer_slashing_protection: true,
            slashing_protection: SlashingDatabase::create(&dir.path().join("db")).unwrap(),
            runtime: TestRuntime::default(),
            _dir: dir,
        }
    }

    fn local() -> Self {
        Self::new(XmssSigningMethod::LocalKeystore {
            key: Arc::new(key().into()),
            lockfile: Mutex::new(None),
        })
    }

    fn remote(server: &ServerGuard) -> Self {
        Self::new(XmssSigningMethod::Web3Signer {
            signing_url: server.url().parse().unwrap(),
            http_client: Client::new(),
            voting_public_key: key().public_key(),
        })
    }

    async fn sign(&self, message: SignableMessage<'_, E>) -> Result<XmssSignature, Error> {
        self.method
            .get_signature(
                message,
                context(),
                &self.slashing_protection,
                self.enable_web3signer_slashing_protection,
                &E::default_spec(),
                &self.runtime.task_executor,
            )
            .await
    }

    async fn sign_vote(&self, vote: &AttestationData) -> Result<XmssSignature, Error> {
        self.sign(SignableMessage::AttestationData(vote)).await
    }

    fn register(&self, key: &XmssPublicKey, floor: u64) {
        self.slashing_protection
            .register_xmss_key(key, floor)
            .unwrap();
    }
}

#[tokio::test]
async fn a_local_key_signs_from_the_first_duty_leaf() {
    let harness = Harness::local();
    let key = key().public_key();
    let unregistered = harness.sign_vote(&vote(1, 1)).await;
    let error = Error::NotSafe(NotSafe::UnregisteredXmssKey(key));
    assert_eq!(unregistered, Err(error));

    // As the import of a history with no used leaves.
    harness.register(&key, 0);
    let signature = harness.sign_vote(&vote(1, 1)).await.unwrap();
    assert_eq!(u64::from(signature.leaf_index()), FIRST_DUTY_LEAF);
    assert!(xmss::verify(&key, &message(&vote(1, 1)), &signature));
}

#[tokio::test]
async fn a_refused_message_uses_no_leaf() {
    let harness = Harness::local();
    harness.register(&key().public_key(), 5);
    let signature = harness.sign_vote(&vote(1, 1)).await.unwrap();
    assert_eq!(signature.leaf_index(), 5);

    let same = harness.sign_vote(&vote(1, 1)).await;
    assert_eq!(same, Err(Error::SameData));
    let slashable = harness.sign_vote(&vote(1, 2)).await;
    assert!(format!("{slashable:?}").contains("DoubleVote"));
    let unsupported = harness.sign(SignableMessage::RandaoReveal(Epoch::new(1)));
    assert_eq!(unsupported.await, Err(Error::UnsupportedXmssMessage));

    let signature = harness.sign_vote(&vote(2, 1)).await.unwrap();
    assert_eq!(signature.leaf_index(), 6);
}

/// A remote signer that answers one request with a signature of `signed`.
fn mock_signer(server: &mut ServerGuard, signed: &AttestationData) -> Mock {
    let signature = key().sign(&message(signed), 7).unwrap();
    server
        .mock("POST", "/")
        .with_body(json!({ "signature": signature }).to_string())
        .expect(1)
}

#[tokio::test]
async fn a_remote_key_signs_the_typed_message() {
    let mut server = Server::new_async().await;
    let mut harness = Harness::remote(&server);
    // The database does not know the key.
    harness.enable_web3signer_slashing_protection = false;
    // The whole body: it has no `signingRoot` and no leaf.
    let body = json!({
        "type": "ATTESTATION",
        "fork_info": {
            "fork": {
                "previous_version": "0x00000000",
                "current_version": "0x00000000",
                "epoch": "0",
            },
            "genesis_validators_root": Hash256::repeat_byte(1),
        },
        "attestation": vote(1, 1),
    });
    let mock = mock_signer(&mut server, &vote(1, 1)).match_body(Matcher::Json(body));
    let mock = mock.create_async().await;

    let signature = harness.sign_vote(&vote(1, 1)).await.unwrap();
    assert_eq!(signature.leaf_index(), 7);
    mock.assert_async().await;
}

#[tokio::test]
async fn a_remote_signature_of_another_message_is_refused() {
    let mut server = Server::new_async().await;
    let mut harness = Harness::remote(&server);
    harness.enable_web3signer_slashing_protection = false;
    let mock = mock_signer(&mut server, &vote(1, 2));
    let _mock = mock.create_async().await;
    let signed = harness.sign_vote(&vote(1, 1)).await;
    assert_eq!(signed, Err(Error::InvalidXmssSignature));
}

#[tokio::test]
async fn a_remote_key_records_before_it_sends() {
    let mut server = Server::new_async().await;
    let harness = Harness::remote(&server);
    let key = key().public_key();
    let slashing_protection = &harness.slashing_protection;
    slashing_protection
        .with_transaction(|txn| {
            slashing_protection.register_validators_in_txn(std::iter::once(&key), txn)
        })
        .unwrap();
    let mock = server.mock("POST", "/").with_status(500).expect(1);
    let mock = mock.create_async().await;

    let failed = harness.sign_vote(&vote(1, 1)).await.unwrap_err();
    assert!(format!("{failed:?}").contains("Web3SignerRequestFailed"));

    // The failed request left its record, so this sends nothing.
    let same = harness.sign_vote(&vote(1, 1)).await;
    assert_eq!(same, Err(Error::SameData));
    let slashable = harness.sign_vote(&vote(1, 2)).await;
    assert!(format!("{slashable:?}").contains("DoubleVote"));
    mock.assert_async().await;
}
