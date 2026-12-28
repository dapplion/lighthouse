use bls::Keypair;
use mockito::{Matcher, Mock, Server, ServerGuard};
use parking_lot::Mutex;
use reqwest::Client;
use serde_json::json;
use signing_method::{
    Error, SignableMessage, SigningContext, SigningMethod, VrfKey, XmssMessage, XmssSigningMethod,
    sign_xmss_batch,
};
use slashing_protection::{NotSafe, SlashingDatabase};
use std::fs;
use std::sync::Arc;
use task_executor::test_utils::TestRuntime;
use tempfile::{TempDir, tempdir};
use types::*;
use xmss::{XmssPublicKey, XmssSecretKey, XmssSignature};

type E = MainnetEthSpec;
type Method = Arc<XmssSigningMethod>;

/// A key with 8 leaves.
fn key(seed: u8) -> XmssSecretKey {
    XmssSecretKey::from_seed_pruned(&[seed; 32], 3).unwrap()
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

/// Izar starts at epoch 1.
fn spec() -> ChainSpec {
    let mut spec = ForkName::Izar.make_genesis_spec(E::default_spec());
    spec.izar_fork_epoch = Some(Epoch::new(1));
    spec
}

fn context(epoch: u64) -> SigningContext {
    SigningContext {
        domain: Domain::BeaconAttester,
        epoch: Epoch::new(epoch),
        fork: spec().fork_at_epoch(Epoch::new(epoch)),
        genesis_validators_root: Hash256::repeat_byte(1),
    }
}

fn message(vote: &AttestationData) -> [u8; 40] {
    let root = vote.signing_root(context(1).domain_hash(&spec()));
    let mut message = [0; 40];
    message[..32].copy_from_slice(root.as_slice());
    message
}

fn remote(server: &ServerGuard) -> Method {
    Arc::new(XmssSigningMethod::Web3Signer {
        signing_url: server.url().parse().unwrap(),
        http_client: Client::new(),
        voting_public_key: key(7).public_key(),
    })
}

fn to_sign<'a>(method: &Method, vote: &'a AttestationData) -> XmssMessage<'a, E> {
    XmssMessage {
        method: method.clone(),
        message: SignableMessage::AttestationData(vote),
        context: context(vote.target.epoch.as_u64()),
    }
}

struct Harness {
    enable_web3signer_slashing_protection: bool,
    slashing_protection: SlashingDatabase,
    runtime: TestRuntime,
    dir: TempDir,
}

impl Harness {
    fn new() -> Self {
        let dir = tempdir().unwrap();
        Self {
            enable_web3signer_slashing_protection: true,
            slashing_protection: SlashingDatabase::create(&dir.path().join("db")).unwrap(),
            runtime: TestRuntime::default(),
            dir,
        }
    }

    /// A local key that has used the leaves below 5.
    fn local(&self, seed: u8) -> Method {
        let key = key(seed);
        self.slashing_protection
            .register_xmss_key(&key.public_key(), 5)
            .unwrap();
        let vrf_key = lean_vrf::VrfKey::pruned([seed; 32], 0..=63).unwrap();
        let vrf_cache = self.dir.path().join("vrfcache");
        fs::write(&vrf_cache, VrfKey::cache_file(&vrf_key)).unwrap();
        Arc::new(XmssSigningMethod::LocalKeystore {
            key: Arc::new(key.into()),
            vrf_key: Arc::new(VrfKey::open([seed; 32].into(), vrf_cache).unwrap()),
            lockfile: Mutex::new(None),
        })
    }

    async fn sign_batch(
        &self,
        batch: Vec<XmssMessage<'_, E>>,
    ) -> Result<Vec<Result<XmssSignature, Error>>, Error> {
        sign_xmss_batch(
            batch,
            &self.slashing_protection,
            self.enable_web3signer_slashing_protection,
            &spec(),
            &self.runtime.task_executor,
        )
        .await
    }

    async fn sign_vote(
        &self,
        method: &Method,
        vote: &AttestationData,
    ) -> Result<XmssSignature, Error> {
        self.sign_batch(vec![to_sign(method, vote)])
            .await?
            .pop()
            .unwrap()
    }
}

#[tokio::test]
async fn a_refused_vote_keeps_the_others_of_its_batch() {
    let harness = Harness::new();
    let methods = [1, 2, 3].map(|seed| harness.local(seed));
    harness.sign_vote(&methods[1], &vote(1, 1)).await.unwrap();

    let vote = vote(1, 2);
    let batch = methods.iter().map(|method| to_sign(method, &vote));
    let results = harness.sign_batch(batch.collect()).await.unwrap();
    let [first, refused, third]: [_; 3] = results.try_into().unwrap();
    for (seed, signature) in [(1, first), (3, third)] {
        let signature = signature.unwrap();
        assert_eq!(signature.leaf_index(), 5);
        assert!(xmss::verify(
            &key(seed).public_key(),
            &message(&vote),
            &signature
        ));
    }
    assert!(format!("{refused:?}").contains("DoubleVote"));
}

#[tokio::test]
async fn a_refused_message_uses_no_leaf() {
    let harness = Harness::new();
    let method = harness.local(7);
    let signature = harness.sign_vote(&method, &vote(1, 1)).await.unwrap();
    assert_eq!(signature.leaf_index(), 5);

    let same = harness.sign_vote(&method, &vote(1, 1)).await;
    assert_eq!(same, Err(Error::SameData));
    let slashable = harness.sign_vote(&method, &vote(1, 2)).await;
    assert!(format!("{slashable:?}").contains("DoubleVote"));

    let randao = XmssMessage {
        message: SignableMessage::RandaoReveal(Epoch::new(1)),
        ..to_sign(&method, &vote(2, 1))
    };
    let unsupported = harness.sign_batch(vec![randao]).await;
    assert_eq!(unsupported, Err(Error::UnsupportedXmssMessage));
    let before_izar = harness.sign_vote(&method, &vote(0, 1)).await;
    let error = Error::WrongKeyTypeAtFork(ForkName::Heze);
    assert_eq!(before_izar, Err(error));

    let signature = harness.sign_vote(&method, &vote(2, 1)).await.unwrap();
    assert_eq!(signature.leaf_index(), 6);
}

#[tokio::test]
async fn a_bls_key_does_not_sign_in_izar() {
    let method = SigningMethod::Web3Signer {
        signing_url: "http://localhost".parse().unwrap(),
        http_client: Client::new(),
        voting_public_key: Keypair::random().pk,
    };
    let vote = vote(1, 1);
    let signed = method
        .get_signature::<E, FullPayload<E>>(
            SignableMessage::AttestationData(&vote),
            context(1),
            &spec(),
            &TestRuntime::default().task_executor,
        )
        .await;
    let error = Error::WrongKeyTypeAtFork(ForkName::Izar);
    assert_eq!(signed, Err(error));
}

#[tokio::test]
async fn an_unknown_key_does_not_sign() {
    let harness = Harness::new();
    let method = harness.local(7);
    let empty = Harness::new();
    let key: XmssPublicKey = key(7).public_key();
    let error = Error::NotSafe(NotSafe::UnregisteredXmssKey(key));
    assert_eq!(empty.sign_vote(&method, &vote(1, 1)).await, Err(error));
}

/// A remote signer that answers one request with a signature of `signed`.
fn mock_signer(server: &mut ServerGuard, signed: &AttestationData) -> Mock {
    let signature = key(7).sign(&message(signed), 7).unwrap();
    server
        .mock("POST", "/")
        .with_body(json!({ "signature": signature }).to_string())
        .expect(1)
}

#[tokio::test]
async fn a_remote_key_signs_the_typed_message() {
    let mut server = Server::new_async().await;
    let mut harness = Harness::new();
    // The database does not know the remote key.
    harness.enable_web3signer_slashing_protection = false;
    // The whole body: it has no `signingRoot` and no leaf.
    let body = json!({
        "type": "ATTESTATION",
        "fork_info": {
            "fork": context(1).fork,
            "genesis_validators_root": Hash256::repeat_byte(1),
        },
        "attestation": vote(1, 1),
    });
    let mock = mock_signer(&mut server, &vote(1, 1)).match_body(Matcher::Json(body));
    let mock = mock.create_async().await;

    // One batch can hold local and remote keys.
    let vote = vote(1, 1);
    let batch = [harness.local(1), remote(&server)].map(|method| to_sign(&method, &vote));
    let results = harness.sign_batch(batch.into()).await.unwrap();
    let leaves = results.into_iter().map(|s| s.unwrap().leaf_index());
    assert_eq!(leaves.collect::<Vec<_>>(), [5, 7]);
    mock.assert_async().await;
}

#[tokio::test]
async fn a_remote_signature_of_another_message_is_refused() {
    let mut server = Server::new_async().await;
    let mut harness = Harness::new();
    harness.enable_web3signer_slashing_protection = false;
    let mock = mock_signer(&mut server, &vote(1, 2));
    let _mock = mock.create_async().await;
    let signed = harness.sign_vote(&remote(&server), &vote(1, 1)).await;
    assert_eq!(signed, Err(Error::InvalidXmssSignature));
}

#[tokio::test]
async fn a_remote_key_records_before_it_sends() {
    let mut server = Server::new_async().await;
    let harness = Harness::new();
    let method = remote(&server);
    let key = key(7).public_key();
    let slashing_protection = &harness.slashing_protection;
    slashing_protection
        .with_transaction(|txn| {
            slashing_protection.register_validators_in_txn(std::iter::once(&key), txn)
        })
        .unwrap();
    let mock = server.mock("POST", "/").with_status(500).expect(1);
    let mock = mock.create_async().await;

    let failed = harness.sign_vote(&method, &vote(1, 1)).await.unwrap_err();
    assert!(format!("{failed:?}").contains("Web3SignerRequestFailed"));

    // The failed request left its record, so this sends nothing.
    let same = harness.sign_vote(&method, &vote(1, 1)).await;
    assert_eq!(same, Err(Error::SameData));
    let slashable = harness.sign_vote(&method, &vote(1, 2)).await;
    assert!(format!("{slashable:?}").contains("DoubleVote"));
    mock.assert_async().await;
}

#[tokio::test]
async fn only_a_local_key_makes_a_vrf_proof() {
    let harness = Harness::new();
    let executor = &harness.runtime.task_executor;
    let slot = Slot::new(3);
    let proof = harness.local(7).vrf_proof(slot, executor).await.unwrap();
    let vrf_key = lean_vrf::VrfKey::pruned([7; 32], 0..=63).unwrap();
    let expected = vrf_key.proof(3).unwrap();
    assert_eq!(proof.to_vec(), expected);

    let server = Server::new_async().await;
    let refused = remote(&server).vrf_proof(slot, executor).await;
    assert_eq!(refused, Err(Error::RemoteVrfProofNotSupported));
}
