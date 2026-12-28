use eth2::types::{FullBlockContents, PtcDuty};
use lighthouse_validator_store::Error;
use std::fmt::Debug;
use types::*;
use validator_store::{AttestationToSign, SignedBlock, UnsignedBlock, ValidatorStore};
use validator_test_rig::validator_client_harness::{FIRST_UNUSED_LEAF, ValidatorClientHarness};
use validator_test_rig::xmss_validator::verify_xmss;
use xmss::XmssSignature;

type E = Spec;

fn izar_spec() -> ChainSpec {
    ForkName::Izar.make_genesis_spec(E::default_spec())
}

fn block(slot: u64, state_root: u8, spec: &ChainSpec) -> BeaconBlock<E> {
    let mut block = BeaconBlock::empty(spec);
    *block.slot_mut() = Slot::new(slot);
    *block.state_root_mut() = Hash256::repeat_byte(state_root);
    block
}

fn vote(pubkey: ValidatorPubkey, target: u64, block_root: u8) -> AttestationToSign {
    AttestationToSign {
        attester_index: 7,
        pubkey,
        committee_index: 3,
        data: AttestationData {
            slot: Epoch::new(target).start_slot(E::slots_per_epoch()),
            index: 0,
            beacon_block_root: Hash256::repeat_byte(block_root),
            source: Checkpoint::default(),
            target: Checkpoint {
                epoch: Epoch::new(target),
                root: Hash256::ZERO,
            },
        },
    }
}

fn payload_vote(slot: u64) -> PayloadAttestationData {
    PayloadAttestationData {
        beacon_block_root: Hash256::ZERO,
        slot: Slot::new(slot),
        payload_present: true,
        blob_data_available: true,
    }
}

struct Harness(ValidatorClientHarness);

impl Harness {
    async fn with_xmss_key(spec: ChainSpec) -> Self {
        Self(ValidatorClientHarness::new_with_xmss_key(spec, &<_>::default()).await)
    }

    async fn sign_block(&self, block: BeaconBlock<E>) -> Result<SignedBeaconBlock<E>, Error> {
        let store = &self.0.validator_store;
        let block = UnsignedBlock::Full(FullBlockContents::Block(block));
        let signed = store
            .sign_block(self.0.pubkeys[0], block, Slot::new(9), None)
            .await?;
        let SignedBlock::Full(block) = signed else {
            panic!("not a full block");
        };
        Ok(block.signed_block().as_ref().clone())
    }

    fn check_block(&self, signed: &SignedBeaconBlock<E>, leaves_used: u64) {
        let signature = &signed.as_izar().unwrap().signature;
        let domain = Domain::BeaconProposer;
        self.check(&signed.message(), domain, 0, signature, leaves_used);
    }

    /// Checks the signature, and that no leaf was used between the last signature and this one.
    fn check(
        &self,
        message: &impl SignedRoot,
        domain: Domain,
        epoch: u64,
        signature: &XmssSignature,
        leaves_used: u64,
    ) {
        let (key, epoch) = (&self.0.pubkeys[0], Epoch::new(epoch));
        assert!(verify_xmss(
            key,
            message,
            domain,
            epoch,
            &self.0.spec,
            signature
        ));
        assert_eq!(
            u64::from(signature.leaf_index()),
            FIRST_UNUSED_LEAF + leaves_used
        );
    }
}

fn assert_wrong_key<T: Debug>(result: Result<T, Error>) {
    let error = result.unwrap_err();
    assert!(format!("{error:?}").contains("WrongKeyType"), "{error:?}");
}

#[tokio::test]
async fn signs_one_block_per_slot() {
    let harness = Harness::with_xmss_key(izar_spec()).await;
    let spec = &harness.0.spec;
    let signed = harness.sign_block(block(5, 1, spec)).await.unwrap();
    harness.check_block(&signed, 0);

    let same = harness.sign_block(block(5, 1, spec)).await;
    assert!(same.is_err_and(|e| e == Error::SameData));
    for refused in [block(5, 2, spec), block(4, 1, spec)] {
        let error = harness.sign_block(refused).await.unwrap_err();
        assert!(format!("{error:?}").contains("Slashable"), "{error:?}");
    }
    let future = harness.sign_block(block(10, 1, spec)).await.unwrap_err();
    assert!(
        format!("{future:?}").contains("GreaterThanCurrentSlot"),
        "{future:?}"
    );

    let signed = harness.sign_block(block(6, 1, spec)).await.unwrap();
    harness.check_block(&signed, 1);
}

#[tokio::test]
async fn signs_one_attestation_per_epoch() {
    let harness = Harness::with_xmss_key(izar_spec()).await;
    let store = &harness.0.validator_store;
    let key = harness.0.pubkeys[0];
    let bls_key = ValidatorClientHarness::new(1).await.pubkeys[0];

    // One batch with a double vote, and a vote of a BLS key.
    let batch = vec![
        vote(bls_key, 1, 1),
        vote(key, 1, 1),
        vote(key, 1, 2),
        vote(key, 2, 1),
    ];
    let signed = store.sign_attestations_izar(batch).await.unwrap();
    assert_eq!(signed.len(), 2);
    for (i, attestation) in signed.iter().enumerate() {
        let expected = vote(key, i as u64 + 1, 1);
        assert_eq!(attestation.data, expected.data);
        assert_eq!(attestation.attester_index, expected.attester_index);
        assert_eq!(attestation.committee_index, expected.committee_index);
        harness.check(
            &attestation.data,
            Domain::BeaconAttester,
            i as u64 + 1,
            &attestation.signature,
            i as u64,
        );
    }
}

#[tokio::test]
async fn signs_the_messages_that_cannot_be_slashed() {
    let harness = Harness::with_xmss_key(izar_spec()).await;
    let store = &harness.0.validator_store;
    let key = harness.0.pubkeys[0];

    let duty = PtcDuty {
        pubkey: key,
        validator_index: 7,
        slot: Slot::new(5),
    };
    let signed = store
        .sign_payload_attestations_izar(vec![duty], payload_vote(5))
        .await
        .unwrap();
    assert_eq!(signed.len(), 1);
    assert_eq!(signed[0].validator_index, 7);
    harness.check(
        &signed[0].data,
        Domain::PTCAttester,
        0,
        &signed[0].signature,
        0,
    );

    let preferences = ProposerPreferences {
        proposal_slot: Epoch::new(1).start_slot(E::slots_per_epoch()),
        ..<_>::default()
    };
    let signed = store
        .sign_proposer_preferences_izar(vec![(key, preferences)])
        .await
        .unwrap();
    assert_eq!(signed.len(), 1);
    harness.check(
        &signed[0].message,
        Domain::ProposerPreferences,
        1,
        &signed[0].signature,
        1,
    );

    let signed = store
        .sign_execution_payload_envelope_izar(key, ExecutionPayloadEnvelope::empty())
        .await
        .unwrap();
    harness.check(
        &signed.message,
        Domain::BeaconBuilder,
        0,
        &signed.signature,
        2,
    );
}

/// The key must be the one of the fork of the message, and it is an error before the slashing
/// protection database sees the message.
#[tokio::test]
async fn refuses_the_key_of_another_fork() {
    let mut spec = izar_spec();
    spec.izar_fork_epoch = Some(Epoch::new(1));
    let first_izar_slot = E::slots_per_epoch();
    let harness = Harness::with_xmss_key(spec.clone()).await;
    let store = &harness.0.validator_store;
    let key = harness.0.pubkeys[0];

    assert_wrong_key(harness.sign_block(block(5, 1, &spec)).await);
    assert_wrong_key(store.vrf_reveal(key, Slot::new(5)).await);
    assert_wrong_key(store.sign_attestations_izar(vec![vote(key, 0, 1)]).await);
    assert_wrong_key(store.randao_reveal(key, Epoch::new(0)).await);
    store
        .vrf_reveal(key, Slot::new(first_izar_slot))
        .await
        .unwrap();
    let signed = store
        .sign_attestations_izar(vec![vote(key, 1, 1)])
        .await
        .unwrap();
    harness.check(
        &signed[0].data,
        Domain::BeaconAttester,
        1,
        &signed[0].signature,
        0,
    );

    let harness = Harness(
        ValidatorClientHarness::new_with_spec_and_config(1, izar_spec(), &<_>::default()).await,
    );
    let store = &harness.0.validator_store;
    let key = harness.0.pubkeys[0];
    assert_wrong_key(harness.sign_block(block(5, 1, &izar_spec())).await);
    assert_wrong_key(store.vrf_reveal(key, Slot::new(5)).await);
    let envelope = ExecutionPayloadEnvelope::empty();
    assert_wrong_key(
        store
            .sign_execution_payload_envelope_izar(key, envelope)
            .await,
    );
    let signed = store.sign_attestations_izar(vec![vote(key, 1, 1)]).await;
    assert_eq!(signed.unwrap(), vec![]);
}
