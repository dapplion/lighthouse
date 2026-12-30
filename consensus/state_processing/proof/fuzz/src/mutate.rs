//! Changes a state at random and builds a signed block on it, with random operations.
//!
//! Most blocks are valid, so that both sides run to the end. Some are broken on purpose after that.
use bls::{AggregateSignature, PublicKeyBytes, SecretKey, Signature, SignatureBytes};
use kzg::KzgCommitment;
use milhouse::{List, Vector};
use ssz::{Encode, ProgressiveBitList};
use ssz_types::{BitList, BitVector};
use state_processing::per_block_processing::{compute_timestamp_at_slot, get_expected_withdrawals};
use state_processing::state_advance::complete_state_advance;
use state_processing::{
    AllCaches, BlockSignatureStrategy, ConsensusContext, VerifyBlockRoot, per_block_processing,
};
use std::collections::HashMap;
use tree_hash::TreeHash;
use types::*;

type E = MainnetEthSpec;
const ETH: u64 = 1_000_000_000;
const FAR: u64 = u64::MAX;

/// SplitMix64.
pub struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }
    fn pick<T: Copy>(&mut self, items: &[T]) -> T {
        items[self.below(items.len())]
    }
    fn hash(&mut self) -> Hash256 {
        let mut bytes = [0; 32];
        bytes
            .chunks_mut(8)
            .for_each(|c| c.copy_from_slice(&self.next().to_le_bytes()));
        Hash256::from(bytes)
    }
    fn address(&mut self) -> Address {
        Address::from_slice(&self.hash().as_slice()[..20])
    }
    fn amount(&mut self) -> u64 {
        let around = self.pick(&[
            0, 1, 16, 31, 32, 33, 64, 256, 1024, 2016, 2047, 2048, 2049, 4096,
        ]);
        let base = around * ETH;
        match self.below(4) {
            0 => base + self.next() % ETH,
            1 => base.saturating_sub(1),
            _ => base,
        }
    }
}

/// The keys of the test vectors: the secret key of validator `i` is `i + 1`.
pub struct Keys {
    list: Vec<(SecretKey, PublicKeyBytes)>,
    index: HashMap<Vec<u8>, usize>,
}

impl Keys {
    pub fn new(count: u64) -> Self {
        let list: Vec<_> = (1..=count)
            .map(|i| {
                let mut bytes = [0; 32];
                bytes[24..].copy_from_slice(&i.to_be_bytes());
                let key = SecretKey::deserialize(&bytes).expect("a small key is valid");
                let public = PublicKeyBytes::from(&key.public_key());
                (key, public)
            })
            .collect();
        let index = list
            .iter()
            .enumerate()
            .map(|(i, (_, p))| (p.as_ssz_bytes(), i))
            .collect();
        Self { list, index }
    }
    fn of(&self, public: &PublicKeyBytes) -> Option<&SecretKey> {
        self.index
            .get(&public.as_ssz_bytes())
            .map(|i| &self.list[*i].0)
    }
}

macro_rules! each {
    ($state:expr, $s:ident => $e:expr) => {
        crate::conditions::live!($state, $s => $e, return Err("the state is not of Fulu or Gloas".into()))
    };
}

fn show<T: std::fmt::Debug>(e: T) -> String {
    format!("{e:?}")
}

fn root_with_domain(object_root: Hash256, domain: Hash256) -> Hash256 {
    SigningData {
        object_root,
        domain,
    }
    .tree_hash_root()
}

struct Case<'a> {
    rng: Rng,
    keys: &'a Keys,
    spec: &'a ChainSpec,
    log: Vec<String>,
}

type Requests = (
    Vec<DepositRequest>,
    Vec<WithdrawalRequest>,
    Vec<ConsolidationRequest>,
    Vec<BuilderDepositRequest>,
    Vec<BuilderExitRequest>,
);

/// The state, the signed block, and what was changed.
type Changed = (Vec<u8>, Vec<u8>, Vec<String>);

/// Change a state at random and build a block on it.
///
/// `old` is the configuration of the state. With `spec` the one of mainnet, the state moves to an epoch of mainnet.
pub fn case(
    pre: &[u8],
    seed: u64,
    keys: &Keys,
    old: &ChainSpec,
    spec: &ChainSpec,
) -> Result<Changed, String> {
    let mut state = BeaconState::<E>::from_ssz_bytes(pre, old).map_err(show)?;
    let mut case = Case {
        rng: Rng(seed),
        keys,
        spec,
        log: vec![],
    };
    let gloas = spec.gloas_fork_epoch.map_or(u64::MAX, |e| e.as_u64());
    if gloas != old.gloas_fork_epoch.map_or(u64::MAX, |e| e.as_u64()) {
        case.move_to_mainnet(&mut state)?;
    } else if (gloas == 0 || gloas == u64::MAX) && case.rng.chance(40) {
        case.make_older(&mut state)?;
    }
    if case.rng.chance(4) {
        case.make_larger(&mut state)?;
    }
    for _ in 0..case.rng.pick(&[0, 1, 2, 4, 8, 16]) {
        case.change_state(&mut state)?;
    }
    let requests = case.requests(&state)?;
    if case.rng.chance(85) {
        crate::conditions::tidy(&mut state, spec);
        case.log.push("tidy".into());
    }
    if let BeaconState::Gloas(s) = &mut state {
        // The bid of the parent commits to the requests that the block will hold.
        if case.rng.chance(95) {
            s.latest_execution_payload_bid.execution_requests_root =
                gloas_requests(&requests)?.tree_hash_root();
        }
    }
    let state_bytes = state.as_ssz_bytes();
    let slot = case.target(state.slot());
    // The state at the slot of the block, from its bytes: no cache is built yet.
    let mut state = BeaconState::<E>::from_ssz_bytes(&state_bytes, spec).map_err(show)?;
    state.build_slashings_cache().map_err(show)?;
    let advanced = complete_state_advance(&mut state, None, slot, None, spec);
    if advanced.is_err() {
        case.log
            .push(format!("advance fails: {:?}", advanced.err()));
        // With this signature, EthLib tells whether it reaches the block at all.
        let mut empty = match spec.fork_name_at_slot::<E>(slot).gloas_enabled() {
            true => BeaconBlock::Gloas(BeaconBlockGloas::<E>::empty(spec)),
            false => BeaconBlock::Fulu(BeaconBlockFulu::<E>::empty(spec)),
        };
        *empty.slot_mut() = slot;
        let block = SignedBeaconBlock::from_block(empty, Signature::empty());
        return Ok((state_bytes, block.as_ssz_bytes(), case.log));
    }
    state.build_all_caches(spec).map_err(show)?;
    let block = case.block(&state, slot, &requests)?;
    Ok((state_bytes, block.as_ssz_bytes(), case.log))
}

/// Take out the last operation of the kind that the error names.
fn repair(block: &mut BeaconBlock<E>, error: &str) -> bool {
    macro_rules! repair_body {
        ($body:expr) => {{
            let body = $body;
            let (exits, votes) = (body.voluntary_exits.len(), body.attestations.len());
            if error.contains("ExitInvalid") && exits > 0 {
                body.voluntary_exits = body.voluntary_exits.to_vec()[..exits - 1]
                    .to_vec()
                    .try_into()
                    .expect("shorter");
            } else if error.contains("AttesterSlashingInvalid")
                && !body.attester_slashings.is_empty()
            {
                body.attester_slashings = Default::default();
            } else if error.contains("ProposerSlashingInvalid")
                && !body.proposer_slashings.is_empty()
            {
                body.proposer_slashings = Default::default();
            } else if error.contains("BlsExecutionChange")
                && !body.bls_to_execution_changes.is_empty()
            {
                body.bls_to_execution_changes = Default::default();
            } else if (error.contains("Attestation") || error.contains("Overloaded")) && votes > 0 {
                body.attestations = body.attestations.to_vec()[..votes - 1]
                    .to_vec()
                    .try_into()
                    .expect("shorter");
            } else {
                return false;
            }
        }};
    }
    match block {
        BeaconBlock::Fulu(b) => repair_body!(&mut b.body),
        BeaconBlock::Gloas(b) => {
            if error.contains("ExecutionPayloadBidInvalid")
                && b.body.signed_execution_payload_bid.message.builder_index != u64::MAX
            {
                let bid = &mut b.body.signed_execution_payload_bid;
                bid.message.builder_index = u64::MAX;
                bid.message.value = 0;
                bid.signature = Signature::infinity().expect("a constant");
            } else {
                repair_body!(&mut b.body)
            }
        }
        BeaconBlock::Base(_)
        | BeaconBlock::Altair(_)
        | BeaconBlock::Bellatrix(_)
        | BeaconBlock::Capella(_)
        | BeaconBlock::Deneb(_)
        | BeaconBlock::Electra(_)
        | BeaconBlock::Heze(_)
        | BeaconBlock::Izar(_) => return false,
    }
    true
}

enum Place<'a> {
    Single(&'a mut Signature),
    Aggregate(&'a mut AggregateSignature),
}

/// All the signatures in the body of a block, each with a name.
macro_rules! places {
    ($body:ident) => {{
        let mut places = vec![
            ("randao", Place::Single(&mut $body.randao_reveal)),
            (
                "sync aggregate",
                Place::Aggregate(&mut $body.sync_aggregate.sync_committee_signature),
            ),
        ];
        for exit in $body.voluntary_exits.iter_mut() {
            places.push(("exit", Place::Single(&mut exit.signature)));
        }
        for change in $body.bls_to_execution_changes.iter_mut() {
            places.push(("key change", Place::Single(&mut change.signature)));
        }
        for vote in $body.attestations.iter_mut() {
            places.push(("vote", Place::Aggregate(&mut vote.signature)));
        }
        for slashing in $body.proposer_slashings.iter_mut() {
            places.push((
                "proposer slashing",
                Place::Single(&mut slashing.signed_header_1.signature),
            ));
            places.push((
                "proposer slashing",
                Place::Single(&mut slashing.signed_header_2.signature),
            ));
        }
        for slashing in $body.attester_slashings.iter_mut() {
            places.push((
                "attester slashing",
                Place::Aggregate(&mut slashing.attestation_1.signature),
            ));
            places.push((
                "attester slashing",
                Place::Aggregate(&mut slashing.attestation_2.signature),
            ));
        }
        places
    }};
}

/// Make one signature wrong. The rest of the block stays right, also the root of the state.
fn wrong_signature(
    places: Vec<(&'static str, Place)>,
    rng: &mut Rng,
    wrong: Signature,
) -> &'static str {
    let mut names: Vec<_> = places.iter().map(|(name, _)| *name).collect();
    names.dedup();
    let chosen = rng.pick(&names);
    let mut places: Vec<_> = places
        .into_iter()
        .filter(|(name, _)| *name == chosen)
        .collect();
    let index = rng.below(places.len());
    match places.swap_remove(index).1 {
        Place::Single(signature) => *signature = wrong,
        Place::Aggregate(signature) => *signature = aggregate(&wrong),
    }
    chosen
}

fn aggregate(signature: &Signature) -> AggregateSignature {
    let mut all = AggregateSignature::infinity();
    all.add_assign(signature);
    all
}

fn break_fulu(
    body: &mut BeaconBlockBodyFulu<E>,
    kind: usize,
    wrong: Hash256,
    signature: Signature,
) {
    let payload = &mut body.execution_payload.execution_payload;
    match kind {
        6 | 7 => payload.timestamp += 1,
        8 => payload.prev_randao = wrong,
        9 => payload.parent_hash = ExecutionBlockHash::from_root(wrong),
        10 => {
            body.blob_kzg_commitments =
                vec![KzgCommitment::empty_for_testing(); 5 + wrong[0] as usize % 40]
                    .try_into()
                    .expect("short")
        }
        11 => {
            let mut withdrawals = payload.withdrawals.to_vec();
            match withdrawals.pop() {
                Some(mut last) if wrong[0] < 128 => {
                    last.amount += 1;
                    withdrawals.push(last);
                }
                Some(_) | None => {}
            }
            payload.withdrawals = withdrawals.try_into().expect("not longer");
        }
        12 => payload
            .withdrawals
            .push(Withdrawal {
                index: 0,
                validator_index: 0,
                address: Address::ZERO,
                amount: 1,
            })
            .unwrap_or(()),
        13 => body.sync_aggregate.sync_committee_signature = aggregate(&signature),
        14 => body
            .sync_aggregate
            .sync_committee_bits
            .set(wrong[0] as usize, true)
            .expect("in range"),
        15 | 16 => body
            .attestations
            .iter_mut()
            .for_each(|a| a.signature = aggregate(&signature)),
        20 => body.attestations.iter_mut().for_each(|a| {
            a.committee_bits
                .set(wrong[0] as usize % 64, true)
                .expect("in range")
        }),
        21 => body
            .attestations
            .iter_mut()
            .for_each(|a| a.committee_bits = BitVector::new()),
        22 => body.attestations.iter_mut().for_each(|a| {
            a.aggregation_bits =
                BitList::with_capacity(a.aggregation_bits.len() + 1).expect("short")
        }),
        17 => body
            .attestations
            .iter_mut()
            .for_each(|a| a.data.source.epoch += 1),
        18 => body
            .voluntary_exits
            .iter_mut()
            .for_each(|e| e.signature = signature.clone()),
        _ => body
            .bls_to_execution_changes
            .iter_mut()
            .for_each(|c| c.signature = signature.clone()),
    }
}

fn break_gloas(
    body: &mut BeaconBlockBodyGloas<E>,
    kind: usize,
    wrong: Hash256,
    signature: Signature,
) {
    let bid = &mut body.signed_execution_payload_bid;
    match kind {
        6 => bid.message.slot += 1,
        7 => bid.message.prev_randao = wrong,
        8 => bid.message.parent_block_root = wrong,
        9 => bid.message.parent_block_hash = ExecutionBlockHash::from_root(wrong),
        10 => {
            bid.message.blob_kzg_commitments =
                vec![KzgCommitment::empty_for_testing(); 5 + wrong[0] as usize % 40]
                    .try_into()
                    .expect("short")
        }
        11 => bid.signature = signature,
        12 => bid.message.value += 1,
        13 => body.sync_aggregate.sync_committee_signature = aggregate(&signature),
        14 => body
            .sync_aggregate
            .sync_committee_bits
            .set(wrong[0] as usize, true)
            .expect("in range"),
        15 => body
            .attestations
            .iter_mut()
            .for_each(|a| a.signature = aggregate(&signature)),
        16 => body
            .payload_attestations
            .iter_mut()
            .for_each(|a| a.signature = aggregate(&signature)),
        20 => body.attestations.iter_mut().for_each(|a| {
            a.committee_bits
                .set(wrong[0] as usize % 64, true)
                .expect("in range")
        }),
        21 => body
            .payload_attestations
            .iter_mut()
            .for_each(|a| a.data.beacon_block_root = wrong),
        22 => body.attestations.iter_mut().for_each(|a| {
            a.aggregation_bits = ProgressiveBitList::with_capacity(a.aggregation_bits.len() + 1)
        }),
        17 => body
            .payload_attestations
            .iter_mut()
            .for_each(|a| a.data.slot -= 1),
        18 => body
            .voluntary_exits
            .iter_mut()
            .for_each(|e| e.signature = signature.clone()),
        _ => body.parent_execution_requests = ExecutionRequestsGloas::default(),
    }
}

fn gloas_requests(requests: &Requests) -> Result<ExecutionRequestsGloas<E>, String> {
    let (deposits, withdrawals, consolidations, builder_deposits, builder_exits) = requests.clone();
    Ok(ExecutionRequestsGloas {
        deposits: deposits.try_into().map_err(show)?,
        withdrawals: withdrawals.try_into().map_err(show)?,
        consolidations: consolidations.try_into().map_err(show)?,
        builder_deposits: builder_deposits.try_into().map_err(show)?,
        builder_exits: builder_exits.try_into().map_err(show)?,
    })
}

impl<'a> Case<'a> {
    fn target(&mut self, slot: Slot) -> Slot {
        let next_epoch = (slot.as_u64() / 32 + 1) * 32;
        let to = match self.rng.below(10) {
            0..=4 => slot.as_u64() + 1 + self.rng.next() % 3,
            5..=7 => next_epoch + self.rng.next() % 3,
            8 => next_epoch + 32 + self.rng.next() % 2,
            _ => slot.as_u64() + 1 + self.rng.next() % 96,
        };
        self.log.push(format!("slot {slot} to {to}"));
        Slot::new(to)
    }

    /// Move the state to an epoch of mainnet, with all the epochs and slots in it.
    fn move_to_mainnet(&mut self, state: &mut BeaconState<E>) -> Result<(), String> {
        let spec = self.spec;
        let fork_epoch = |e: Option<Epoch>| {
            e.map(|e| e.as_u64())
                .ok_or("the fork has no epoch".to_string())
        };
        let (fulu, gloas) = (
            fork_epoch(spec.fulu_fork_epoch)?,
            fork_epoch(spec.gloas_fork_epoch)?,
        );
        let near = self.rng.next();
        let (epoch, fork) = match state.fork_name_unchecked().gloas_enabled() {
            false => {
                // The first epochs of Fulu, the changes of the blob limit, any epoch, and the upgrade to Gloas.
                let epoch = match self.rng.below(8) {
                    0 => fulu + 1 + near % 300,
                    1 => 412_672 - 2 + near % 4,
                    2 => 419_072 - 2 + near % 4,
                    3 | 4 => 420_000 + near % 85_000,
                    _ => gloas - 1 - near % 2,
                };
                let fork = Fork {
                    previous_version: spec.electra_fork_version,
                    current_version: spec.fulu_fork_version,
                    epoch: Epoch::new(fulu),
                };
                (epoch, fork)
            }
            true => {
                let epoch = gloas + 1 + near % self.rng.pick(&[4, 300, 100_000]);
                let fork = Fork {
                    previous_version: spec.fulu_fork_version,
                    current_version: spec.gloas_fork_version,
                    epoch: Epoch::new(gloas),
                };
                (epoch, fork)
            }
        };
        let shift = epoch - state.current_epoch().as_u64();
        let later = |e: &mut Epoch| {
            if e.as_u64() != FAR && e.as_u64() != 0 {
                *e += shift
            }
        };
        each!(state, s => {
            // The lists by slot and by epoch turn with the state.
            let turn = |list: Vec<Hash256>, by: u64| { let mut list = list; let n = list.len(); list.rotate_right(by as usize % n); list };
            s.block_roots = Vector::new(turn(s.block_roots.to_vec(), shift * 32)).map_err(show)?;
            s.state_roots = Vector::new(turn(s.state_roots.to_vec(), shift * 32)).map_err(show)?;
            s.randao_mixes = Vector::new(turn(s.randao_mixes.to_vec(), shift)).map_err(show)?;
            let mut slashings = s.slashings.to_vec();
            slashings.rotate_right(shift as usize % 8192);
            s.slashings = Vector::new(slashings).map_err(show)?;
            s.slot += shift * 32;
            s.latest_block_header.slot += shift * 32;
            s.fork = fork;
            for checkpoint in [&mut s.finalized_checkpoint, &mut s.previous_justified_checkpoint, &mut s.current_justified_checkpoint] {
                checkpoint.epoch += shift;
            }
            for i in 0..s.validators.len() {
                if let Some(v) = s.validators.get_mut(i) {
                    later(&mut v.activation_eligibility_epoch);
                    later(&mut v.activation_epoch);
                    later(&mut v.exit_epoch);
                    later(&mut v.withdrawable_epoch);
                }
            }
            for i in 0..s.pending_partial_withdrawals.len() {
                s.pending_partial_withdrawals.get_mut(i).into_iter().for_each(|p| p.withdrawable_epoch += shift);
            }
            for i in 0..s.pending_deposits.len() {
                s.pending_deposits.get_mut(i).into_iter().for_each(|d| if d.slot != 0 { d.slot += shift * 32 });
            }
            later(&mut s.earliest_exit_epoch);
            later(&mut s.earliest_consolidation_epoch);
        });
        if let BeaconState::Gloas(s) = state {
            s.latest_execution_payload_bid.slot += shift * 32;
            for i in 0..s.builders.len() {
                if let Some(b) = s.builders.get_mut(i) {
                    later(&mut b.deposit_epoch);
                    later(&mut b.withdrawable_epoch);
                }
            }
            // A bit for each slot.
            let old = s.execution_payload_availability.clone();
            for k in 0..8192 {
                let bit = old
                    .get((k + 8192 - (shift * 32 % 8192) as usize) % 8192)
                    .map_err(show)?;
                s.execution_payload_availability.set(k, bit).map_err(show)?;
            }
        }
        self.log.push(format!("epoch {epoch} of mainnet"));
        Ok(())
    }

    /// Move the state by a multiple of 256 epochs. Validators must be active for that long before they can exit.
    fn make_older(&mut self, state: &mut BeaconState<E>) -> Result<(), String> {
        let epochs = 256 * (1 + self.rng.next() % 3) + self.rng.pick(&[0, 0, 32]);
        let all = self.rng.chance(70);
        each!(state, s => {
            s.slot += epochs * 32;
            if all {
                s.latest_block_header.slot += epochs * 32;
                let now = s.slot.as_u64() / 32;
                s.finalized_checkpoint.epoch = Epoch::new(now - 3);
                s.previous_justified_checkpoint.epoch = Epoch::new(now - 2);
                s.current_justified_checkpoint.epoch = Epoch::new(now - 1);
            }
        });
        if all && let BeaconState::Gloas(s) = state {
            s.latest_execution_payload_bid.slot += epochs * 32;
        }
        self.log.push(format!(
            "{epochs} epochs later, checkpoints and last block too: {all}"
        ));
        Ok(())
    }

    /// Fill the registry. Consolidation requests do nothing before the active stake is over 10 million ETH.
    fn make_larger(&mut self, state: &mut BeaconState<E>) -> Result<(), String> {
        let keys = self.keys;
        each!(state, s => {
            let known: std::collections::HashSet<Vec<u8>> = s.validators.iter().map(|v| v.pubkey.as_ssz_bytes()).collect();
            for (i, (_, public)) in keys.list.iter().enumerate() {
                if known.contains(&public.as_ssz_bytes()) {
                    continue;
                }
                let mut credentials = Hash256::repeat_byte(i as u8);
                credentials.0[0] = if i % 5 == 0 { 1 } else { 2 };
                s.validators.push(Validator {
                    pubkey: *public,
                    withdrawal_credentials: credentials,
                    effective_balance: if i % 5 == 0 { 32 * ETH } else { 2048 * ETH },
                    slashed: false,
                    activation_eligibility_epoch: Epoch::new(0),
                    activation_epoch: Epoch::new(0),
                    exit_epoch: Epoch::new(FAR),
                    withdrawable_epoch: Epoch::new(FAR),
                }).map_err(show)?;
                s.balances.push(if i % 5 == 0 { 32 * ETH } else { 2048 * ETH }).map_err(show)?;
                s.previous_epoch_participation.push(ParticipationFlags::default()).map_err(show)?;
                s.current_epoch_participation.push(ParticipationFlags::default()).map_err(show)?;
                s.inactivity_scores.push(0).map_err(show)?;
            }
            self.log.push(format!("{} validators", s.validators.len()));
        });
        Ok(())
    }

    fn epoch_near(&mut self, now: u64) -> u64 {
        match self.rng.below(5) {
            0 => FAR,
            _ => (now + self.rng.next() % 9).saturating_sub(3),
        }
    }

    fn change_state(&mut self, state: &mut BeaconState<E>) -> Result<(), String> {
        let now = state.current_epoch().as_u64();
        let count = state.validators().len();
        let i = self.rng.below(count);
        let j = self.rng.below(count);
        let amount = self.rng.amount();
        let epoch = Epoch::new(self.epoch_near(now));
        let later = Epoch::new(self.epoch_near(now));
        let bytes = self.rng.hash();
        let flag = self.rng.chance(50);
        let some_key = self.rng.below(self.keys.list.len());
        let kind = self.rng.below(43);
        // The limits that this change may aim at: the deposits of an epoch, and the votes that a builder payment needs.
        let (churn, quorum) = match kind {
            28 | 39..=42 => {
                state
                    .force_build_total_active_balance_cache(self.spec)
                    .map_err(show)?;
                let total = state.get_total_active_balance().map_err(show)?;
                (
                    state
                        .get_activation_exit_churn_limit(self.spec)
                        .map_err(show)?,
                    total / 32 * self.spec.builder_payment_threshold_numerator
                        / self.spec.builder_payment_threshold_denominator,
                )
            }
            _ => (0, 0),
        };
        let mut what = format!("{kind}: i {i} j {j} amount {amount} epoch {epoch} later {later}");
        each!(state, s => {
            let validators = s.validators.len();
            let mut validator = |change: &dyn Fn(&mut Validator)| {
                s.validators.get_mut(i).into_iter().for_each(|v| change(&mut *v));
            };
            match kind {
                0 => { s.balances.get_mut(i).into_iter().for_each(|b| *b = amount); }
                1 => validator(&|v| v.effective_balance = (amount / ETH * ETH).min(2048 * ETH)),
                2 => validator(&|v| v.slashed = !v.slashed),
                3 => validator(&|v| { v.exit_epoch = epoch; v.withdrawable_epoch = later.max(epoch); }),
                4 => validator(&|v| { v.activation_epoch = epoch; v.activation_eligibility_epoch = later.min(epoch); }),
                5 | 6 => {
                    let kind = self.rng.pick(&[0u8, 1, 2, 2, 3]);
                    let owner = self.keys.list[i % self.keys.list.len()].1.as_ssz_bytes();
                    validator(&|v| {
                        let mut credentials: [u8; 32] = if kind == 0 {
                            ethereum_hashing::hash_fixed(&owner)
                        } else {
                            let mut b = *bytes;
                            b[1..12].fill(0);
                            b
                        };
                        credentials[0] = kind;
                        v.withdrawal_credentials = credentials.into();
                    });
                    what += &format!(" credentials {kind}");
                }
                7 => validator(&|v| { v.slashed = true; v.exit_epoch = Epoch::new(now + 1); v.withdrawable_epoch = Epoch::new(now + 4096 + flag as u64); }),
                8 => { s.inactivity_scores.get_mut(i).into_iter().for_each(|x| *x = amount % 100_000); }
                9 => {
                    let mut flags = ParticipationFlags::default();
                    (0..3).filter(|f| bytes[*f] & 1 == 1).for_each(|f| flags.add_flag(f).expect("a flag"));
                    let list = if flag { &mut s.previous_epoch_participation } else { &mut s.current_epoch_participation };
                    list.get_mut(i).into_iter().for_each(|x| *x = flags);
                }
                10 => {
                    let limit = self.rng.pick(&[validators, validators / 2, validators * 2 / 3 + 1]);
                    let mut flags = ParticipationFlags::default();
                    (0..3).for_each(|f| flags.add_flag(f).expect("a flag"));
                    for k in 0..limit {
                        s.previous_epoch_participation.get_mut(k).into_iter().for_each(|x| *x = flags);
                        if flag { s.current_epoch_participation.get_mut(k).into_iter().for_each(|x| *x = flags); }
                    }
                    what += &format!(" votes of {limit}");
                }
                11 => { let bit = self.rng.below(4); s.justification_bits.set(bit, flag).map_err(show)?; }
                12 => { s.slashings.get_mut(self.rng.below(8192)).into_iter().for_each(|x| *x = amount * 4); }
                13 => { let k = (now as usize + 4096) % 8192; s.slashings.get_mut(k).into_iter().for_each(|x| *x = amount * 64); }
                14 => s.exit_balance_to_consume = amount,
                15 => s.earliest_exit_epoch = Epoch::new(now + 5 + self.rng.next() % 3),
                16 => s.consolidation_balance_to_consume = amount,
                17 => s.earliest_consolidation_epoch = Epoch::new(now + 5 + self.rng.next() % 3),
                18 => s.deposit_balance_to_consume = amount,
                19 | 20 => {
                    let (key, public) = &self.keys.list[if flag { some_key } else { i }];
                    let mut credentials = bytes;
                    if self.rng.chance(70) { credentials.0[0] = self.rng.pick(&[1, 2, self.spec.builder_withdrawal_prefix_byte]); }
                    let mut data = DepositData { pubkey: *public, withdrawal_credentials: credentials, amount, signature: SignatureBytes::empty() };
                    let signed = self.rng.chance(70);
                    if signed { data.signature = data.create_signature(key, self.spec); }
                    s.pending_deposits.push(PendingDeposit { pubkey: data.pubkey, withdrawal_credentials: data.withdrawal_credentials,
                        amount, signature: data.signature.clone(), slot: Slot::new(self.rng.next() % (s.slot.as_u64() + 1)) }).map_err(show)?;
                    if self.rng.chance(35) {
                        // A second deposit of the same key.
                        let signature = if self.rng.chance(50) { data.signature } else { SignatureBytes::empty() };
                        s.pending_deposits.push(PendingDeposit { pubkey: data.pubkey, withdrawal_credentials: data.withdrawal_credentials,
                            amount, signature, slot: s.slot }).map_err(show)?;
                    }
                    what += &format!(" pending deposit, signed {signed}, new key {flag}");
                }
                41 | 42 => {
                    // Deposits that together reach the limit of the epoch, or miss it by one.
                    let limit = s.deposit_balance_to_consume.saturating_add(churn);
                    let total = self.rng.pick(&[limit, limit, limit.saturating_add(1), limit.saturating_sub(1)]);
                    let first = if flag { total } else { amount.min(total) };
                    s.pending_deposits = Default::default();
                    for (k, part) in [(i, first), (j, total - first)] {
                        let Some(validator) = s.validators.get(k) else { continue };
                        if part > 0 {
                            s.pending_deposits.push(PendingDeposit { pubkey: validator.pubkey, withdrawal_credentials: validator.withdrawal_credentials,
                                amount: part, signature: SignatureBytes::empty(), slot: Slot::new(0) }).map_err(show)?;
                        }
                    }
                    what += &format!(" deposits of {total} with the limit {limit}");
                }
                21 => s.pending_partial_withdrawals.push(PendingPartialWithdrawal { validator_index: i as u64, amount, withdrawable_epoch: epoch }).map_err(show)?,
                22 => s.pending_consolidations.push(PendingConsolidation { source_index: i as u64, target_index: j as u64 }).map_err(show)?,
                23 => s.next_withdrawal_validator_index = i as u64,
                24 => s.next_withdrawal_index = bytes[0] as u64,
                25 => {
                    let checkpoint = Checkpoint { epoch: Epoch::new(now.saturating_sub(1 + self.rng.next() % 7)), root: bytes };
                    match self.rng.below(3) {
                        0 => s.finalized_checkpoint = checkpoint,
                        1 => s.previous_justified_checkpoint = checkpoint,
                        _ => s.current_justified_checkpoint = checkpoint,
                    }
                }
                30 | 31 => {
                    // A consolidation that is due at the next epoch, or one epoch later.
                    validator(&|v| { v.slashed = bytes[1] < 40; v.exit_epoch = Epoch::new(now); v.withdrawable_epoch = Epoch::new(now + 1 + bytes[0] as u64 % 2); });
                    s.pending_consolidations.push(PendingConsolidation { source_index: i as u64, target_index: j as u64 }).map_err(show)?;
                }
                32 => {
                    s.balances.get_mut(i).into_iter().for_each(|b| *b = 40 * ETH + amount % (2000 * ETH));
                    validator(&|v| { v.effective_balance = 40 * ETH; v.withdrawal_credentials.0[0] = 2; });
                    s.pending_partial_withdrawals.push(PendingPartialWithdrawal { validator_index: i as u64, amount: amount / 3, withdrawable_epoch: Epoch::new(now.saturating_sub(1)) }).map_err(show)?;
                }
                33 => {
                    // Many validators below the limit for ejection.
                    for k in i..(i + 24).min(validators) {
                        s.validators.get_mut(k).into_iter().for_each(|v| v.effective_balance = 16 * ETH);
                        s.balances.get_mut(k).into_iter().for_each(|b| *b = 16 * ETH);
                    }
                }
                34 => {
                    // A vote on eth1 data that is close to its majority.
                    let vote = Eth1Data { deposit_root: bytes, deposit_count: s.eth1_data.deposit_count, block_hash: bytes };
                    let votes = vec![vote; 1022 + self.rng.below(4)];
                    s.eth1_data_votes = List::new(votes).map_err(show)?;
                }
                35 => {
                    // Slashed validators at the epoch of their large penalty.
                    for k in (i..validators).step_by(17).take(5) {
                        s.validators.get_mut(k).into_iter().for_each(|v| { v.slashed = true; v.exit_epoch = Epoch::new(now); v.withdrawable_epoch = Epoch::new(now + 4096); });
                    }
                    s.slashings.get_mut(now as usize % 8192).into_iter().for_each(|x| *x = 4096 * ETH);
                }
                36 | 37 => {
                    // A new block in each of the last slots, so that a vote for the block of its own slot is possible.
                    for k in 1..=s.slot.as_u64().min(12) {
                        let root = self.rng.hash();
                        s.block_roots.get_mut((s.slot.as_u64() - k) as usize % 8192).into_iter().for_each(|x| *x = root);
                    }
                }
                38 => s.deposit_requests_start_index = if s.eth1_deposit_index == s.eth1_data.deposit_count { FAR } else { 0 },
                _ => {}
            }
        });
        if let BeaconState::Gloas(s) = state {
            let builders = s.builders.len();
            let b = self.rng.below(builders.max(1));
            // The payment of any slot, or of one of the last slots.
            let recent = 32 + s.slot.as_u64().saturating_sub(self.rng.next() % 4) as usize % 32;
            let k = if flag { self.rng.below(64) } else { recent };
            match kind {
                26 | 27 => {
                    let public = self.keys.list[some_key].1;
                    let builder = Builder {
                        pubkey: public,
                        version: self.rng.pick(&[0, 0, 0, 1]),
                        execution_address: self.rng.address(),
                        balance: amount,
                        deposit_epoch: Epoch::new(now.saturating_sub(self.rng.next() % 6)),
                        withdrawable_epoch: epoch,
                    };
                    if builders > 0 && flag {
                        s.builders
                            .get_mut(b)
                            .into_iter()
                            .for_each(|x| *x = builder.clone());
                    } else {
                        s.builders.push(builder).map_err(show)?;
                    }
                    what += &format!(" builder {b} of {builders}, new {}", !flag);
                }
                28 | 39 | 40 if builders > 0 => {
                    let payment = BuilderPendingPayment {
                        weight: self.rng.pick(&[
                            quorum,
                            quorum,
                            quorum - 1,
                            quorum + 1,
                            amount * 32,
                        ]),
                        withdrawal: BuilderPendingWithdrawal {
                            fee_recipient: self.rng.address(),
                            amount: 1 + amount / 7,
                            builder_index: b as u64,
                        },
                        proposer_index: j as u64,
                    };
                    s.builder_pending_payments
                        .get_mut(k)
                        .into_iter()
                        .for_each(|x| *x = payment.clone());
                    what += &format!(" payment {k} of builder {b}");
                }
                29 if builders > 0 => {
                    s.builder_pending_withdrawals
                        .push(BuilderPendingWithdrawal {
                            fee_recipient: self.rng.address(),
                            amount: amount / 7,
                            builder_index: b as u64,
                        })
                        .map_err(show)?;
                    s.next_withdrawal_builder_index = b as u64;
                }
                _ => {}
            }
        }
        self.log.push(what);
        Ok(())
    }

    /// Requests from the execution layer. They have no signature that the block checks, so any value is allowed.
    fn requests(&mut self, state: &BeaconState<E>) -> Result<Requests, String> {
        let mut requests: Requests = Default::default();
        if self.rng.chance(35) {
            return Ok(requests);
        }
        let count = state.validators().len();
        let source = |rng: &mut Rng| {
            let i = rng.below(count);
            // Mostly a validator with an address that has not left.
            let good = |v: &Validator| {
                v.exit_epoch.as_u64() == FAR && [1, 2].contains(&v.withdrawal_credentials[0])
            };
            let i = match rng.chance(75) {
                true => (0..count)
                    .map(|k| (i + k) % count)
                    .find(|k| state.validators().get(*k).is_some_and(good))
                    .unwrap_or(i),
                false => i,
            };
            let v = state.validators().get(i).cloned();
            if rng.chance(6) {
                return Ok((
                    self.keys.list[rng.below(self.keys.list.len())].1,
                    Address::ZERO,
                ));
            }
            v.map(|v| {
                (
                    v.pubkey,
                    Address::from_slice(&v.withdrawal_credentials.as_slice()[12..]),
                )
            })
            .ok_or("no validator".to_string())
        };
        for _ in 0..self.rng.below(3) {
            let (key, public) = &self.keys.list[self.rng.below(self.keys.list.len())];
            let mut credentials = self.rng.hash();
            if self.rng.chance(70) {
                credentials.0[0] = self
                    .rng
                    .pick(&[1, 2, self.spec.builder_withdrawal_prefix_byte]);
            }
            let mut data = DepositData {
                pubkey: *public,
                withdrawal_credentials: credentials,
                amount: self.rng.amount(),
                signature: SignatureBytes::empty(),
            };
            if self.rng.chance(80) {
                data.signature = data.create_signature(key, self.spec);
            }
            requests.0.push(DepositRequest {
                pubkey: data.pubkey,
                withdrawal_credentials: data.withdrawal_credentials,
                amount: data.amount,
                signature: data.signature,
                index: self.rng.next() % 1000,
            });
        }
        let gloas = state.fork_name_unchecked().gloas_enabled();
        for _ in 0..if gloas && self.rng.chance(2) {
            16
        } else {
            self.rng.below(4)
        } {
            let (validator_pubkey, address) = source(&mut self.rng)?;
            let right = self.rng.chance(90);
            requests.1.push(WithdrawalRequest {
                source_address: if right { address } else { self.rng.address() },
                validator_pubkey,
                amount: if self.rng.chance(40) {
                    0
                } else {
                    self.rng.amount()
                },
            });
        }
        for _ in 0..self.rng.below(3) {
            let (source_pubkey, address) = source(&mut self.rng)?;
            let start = self.rng.below(count);
            let target = (0..count)
                .map(|k| (start + k) % count)
                .find_map(|k| {
                    state
                        .validators()
                        .get(k)
                        .filter(|v| v.withdrawal_credentials[0] == 2)
                })
                .map_or(source_pubkey, |v| v.pubkey);
            let right = self.rng.chance(90);
            requests.2.push(ConsolidationRequest {
                source_address: if right { address } else { self.rng.address() },
                source_pubkey,
                target_pubkey: if self.rng.chance(35) {
                    source_pubkey
                } else {
                    target
                },
            });
        }
        if let BeaconState::Gloas(s) = state {
            for _ in 0..self.rng.below(3) {
                let (key, public) = &self.keys.list[self.rng.below(self.keys.list.len())];
                let known = s
                    .builders
                    .get(self.rng.below(s.builders.len()))
                    .map(|b| b.pubkey);
                let mut credentials = self.rng.hash();
                if self.rng.chance(85) {
                    credentials.0[0] = self.spec.builder_withdrawal_prefix_byte;
                }
                let mut request = BuilderDepositRequest {
                    pubkey: if self.rng.chance(40) {
                        known.unwrap_or(*public)
                    } else {
                        *public
                    },
                    withdrawal_credentials: credentials,
                    amount: self.rng.amount(),
                    signature: SignatureBytes::empty(),
                };
                if self.rng.chance(80) {
                    let message = DepositMessage {
                        pubkey: request.pubkey,
                        withdrawal_credentials: request.withdrawal_credentials,
                        amount: request.amount,
                    };
                    let domain = self.spec.compute_domain(
                        Domain::BuilderDeposit,
                        self.spec.genesis_fork_version,
                        Hash256::ZERO,
                    );
                    let key = self.keys.of(&request.pubkey).unwrap_or(key);
                    request.signature = key.sign(message.signing_root(domain)).into();
                }
                requests.3.push(request);
            }
            for _ in 0..self.rng.below(3) {
                if let Some(builder) = s.builders.get(self.rng.below(s.builders.len())) {
                    let right = self.rng.chance(85);
                    requests.4.push(BuilderExitRequest {
                        source_address: if right {
                            builder.execution_address
                        } else {
                            self.rng.address()
                        },
                        pubkey: builder.pubkey,
                    });
                }
            }
        }
        self.log.push(format!(
            "requests: {} deposits, {} withdrawals, {} consolidations, {} builder deposits, {} builder exits",
            requests.0.len(), requests.1.len(), requests.2.len(), requests.3.len(), requests.4.len()
        ));
        Ok(requests)
    }

    fn domain(&self, state: &BeaconState<E>, epoch: Epoch, domain: Domain) -> Hash256 {
        self.spec.get_domain(
            epoch,
            domain,
            &state.fork(),
            state.genesis_validators_root(),
        )
    }

    fn validator_key(&self, state: &BeaconState<E>, index: usize) -> Option<&'a SecretKey> {
        self.keys.of(&state.validators().get(index)?.pubkey)
    }

    /// One vote of a committee, whole or in part: its data, the members that vote, and the signature.
    #[allow(clippy::type_complexity)]
    fn vote(
        &mut self,
        state: &BeaconState<E>,
    ) -> Result<Option<(AttestationData, u64, Vec<bool>, AggregateSignature)>, String> {
        let now = state.slot().as_u64();
        let back = if self.rng.chance(70) {
            1 + self.rng.next() % 4
        } else {
            1 + self.rng.next() % 63
        };
        let slot = Slot::new(now.saturating_sub(back));
        let epoch = slot.epoch(32);
        if epoch + 1 < state.current_epoch() || slot.as_u64() == now {
            return Ok(None);
        }
        let committees = state.get_beacon_committees_at_slot(slot).map_err(show)?;
        let committee = &committees[self.rng.below(committees.len())];
        let head = *state.get_block_root(slot).map_err(show)?;
        let target = *state.get_block_root_at_epoch(epoch).map_err(show)?;
        let source = if epoch == state.current_epoch() {
            state.current_justified_checkpoint()
        } else {
            state.previous_justified_checkpoint()
        };
        let gloas = state.fork_name_unchecked().gloas_enabled();
        let before = state.get_block_root(slot - 1).ok();
        // A vote for the block of its own slot must have index 0. Break this rule only sometimes.
        let same_slot = before != Some(&head) && self.rng.chance(97);
        let data = AttestationData {
            slot,
            index: if gloas && !same_slot && self.rng.chance(40) {
                1
            } else {
                0
            },
            beacon_block_root: if self.rng.chance(85) {
                head
            } else {
                self.rng.hash()
            },
            source,
            target: Checkpoint {
                epoch,
                root: if self.rng.chance(90) {
                    target
                } else {
                    self.rng.hash()
                },
            },
        };
        let mut data = data;
        match self.rng.below(120) {
            0 => data.slot = state.slot(),
            1 => data.index = 2,
            2 => data.index = 1,
            3 => data.target.epoch = epoch + 1,
            4 => data.target.epoch = Epoch::new(epoch.as_u64().saturating_sub(1)),
            5 => data.slot = Slot::new(data.slot.as_u64().saturating_sub(32)),
            6 => data.source.epoch = epoch,
            _ => {}
        }
        let message =
            data.signing_root(self.domain(state, data.target.epoch, Domain::BeaconAttester));
        let part = self.rng.pick(&[100, 100, 60, 20]);
        let mut signature = AggregateSignature::infinity();
        let mut bits = vec![];
        for index in committee.committee {
            let votes = self.rng.chance(part);
            bits.push(votes);
            if votes {
                match self.validator_key(state, *index) {
                    Some(key) => signature.add_assign(&key.sign(message)),
                    None => return Ok(None),
                }
            }
        }
        if !bits.contains(&true) {
            return Ok(None);
        }
        Ok(Some((data, committee.index, bits, signature)))
    }

    fn sync_aggregate(&mut self, state: &BeaconState<E>) -> Result<SyncAggregate<E>, String> {
        let mut aggregate = SyncAggregate::<E>::new();
        let part = self.rng.pick(&[0, 0, 5, 50, 100]);
        let before = state.slot() - 1;
        let root = *state.get_block_root(before).map_err(show)?;
        let message = root_with_domain(
            root,
            self.domain(state, before.epoch(32), Domain::SyncCommittee),
        );
        let mut signed: HashMap<Vec<u8>, Signature> = HashMap::new();
        for (i, public) in state
            .current_sync_committee()
            .map_err(show)?
            .pubkeys
            .iter()
            .enumerate()
        {
            if part == 0 || !self.rng.chance(part) {
                continue;
            }
            if let Some(key) = self.keys.of(public) {
                let signature = signed
                    .entry(public.as_ssz_bytes())
                    .or_insert_with(|| key.sign(message));
                aggregate.sync_committee_signature.add_assign(signature);
                aggregate.sync_committee_bits.set(i, true).map_err(show)?;
            }
        }
        self.log.push(format!("sync committee: {part} percent"));
        Ok(aggregate)
    }

    /// Mostly a validator with this property, sometimes any validator.
    fn find(&mut self, state: &BeaconState<E>, property: &dyn Fn(&Validator) -> bool) -> usize {
        let count = state.validators().len();
        let start = self.rng.below(count);
        if self.rng.chance(4) {
            return start;
        }
        (0..count)
            .map(|k| (start + k) % count)
            .find(|k| state.validators().get(*k).is_some_and(property))
            .unwrap_or(start)
    }

    fn exits(&mut self, state: &BeaconState<E>) -> Vec<SignedVoluntaryExit> {
        let mut exits = vec![];
        let now = state.current_epoch();
        for _ in 0..self.rng.pick(&[0, 0, 1, 2, 4]) {
            let old = |v: &Validator| {
                v.exit_epoch.as_u64() == FAR && v.activation_epoch.as_u64() + 256 <= now.as_u64()
            };
            let index = self.find(state, &old);
            let epoch = if self.rng.chance(3) {
                now + 1
            } else {
                Epoch::new(now.as_u64().saturating_sub(self.rng.next() % 3))
            };
            if let Some(key) = self.validator_key(state, index) {
                let exit = VoluntaryExit {
                    epoch,
                    validator_index: index as u64,
                };
                exits.push(exit.sign(key, state.genesis_validators_root(), self.spec));
            }
        }
        exits
    }

    fn proposer_slashings(&mut self, state: &BeaconState<E>) -> Vec<ProposerSlashing> {
        let now = state.slot().as_u64();
        // A slot with a payment that is not settled yet, and its proposer. The slashing takes the payment away.
        let slashable = |v: &Validator| v.is_slashable_at(state.current_epoch());
        let payment = match state {
            BeaconState::Gloas(s) => s
                .builder_pending_payments
                .iter()
                .enumerate()
                .find(|(_, p)| {
                    let proposer = state.validators().get(p.proposer_index as usize);
                    p.withdrawal.amount > 0 && proposer.is_some_and(slashable)
                })
                .map(|(k, p)| {
                    let first = (now / 32 * 32).saturating_sub(32);
                    (Slot::new(first + k as u64), p.proposer_index as usize)
                }),
            BeaconState::Base(_)
            | BeaconState::Altair(_)
            | BeaconState::Bellatrix(_)
            | BeaconState::Capella(_)
            | BeaconState::Deneb(_)
            | BeaconState::Electra(_)
            | BeaconState::Fulu(_)
            | BeaconState::Heze(_)
            | BeaconState::Izar(_) => None,
        };
        let counts = match payment {
            Some(_) => [0, 1, 1, 1, 2],
            None => [0, 0, 0, 1, 2],
        };
        let mut slashings = vec![];
        for _ in 0..self.rng.pick(&counts) {
            let mut proposer = if self.rng.chance(20) {
                match state.get_beacon_proposer_index(state.slot(), self.spec) {
                    Ok(proposer) => proposer,
                    Err(_) => self.find(state, &slashable),
                }
            } else {
                self.find(state, &slashable)
            };
            let mut slot = Slot::new(now.saturating_sub(self.rng.next() % 40));
            if let Some(paid) = payment
                && self.rng.chance(60)
            {
                (slot, proposer) = paid;
            }
            let Some(key) = self.validator_key(state, proposer) else {
                continue;
            };
            let header = |rng: &mut Rng| {
                BeaconBlockHeader {
                    slot,
                    proposer_index: proposer as u64,
                    parent_root: rng.hash(),
                    state_root: rng.hash(),
                    body_root: rng.hash(),
                }
                .sign::<E>(
                    key,
                    &state.fork(),
                    state.genesis_validators_root(),
                    self.spec,
                )
            };
            let signed_header_1 = header(&mut self.rng);
            let signed_header_2 = header(&mut self.rng);
            slashings.push(ProposerSlashing {
                signed_header_1,
                signed_header_2,
            });
        }
        slashings
    }

    /// Two votes that contradict each other, with the validators that signed both.
    #[allow(clippy::type_complexity)]
    fn double_votes(
        &mut self,
        state: &BeaconState<E>,
    ) -> Option<[(AttestationData, Vec<u64>, AggregateSignature); 2]> {
        let count = state.validators().len();
        let mut indices: Vec<u64> = (0..1 + self.rng.below(5))
            .map(|_| self.rng.below(count) as u64)
            .collect();
        indices.sort();
        indices.dedup();
        let epoch = state.previous_epoch();
        let surround = self.rng.chance(30);
        let vote = |rng: &mut Rng, source: u64, target: Epoch| {
            let data = AttestationData {
                slot: target.start_slot(32),
                index: 0,
                beacon_block_root: rng.hash(),
                source: Checkpoint {
                    epoch: Epoch::new(source),
                    root: Hash256::ZERO,
                },
                target: Checkpoint {
                    epoch: target,
                    root: rng.hash(),
                },
            };
            let message = data.signing_root(self.domain(state, target, Domain::BeaconAttester));
            let mut signature = AggregateSignature::infinity();
            for i in &indices {
                signature.add_assign(&self.validator_key(state, *i as usize)?.sign(message));
            }
            Some((data, indices.clone(), signature))
        };
        let mut rng = Rng(self.rng.0);
        let first = vote(&mut rng, 0, epoch)?;
        let second = if surround && epoch.as_u64() > 1 {
            vote(&mut rng, 1, epoch - 1)?
        } else {
            vote(&mut rng, 0, epoch)?
        };
        self.rng.next();
        Some([first, second])
    }

    fn key_changes(&mut self, state: &BeaconState<E>) -> Vec<SignedBlsToExecutionChange> {
        let mut changes = vec![];
        for _ in 0..self.rng.pick(&[0, 0, 1, 3]) {
            let start = self.rng.below(state.validators().len());
            // A validator with credentials of the first kind that this test has set.
            let found = (0..state.validators().len())
                .map(|k| (start + k) % state.validators().len())
                .find(|k| {
                    let owner = self.keys.list[k % self.keys.list.len()].1.as_ssz_bytes();
                    state.validators().get(*k).is_some_and(|v| {
                        v.withdrawal_credentials.as_slice()[0] == 0
                            && v.withdrawal_credentials.as_slice()[1..]
                                == ethereum_hashing::hash_fixed(&owner)[1..]
                    })
                });
            if let Some(index) = found {
                let (key, public) = &self.keys.list[index % self.keys.list.len()];
                changes.push(
                    BlsToExecutionChange {
                        validator_index: index as u64,
                        from_bls_pubkey: *public,
                        to_execution_address: self.rng.address(),
                    }
                    .sign(key, state.genesis_validators_root(), self.spec),
                );
            }
        }
        changes
    }

    fn block(
        &mut self,
        state: &BeaconState<E>,
        slot: Slot,
        requests: &Requests,
    ) -> Result<SignedBeaconBlock<E>, String> {
        let spec = self.spec;
        let proposer = state.get_beacon_proposer_index(slot, spec).map_err(show)?;
        let key = self
            .validator_key(state, proposer)
            .ok_or("no key for the proposer")?
            .clone();
        let parent_root = state.latest_block_header().canonical_root();
        let epoch = state.current_epoch();
        let randao = key.sign(epoch.signing_root(self.domain(state, epoch, Domain::Randao)));
        let prev_randao = *state.get_randao_mix(epoch).map_err(show)?;
        let sync_aggregate = self.sync_aggregate(state)?;
        let mut votes = vec![];
        for _ in 0..self.rng.pick(&[0, 1, 2, 4, 8]) {
            votes.extend(self.vote(state)?);
        }
        if self.rng.chance(20) && !votes.is_empty() {
            votes.push(votes[0].clone());
        }
        let exits = self.exits(state);
        let proposer_slashings = self.proposer_slashings(state);
        let attester_slashing = if self.rng.chance(20) {
            self.double_votes(state)
        } else {
            None
        };
        let changes = self.key_changes(state);
        self.log.push(format!(
            "block: {} votes, {} exits, {} proposer slashings, {} attester slashings, {} key changes",
            votes.len(), exits.len(), proposer_slashings.len(), attester_slashing.iter().len(), changes.len()
        ));
        let mut block = match state {
            BeaconState::Fulu(s) => {
                let mut block = BeaconBlockFulu::<E>::empty(spec);
                let body = &mut block.body;
                body.randao_reveal = randao;
                body.eth1_data = s.eth1_data_votes.get(0).unwrap_or(&s.eth1_data).clone();
                body.sync_aggregate = sync_aggregate;
                for (data, committee, bits, signature) in votes {
                    let mut aggregation_bits = BitList::with_capacity(bits.len()).map_err(show)?;
                    for (i, bit) in bits.iter().enumerate() {
                        aggregation_bits.set(i, *bit).map_err(show)?;
                    }
                    let mut committee_bits = BitVector::new();
                    committee_bits.set(committee as usize, true).map_err(show)?;
                    let vote = AttestationElectra {
                        aggregation_bits,
                        data,
                        signature,
                        committee_bits,
                    };
                    if body.attestations.push(vote).is_err() {
                        break;
                    }
                }
                body.voluntary_exits = exits.try_into().map_err(show)?;
                body.proposer_slashings = proposer_slashings.try_into().map_err(show)?;
                if let Some([one, two]) = attester_slashing {
                    let vote = |(data, indices, signature): (
                        AttestationData,
                        Vec<u64>,
                        AggregateSignature,
                    )| {
                        Ok::<_, String>(IndexedAttestationElectra {
                            attesting_indices: indices.try_into().map_err(show)?,
                            data,
                            signature,
                        })
                    };
                    let slashing = AttesterSlashingElectra {
                        attestation_1: vote(one)?,
                        attestation_2: vote(two)?,
                    };
                    body.attester_slashings.push(slashing).map_err(show)?;
                }
                body.bls_to_execution_changes = changes.try_into().map_err(show)?;
                body.execution_requests.deposits = requests.0.clone().try_into().map_err(show)?;
                body.execution_requests.withdrawals =
                    requests.1.clone().try_into().map_err(show)?;
                body.execution_requests.consolidations =
                    requests.2.clone().try_into().map_err(show)?;
                let payload = &mut body.execution_payload.execution_payload;
                payload.parent_hash = s.latest_execution_payload_header.block_hash;
                payload.prev_randao = prev_randao;
                payload.timestamp = compute_timestamp_at_slot(state, slot, spec).map_err(show)?;
                payload.block_hash = ExecutionBlockHash::from_root(self.rng.hash());
                payload.withdrawals = match get_expected_withdrawals(state, spec) {
                    Ok(expected) => expected.withdrawals().to_vec(),
                    // No list is right for such a state, so both sides must refuse the block.
                    Err(_) => vec![],
                }
                .try_into()
                .map_err(show)?;
                BeaconBlock::Fulu(block)
            }
            BeaconState::Gloas(s) => {
                let mut block = BeaconBlockGloas::<E>::empty(spec);
                let parent_bid = &s.latest_execution_payload_bid;
                let ours = gloas_requests(requests)?;
                let full = ours.tree_hash_root() == parent_bid.execution_requests_root
                    && self.rng.chance(85);
                let body = &mut block.body;
                body.randao_reveal = randao;
                body.eth1_data = s.eth1_data_votes.get(0).unwrap_or(&s.eth1_data).clone();
                body.sync_aggregate = sync_aggregate;
                for (data, committee, bits, signature) in votes {
                    let mut aggregation_bits = ProgressiveBitList::with_capacity(bits.len());
                    for (i, bit) in bits.iter().enumerate() {
                        aggregation_bits.set(i, *bit).map_err(show)?;
                    }
                    let mut committee_bits = BitVector::new();
                    committee_bits.set(committee as usize, true).map_err(show)?;
                    let vote = AttestationGloas {
                        aggregation_bits,
                        data,
                        signature,
                        committee_bits,
                    };
                    if body.attestations.push(vote).is_err() {
                        break;
                    }
                }
                body.voluntary_exits = exits.try_into().map_err(show)?;
                body.proposer_slashings = proposer_slashings.try_into().map_err(show)?;
                if let Some([one, two]) = attester_slashing {
                    let vote = |(data, indices, signature): (
                        AttestationData,
                        Vec<u64>,
                        AggregateSignature,
                    )| {
                        Ok::<_, String>(IndexedAttestationGloas {
                            attesting_indices: indices.try_into().map_err(show)?,
                            data,
                            signature,
                        })
                    };
                    let slashing = AttesterSlashingGloas {
                        attestation_1: vote(one)?,
                        attestation_2: vote(two)?,
                    };
                    body.attester_slashings.push(slashing).map_err(show)?;
                }
                body.bls_to_execution_changes = changes.try_into().map_err(show)?;
                if full {
                    body.parent_execution_requests = ours;
                }
                for _ in 0..self.rng.pick(&[0, 1, 2]) {
                    let before = slot - 1;
                    let data = PayloadAttestationData {
                        beacon_block_root: parent_root,
                        slot: before,
                        payload_present: self.rng.chance(60),
                        blob_data_available: self.rng.chance(60),
                    };
                    let message = data.signing_root(self.domain(
                        state,
                        before.epoch(32),
                        Domain::PTCAttester,
                    ));
                    let mut vote = PayloadAttestation::<E> {
                        aggregation_bits: BitVector::new(),
                        data,
                        signature: AggregateSignature::infinity(),
                    };
                    let part = self.rng.pick(&[2, 50, 100]);
                    let mut signed: HashMap<usize, Signature> = HashMap::new();
                    let Ok(committee) = state.get_ptc(before, spec) else {
                        break;
                    };
                    for (i, index) in committee.into_iter().enumerate() {
                        if self.rng.chance(part)
                            && let Some(key) = self.validator_key(state, index)
                        {
                            vote.signature.add_assign(
                                signed.entry(index).or_insert_with(|| key.sign(message)),
                            );
                            vote.aggregation_bits.set(i, true).map_err(show)?;
                        }
                    }
                    if !signed.is_empty() {
                        body.payload_attestations.push(vote).map_err(show)?;
                    }
                }
                let bid = &mut body.signed_execution_payload_bid;
                bid.message.parent_block_hash = if full {
                    parent_bid.block_hash
                } else {
                    s.latest_block_hash
                };
                bid.message.parent_block_root = parent_root;
                bid.message.block_hash = ExecutionBlockHash::from_root(self.rng.hash());
                bid.message.prev_randao = prev_randao;
                bid.message.slot = slot;
                bid.message.fee_recipient = self.rng.address();
                bid.message.builder_index = u64::MAX;
                bid.message.value = 0;
                bid.signature = Signature::infinity().map_err(show)?;
                let mut kind = "own payload".to_string();
                if self.rng.chance(50) && !s.builders.is_empty() {
                    let b = self.rng.below(s.builders.len());
                    let builder = s.builders.get(b).ok_or("no builder")?;
                    if let Some(key) = self.keys.of(&builder.pubkey) {
                        bid.message.builder_index = b as u64;
                        let free = builder.balance.saturating_sub(ETH);
                        bid.message.value = match self.rng.below(4) {
                            0 => 0,
                            1 => builder.balance,
                            _ => free / (1 + self.rng.next() % 5),
                        };
                        let domain = self.domain(state, epoch, Domain::BeaconBuilder);
                        bid.signature = key.sign(bid.message.signing_root(domain));
                        kind = format!("bid of builder {b}, value {}", bid.message.value);
                    }
                }
                self.log.push(format!(
                    "{kind}, payload of the parent {}",
                    if full { "seen" } else { "missed" }
                ));
                BeaconBlock::Gloas(block)
            }
            BeaconState::Base(_)
            | BeaconState::Altair(_)
            | BeaconState::Bellatrix(_)
            | BeaconState::Capella(_)
            | BeaconState::Deneb(_)
            | BeaconState::Electra(_)
            | BeaconState::Heze(_)
            | BeaconState::Izar(_) => return Err("the state is not of Fulu or Gloas".into()),
        };
        *block.slot_mut() = slot;
        *block.proposer_index_mut() = proposer as u64;
        *block.parent_root_mut() = parent_root;
        let sign = |block: BeaconBlock<E>| {
            block.sign(&key, &state.fork(), state.genesis_validators_root(), spec)
        };
        // The root of the state after the block, with no check of signatures.
        let root_after = |block: &BeaconBlock<E>| {
            let mut after = state.clone();
            per_block_processing(
                &mut after,
                &SignedBeaconBlock::from_block(block.clone(), Signature::empty()),
                BlockSignatureStrategy::NoVerification,
                VerifyBlockRoot::True,
                &mut ConsensusContext::new(slot),
                spec,
            )
            .map_err(show)?;
            after.canonical_root().map_err(show)
        };
        // If the block is not valid, mostly take out the wrong operation and try again.
        for _ in 0..8 {
            let error = match root_after(&block) {
                Ok(root) => {
                    *block.state_root_mut() = root;
                    break;
                }
                Err(e) => e.chars().take(160).collect::<String>(),
            };
            let removed = self.rng.chance(85) && repair(&mut block, &error);
            self.log.push(format!(
                "not valid{}: {error}",
                if removed { ", taken out" } else { "" }
            ));
            if !removed {
                break;
            }
        }
        if self.rng.chance(15) {
            let wrong = key.sign(Rng(self.rng.0).hash());
            let places = match &mut block {
                BeaconBlock::Fulu(b) => {
                    let body = &mut b.body;
                    places!(body)
                }
                BeaconBlock::Gloas(b) => {
                    let body = &mut b.body;
                    let mut places = places!(body);
                    for vote in body.payload_attestations.iter_mut() {
                        places.push(("payload vote", Place::Aggregate(&mut vote.signature)));
                    }
                    let bid = &mut body.signed_execution_payload_bid;
                    places.push(("bid", Place::Single(&mut bid.signature)));
                    places
                }
                BeaconBlock::Base(_)
                | BeaconBlock::Altair(_)
                | BeaconBlock::Bellatrix(_)
                | BeaconBlock::Capella(_)
                | BeaconBlock::Deneb(_)
                | BeaconBlock::Electra(_)
                | BeaconBlock::Heze(_)
                | BeaconBlock::Izar(_) => return Err("the block is not of Fulu or Gloas".into()),
            };
            let name = wrong_signature(places, &mut self.rng, wrong);
            self.log.push(format!("one wrong signature: {name}"));
            // The state holds the root of the body, so a new signature changes the root of the state too.
            if let Ok(root) = root_after(&block) {
                *block.state_root_mut() = root;
            }
            return Ok(sign(block));
        }
        if !self.rng.chance(12) {
            return Ok(sign(block));
        }
        let kind = self.rng.below(23);
        self.log.push(format!("broken on purpose, kind {kind}"));
        let wrong = Rng(self.rng.0).hash();
        match kind {
            0 => *block.state_root_mut() = wrong,
            1 => {
                *block.proposer_index_mut() =
                    (proposer as u64 + 1) % state.validators().len() as u64
            }
            2 => *block.parent_root_mut() = wrong,
            3 => *block.body_mut().randao_reveal_mut() = key.sign(wrong),
            4 => {
                let mut signed = sign(block);
                *signed.message_mut().state_root_mut() = wrong;
                return Ok(signed);
            }
            5 => {
                let (block, _) = sign(block).deconstruct();
                return Ok(SignedBeaconBlock::from_block(block, key.sign(wrong)));
            }
            _ => match &mut block {
                BeaconBlock::Fulu(b) => break_fulu(&mut b.body, kind, wrong, key.sign(wrong)),
                BeaconBlock::Gloas(b) => break_gloas(&mut b.body, kind, wrong, key.sign(wrong)),
                BeaconBlock::Base(_)
                | BeaconBlock::Altair(_)
                | BeaconBlock::Bellatrix(_)
                | BeaconBlock::Capella(_)
                | BeaconBlock::Deneb(_)
                | BeaconBlock::Electra(_)
                | BeaconBlock::Heze(_)
                | BeaconBlock::Izar(_) => return Err("the block is not of Fulu or Gloas".into()),
            },
        }
        // So that the wrong part is the only one that is wrong.
        if kind > 2
            && let Ok(root) = root_after(&block)
        {
            *block.state_root_mut() = root;
        }
        Ok(sign(block))
    }
}
