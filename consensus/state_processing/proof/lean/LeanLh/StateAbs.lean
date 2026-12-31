module

public import LeanLh.Extracted.Types
public import EthLib.Consensus.Transition.StateTransition

/-!
# From Lighthouse's beacon states and blocks to EthLib's

`fulu` and `gloas` read the EthLib state out of a Lighthouse state, and `blockFulu` and `blockGloas`
the block out of a Lighthouse block. They are total: the models of the list types carry the length
bounds that the Rust types promise. A bitfield does not carry its length, so `bitsOf` reads a
missing bit as `false` and drops the bits after the last one. `bitlist` and `expectedWithdrawals` take
the values up to the limit of the spec's type.

The caches of a Lighthouse state have no counterpart in the spec. `absState` forgets them.
-/

@[expose] public section

namespace LeanLh.StateAbs

open Aeneas Aeneas.Std
open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open lean_entry

abbrev B256 := alloy_primitives.bits.fixed.FixedBytes 32#usize

def byte (x : U8) : UInt8 := UInt8.ofBitVec x.bv

def u64 (x : U64) : UInt64 := UInt64.ofBitVec x.bv

def bytes {n : Usize} (a : Aeneas.Std.Array U8 n) {k : Nat} (h : n.val = k := by simp) :
    Vector UInt8 k :=
  ⟨(a.val.map byte).toArray, by simp [h]⟩

def root (a : B256) : Root := bytes a

def pubkey {Pub : Type} (k : bls.generic_public_key_bytes.GenericPublicKeyBytes Pub) :
    Cryptography.Bls.BLSPubkey :=
  ⟨bytes k.bytes⟩

def signature {Pub Sig : Type} (s : bls.generic_signature_bytes.GenericSignatureBytes Pub Sig) :
    Cryptography.Bls.BLSSignature :=
  bytes s.bytes

/-! The way back, for the results of the models that call EthLib. -/

def toU8 (x : UInt8) : U8 := ⟨x.toBitVec⟩

def toU64 (x : UInt64) : U64 := ⟨x.toBitVec⟩

def toBytes {k : Nat} {n : Usize} (v : Vector UInt8 k) (h : n.val = k := by simp) :
    Aeneas.Std.Array U8 n :=
  .from (v.toList.map toU8) (by simp [h])

def toRoot (r : Root) : B256 := toBytes r

/-- The root that Lighthouse computes. Rust's `tree_hash_root` cannot fail. -/
def treeRoot {α : Type} [SszType α] (a : α) : Result B256 :=
  match SszType.hashTreeRoot a with
  | .ok r => .ok (toRoot r)
  | .error _ => .fail .panic

variable {α β : Type} {N : Nat}

def vec (f : α → β) (xs : Model.FixedList N α) : Vector β N :=
  ⟨(xs.vals.map f).toArray, by simp [xs.len_eq]⟩

def rooted [SszType β] (f : α → β) (xs : Model.FixedList N α) : RootedVector β N :=
  RootedVector.ofVector (vec f xs)

def fixedVec (f : α → β) (xs : Model.FixedVec N α) : Vector β N :=
  ⟨(xs.vec.val.map f).toArray, by simp [xs.len_eq]⟩

def list (f : α → β) (xs : Model.BoundedList N α) : SszList β N :=
  ⟨(xs.vals.map f).toArray, by simp [xs.len_le]⟩

def boundedVec (f : α → β) (xs : Model.BoundedVec N α) : SszList β N :=
  ⟨(xs.vec.val.map f).toArray, by simp [xs.len_le]⟩

/-- A list before its switch to a progressive list. -/
def before {switch fork : Fork} (f : α → β) (xs : Model.BoundedList N α) : ForkList switch fork β N none :=
  ⟨(xs.vals.map f).toArray, withinBound_forkLimit_none fun _ => by simp [xs.len_le]⟩

/-- A list with no limit from its switch to a progressive list. -/
def progressive {switch fork : Fork} {limit : Nat} (f : α → β) (xs : List α)
    (h : ¬ fork < switch := by decide) : ForkList switch fork β limit none :=
  ⟨(xs.map f).toArray, withinBound_forkLimit_none fun lt => absurd lt h⟩

/-- A list with the limit `N` from its switch to a progressive list. -/
def progressiveVec {switch fork : Fork} {limit : Nat} (f : α → β) (xs : Model.BoundedVec N α)
    (h : switch ≤ fork := by decide) : ForkList switch fork β limit (some N) :=
  ⟨(xs.vec.val.map f).toArray, by simp [forkLimit, h, withinBound, xs.len_le]⟩

/-- A progressive list with a limit. -/
def limitedVec (f : α → β) (xs : Model.BoundedVec N α) : LimitedProgressiveList β N :=
  ⟨(xs.vec.val.map f).toArray, by simp [xs.len_le]⟩

/-- The first `k` bits. -/
def bitsOf {T : Type} (b : ssz.bitfield.Bitfield T) (k : Nat) : Vector Bool k :=
  Vector.ofFn fun i => b.bits.getD i.val false

def checkpoint (c : types.attestation.checkpoint.Checkpoint) : Checkpoint :=
  ⟨u64 c.epoch, root c.root⟩

def header (h : types.block.beacon_block_header.BeaconBlockHeader) : BeaconBlockHeader :=
  ⟨u64 h.slot, u64 h.proposer_index, root h.parent_root, root h.state_root, root h.body_root⟩

def eth1Data (d : types.execution.eth1_data.Eth1Data) : Eth1Data :=
  ⟨root d.deposit_root, u64 d.deposit_count, root d.block_hash⟩

def forkVersions (f : types.fork.fork.Fork) : ForkVersions :=
  ⟨bytes f.previous_version, bytes f.current_version, u64 f.epoch⟩

def validator (v : types.validator.validator.Validator) : Validator where
  pubkey := pubkey v.pubkey
  withdrawalCredentials := root v.withdrawal_credentials
  effectiveBalance := u64 v.effective_balance
  slashed := v.slashed
  activationEligibilityEpoch := u64 v.activation_eligibility_epoch
  activationEpoch := u64 v.activation_epoch
  exitEpoch := u64 v.exit_epoch
  withdrawableEpoch := u64 v.withdrawable_epoch

def participation (p : types.attestation.participation_flags.ParticipationFlags) :
    ParticipationFlags :=
  byte p.bits

def historicalSummary (s : types.state.historical_summary.HistoricalSummary) : HistoricalSummary :=
  ⟨root s.block_summary_root, root s.state_summary_root⟩

def pendingDeposit (d : types.deposit.pending_deposit.PendingDeposit) : PendingDeposit where
  pubkey := pubkey d.pubkey
  withdrawalCredentials := root d.withdrawal_credentials
  amount := u64 d.amount
  signature := signature d.signature
  slot := u64 d.slot

def pendingPartialWithdrawal
    (w : types.withdrawal.pending_partial_withdrawal.PendingPartialWithdrawal) :
    PendingPartialWithdrawal :=
  ⟨u64 w.validator_index, u64 w.amount, u64 w.withdrawable_epoch⟩

def pendingConsolidation (c : types.consolidation.pending_consolidation.PendingConsolidation) :
    PendingConsolidation :=
  ⟨u64 c.source_index, u64 c.target_index⟩

def builder (b : types.builder.builder.Builder) : Builder where
  pubkey := pubkey b.pubkey
  version := byte b.version
  executionAddress := bytes b.execution_address
  balance := u64 b.balance
  depositEpoch := u64 b.deposit_epoch
  withdrawableEpoch := u64 b.withdrawable_epoch

def builderPendingWithdrawal (w : types.builder.builder_pending_withdrawal.BuilderPendingWithdrawal) :
    BuilderPendingWithdrawal :=
  ⟨bytes w.fee_recipient, u64 w.amount, u64 w.builder_index⟩

def builderPendingPayment (p : types.builder.builder_pending_payment.BuilderPendingPayment) :
    BuilderPendingPayment :=
  ⟨u64 p.weight, builderPendingWithdrawal p.withdrawal, u64 p.proposer_index⟩

def withdrawal (w : types.withdrawal.withdrawal.Withdrawal) : Withdrawal :=
  ⟨u64 w.index, u64 w.validator_index, bytes w.address, u64 w.amount⟩

def syncCommittee (c : types.sync_committee.sync_committee.SyncCommittee) :
    SyncCommittee Preset.mainnet :=
  ⟨fixedVec pubkey c.pubkeys, pubkey c.aggregate_pubkey⟩

def payloadHeader (h : types.execution.execution_payload_header.ExecutionPayloadHeaderFulu) :
    ExecutionPayloadHeader Preset.mainnet .fusaka where
  parentHash := root h.parent_hash
  feeRecipient := bytes h.fee_recipient
  stateRoot := root h.state_root
  receiptsRoot := root h.receipts_root
  logsBloom := fixedVec byte h.logs_bloom
  prevRandao := root h.prev_randao
  blockNumber := u64 h.block_number
  gasLimit := u64 h.gas_limit
  gasUsed := u64 h.gas_used
  timestamp := u64 h.timestamp
  extraData := boundedVec byte h.extra_data
  baseFeePerGas := h.base_fee_per_gas.bv.setWidth 256
  blockHash := root h.block_hash
  transactionsRoot := root h.transactions_root
  withdrawalsRoot := fun _ => root h.withdrawals_root
  blobGasUsed := fun _ => u64 h.blob_gas_used
  excessBlobGas := fun _ => u64 h.excess_blob_gas

def bid (b : types.execution.execution_payload_bid.ExecutionPayloadBid) :
    ExecutionPayloadBid Preset.mainnet .glamsterdam where
  parentBlockHash := root b.parent_block_hash
  parentBlockRoot := root b.parent_block_root
  blockHash := root b.block_hash
  prevRandao := root b.prev_randao
  feeRecipient := bytes b.fee_recipient
  gasLimit := u64 b.gas_limit
  builderIndex := u64 b.builder_index
  slot := u64 b.slot
  value := u64 b.value
  executionPayment := u64 b.execution_payment
  blobKzgCommitments := progressiveVec (fun c => ⟨bytes c⟩) b.blob_kzg_commitments
  executionRequestsRoot := root b.execution_requests_root

/-- The spec state of a Fulu state. -/
def fulu (s : types.state.beacon_state.BeaconStateFulu) : BeaconState Preset.mainnet .fusaka where
  genesisTime := u64 s.genesis_time
  genesisValidatorsRoot := root s.genesis_validators_root
  slot := u64 s.slot
  forkVersions := forkVersions s.fork
  latestBlockHeader := header s.latest_block_header
  blockRoots := rooted root s.block_roots
  stateRoots := rooted root s.state_roots
  historicalRoots := list root s.historical_roots
  eth1Data := eth1Data s.eth1_data
  eth1DataVotes := list eth1Data s.eth1_data_votes
  eth1DepositIndex := u64 s.eth1_deposit_index
  validators := .ofForkList (before validator s.validators)
  balances := before u64 s.balances
  randaoMixes := rooted root s.randao_mixes
  slashings := rooted u64 s.slashings
  previousEpochAttestations := fun h => absurd h (by decide)
  currentEpochAttestations := fun h => absurd h (by decide)
  previousEpochParticipation := fun _ => before participation s.previous_epoch_participation
  currentEpochParticipation := fun _ => before participation s.current_epoch_participation
  justificationBits := ⟨bitsOf s.justification_bits _⟩
  previousJustifiedCheckpoint := checkpoint s.previous_justified_checkpoint
  currentJustifiedCheckpoint := checkpoint s.current_justified_checkpoint
  finalizedCheckpoint := checkpoint s.finalized_checkpoint
  inactivityScores := fun _ => before u64 s.inactivity_scores
  currentSyncCommittee := fun _ => .of (syncCommittee s.current_sync_committee.value)
  nextSyncCommittee := fun _ => .of (syncCommittee s.next_sync_committee.value)
  latestExecutionPayloadHeader := fun _ => payloadHeader s.latest_execution_payload_header
  latestBlockHash := fun h => absurd h (by decide)
  nextWithdrawalIndex := fun _ => u64 s.next_withdrawal_index
  nextWithdrawalValidatorIndex := fun _ => u64 s.next_withdrawal_validator_index
  historicalSummaries := fun _ => list historicalSummary s.historical_summaries
  depositRequestsStartIndex := fun _ => u64 s.deposit_requests_start_index
  depositBalanceToConsume := fun _ => u64 s.deposit_balance_to_consume
  exitBalanceToConsume := fun _ => u64 s.exit_balance_to_consume
  earliestExitEpoch := fun _ => u64 s.earliest_exit_epoch
  consolidationBalanceToConsume := fun _ => u64 s.consolidation_balance_to_consume
  earliestConsolidationEpoch := fun _ => u64 s.earliest_consolidation_epoch
  pendingDeposits := fun _ => before pendingDeposit s.pending_deposits
  pendingPartialWithdrawals :=
    fun _ => before pendingPartialWithdrawal s.pending_partial_withdrawals
  pendingConsolidations := fun _ => before pendingConsolidation s.pending_consolidations
  proposerLookahead := fun _ => vec u64 s.proposer_lookahead
  builders := fun h => absurd h (by decide)
  nextWithdrawalBuilderIndex := fun h => absurd h (by decide)
  executionPayloadAvailability := fun h => absurd h (by decide)
  builderPendingPayments := fun h => absurd h (by decide)
  builderPendingWithdrawals := fun h => absurd h (by decide)
  latestExecutionPayloadBid := fun h => absurd h (by decide)
  payloadExpectedWithdrawals := fun h => absurd h (by decide)
  ptcWindow := fun h => absurd h (by decide)

/-- The withdrawals that the next payload must have, up to the limit of the spec. -/
def expectedWithdrawals (xs : Model.BoundedList N types.withdrawal.withdrawal.Withdrawal) :
    Withdrawals Preset.mainnet .glamsterdam :=
  ⟨((xs.vals.take 16).map withdrawal).toArray, withinBound_forkLimit_same (by
    have : Preset.mainnet.MAX_WITHDRAWALS_PER_PAYLOAD.toNat = 16 := by decide
    simp; omega)⟩

/-- The spec state of a Gloas state. -/
def gloas (s : types.state.beacon_state.BeaconStateGloas) :
    BeaconState Preset.mainnet .glamsterdam where
  genesisTime := u64 s.genesis_time
  genesisValidatorsRoot := root s.genesis_validators_root
  slot := u64 s.slot
  forkVersions := forkVersions s.fork
  latestBlockHeader := header s.latest_block_header
  blockRoots := rooted root s.block_roots
  stateRoots := rooted root s.state_roots
  historicalRoots := list root s.historical_roots
  eth1Data := eth1Data s.eth1_data
  eth1DataVotes := list eth1Data s.eth1_data_votes
  eth1DepositIndex := u64 s.eth1_deposit_index
  validators := .ofForkList (progressive validator s.validators.vals)
  balances := progressive u64 s.balances.vals
  randaoMixes := rooted root s.randao_mixes
  slashings := rooted u64 s.slashings
  previousEpochAttestations := fun h => absurd h (by decide)
  currentEpochAttestations := fun h => absurd h (by decide)
  previousEpochParticipation :=
    fun _ => progressive participation s.previous_epoch_participation.vals
  currentEpochParticipation := fun _ => progressive participation s.current_epoch_participation.vals
  justificationBits := ⟨bitsOf s.justification_bits _⟩
  previousJustifiedCheckpoint := checkpoint s.previous_justified_checkpoint
  currentJustifiedCheckpoint := checkpoint s.current_justified_checkpoint
  finalizedCheckpoint := checkpoint s.finalized_checkpoint
  inactivityScores := fun _ => progressive u64 s.inactivity_scores.vals
  currentSyncCommittee := fun _ => .of (syncCommittee s.current_sync_committee.value)
  nextSyncCommittee := fun _ => .of (syncCommittee s.next_sync_committee.value)
  latestExecutionPayloadHeader := fun h => absurd h (by decide)
  latestBlockHash := fun _ => root s.latest_block_hash
  nextWithdrawalIndex := fun _ => u64 s.next_withdrawal_index
  nextWithdrawalValidatorIndex := fun _ => u64 s.next_withdrawal_validator_index
  historicalSummaries := fun _ => list historicalSummary s.historical_summaries
  depositRequestsStartIndex := fun _ => u64 s.deposit_requests_start_index
  depositBalanceToConsume := fun _ => u64 s.deposit_balance_to_consume
  exitBalanceToConsume := fun _ => u64 s.exit_balance_to_consume
  earliestExitEpoch := fun _ => u64 s.earliest_exit_epoch
  consolidationBalanceToConsume := fun _ => u64 s.consolidation_balance_to_consume
  earliestConsolidationEpoch := fun _ => u64 s.earliest_consolidation_epoch
  pendingDeposits := fun _ => progressive pendingDeposit s.pending_deposits.vals
  pendingPartialWithdrawals :=
    fun _ => progressive pendingPartialWithdrawal s.pending_partial_withdrawals.vals
  pendingConsolidations := fun _ => progressive pendingConsolidation s.pending_consolidations.vals
  proposerLookahead := fun _ => vec u64 s.proposer_lookahead
  builders := fun _ => ⟨(s.builders.vals.map builder).toArray⟩
  nextWithdrawalBuilderIndex := fun _ => u64 s.next_withdrawal_builder_index
  executionPayloadAvailability := fun _ => ⟨bitsOf s.execution_payload_availability _⟩
  builderPendingPayments := fun _ => rooted builderPendingPayment s.builder_pending_payments
  builderPendingWithdrawals :=
    fun _ => ⟨(s.builder_pending_withdrawals.vals.map builderPendingWithdrawal).toArray⟩
  latestExecutionPayloadBid := fun _ => bid s.latest_execution_payload_bid
  payloadExpectedWithdrawals := fun _ => expectedWithdrawals s.payload_expected_withdrawals
  ptcWindow := fun _ => rooted (fixedVec u64) s.ptc_window

def boundedForkVec {switch fork : Fork} (f : α → β) (xs : Model.BoundedVec N α) :
    ForkList switch fork β N (some N) :=
  .ofSszList (boundedVec f xs)

/-- As `boundedForkVec`, for a list with another limit from its switch on. -/
def beforeVec {switch fork : Fork} {later : Option Nat} (f : α → β) (xs : Model.BoundedVec N α)
    (h : fork < switch := by decide) : ForkList switch fork β N later :=
  ⟨(xs.vec.val.map f).toArray, by
    have late : ¬ switch ≤ fork := Nat.not_le.mpr h
    simp [forkLimit, late, withinBound, xs.len_le]⟩

/-- The bits up to the limit of a bitlist. -/
def bitlist {switch fork : Fork} {T : Type} (b : ssz.bitfield.Bitfield T) (limit : Nat) :
    ForkBitlist switch fork limit (some limit) :=
  ⟨(b.bits.take limit).toArray, withinBound_forkLimit_same (by simp)⟩

def pointSignature {Pub Sig : Type} (s : bls.generic_signature.GenericSignature Pub Sig) :
    Cryptography.Bls.BLSSignature :=
  bytes s.bytes

def aggregateSignature {Pub AggPub Sig AggSig : Type}
    (s : bls.generic_aggregate_signature.GenericAggregateSignature Pub AggPub Sig AggSig) :
    Cryptography.Bls.BLSSignature :=
  bytes s.bytes

def attestationData (d : types.attestation.attestation_data.AttestationData) : AttestationData where
  slot := u64 d.slot
  index := u64 d.index
  beaconBlockRoot := root d.beacon_block_root
  source := checkpoint d.source
  target := checkpoint d.target

def attestationFulu (a : types.attestation.attestation.AttestationElectra) :
    Attestation Preset.mainnet .fusaka where
  aggregationBits := bitlist a.aggregation_bits _
  data := attestationData a.data
  signature := aggregateSignature a.signature
  committeeBits := fun _ => ⟨bitsOf a.committee_bits _⟩

def attestationGloas (a : types.attestation.attestation.AttestationGloas) :
    Attestation Preset.mainnet .glamsterdam where
  aggregationBits := bitlist a.aggregation_bits _
  data := attestationData a.data
  signature := aggregateSignature a.signature
  committeeBits := fun _ => ⟨bitsOf a.committee_bits _⟩

def indexedAttestationFulu (a : types.attestation.indexed_attestation.IndexedAttestationElectra) :
    IndexedAttestation Preset.mainnet .fusaka where
  attestingIndices := boundedForkVec u64 a.attesting_indices
  data := attestationData a.data
  signature := aggregateSignature a.signature

def indexedAttestationGloas (a : types.attestation.indexed_attestation.IndexedAttestationGloas) :
    IndexedAttestation Preset.mainnet .glamsterdam where
  attestingIndices := progressiveVec u64 a.attesting_indices
  data := attestationData a.data
  signature := aggregateSignature a.signature

def attesterSlashingFulu (s : types.slashing.attester_slashing.AttesterSlashingElectra) :
    AttesterSlashing Preset.mainnet .fusaka :=
  ⟨indexedAttestationFulu s.attestation_1, indexedAttestationFulu s.attestation_2⟩

def attesterSlashingGloas (s : types.slashing.attester_slashing.AttesterSlashingGloas) :
    AttesterSlashing Preset.mainnet .glamsterdam :=
  ⟨indexedAttestationGloas s.attestation_1, indexedAttestationGloas s.attestation_2⟩

def signedHeader (h : types.block.signed_beacon_block_header.SignedBeaconBlockHeader) :
    SignedBeaconBlockHeader :=
  ⟨header h.message, pointSignature h.signature⟩

def proposerSlashing (s : types.slashing.proposer_slashing.ProposerSlashing) : ProposerSlashing :=
  ⟨signedHeader s.signed_header_1, signedHeader s.signed_header_2⟩

def depositData (d : types.deposit.deposit_data.DepositData) : DepositData :=
  ⟨pubkey d.pubkey, root d.withdrawal_credentials, u64 d.amount, signature d.signature⟩

def depositMessage (d : types.deposit.deposit_message.DepositMessage) : DepositMessage :=
  ⟨pubkey d.pubkey, root d.withdrawal_credentials, u64 d.amount⟩

def deposit (d : types.deposit.deposit.Deposit) : Deposit :=
  ⟨fixedVec root d.proof, depositData d.data⟩

def voluntaryExit (e : types.exit.voluntary_exit.VoluntaryExit) : VoluntaryExit :=
  ⟨u64 e.epoch, u64 e.validator_index⟩

def signedVoluntaryExit (e : types.exit.signed_voluntary_exit.SignedVoluntaryExit) :
    SignedVoluntaryExit :=
  ⟨voluntaryExit e.message, pointSignature e.signature⟩

def syncAggregate (a : types.sync_committee.sync_aggregate.SyncAggregate) :
    SyncAggregate Preset.mainnet :=
  ⟨⟨bitsOf a.sync_committee_bits _⟩, aggregateSignature a.sync_committee_signature⟩

def blsChange (c : types.execution.bls_to_execution_change.BlsToExecutionChange) :
    BLSToExecutionChange :=
  ⟨u64 c.validator_index, pubkey c.from_bls_pubkey, bytes c.to_execution_address⟩

def signedBlsChange (c : types.execution.signed_bls_to_execution_change.SignedBlsToExecutionChange) :
    SignedBLSToExecutionChange :=
  ⟨blsChange c.message, pointSignature c.signature⟩

def transactions (xs : ssz_types.variable_list.VariableList.U1048576
    (ssz_types.variable_list.VariableList.U1073741824 U8)) : Transactions Preset.mainnet .fusaka :=
  boundedForkVec (beforeVec byte) xs

def withdrawals (xs : ssz_types.variable_list.VariableList.U16 types.withdrawal.withdrawal.Withdrawal) :
    Withdrawals Preset.mainnet .fusaka :=
  boundedForkVec withdrawal xs

def payload (p : types.execution.execution_payload.ExecutionPayloadFulu) :
    ExecutionPayload Preset.mainnet .fusaka where
  parentHash := root p.parent_hash
  feeRecipient := bytes p.fee_recipient
  stateRoot := root p.state_root
  receiptsRoot := root p.receipts_root
  logsBloom := fixedVec byte p.logs_bloom
  prevRandao := root p.prev_randao
  blockNumber := u64 p.block_number
  gasLimit := u64 p.gas_limit
  gasUsed := u64 p.gas_used
  timestamp := u64 p.timestamp
  extraData := boundedVec byte p.extra_data
  baseFeePerGas := p.base_fee_per_gas.bv.setWidth 256
  blockHash := root p.block_hash
  transactions := transactions p.transactions
  withdrawals := fun _ => withdrawals p.withdrawals
  blobGasUsed := fun _ => u64 p.blob_gas_used
  excessBlobGas := fun _ => u64 p.excess_blob_gas
  blockAccessList := fun h => absurd h (by decide)
  slotNumber := fun h => absurd h (by decide)

def depositRequest (r : types.deposit.deposit_request.DepositRequest) : DepositRequest where
  pubkey := pubkey r.pubkey
  withdrawalCredentials := root r.withdrawal_credentials
  amount := u64 r.amount
  signature := signature r.signature
  index := u64 r.index

def withdrawalRequest (r : types.withdrawal.withdrawal_request.WithdrawalRequest) :
    WithdrawalRequest :=
  ⟨bytes r.source_address, pubkey r.validator_pubkey, u64 r.amount⟩

def consolidationRequest (r : types.consolidation.consolidation_request.ConsolidationRequest) :
    ConsolidationRequest :=
  ⟨bytes r.source_address, pubkey r.source_pubkey, pubkey r.target_pubkey⟩

def builderDepositRequest (r : types.builder.builder_deposit_request.BuilderDepositRequest) :
    BuilderDepositRequest :=
  ⟨pubkey r.pubkey, root r.withdrawal_credentials, u64 r.amount, signature r.signature⟩

def builderExitRequest (r : types.builder.builder_exit_request.BuilderExitRequest) :
    BuilderExitRequest :=
  ⟨bytes r.source_address, pubkey r.pubkey⟩

def requestsFulu (r : types.execution.execution_requests.ExecutionRequestsElectra) :
    ExecutionRequests Preset.mainnet .fusaka where
  deposits := beforeVec depositRequest r.deposits
  withdrawals := boundedForkVec withdrawalRequest r.withdrawals
  consolidations := boundedForkVec consolidationRequest r.consolidations
  builderDeposits := fun h => absurd h (by decide)
  builderExits := fun h => absurd h (by decide)

def requestsGloas (r : types.execution.execution_requests.ExecutionRequestsGloas) :
    ExecutionRequests Preset.mainnet .glamsterdam where
  deposits := progressive depositRequest r.deposits.vec.val
  withdrawals := progressiveVec withdrawalRequest r.withdrawals
  consolidations := progressiveVec consolidationRequest r.consolidations
  builderDeposits := fun _ => limitedVec builderDepositRequest r.builder_deposits
  builderExits := fun _ => limitedVec builderExitRequest r.builder_exits

def signedBid (b : types.execution.signed_execution_payload_bid.SignedExecutionPayloadBid) :
    SignedExecutionPayloadBid Preset.mainnet .glamsterdam :=
  ⟨bid b.message, pointSignature b.signature⟩

def payloadAttestationData (d : types.attestation.payload_attestation_data.PayloadAttestationData) :
    PayloadAttestationData :=
  ⟨root d.beacon_block_root, u64 d.slot, d.payload_present, d.blob_data_available⟩

def payloadAttestation (a : types.attestation.payload_attestation.PayloadAttestation) :
    PayloadAttestation Preset.mainnet :=
  ⟨⟨bitsOf a.aggregation_bits _⟩, payloadAttestationData a.data, aggregateSignature a.signature⟩

def bodyFulu (b : types.block.beacon_block_body.BeaconBlockBodyFulu) :
    BeaconBlockBody Preset.mainnet .fusaka where
  randaoReveal := pointSignature b.randao_reveal
  eth1Data := eth1Data b.eth1_data
  graffiti := bytes b.graffiti
  proposerSlashings := boundedForkVec proposerSlashing b.proposer_slashings
  attesterSlashings := boundedForkVec attesterSlashingFulu b.attester_slashings
  attestations := boundedForkVec attestationFulu b.attestations
  deposits := beforeVec deposit b.deposits
  voluntaryExits := boundedForkVec signedVoluntaryExit b.voluntary_exits
  syncAggregate := fun _ => syncAggregate b.sync_aggregate
  executionPayload := fun _ => payload b.execution_payload.execution_payload
  blsToExecutionChanges := fun _ => boundedForkVec signedBlsChange b.bls_to_execution_changes
  blobKzgCommitments := fun _ => boundedForkVec (fun c => ⟨bytes c⟩) b.blob_kzg_commitments
  executionRequests := fun _ => requestsFulu b.execution_requests
  signedExecutionPayloadBid := fun h => absurd h (by decide)
  payloadAttestations := fun h => absurd h (by decide)
  parentExecutionRequests := fun h => absurd h (by decide)

def bodyGloas (b : types.block.beacon_block_body.BeaconBlockBodyGloas) :
    BeaconBlockBody Preset.mainnet .glamsterdam where
  randaoReveal := pointSignature b.randao_reveal
  eth1Data := eth1Data b.eth1_data
  graffiti := bytes b.graffiti
  proposerSlashings := progressiveVec proposerSlashing b.proposer_slashings
  attesterSlashings := progressiveVec attesterSlashingGloas b.attester_slashings
  attestations := progressiveVec attestationGloas b.attestations
  deposits := progressiveVec deposit b.deposits
  voluntaryExits := progressiveVec signedVoluntaryExit b.voluntary_exits
  syncAggregate := fun _ => syncAggregate b.sync_aggregate
  executionPayload := fun h => absurd h (by decide)
  blsToExecutionChanges := fun _ => progressiveVec signedBlsChange b.bls_to_execution_changes
  blobKzgCommitments := fun h => absurd h (by decide)
  executionRequests := fun h => absurd h (by decide)
  signedExecutionPayloadBid := fun _ => signedBid b.signed_execution_payload_bid
  payloadAttestations := fun _ => limitedVec payloadAttestation b.payload_attestations
  parentExecutionRequests := fun _ => requestsGloas b.parent_execution_requests

/-- The spec block of a Fulu block. -/
def messageFulu (b : types.block.beacon_block.BeaconBlockFulu) :
    BeaconBlock Preset.mainnet .fusaka :=
  ⟨u64 b.slot, u64 b.proposer_index, root b.parent_root, root b.state_root, bodyFulu b.body⟩

/-- The spec block of a Gloas block. -/
def messageGloas (b : types.block.beacon_block.BeaconBlockGloas) :
    BeaconBlock Preset.mainnet .glamsterdam :=
  ⟨u64 b.slot, u64 b.proposer_index, root b.parent_root, root b.state_root, bodyGloas b.body⟩

/-- The signed spec block of a Fulu block. -/
def blockFulu (b : types.block.signed_beacon_block.SignedBeaconBlockFulu) :
    SignedBeaconBlock Preset.mainnet .fusaka :=
  ⟨messageFulu b.message, pointSignature b.signature⟩

/-- The signed spec block of a Gloas block. -/
def blockGloas (b : types.block.signed_beacon_block.SignedBeaconBlockGloas) :
    SignedBeaconBlock Preset.mainnet .glamsterdam :=
  ⟨messageGloas b.message, pointSignature b.signature⟩

/-- The fork and the spec state of a Lighthouse state. The proof covers Fulu and Gloas. -/
def absState : types.state.beacon_state.BeaconState →
    Option ((fork : Fork) × BeaconState Preset.mainnet fork)
  | .Fulu s => some ⟨.fusaka, fulu s⟩
  | .Gloas s => some ⟨.glamsterdam, gloas s⟩
  | .Base _ | .Altair _ | .Bellatrix _ | .Capella _ | .Deneb _ | .Electra _ | .Heze _ | .Izar _ =>
    none

end LeanLh.StateAbs
