module

public import LeanLh.Spec.AttestationApplied
public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.EpochTargetBefore
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.ListShuffle
public import LeanLh.Spec.QueuesFitWalk
public import LeanLh.Spec.QueuesKept
public import LeanLh.Spec.SlashValidator
public import LeanLh.Spec.StepKept
public import LeanLh.Spec.TargetKept
public import LeanLh.Spec.TransitionFirst
public import EthLib.Base.Proofs.ByteOrder
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Containers.Bid
public import EthLib.Consensus.Proofs.Containers.Builder
public import EthLib.Consensus.Proofs.Containers.Misc
public import EthLib.Consensus.Proofs.Containers.State
public import EthLib.Consensus.Proofs.ForkSchedule
public import EthLib.Consensus.Proofs.Participation
public import EthLib.Consensus.Proofs.PayloadTimeliness
public import EthLib.Consensus.Proofs.Shuffle
public import EthLib.Consensus.Proofs.ShufflePermutation
public import EthLib.Consensus.Proofs.Signing
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.AttesterSlashingEpoch
public import EthLib.Consensus.Proofs.Transition.BalanceNotRaised
public import EthLib.Consensus.Proofs.Transition.BalanceNotRaisedBlock
public import EthLib.Consensus.Proofs.Transition.Block
public import EthLib.Consensus.Proofs.Transition.BlockLedger
public import EthLib.Consensus.Proofs.Transition.BuilderDebtWithdrawals
public import EthLib.Consensus.Proofs.Transition.BuilderPayments
public import EthLib.Consensus.Proofs.Transition.BuilderRequests
public import EthLib.Consensus.Proofs.Transition.ChainRoots
public import EthLib.Consensus.Proofs.Transition.EffectiveKept
public import EthLib.Consensus.Proofs.Transition.EpochDecomposition
public import EthLib.Consensus.Proofs.Transition.EpochJustification
public import EthLib.Consensus.Proofs.Transition.EpochParticipation
public import EthLib.Consensus.Proofs.Transition.EpochPending
public import EthLib.Consensus.Proofs.Transition.EpochReads
public import EthLib.Consensus.Proofs.Transition.EpochRewards
public import EthLib.Consensus.Proofs.Transition.EpochUpdates
public import EthLib.Consensus.Proofs.Transition.FfgStake
public import EthLib.Consensus.Proofs.Transition.ForkBoundary
public import EthLib.Consensus.Proofs.Transition.InactivityLeakVoter
public import EthLib.Consensus.Proofs.Transition.Invariants
public import EthLib.Consensus.Proofs.Transition.Operations
public import EthLib.Consensus.Proofs.Transition.PartialWithdrawalQueue
public import EthLib.Consensus.Proofs.Transition.ParticipationFrames
public import EthLib.Consensus.Proofs.Transition.PayloadInputs
public import EthLib.Consensus.Proofs.Transition.ProposerLookahead
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.Requests
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.SlashingsHistory
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.SyncAggregate
public import EthLib.Consensus.Proofs.Transition.Totality.Bound
public import EthLib.Consensus.Proofs.Transition.Totality.ChainBlock
public import EthLib.Consensus.Proofs.Transition.Totality.EpochBounds
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.PendingDeposits
public import EthLib.Consensus.Proofs.Transition.Totality.PotentialSteps
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoad
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadChain
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proofs.Transition.Totality.Shape
public import EthLib.Consensus.Proofs.Transition.Totality.SlashValidator
public import EthLib.Consensus.Proofs.Transition.Totality.Supply
public import EthLib.Consensus.Proofs.Transition.Totality.SupplyBlock
public import EthLib.Consensus.Proofs.Transition.Upgrade
public import EthLib.Consensus.Proofs.Transition.ValidatorCaps
public import EthLib.Consensus.Proofs.Transition.Withdrawals
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.BuilderRequests
public import EthLib.Consensus.Transition.ForkBoundary
public import EthLib.Consensus.Transition.ParentPayload
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# The eth1 votes of a voting period fit their list

This file is a candidate for EthLib: it states and proves a fact about the spec alone.

`processEth1Data` appends the vote of a block, and fails when the list holds one vote per slot of a period.
The epoch that starts a period empties the list.
`VotesFit` bounds the votes by the place of the slot in its period.
Each block needs a slot of its own, so the bound holds along a chain.

It leans on `StepKept` and `epochKept_action` of `LeanStf.Refines`, which are also about the spec alone.

Source: `Upstream/Eth1Votes.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open Uint64 EpochStage EpochTrace

variable {preset : Preset} {fork : Fork} {checks : SignatureChecks} {config : Config}

/-- The slots of one eth1 voting period. -/
def votingPeriod (preset : Preset) : Nat :=
  preset.EPOCHS_PER_ETH1_VOTING_PERIOD.toNat * preset.SLOTS_PER_EPOCH.toNat

/-- A step that keeps the slot and the eth1 votes. -/
def VotesKept (s t : BeaconState preset fork) : Prop :=
  (t.slot, t.eth1DataVotes) = (s.slot, s.eth1DataVotes)

theorem VotesKept.refl (s : BeaconState preset fork) : VotesKept s s := rfl

theorem VotesKept.trans {a b c : BeaconState preset fork} (one : VotesKept a b) (two : VotesKept b c) :
    VotesKept a c :=
  Eq.trans two one

theorem VotesKept.slot {s t : BeaconState preset fork} (kept : VotesKept s t) : t.slot = s.slot :=
  (Prod.mk.inj kept).1

theorem VotesKept.votes {s t : BeaconState preset fork} (kept : VotesKept s t) :
    t.eth1DataVotes = s.eth1DataVotes :=
  (Prod.mk.inj kept).2

theorem StepKept.toVotes {s t : BeaconState preset fork} (kept : StepKept s t) : VotesKept s t := by
  unfold VotesKept
  rw [kept.slot, kept.votes]

theorem EpochKept.toVotes {s t : BeaconState preset fork} (kept : EpochKept s t) : VotesKept s t := by
  unfold EpochKept at kept
  unfold VotesKept
  simp only [Prod.mk.injEq] at kept ⊢
  exact ⟨kept.2.2.1, kept.2.2.2.2.1⟩

/-- Before Heze, the eth1 votes number at most the slots of the period up to the slot of the state.

A slot with no block yet leaves room for the vote of that block. -/
def VotesFit (s : BeaconState preset fork) (early : fork < .hegota) : Prop :=
  (s.eth1DataVotes early).data.size + (if s.latestBlockHeader.slot < s.slot then 1 else 0) ≤
    s.slot.toNat % votingPeriod preset + 1

/-- `VotesFit` of a state at some fork, before Heze. -/
def VotesOk (forked : ForkedBeaconState preset) : Prop :=
  ∀ early : forked.fork < .hegota, VotesFit forked.state early

theorem VotesFit.of_fields {other : Fork} {s : BeaconState preset fork} {t : BeaconState preset other}
    {early : fork < .hegota} {later : other < .hegota} (slot : t.slot = s.slot)
    (header : t.latestBlockHeader = s.latestBlockHeader)
    (votes : (t.eth1DataVotes later).data = (s.eth1DataVotes early).data) (fits : VotesFit s early) :
    VotesFit t later := by
  unfold VotesFit at fits ⊢
  rw [slot, header, votes]
  exact fits

/-- A state whose slot has no block yet has room for one more vote. -/
theorem VotesFit.room {s : BeaconState preset fork} {early : fork < .hegota} (fits : VotesFit s early)
    (older : s.latestBlockHeader.slot < s.slot) (positive : 0 < votingPeriod preset) :
    (s.eth1DataVotes early).data.size < votingPeriod preset := by
  unfold VotesFit at fits
  simp only [older, ↓reduceIte] at fits
  have inside := Nat.mod_lt s.slot.toNat positive
  omega

/-- The vote of a block succeeds when the list has room for it. -/
theorem processEth1Data_ok_of_room {s : BeaconState preset fork} {early : fork < .hegota}
    {body : BeaconBlockBody preset fork} (bounded : votingPeriod preset < 2 ^ 64)
    (room : (s.eth1DataVotes early).data.size < votingPeriod preset) :
    ∃ t, processEth1Data early s body = .ok t := by
  have product : mulChecked preset.EPOCHS_PER_ETH1_VOTING_PERIOD preset.SLOTS_PER_EPOCH =
      .ok (preset.EPOCHS_PER_ETH1_VOTING_PERIOD * preset.SLOTS_PER_EPOCH) :=
    mulChecked_ok_iff.mpr ⟨bounded, by rw [UInt64.toNat_mul]; exact Nat.mod_eq_of_lt bounded⟩
  have fits : ((s.eth1DataVotes early).data.push (body.eth1Data early)).size ≤
      preset.EPOCHS_PER_ETH1_VOTING_PERIOD.toNat * preset.SLOTS_PER_EPOCH.toNat := by
    rw [Array.size_push]
    exact room
  simp only [processEth1Data, fits, ↓reduceDIte, product, liftAccessor, liftArith, Except.mapError, bind,
    Except.bind, pure, Except.pure]
  split <;> exact ⟨_, rfl⟩

/-! ## Requests and the parts of a block -/

theorem votesKept_depositRequest {s t : BeaconState preset fork} {electra : .pectra ≤ fork}
    {request : DepositRequest} (ok : processDepositRequest s electra request = .ok t) : VotesKept s t := by
  unfold processDepositRequest liftAccessor addPendingDeposit at ok
  simp only [bind_ok_iff, mapError_ok_iff, pure, Except.pure, Except.ok.injEq] at ok
  obtain ⟨a, -, rfl⟩ := ok
  have started : VotesKept s (recordDepositRequestsStart s request.index) := by
    unfold recordDepositRequestsStart
    repeat' split
    all_goals rfl
  exact started

theorem votesKept_withdrawalRequest {s t : BeaconState preset fork} {electra : .pectra ≤ fork}
    {request : WithdrawalRequest} (ok : processWithdrawalRequest config s electra request = .ok t) :
    VotesKept s t := by
  unfold processWithdrawalRequest at ok
  simp only [bind, Except.bind, pure, Except.pure] at ok
  repeat' split at ok
  all_goals try first
    | (cases ok; rfl)
    | cases ok
  · exact (stepKept_initiateValidatorExit (liftAccessor_ok.mp ok)).toVotes
  · simp only [requestPartialWithdrawal, bind_ok_iff, liftAccessor_ok, pure, Except.pure] at ok
    obtain ⟨balance, balanceOk, kept, keptOk, ok⟩ := ok
    split at ok
    · simp only [bind_ok_iff, liftAccessor_ok, Except.ok.injEq] at ok
      obtain ⟨⟨churned, exitEpoch⟩, churnedOk, withdrawable, _, pending, appended, rfl⟩ := ok
      obtain ⟨run, ⟨⟩⟩ := computeExitEpochAndUpdateChurn_steps churnedOk
      rfl
    · cases ok
      rfl

theorem votesKept_consolidationRequest {s t : BeaconState preset fork} {electra : .pectra ≤ fork}
    {request : ConsolidationRequest} (ok : processConsolidationRequest config s electra request = .ok t) :
    VotesKept s t := by
  unfold processConsolidationRequest at ok
  simp only [bind, Except.bind, pure, Except.pure] at ok
  repeat' split at ok
  all_goals try first
    | (cases ok; rfl)
    | cases ok
  · have ok := liftAccessor_ok.mp ok
    obtain ⟨run, rfl⟩ := switchToCompoundingValidator_steps ok
    obtain ⟨_, switched⟩ := setValidator_ok run.switchedOk
    obtain ⟨_, queued⟩ := queueExcessActiveBalance_writes run.queuedOk
    rw [SwitchToCompoundingValidatorRun.result, queued, switched]
    rfl
  · obtain ⟨run, rfl⟩ := queueConsolidation_steps ok
    obtain ⟨_, written⟩ := setValidator_ok run.writtenOk
    have kept : VotesKept s run.written := by
      rw [written]
      rfl
    exact kept

theorem votesKept_processWithdrawals {s t : BeaconState preset fork} {capella : .shapella ≤ fork}
    {payload : Until .glamsterdam fork (ExecutionPayload preset fork)}
    (computed : processWithdrawals s capella payload = .ok t) : VotesKept s t :=
  processWithdrawals_of VotesKept (VotesKept.refl _) (fun _ applied =>
    applyExpectedWithdrawals_of_updates VotesKept VotesKept.refl (fun one two => one.trans two)
      (fun step => by rw [applyWithdrawal_eq step]; rfl) (fun _ _ => rfl) (fun _ _ _ => rfl)
      (fun _ _ _ _ => rfl) (fun _ _ => rfl) (fun _ _ => rfl) (fun _ _ _ => rfl) applied) computed

theorem votesKept_parentPayload {s t : BeaconState preset fork} {gloas : .glamsterdam ≤ fork}
    {body : BeaconBlockBody preset fork}
    (ok : processParentExecutionPayload config checks s gloas body = .ok t) : VotesKept s t := by
  rcases processParentExecutionPayload_ok ok with ⟨-, -, rfl⟩ |
    ⟨-, settled, deposited, withdrawn, consolidated, builderDeposited, exited, bits, hs, hd, hw, hc, hb, he, -, rfl⟩
  · rfl
  have paid : VotesKept s settled := by
    rw [settleParentPayment_eq hs]
    rfl
  have deposits := foldlM_ok_rel VotesKept VotesKept.refl VotesKept.trans
    (fun _ _ _ ok => votesKept_depositRequest ok) hd
  have withdrawals := foldlM_ok_rel VotesKept VotesKept.refl VotesKept.trans
    (fun _ _ _ ok => votesKept_withdrawalRequest ok) hw
  have consolidations := foldlM_ok_rel VotesKept VotesKept.refl VotesKept.trans
    (fun _ _ _ ok => votesKept_consolidationRequest ok) hc
  have builders : ∀ {u u' : BeaconState preset fork}, (∃ b, u' = { u with builders := b }) → VotesKept u u' := by
    rintro u u' ⟨b, rfl⟩
    rfl
  have builderDeposits := foldlM_ok_rel VotesKept VotesKept.refl VotesKept.trans
    (fun _ _ _ ok => builders (processBuilderDepositRequest_builders ok)) hb
  have builderExits := foldlM_ok_rel VotesKept VotesKept.refl VotesKept.trans
    (fun _ _ _ ok => builders (processBuilderExitRequest_builders ok)) he
  exact paid.trans (deposits.trans (withdrawals.trans (consolidations.trans (builderDeposits.trans builderExits))))

theorem votesKept_blockExecution {s t : BeaconState preset fork} {bellatrix : .bellatrix ≤ fork}
    {engine : ExecutionEngine preset fork} {body : BeaconBlockBody preset fork}
    (executed : processBlockExecution config checks engine s body bellatrix = .ok t) : VotesKept s t :=
  processBlockExecution_of_writes VotesKept (VotesKept.refl _) (fun one two => one.trans two)
    (fun ok => votesKept_processWithdrawals ok) (fun _ _ => rfl) executed

theorem votesKept_blockHeader {s t : BeaconState preset fork} {block : BeaconBlock preset fork}
    (headed : processBlockHeader s block = .ok t) : VotesKept s t := by
  obtain ⟨_, _, rfl⟩ := processBlockHeader_eq headed
  rfl

theorem votesKept_randao {s t : BeaconState preset fork} {body : BeaconBlockBody preset fork}
    (revealed : processRandao config checks s body = .ok t) : VotesKept s t := by
  obtain ⟨_, rfl⟩ := processRandao_eq revealed
  rfl

/-- Each block operation keeps the slot and the eth1 votes. -/
theorem votesOperationLaws :
    BlockOperationLaws config checks (VotesKept (preset := preset) (fork := fork)) where
  refl := VotesKept.refl
  trans := VotesKept.trans
  proposerSlashing := fun ok =>
    (stepKept_slashValidator (slashValidator_of_processProposerSlashing ok)).toVotes
  attesterSlashing := fun ok =>
    foldlM_slashIfSlashable_rel VotesKept VotesKept.refl (fun one two => one.trans two)
      (fun _ _ slashed => (stepKept_slashValidator slashed).toVotes)
      (foldlM_slashIfSlashable_of_processAttesterSlashing ok)
  attestation := fun ok => (stepKept_processAttestation ok).toVotes
  deposit := fun ok => (stepKept_processDeposit ok).toVotes
  initiateValidatorExit := fun ok => (stepKept_initiateValidatorExit ok).toVotes
  setValidatorAt := fun _ set _ _ => (stepKept_setValidatorAt set).toVotes
  executionRequests := fun ok =>
    processExecutionRequests_step_of VotesKept VotesKept.refl (fun one two => one.trans two)
      (fun ok => votesKept_depositRequest ok) (fun ok => votesKept_withdrawalRequest ok)
      (fun ok => votesKept_consolidationRequest ok) ok

/-- A block keeps the slot and appends its vote to the eth1 votes. -/
theorem processBlock_votes {s t : BeaconState preset fork} {engine : ExecutionEngine preset fork}
    {block : BeaconBlock preset fork} (early : fork < .hegota)
    (computed : processBlock config checks engine s block = .ok t) :
    t.slot = s.slot ∧
      (t.eth1DataVotes early).data = (s.eth1DataVotes early).data.push (block.body.eth1Data early) := by
  obtain ⟨first, last, started, -, -, -, operated, synced⟩ :=
    processBlock_parts_of (fun _ _ => True) VotesKept VotesKept (fun _ => trivial)
      (fun ok => votesOperationLaws.processOperations ok) VotesKept.refl
      (fun ok => by obtain ⟨_, rfl⟩ := processSyncAggregate_eq ok; rfl) computed
  obtain ⟨run, rfl⟩ := started.exists_run
  have parented : VotesKept s run.parented := by
    by_cases gloas : .glamsterdam ≤ fork
    · exact votesKept_parentPayload (run.parentedOk gloas)
    · rw [run.parentedBefore (Nat.lt_of_not_le gloas)]
      exact VotesKept.refl _
  have executed : VotesKept run.headed run.executed := by
    by_cases bellatrix : .bellatrix ≤ fork
    · exact votesKept_blockExecution (run.executedOk bellatrix)
    · rw [run.executedBefore (Nat.lt_of_not_le bellatrix)]
      exact VotesKept.refl _
  have before : VotesKept s run.revealed :=
    parented.trans ((votesKept_blockHeader run.headedOk).trans (executed.trans (votesKept_randao run.revealedOk)))
  have after : VotesKept run.voted t := operated.trans synced
  obtain ⟨pushed, -, rest⟩ := processEth1Data_eq (run.votedOk early)
  have voted : run.voted.slot = run.revealed.slot := congrArg (·.slot) rest
  refine ⟨after.slot.trans (voted.trans before.slot), ?_⟩
  rw [after.votes, pushed, before.votes]

/-- A block keeps `VotesFit`: it adds one vote at a slot that had no block. -/
theorem votesFit_processBlock {s t : BeaconState preset fork} {engine : ExecutionEngine preset fork}
    {block : BeaconBlock preset fork} (early : fork < .hegota)
    (computed : processBlock config checks engine s block = .ok t) (fits : VotesFit s early) :
    VotesFit t early := by
  obtain ⟨slot, pushed⟩ := processBlock_votes early computed
  obtain ⟨_, _, header⟩ := latestBlockHeader_processBlock computed
  obtain ⟨placed, older, -⟩ := processBlock_parentRoot computed
  unfold VotesFit at fits ⊢
  have unvoted : s.latestBlockHeader.slot < s.slot := placed ▸ older
  have same : ¬ t.latestBlockHeader.slot < t.slot := by
    rw [header, slot, ← placed]
    exact UInt64.lt_irrefl _
  simp only [unvoted, ↓reduceIte] at fits
  simp only [same, ↓reduceIte]
  rw [pushed, Array.size_push, slot]
  omega

/-- The vote of a block succeeds, when the steps from its header to the vote keep the votes. -/
theorem VotesFit.voted {st t u : BeaconState preset fork} {early : fork < .hegota}
    {block : BeaconBlock preset fork} (fits : VotesFit st early) (headed : processBlockHeader st block = .ok t)
    (kept : VotesKept t u) (positive : 0 < votingPeriod preset) (bounded : votingPeriod preset < 2 ^ 64) :
    ∃ after, processEth1Data early u block.body = .ok after := by
  obtain ⟨placed, older, -⟩ := processBlockHeader_checks headed
  have room := fits.room (placed ▸ older) positive
  refine processEth1Data_ok_of_room bounded ?_
  rw [((votesKept_blockHeader headed).trans kept).votes]
  exact room

/-! ## Slots -/

/-- The slot before the first slot of a voting period ends an epoch, and that epoch ends the period. -/
private theorem period_start {slot epochs slots : Nat} (start : (slot + 1) % (epochs * slots) = 0) :
    (slot + 1) % slots = 0 ∧ (slot / slots + 1) % epochs = 0 := by
  obtain ⟨count, product⟩ := Nat.dvd_of_mod_eq_zero start
  have positive : 0 < slots := by
    rcases Nat.eq_zero_or_pos slots with zero | positive
    · subst zero
      simp at product
    · exact positive
  have whole : slot + 1 = slots * (epochs * count) := by
    rw [product, Nat.mul_comm epochs slots, Nat.mul_assoc]
  have divides : slots ∣ slot + 1 := ⟨_, whole⟩
  refine ⟨Nat.mod_eq_zero_of_dvd divides, ?_⟩
  have next : slot / slots + 1 = (slot + 1) / slots := by
    simp only [Nat.succ_div, divides, ↓reduceIte]
  rw [next, whole, Nat.mul_div_cancel_left _ positive]
  exact Nat.mul_mod_right _ _

/-- Inside a period, the place of the next slot is one more. -/
private theorem succ_mod_of_inside {slot period : Nat} (inside : (slot + 1) % period ≠ 0) :
    (slot + 1) % period = slot % period + 1 := by
  rcases Nat.eq_zero_or_pos period with zero | positive
  · subst zero
    simp
  have parts := Nat.mod_add_div slot period
  have below := Nat.mod_lt slot positive
  have split : slot + 1 = slot % period + 1 + period * (slot / period) := by omega
  by_cases last : slot % period + 1 < period
  · rw [split, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt last]
  · have full : slot % period + 1 = period := by omega
    rw [split, full, Nat.add_mul_mod_self_left, Nat.mod_self] at inside
    exact absurd rfl inside

/-- The reset keeps the votes or empties them, and empties them when the next epoch starts a period. -/
theorem processEth1DataReset_votes {s t : BeaconState preset fork} {early : fork < .hegota}
    (computed : processEth1DataReset early s = .ok t) :
    ((t.eth1DataVotes early).data = (s.eth1DataVotes early).data ∨ (t.eth1DataVotes early).data = #[]) ∧
      (((getCurrentEpoch s).toNat + 1) % preset.EPOCHS_PER_ETH1_VOTING_PERIOD.toNat = 0 →
        (t.eth1DataVotes early).data = #[]) := by
  simp only [processEth1DataReset, bind_ok_iff, liftAccessor_ok, liftArith, mapError_ok_iff] at computed
  obtain ⟨next, nextOk, computed⟩ := computed
  have sum := (addChecked_ok_iff.mp nextOk).2
  split at computed
  · simp only [pure, Except.pure, Except.ok.injEq] at computed
    subst computed
    exact ⟨.inr rfl, fun _ => rfl⟩
  · rename_i inside
    simp only [pure, Except.pure, Except.ok.injEq] at computed
    subst computed
    refine ⟨.inl rfl, fun start => absurd (UInt64.toNat_inj.mp ?_) inside⟩
    rw [UInt64.toNat_mod, sum]
    exact start

/-- Each stage of an epoch but the reset of the votes keeps the slot and the eth1 votes. -/
theorem votesKept_action {stage : EpochStage} {s t : BeaconState preset fork} (voting : stage ≠ .eth1Reset)
    (computed : action config checks stage s = .ok t) : VotesKept s t := by
  by_cases consolidations : stage = .pendingConsolidations
  · subst consolidations
    have edge := action_cases.mp computed
    simp only [Edge] at edge
    split at edge
    · simp only [processPendingConsolidations, bind_ok_iff, liftAccessor_ok, pure, Except.pure,
        Except.ok.injEq] at edge
      obtain ⟨_, _, ⟨passed, read⟩, pass, rfl⟩ := edge
      exact (passPendingConsolidations_of VotesKept VotesKept.refl (fun one two => one.trans two)
        (fun _ => True)
        (fun _ _ _ lowered raised =>
          ((stepKept_decreaseBalance lowered).toVotes).trans ((stepKept_increaseBalance raised).toVotes))
        (fun _ _ => trivial) pass).2
    · subst edge
      exact VotesKept.refl _
  · exact (epochKept_action consolidations voting computed).toVotes

/-- One slot moves the slot on by one, and keeps the votes or empties them.

It empties them when the next slot starts a voting period. -/
theorem advanceSlot_votes {s t : BeaconState preset fork} (early : fork < .hegota)
    (computed : advanceSlot config checks s = .ok t) :
    t.slot.toNat = s.slot.toNat + 1 ∧
      ((t.eth1DataVotes early).data = (s.eth1DataVotes early).data ∨ (t.eth1DataVotes early).data = #[]) ∧
      ((s.slot.toNat + 1) % votingPeriod preset = 0 → (t.eth1DataVotes early).data = #[]) := by
  obtain ⟨run, rfl⟩ := advanceSlot_steps computed
  obtain ⟨writes, cachedEq⟩ := processSlot_ok run.cachedOk
  have cached : VotesKept s run.cached := by
    rw [cachedEq]
    rfl
  refine ⟨run.next_toNat, ?_⟩
  show ((run.epoched.eth1DataVotes early).data = _ ∨ (run.epoched.eth1DataVotes early).data = #[]) ∧
    (_ → (run.epoched.eth1DataVotes early).data = #[])
  obtain ⟨boundary, epochedOk⟩ | ⟨inside, same⟩ := epochIfLast_cases run.epochedOk
  · obtain ⟨before, next, head, step, tail⟩ := processEpoch_cut .eth1Reset epochedOk
    have headKept : VotesKept run.cached before := head.transport VotesKept VotesKept.refl VotesKept.trans
      fun _ member _ _ ok => votesKept_action (by rintro rfl; exact absurd member (by decide)) ok
    have tailKept : VotesKept next run.epoched := tail.transport VotesKept VotesKept.refl VotesKept.trans
      fun _ member _ _ ok => votesKept_action (by rintro rfl; exact absurd member (by decide)) ok
    have edge := action_cases.mp step
    simp only [Edge, early, ↓reduceDIte] at edge
    obtain ⟨either, due⟩ := processEth1DataReset_votes edge
    have reached := cached.trans headKept
    rw [tailKept.votes, ← reached.votes]
    refine ⟨either, fun start => due ?_⟩
    rw [getCurrentEpoch_toNat, reached.slot]
    exact (period_start start).2
  · rw [same, cached.votes]
    refine ⟨.inl rfl, fun start => absurd (UInt64.toNat_inj.mp ?_) inside⟩
    rw [UInt64.toNat_mod, run.next_toNat]
    exact (period_start start).1

/-- One slot keeps `VotesFit`, with the epoch at its end when one is due. -/
theorem advanceSlot_votesFit {s t : BeaconState preset fork} (early : fork < .hegota)
    (computed : advanceSlot config checks s = .ok t) (fits : VotesFit s early) : VotesFit t early := by
  obtain ⟨slot, either, start⟩ := advanceSlot_votes early computed
  unfold VotesFit at fits ⊢
  rw [slot]
  have flag : (if t.latestBlockHeader.slot < t.slot then 1 else 0) ≤ 1 := by split <;> omega
  by_cases boundary : (s.slot.toNat + 1) % votingPeriod preset = 0
  · rw [start boundary]
    simp only [List.size_toArray, List.length_nil]
    omega
  · have place := succ_mod_of_inside boundary
    rcases either with same | empty
    · rw [same]
      omega
    · rw [empty]
      simp only [List.size_toArray, List.length_nil]
      omega

/-! ## Upgrades -/

theorem epochKept_queuePreActivation {s t : BeaconState preset fork} {electra : .pectra ≤ fork}
    {index : ValidatorIndex} (computed : queuePreActivation s electra index = .ok t) : EpochKept s t := by
  simp only [queuePreActivation, bind_ok_iff, liftAccessor_ok, pure, Except.pure, Except.ok.injEq] at computed
  obtain ⟨validator, found, _, -, _, -, _, set₁, _, set₂, rfl⟩ := computed
  exact ((stepKept_setBalance set₁).trans (stepKept_setValidator set₂)).toEpoch

theorem epochKept_queueCompoundingExcess {s t : BeaconState preset fork} {electra : .pectra ≤ fork}
    {index : Nat} (computed : queueCompoundingExcess s electra index = .ok t) : EpochKept s t := by
  unfold queueCompoundingExcess at computed
  split at computed
  · split at computed
    · obtain ⟨_, rfl⟩ := queueExcessActiveBalance_writes (liftAccessor_ok.mp computed)
      rfl
    · cases computed
      rfl
  · cases computed
    rfl

/-- The upgrades due at a slot keep `VotesOk`. -/
theorem processUpgrades_votesOk {forked after : ForkedBeaconState preset}
    (computed : processUpgrades config checks forked = .ok after) (holds : VotesOk forked) : VotesOk after := by
  refine processUpgrades_induction (property := VotesOk) ?_ holds computed
  intro pre post held stepOk
  obtain ⟨preFork, preState⟩ := pre
  dsimp only [VotesOk] at held
  cases preFork
  all_goals
    simp only [upgradeNext, bind_ok_iff, pure, Except.pure, Except.ok.injEq, throw, throwThe,
      MonadExceptOf.throw, reduceCtorEq] at stepOk
  case phase0 =>
    obtain ⟨a, ok, rfl⟩ := stepOk
    obtain ⟨_, folded, _, rfl⟩ := upgradeToAltair_ok ok
    obtain ⟨_, rfl, -⟩ := foldlM_translateAttestation folded
    exact fun _ => (held (show Fork.phase0 < Fork.hegota by decide)).of_fields rfl rfl rfl
  case altair =>
    subst stepOk
    exact fun _ => (held (show Fork.altair < Fork.hegota by decide)).of_fields rfl rfl rfl
  case bellatrix =>
    subst stepOk
    exact fun _ => (held (show Fork.bellatrix < Fork.hegota by decide)).of_fields rfl rfl rfl
  case shapella =>
    subst stepOk
    exact fun _ => (held (show Fork.shapella < Fork.hegota by decide)).of_fields rfl rfl rfl
  case dencun =>
    obtain ⟨a, ok, rfl⟩ := stepOk
    simp only [upgradeToElectra, bind_ok_iff] at ok
    obtain ⟨_, -, _, -, _, -, _, -, middle, queued, compounded⟩ := ok
    have kept := (foldlM_ok_rel EpochKept EpochKept.refl EpochKept.trans
      (fun _ _ _ step => epochKept_queuePreActivation step) queued).trans
      (foldlM_ok_rel EpochKept EpochKept.refl EpochKept.trans
        (fun _ _ _ step => epochKept_queueCompoundingExcess step) compounded)
    unfold EpochKept at kept
    simp only [Prod.mk.injEq] at kept
    obtain ⟨-, -, slot, header, votes, -⟩ := kept
    exact fun later => (held (show Fork.dencun < Fork.hegota by decide)).of_fields slot header
      (congrArg (fun list => (list later).data) votes)
  case pectra =>
    obtain ⟨a, ok, rfl⟩ := stepOk
    simp only [upgradeToFulu, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at ok
    obtain ⟨_, -, rfl⟩ := ok
    exact fun _ => (held (show Fork.pectra < Fork.hegota by decide)).of_fields rfl rfl rfl
  case fusaka =>
    obtain ⟨a, ok, rfl⟩ := stepOk
    unfold upgradeToGloas at ok
    obtain ⟨root, -, rest⟩ := bind_ok_iff.mp ok
    obtain ⟨window, -, onboarded⟩ := bind_ok_iff.mp rest
    obtain ⟨⟨builders, pending, rfl⟩, -⟩ := onboardBuildersFromPendingDeposits_spec onboarded
    exact fun _ => (held (show Fork.fusaka < Fork.hegota by decide)).of_fields rfl rfl rfl
  case glamsterdam =>
    obtain ⟨a, ok, rfl⟩ := stepOk
    exact fun later => absurd later (show ¬ Fork.hegota < Fork.hegota by decide)

/-- One slot keeps `VotesOk`, with the upgrades due after it. -/
theorem advanceSlotAcross_votesOk {forked after : ForkedBeaconState preset}
    (computed : advanceSlotAcross config checks forked = .ok after) (holds : VotesOk forked) : VotesOk after := by
  obtain ⟨advanced, advancedOk, upgraded⟩ := bind_ok_iff.mp computed
  exact processUpgrades_votesOk upgraded fun early => advanceSlot_votesFit early advancedOk (holds early)

/-- A walk of slots keeps `VotesOk`. -/
theorem advanceSlotsAcross_votesOk :
    ∀ {count : Nat} {forked after : ForkedBeaconState preset},
      advanceSlotsAcross config checks count forked = .ok after → VotesOk forked → VotesOk after
  | 0, forked, after, computed, holds => by
    simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at computed
    exact computed ▸ holds
  | count + 1, forked, after, computed, holds => by
    simp only [advanceSlotsAcross, bind_ok_iff] at computed
    obtain ⟨next, nextOk, rest⟩ := computed
    exact advanceSlotsAcross_votesOk rest (advanceSlotAcross_votesOk nextOk holds)

/-- The slots before a block keep `VotesOk`, with the upgrades on the way. -/
theorem processSlotsAcross_votesOk {forked after : ForkedBeaconState preset} {slot : Consensus.Slot}
    (computed : processSlotsAcross config checks forked slot = .ok after) (holds : VotesOk forked) :
    VotesOk after := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at computed
  obtain ⟨_, _, advanced⟩ := computed
  exact advanceSlotsAcross_votesOk advanced holds

/-! ## Runs -/

/-- A run keeps `VotesOk`. -/
theorem Run.votesOk {first last : ForkedBeaconState preset} (holds : VotesOk first)
    (run : Run config checks first last) : VotesOk last := by
  induction run with
  | nil => exact holds
  | snoc pre step ih =>
    cases step with
    | slot computed => exact advanceSlotAcross_votesOk computed ih
    | block engine signed due applied =>
      obtain ⟨blockRun, rfl⟩ := applySignedBlock_steps applied
      exact fun early => votesFit_processBlock early blockRun.processedOk (ih early)

private theorem stepKept_genesisDeposit {s t : BeaconState preset fork} {early : fork < .hegota}
    {leaves : Array DepositData} {entry : Deposit × Nat}
    (ok : genesisDeposit config checks early leaves s entry = .ok t) : StepKept s t := by
  simp only [genesisDeposit, bind_ok_iff] at ok
  obtain ⟨root, _, ok⟩ := ok
  have voted : StepKept s { s with eth1Data := fun _ => { s.eth1Data early with depositRoot := root } } :=
    ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
  exact voted.trans (stepKept_processDeposit ok)

private theorem stepKept_activateAtGenesis {s t : BeaconState preset fork} {index : Nat}
    (ok : activateAtGenesis s index = .ok t) : StepKept s t := by
  simp only [activateAtGenesis, bind_ok_iff, liftAccessor_ok] at ok
  obtain ⟨_, _, _, _, set⟩ := ok
  exact stepKept_setValidatorAt set

/-- A genesis state has no eth1 votes. -/
theorem votesOk_of_genesis {g : ForkedBeaconState preset} (genesis : Genesis config checks g) : VotesOk g := by
  obtain ⟨hash, time, deposits, phase0, initialized⟩ := genesis
  obtain ⟨time, root, deposited, activated, finalRoot, dep, act, stateEq⟩ :=
    initializeBeaconStateFromEth1_ok initialized
  have kept : StepKept (emptyGenesisState config (lt_altair_of_phase0 phase0) time hash deposits.size.toUInt64
      root) activated :=
    (foldlM_ok_rel StepKept StepKept.refl StepKept.trans (fun _ _ _ ok => stepKept_genesisDeposit ok) dep).trans
      (foldlM_ok_rel StepKept StepKept.refl StepKept.trans (fun _ _ _ ok => stepKept_activateAtGenesis ok) act)
  intro early
  have votes : (activated.eth1DataVotes early).data = #[] := by
    rw [kept.votes]
    rfl
  have slot : activated.slot = 0 := by
    rw [kept.slot]
    rfl
  unfold VotesFit
  rw [stateEq]
  show (activated.eth1DataVotes early).data.size + (if activated.latestBlockHeader.slot < activated.slot then 1 else 0) ≤
    activated.slot.toNat % votingPeriod preset + 1
  rw [votes, slot]
  split <;> simp

/-- Along a run from genesis, the eth1 votes fit their list. -/
theorem votesOk_of_genesis_run {g x : ForkedBeaconState preset} (genesis : Genesis config checks g)
    (run : Run config checks g x) : VotesOk x :=
  Run.votesOk (votesOk_of_genesis genesis) run

end LeanLh.Spec
