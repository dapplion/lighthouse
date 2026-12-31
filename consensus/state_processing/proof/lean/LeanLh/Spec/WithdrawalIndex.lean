module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.EpochNeedsBefore
public import LeanLh.Spec.EpochTargetBefore
public import LeanLh.Spec.Eth1Votes
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.ListShuffle
public import LeanLh.Spec.PtcWindowInside
public import LeanLh.Spec.QueuesFitWalk
public import LeanLh.Spec.QueuesKept
public import LeanLh.Spec.SlashValidator
public import LeanLh.Spec.StepKept
public import LeanLh.Spec.TargetKept
public import LeanLh.Spec.TargetTotal
public import LeanLh.Spec.TransitionFirst
public import LeanLh.Spec.WithdrawalIndexKept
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
public import EthLib.Consensus.Proofs.Transition.RootLinks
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
# The next withdrawal index stays within the withdrawals of the slots so far

This file is a candidate for EthLib: it states and proves a fact about the spec alone.

`updateNextWithdrawalIndex` adds one to the index of the last withdrawal of a block, and fails at `2^64`.
Only the withdrawals of a block move the index, by at most `MAX_WITHDRAWALS_PER_PAYLOAD`.
Each block needs a slot after that of the latest block header.
`WithdrawalsCounted` bounds the index by one payload of withdrawals for each slot up to that header.

It leans on `StepKept`, `epochKept_action` and `WithdrawalIndexKept` of `LeanStf.Refines`, which are also about the spec alone.

Source: `Upstream/WithdrawalIndex.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open Uint64 EpochStage EpochTrace

variable {preset : Preset} {fork : Fork} {checks : SignatureChecks} {config : Config}

/-- From Capella, the next withdrawal index is at most one payload of withdrawals for each slot up to the latest header. -/
def WithdrawalsCounted (s : BeaconState preset fork) : Prop :=
  ∀ capella : .shapella ≤ fork, (s.nextWithdrawalIndex capella).toNat ≤
    preset.MAX_WITHDRAWALS_PER_PAYLOAD.toNat * s.latestBlockHeader.slot.toNat

/-- `WithdrawalsCounted` of a state at some fork. -/
def CountedOk (forked : ForkedBeaconState preset) : Prop :=
  WithdrawalsCounted forked.state

theorem EpochKept.toIndex {s t : BeaconState preset fork} (kept : EpochKept s t) : WithdrawalIndexKept s t := by
  unfold EpochKept at kept
  unfold WithdrawalIndexKept
  simp only [Prod.mk.injEq] at kept
  exact kept.2.2.2.2.2

/-- A step that keeps the slot of the latest header and the index keeps `WithdrawalsCounted`. -/
theorem WithdrawalsCounted.of_kept {s t : BeaconState preset fork} (counted : WithdrawalsCounted s)
    (header : t.latestBlockHeader.slot = s.latestBlockHeader.slot) (kept : WithdrawalIndexKept s t) :
    WithdrawalsCounted t := by
  intro capella
  rw [header, kept]
  exact counted capella

/-- A state whose block comes after the latest header has room for one more payload of withdrawals.

The index is that of any state that the block reaches with the index kept. -/
theorem WithdrawalsCounted.room {st t u : BeaconState preset fork} {block : BeaconBlock preset fork}
    (counted : WithdrawalsCounted st) (headed : processBlockHeader st block = .ok t)
    (kept : WithdrawalIndexKept st u) (capella : .shapella ≤ fork)
    (bounded : preset.MAX_WITHDRAWALS_PER_PAYLOAD.toNat * block.slot.toNat < 2 ^ 64) :
    (u.nextWithdrawalIndex capella).toNat + preset.MAX_WITHDRAWALS_PER_PAYLOAD.toNat < 2 ^ 64 := by
  obtain ⟨-, older, -⟩ := processBlockHeader_checks headed
  have before := counted capella
  have next : preset.MAX_WITHDRAWALS_PER_PAYLOAD.toNat * (st.latestBlockHeader.slot.toNat + 1) ≤
      preset.MAX_WITHDRAWALS_PER_PAYLOAD.toNat * block.slot.toNat :=
    Nat.mul_le_mul_left _ (UInt64.lt_iff_toNat_lt.mp older)
  rw [Nat.mul_add, Nat.mul_one] at next
  rw [kept]
  omega

/-! ## The parts of a block -/

theorem withdrawalIndexKept_depositRequest {s t : BeaconState preset fork} {electra : .pectra ≤ fork}
    {request : DepositRequest} (ok : processDepositRequest s electra request = .ok t) :
    WithdrawalIndexKept s t := by
  obtain ⟨-, -, -, _, _, rfl⟩ := depositRequest_ok ok
  rfl

/-- Each block operation keeps the next withdrawal index. -/
theorem withdrawalIndexOperationLaws :
    BlockOperationLaws config checks (WithdrawalIndexKept (preset := preset) (fork := fork)) where
  refl := WithdrawalIndexKept.refl
  trans := WithdrawalIndexKept.trans
  proposerSlashing := fun ok =>
    (stepKept_slashValidator (slashValidator_of_processProposerSlashing ok)).toIndex
  attesterSlashing := fun ok =>
    foldlM_slashIfSlashable_rel WithdrawalIndexKept WithdrawalIndexKept.refl (fun one two => one.trans two)
      (fun _ _ slashed => (stepKept_slashValidator slashed).toIndex)
      (foldlM_slashIfSlashable_of_processAttesterSlashing ok)
  attestation := fun ok => (stepKept_processAttestation ok).toIndex
  deposit := fun ok => (stepKept_processDeposit ok).toIndex
  initiateValidatorExit := fun ok => (stepKept_initiateValidatorExit ok).toIndex
  setValidatorAt := fun _ set _ _ => (stepKept_setValidatorAt set).toIndex
  executionRequests := fun ok =>
    processExecutionRequests_step_of WithdrawalIndexKept WithdrawalIndexKept.refl (fun one two => one.trans two)
      (fun ok => withdrawalIndexKept_depositRequest ok) (fun ok => withdrawalIndexKept_withdrawalRequest ok)
      (fun ok => withdrawalIndexKept_consolidationRequest ok) ok

/-- The withdrawals of a block move the index up by at most one payload of withdrawals. -/
theorem processWithdrawals_index {s t : BeaconState preset fork} {capella : .shapella ≤ fork}
    {payload : Until .glamsterdam fork (ExecutionPayload preset fork)}
    (computed : processWithdrawals s capella payload = .ok t) :
    (t.nextWithdrawalIndex capella).toNat ≤
      (s.nextWithdrawalIndex capella).toNat + preset.MAX_WITHDRAWALS_PER_PAYLOAD.toNat := by
  refine processWithdrawals_of
    (fun a b => (b.nextWithdrawalIndex capella).toNat ≤
      (a.nextWithdrawalIndex capella).toNat + preset.MAX_WITHDRAWALS_PER_PAYLOAD.toNat)
    (Nat.le_add_right _ _) (fun {expected} expectedOk applied => ?_) computed
  have size := getExpectedWithdrawals_size expectedOk
  unfold applyExpectedWithdrawals at applied
  simp only [bind_ok_iff] at applied
  obtain ⟨paid, paidOk, indexed, indexedOk, recorded, recordedOk, swept, sweptOk, last⟩ := applied
  have one : WithdrawalIndexKept s paid := by
    unfold applyWithdrawals at paidOk
    rw [← Array.foldlM_toList] at paidOk
    exact foldlM_ok_rel WithdrawalIndexKept WithdrawalIndexKept.refl (fun one two => one.trans two)
      (fun _ _ _ step => by rw [applyWithdrawal_eq step]; rfl) paidOk
  have two : (indexed.nextWithdrawalIndex capella).toNat ≤
      (s.nextWithdrawalIndex capella).toNat + preset.MAX_WITHDRAWALS_PER_PAYLOAD.toNat := by
    unfold updateNextWithdrawalIndex at indexedOk
    split at indexedOk
    · rename_i final found
      simp only [bind_ok_iff, liftArith, mapError_ok_iff, pure, Except.pure, Except.ok.injEq] at indexedOk
      obtain ⟨next, nextOk, rfl⟩ := indexedOk
      have sum := (addChecked_ok_iff.mp nextOk).2
      obtain ⟨i, inside, rfl⟩ := Array.getElem_of_mem (Array.mem_of_back? found)
      have place := getExpectedWithdrawals_index expectedOk i inside
      show next.toNat ≤ _
      rw [sum, place]
      simp only [UInt64.toNat_one]
      omega
    · cases indexedOk
      rw [one]
      exact Nat.le_add_right _ _
  have three : WithdrawalIndexKept indexed recorded := by
    by_cases gloas : .glamsterdam ≤ fork
    · simp only [gloas, ↓reduceDIte, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at recordedOk
      obtain ⟨_, written, rfl⟩ := recordedOk
      obtain ⟨_, rfl⟩ := updatePayloadExpectedWithdrawals_ok written
      rfl
    · simp only [gloas, ↓reduceDIte, pure, Except.pure, Except.ok.injEq] at recordedOk
      subst recordedOk
      exact WithdrawalIndexKept.refl _
  have four : WithdrawalIndexKept recorded swept := by
    by_cases gloas : .glamsterdam ≤ fork
    · have electra : .pectra ≤ fork := Nat.le_trans (by decide) gloas
      simp only [gloas, electra, ↓reduceDIte] at sweptOk
      unfold updateNextWithdrawalBuilderIndex at sweptOk
      dsimp only at sweptOk
      split at sweptOk
      · cases sweptOk
        rfl
      · obtain ⟨_, _, built⟩ := bind_ok_iff.mp sweptOk
        cases built
        rfl
    · simp only [gloas, ↓reduceDIte, pure, Except.pure, Except.ok.injEq] at sweptOk
      subst sweptOk
      unfold WithdrawalIndexKept
      split <;> rfl
  unfold updateNextWithdrawalValidatorIndex at last
  simp only [bind_ok_iff] at last
  obtain ⟨_, _, last⟩ := last
  split at last
  · cases last
  · cases last
    show (swept.nextWithdrawalIndex capella).toNat ≤ _
    rw [four, three]
    exact two

/-- The execution part of a block moves the index up by at most one payload of withdrawals. -/
theorem processBlockExecution_index {s t : BeaconState preset fork} {bellatrix : .bellatrix ≤ fork}
    {engine : ExecutionEngine preset fork} {body : BeaconBlockBody preset fork}
    (executed : processBlockExecution config checks engine s body bellatrix = .ok t) (capella : .shapella ≤ fork) :
    (t.nextWithdrawalIndex capella).toNat ≤
      (s.nextWithdrawalIndex capella).toNat + preset.MAX_WITHDRAWALS_PER_PAYLOAD.toNat := by
  -- The relation holds the index within its start or the start plus one payload, so that it is transitive.
  have raised := processBlockExecution_of_writes
    (fun a b => (b.nextWithdrawalIndex capella).toNat ≤ max (a.nextWithdrawalIndex capella).toNat
      ((s.nextWithdrawalIndex capella).toNat + preset.MAX_WITHDRAWALS_PER_PAYLOAD.toNat))
    (Nat.le_max_left _ _) (fun one two => by omega)
    (fun ok => Nat.le_trans (processWithdrawals_index ok) (Nat.le_max_right _ _))
    (fun _ _ => Nat.le_max_left _ _) executed
  omega

/-- A block moves the index up by at most one payload of withdrawals. -/
theorem processBlock_index {s t : BeaconState preset fork} {engine : ExecutionEngine preset fork}
    {block : BeaconBlock preset fork} (computed : processBlock config checks engine s block = .ok t)
    (capella : .shapella ≤ fork) :
    (t.nextWithdrawalIndex capella).toNat ≤
      (s.nextWithdrawalIndex capella).toNat + preset.MAX_WITHDRAWALS_PER_PAYLOAD.toNat := by
  obtain ⟨first, last, started, -, -, -, operated, synced⟩ :=
    processBlock_parts_of (fun _ _ => True) WithdrawalIndexKept WithdrawalIndexKept (fun _ => trivial)
      (fun ok => withdrawalIndexOperationLaws.processOperations ok) WithdrawalIndexKept.refl
      (fun ok => by obtain ⟨_, rfl⟩ := processSyncAggregate_eq ok; rfl) computed
  obtain ⟨run, rfl⟩ := started.exists_run
  have parented : WithdrawalIndexKept s run.parented := by
    by_cases gloas : .glamsterdam ≤ fork
    · exact withdrawalIndexKept_parentPayload (run.parentedOk gloas)
    · rw [run.parentedBefore (Nat.lt_of_not_le gloas)]
      exact WithdrawalIndexKept.refl _
  have headed : WithdrawalIndexKept run.parented run.headed := by
    obtain ⟨_, _, same⟩ := processBlockHeader_eq run.headedOk
    rw [same]
    rfl
  have executed := processBlockExecution_index (run.executedOk (Nat.le_trans (by decide) capella)) capella
  have revealed : WithdrawalIndexKept run.executed run.revealed := by
    obtain ⟨_, same⟩ := processRandao_eq run.revealedOk
    rw [same]
    rfl
  have voted : WithdrawalIndexKept run.revealed run.voted := by
    obtain ⟨-, -, rest⟩ := processEth1Data_eq run.votedOk
    exact congrArg (·.nextWithdrawalIndex) rest
  have before := parented.trans headed
  have after := (revealed.trans voted).trans (operated.trans synced)
  rw [after, ← before]
  exact executed

/-- A block keeps `WithdrawalsCounted`: its header is at a later slot than the one before. -/
theorem withdrawalsCounted_processBlock {s t : BeaconState preset fork} {engine : ExecutionEngine preset fork}
    {block : BeaconBlock preset fork} (computed : processBlock config checks engine s block = .ok t)
    (counted : WithdrawalsCounted s) : WithdrawalsCounted t := by
  intro capella
  obtain ⟨_, _, header⟩ := latestBlockHeader_processBlock computed
  obtain ⟨-, older, -⟩ := processBlock_parentRoot computed
  have raised := processBlock_index computed capella
  have before := counted capella
  have next : preset.MAX_WITHDRAWALS_PER_PAYLOAD.toNat * (s.latestBlockHeader.slot.toNat + 1) ≤
      preset.MAX_WITHDRAWALS_PER_PAYLOAD.toNat * block.slot.toNat :=
    Nat.mul_le_mul_left _ (UInt64.lt_iff_toNat_lt.mp older)
  rw [Nat.mul_add, Nat.mul_one] at next
  rw [header]
  show _ ≤ _ * block.slot.toNat
  omega

/-! ## Slots -/

/-- Each stage of an epoch keeps the next withdrawal index. -/
theorem withdrawalIndexKept_action {stage : EpochStage} {s t : BeaconState preset fork}
    (computed : action config checks stage s = .ok t) : WithdrawalIndexKept s t := by
  by_cases consolidations : stage = .pendingConsolidations
  · subst consolidations
    have edge := action_cases.mp computed
    simp only [Edge] at edge
    split at edge
    · simp only [processPendingConsolidations, bind_ok_iff, liftAccessor_ok, pure, Except.pure,
        Except.ok.injEq] at edge
      obtain ⟨_, _, ⟨passed, read⟩, pass, rfl⟩ := edge
      exact (passPendingConsolidations_of WithdrawalIndexKept WithdrawalIndexKept.refl
        (fun one two => one.trans two) (fun _ => True)
        (fun _ _ _ lowered raised =>
          ((stepKept_decreaseBalance lowered).toIndex).trans ((stepKept_increaseBalance raised).toIndex))
        (fun _ _ => trivial) pass).2
    · subst edge
      exact WithdrawalIndexKept.refl _
  by_cases voting : stage = .eth1Reset
  · subst voting
    have edge := action_cases.mp computed
    simp only [Edge] at edge
    simp only [processEth1DataReset, bind_ok_iff, liftAccessor_ok, liftArith, mapError_ok_iff] at edge
    obtain ⟨_, _, edge⟩ := edge
    split at edge
    · cases edge
    split at edge
    all_goals
      simp only [pure, Except.pure, Except.ok.injEq] at edge
      subst edge
      rfl
  · exact (epochKept_action consolidations voting computed).toIndex

/-- One slot keeps the next withdrawal index, with the epoch at its end when one is due. -/
theorem withdrawalIndexKept_advanceSlot {s t : BeaconState preset fork}
    (computed : advanceSlot config checks s = .ok t) : WithdrawalIndexKept s t := by
  obtain ⟨run, rfl⟩ := advanceSlot_steps computed
  obtain ⟨writes, cachedEq⟩ := processSlot_ok run.cachedOk
  have cached : WithdrawalIndexKept s run.cached := by
    rw [cachedEq]
    rfl
  show WithdrawalIndexKept s run.epoched
  obtain ⟨_, epochedOk⟩ | ⟨_, same⟩ := processEpochIfLastSlot_cases run.epochedOk
  · exact cached.trans ((processEpoch_trace epochedOk).transport WithdrawalIndexKept WithdrawalIndexKept.refl
      WithdrawalIndexKept.trans fun _ _ _ _ ok => withdrawalIndexKept_action ok)
  · rw [same]
    exact cached

/-! ## Upgrades -/

/-- A state at a later fork with the same header and index is counted too. -/
theorem WithdrawalsCounted.of_fields {other : Fork} {s : BeaconState preset fork} {t : BeaconState preset other}
    (counted : WithdrawalsCounted s) (header : t.latestBlockHeader = s.latestBlockHeader)
    (index : ∀ (later : .shapella ≤ other),
      (∃ capella : .shapella ≤ fork, t.nextWithdrawalIndex later = s.nextWithdrawalIndex capella) ∨
        t.nextWithdrawalIndex later = 0) :
    WithdrawalsCounted t := by
  intro later
  rw [header]
  rcases index later with ⟨capella, same⟩ | zero
  · rw [same]
    exact counted capella
  · rw [zero]
    exact Nat.zero_le _

/-- The upgrades due at a slot keep `CountedOk`. -/
theorem processUpgrades_countedOk {forked after : ForkedBeaconState preset}
    (computed : processUpgrades config checks forked = .ok after) (holds : CountedOk forked) : CountedOk after := by
  refine processUpgrades_induction (property := CountedOk) ?_ holds computed
  intro pre post held stepOk
  obtain ⟨preFork, preState⟩ := pre
  dsimp only [CountedOk] at held
  cases preFork
  all_goals
    simp only [upgradeNext, bind_ok_iff, pure, Except.pure, Except.ok.injEq, throw, throwThe,
      MonadExceptOf.throw, reduceCtorEq] at stepOk
  case phase0 =>
    obtain ⟨a, ok, rfl⟩ := stepOk
    exact fun later => absurd later (show ¬ Fork.shapella ≤ Fork.altair by decide)
  case altair =>
    subst stepOk
    exact fun later => absurd later (show ¬ Fork.shapella ≤ Fork.bellatrix by decide)
  case bellatrix =>
    subst stepOk
    exact held.of_fields rfl fun _ => .inr rfl
  case shapella =>
    subst stepOk
    exact held.of_fields rfl fun _ => .inl ⟨by decide, rfl⟩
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
    obtain ⟨-, -, -, header, -, index⟩ := kept
    exact held.of_fields header fun later => .inl ⟨by decide, congrFun index later⟩
  case pectra =>
    obtain ⟨a, ok, rfl⟩ := stepOk
    simp only [upgradeToFulu, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at ok
    obtain ⟨_, -, rfl⟩ := ok
    exact held.of_fields rfl fun _ => .inl ⟨by decide, rfl⟩
  case fusaka =>
    obtain ⟨a, ok, rfl⟩ := stepOk
    unfold upgradeToGloas at ok
    obtain ⟨root, -, rest⟩ := bind_ok_iff.mp ok
    obtain ⟨window, -, onboarded⟩ := bind_ok_iff.mp rest
    obtain ⟨⟨builders, pending, rfl⟩, -⟩ := onboardBuildersFromPendingDeposits_spec onboarded
    exact held.of_fields rfl fun _ => .inl ⟨by decide, rfl⟩

/-- One slot keeps `CountedOk`, with the upgrades due after it. -/
theorem advanceSlotAcross_countedOk {forked after : ForkedBeaconState preset}
    (computed : advanceSlotAcross config checks forked = .ok after) (holds : CountedOk forked) : CountedOk after := by
  obtain ⟨advanced, advancedOk, upgraded⟩ := bind_ok_iff.mp computed
  refine processUpgrades_countedOk upgraded (WithdrawalsCounted.of_kept holds ?_
    (withdrawalIndexKept_advanceSlot advancedOk))
  obtain ⟨_, _, header⟩ := advanceSlot_latestBlockHeader advancedOk
  show advanced.latestBlockHeader.slot = _
  rw [header]
  split <;> rfl

/-- A walk of slots keeps `CountedOk`. -/
theorem advanceSlotsAcross_countedOk :
    ∀ {count : Nat} {forked after : ForkedBeaconState preset},
      advanceSlotsAcross config checks count forked = .ok after → CountedOk forked → CountedOk after
  | 0, forked, after, computed, holds => by
    simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at computed
    exact computed ▸ holds
  | count + 1, forked, after, computed, holds => by
    simp only [advanceSlotsAcross, bind_ok_iff] at computed
    obtain ⟨next, nextOk, rest⟩ := computed
    exact advanceSlotsAcross_countedOk rest (advanceSlotAcross_countedOk nextOk holds)

/-- The slots before a block keep `CountedOk`, with the upgrades on the way. -/
theorem processSlotsAcross_countedOk {forked after : ForkedBeaconState preset} {slot : Consensus.Slot}
    (computed : processSlotsAcross config checks forked slot = .ok after) (holds : CountedOk forked) :
    CountedOk after := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at computed
  obtain ⟨_, _, advanced⟩ := computed
  exact advanceSlotsAcross_countedOk advanced holds

/-! ## Runs -/

/-- A run keeps `CountedOk`. -/
theorem Run.countedOk {first last : ForkedBeaconState preset} (holds : CountedOk first)
    (run : Run config checks first last) : CountedOk last := by
  induction run with
  | nil => exact holds
  | snoc pre step ih =>
    cases step with
    | slot computed => exact advanceSlotAcross_countedOk computed ih
    | block engine signed due applied =>
      obtain ⟨blockRun, rfl⟩ := applySignedBlock_steps applied
      exact withdrawalsCounted_processBlock blockRun.processedOk ih

/-- A genesis state is before Capella, where `CountedOk` says nothing. -/
theorem countedOk_of_genesis {g : ForkedBeaconState preset} (genesis : Genesis config checks g) : CountedOk g := by
  obtain ⟨hash, time, deposits, phase0, initialized⟩ := genesis
  intro capella
  rw [phase0] at capella
  exact absurd capella (by decide)

/-- Along a run from genesis, the next withdrawal index stays within the withdrawals of the slots so far. -/
theorem countedOk_of_genesis_run {g x : ForkedBeaconState preset} (genesis : Genesis config checks g)
    (run : Run config checks g x) : CountedOk x :=
  Run.countedOk (countedOk_of_genesis genesis) run

end LeanLh.Spec
