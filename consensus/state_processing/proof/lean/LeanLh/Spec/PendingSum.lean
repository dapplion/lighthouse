module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.AttestationCommittees
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.EpochTargetBefore
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.ListShuffle
public import LeanLh.Spec.QueuesFitWalk
public import LeanLh.Spec.QueuesKept
public import LeanLh.Spec.SlashValidator
public import LeanLh.Spec.StageScoresKept
public import LeanLh.Spec.StepKept
public import LeanLh.Spec.TargetKept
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
# The queued partial withdrawals of each validator sum below `2^64`

This file is a candidate for EthLib: it states and proves a fact about the spec alone.

`getPendingBalanceToWithdraw` sums the queued partial withdrawals of one validator, and fails at `2^64`.
A withdrawal request then adds the activation balance to that sum.
`PendingFits` says no such sum reaches `2^64`, with the activation balance added.
A withdrawal request keeps it: the new entry and the earlier ones are together at most the balance of the validator.
Every other step keeps the queue or drops entries from it.

It leans on `StepKept`, `QueuesKept` and `queuesKept_action` of `LeanStf.Refines`, which are also about the spec alone.

Source: `Upstream/PendingSum.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open Uint64 EpochStage EpochTrace

variable {preset : Preset} {fork : Fork} {checks : SignatureChecks} {config : Config}

/-- The Gwei that the queued partial withdrawals of a validator ask for. -/
def pendingWithdrawalSum (s : BeaconState preset fork) (electra : .pectra ≤ fork) (index : ValidatorIndex) : Nat :=
  (((s.pendingPartialWithdrawals electra).data.toList.filter (·.validatorIndex = index)).map (·.amount.toNat)).sum

/-- From Electra, the queued partial withdrawals of each validator, plus the activation balance, sum below `2^64`.

A withdrawal request adds the activation balance to that sum. -/
def PendingFits (s : BeaconState preset fork) (electra : .pectra ≤ fork) : Prop :=
  ∀ index, pendingWithdrawalSum s electra index + preset.MIN_ACTIVATION_BALANCE.toNat < 2 ^ 64

theorem PendingFits.of_queue {s t : BeaconState preset fork} {electra : .pectra ≤ fork}
    (same : t.pendingPartialWithdrawals = s.pendingPartialWithdrawals) (fits : PendingFits s electra) :
    PendingFits t electra := by
  intro index
  unfold pendingWithdrawalSum
  rw [same]
  exact fits index

theorem pendingFits_withdrawalRequest {s t : BeaconState preset fork} {electra : .pectra ≤ fork}
    {request : WithdrawalRequest} (ok : processWithdrawalRequest config s electra request = .ok t)
    (fits : PendingFits s electra) : PendingFits t electra := by
  unfold processWithdrawalRequest at ok
  simp only [bind, Except.bind, pure, Except.pure] at ok
  repeat' split at ok
  all_goals try first
    | (cases ok; exact fits)
    | cases ok
  · exact fits.of_queue (stepKept_initiateValidatorExit (liftAccessor_ok.mp ok)).partials
  · simp only [requestPartialWithdrawal, bind_ok_iff, liftAccessor_ok, pure, Except.pure] at ok
    obtain ⟨balance, balanceOk, kept, keptOk, ok⟩ := ok
    split at ok
    · simp only [bind_ok_iff, liftAccessor_ok, Except.ok.injEq] at ok
      obtain ⟨⟨churned, exitEpoch⟩, churnedOk, withdrawable, _, pending, appended, rfl⟩ := ok
      obtain ⟨run, ⟨⟩⟩ := computeExitEpochAndUpdateChurn_steps churnedOk
      have hdata := appendWithinLimit_data appended
      rename_i index _ _ _ _ _ _ _ owed owedOk _ above _
      intro target
      have owedEq := (getPendingBalanceToWithdraw_ok_iff.mp (liftAccessor_ok.mp owedOk)).2
      simp only [Bool.and_eq_true, decide_eq_true_eq] at above
      have below := UInt64.lt_iff_toNat_lt.mp above.2
      simp only [liftArith, mapError_ok_iff] at keptOk
      have keptEq := Uint64.addChecked_ok_iff.mp keptOk
      have least : ((balance - kept) ⊓ request.amount).toNat ≤ balance.toNat - kept.toNat := by
        have sub := UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (Nat.le_of_lt below))
        show (if balance - kept ≤ request.amount then balance - kept else request.amount).toNat ≤ _
        split
        · omega
        · rename_i more
          have := Nat.lt_of_not_le (mt UInt64.le_iff_toNat_le.mpr more)
          omega
      have old := fits target
      unfold pendingWithdrawalSum at old owedEq ⊢
      show ((pending.data.toList.filter _).map _).sum + _ < _
      rw [hdata]
      simp only [Array.toList_push, List.filter_append, List.map_append, List.sum_append]
      have limit := balance.toNat_lt
      by_cases same : index = target
      · subst same
        simp only [List.filter_cons, decide_true, ↓reduceIte, List.filter_nil, List.map_cons, List.map_nil,
          List.sum_cons, List.sum_nil, Nat.add_zero]
        show (List.map _ (List.filter _ (s.pendingPartialWithdrawals electra).data.toList)).sum + _ + _ < _
        omega
      · simp only [List.filter_cons, same, decide_false, Bool.false_eq_true, ↓reduceIte, List.filter_nil,
          List.map_nil, List.sum_nil, Nat.add_zero]
        exact old
    · cases ok
      exact fits

theorem pendingFits_depositRequest {s t : BeaconState preset fork} {electra : .pectra ≤ fork}
    {request : DepositRequest} (ok : processDepositRequest s electra request = .ok t)
    (fits : PendingFits s electra) : PendingFits t electra := by
  unfold processDepositRequest liftAccessor addPendingDeposit at ok
  simp only [bind_ok_iff, mapError_ok_iff, pure, Except.pure, Except.ok.injEq] at ok
  obtain ⟨a, -, rfl⟩ := ok
  have h : PendingFits (recordDepositRequestsStart s request.index) electra := by
    unfold recordDepositRequestsStart
    repeat' split
    all_goals exact fits
  exact h

theorem pendingFits_consolidationRequest {s t : BeaconState preset fork} {electra : .pectra ≤ fork}
    {request : ConsolidationRequest} (ok : processConsolidationRequest config s electra request = .ok t)
    (fits : PendingFits s electra) : PendingFits t electra := by
  unfold processConsolidationRequest at ok
  simp only [bind, Except.bind, pure, Except.pure] at ok
  repeat' split at ok
  all_goals try first
    | (cases ok; exact fits)
    | cases ok
  · have ok := liftAccessor_ok.mp ok
    obtain ⟨run, rfl⟩ := switchToCompoundingValidator_steps ok
    obtain ⟨_, switched⟩ := setValidator_ok run.switchedOk
    obtain ⟨_, queued⟩ := queueExcessActiveBalance_writes run.queuedOk
    rw [SwitchToCompoundingValidatorRun.result, queued, switched]
    exact fits
  · obtain ⟨run, rfl⟩ := queueConsolidation_steps ok
    obtain ⟨_, written⟩ := setValidator_ok run.writtenOk
    have queue : run.written.pendingPartialWithdrawals = s.pendingPartialWithdrawals := by
      rw [written]
      rfl
    exact fits.of_queue queue

/-- A step that keeps `PendingFits`. -/
def PendingStep (electra : .pectra ≤ fork) (s t : BeaconState preset fork) : Prop :=
  PendingFits s electra → PendingFits t electra

theorem QueuesKept.pending {s t : BeaconState preset fork} {electra : .pectra ≤ fork} (kept : QueuesKept s t) :
    PendingStep electra s t :=
  PendingFits.of_queue (congrArg Prod.fst kept)

/-- Each stage of an epoch keeps the queue of partial withdrawals. -/
theorem pendingStep_action {stage : EpochStage} {s t : BeaconState preset fork} (electra : .pectra ≤ fork)
    (computed : action config checks stage s = .ok t) : PendingStep electra s t := by
  by_cases consolidations : stage = .pendingConsolidations
  · subst consolidations
    intro fits
    have edge := action_cases.mp computed
    simp only [Edge] at edge
    split at edge
    · simp only [processPendingConsolidations, bind_ok_iff, liftAccessor_ok, pure, Except.pure,
        Except.ok.injEq] at edge
      obtain ⟨_, _, ⟨passed, read⟩, pass, rfl⟩ := edge
      have kept := (passPendingConsolidations_of QueuesKept QueuesKept.refl (fun one two => one.trans two)
        (fun _ => True)
        (fun _ _ _ lowered raised =>
          ((stepKept_decreaseBalance lowered).toQueues).trans ((stepKept_increaseBalance raised).toQueues))
        (fun _ _ => trivial) pass).2
      exact kept.pending (electra := electra) fits
    · exact absurd electra (by assumption)
  · exact (queuesKept_action consolidations computed).pending

/-- One slot keeps `PendingFits`, with the epoch at its end when one is due. -/
theorem advanceSlot_pendingFits {s t : BeaconState preset fork} (electra : .pectra ≤ fork)
    (computed : advanceSlot config checks s = .ok t) (fits : PendingFits s electra) : PendingFits t electra := by
  obtain ⟨run, rfl⟩ := advanceSlot_steps computed
  obtain ⟨writes, cachedEq⟩ := processSlot_ok run.cachedOk
  have cached : PendingFits run.cached electra := by
    rw [cachedEq]
    exact fits
  have epoched : PendingFits run.epoched electra := by
    obtain ⟨_, epochedOk⟩ | ⟨_, same⟩ := epochIfLast_cases run.epochedOk
    · exact (processEpoch_trace epochedOk).transport (PendingStep electra) (fun _ => id)
        (fun one two => two ∘ one) (fun _ _ _ _ ok => pendingStep_action electra ok) cached
    · rw [same]
      exact cached
  exact epoched

/-- `PendingFits` of a state at some fork, from Electra. -/
def PendingOk (forked : ForkedBeaconState preset) : Prop :=
  ∀ electra : .pectra ≤ forked.fork, PendingFits forked.state electra

theorem partials_queuePreActivation {s t : BeaconState preset fork} {electra : .pectra ≤ fork}
    {index : ValidatorIndex} (computed : queuePreActivation s electra index = .ok t) :
    t.pendingPartialWithdrawals = s.pendingPartialWithdrawals := by
  simp only [queuePreActivation, bind_ok_iff, liftAccessor_ok, pure, Except.pure, Except.ok.injEq] at computed
  obtain ⟨validator, found, _, -, _, -, _, set₁, _, set₂, rfl⟩ := computed
  exact (stepKept_setValidator set₂).partials.trans (stepKept_setBalance set₁).partials

theorem partials_queueCompoundingExcess {s t : BeaconState preset fork} {electra : .pectra ≤ fork}
    {index : Nat} (computed : queueCompoundingExcess s electra index = .ok t) :
    t.pendingPartialWithdrawals = s.pendingPartialWithdrawals := by
  unfold queueCompoundingExcess at computed
  split at computed
  · split at computed
    · obtain ⟨_, rfl⟩ := queueExcessActiveBalance_writes (liftAccessor_ok.mp computed)
      rfl
    · cases computed
      rfl
  · cases computed
    rfl

/-- The upgrade to Electra starts with no queued partial withdrawal. -/
theorem partials_upgradeToElectra {pre : BeaconState preset .dencun} {after : BeaconState preset .pectra}
    (computed : upgradeToElectra config pre = .ok after) (electra : .pectra ≤ Fork.pectra) :
    (after.pendingPartialWithdrawals electra).data = #[] := by
  simp only [upgradeToElectra, bind_ok_iff] at computed
  obtain ⟨_, -, _, -, _, -, _, -, middle, queued, compounded⟩ := computed
  have first := foldlM_ok_rel (fun s t : BeaconState preset .pectra =>
      t.pendingPartialWithdrawals = s.pendingPartialWithdrawals) (fun _ => rfl) (fun one two => two.trans one)
    (fun _ _ _ step => partials_queuePreActivation step) queued
  have second := foldlM_ok_rel (fun s t : BeaconState preset .pectra =>
      t.pendingPartialWithdrawals = s.pendingPartialWithdrawals) (fun _ => rfl) (fun one two => two.trans one)
    (fun _ _ _ step => partials_queueCompoundingExcess step) compounded
  rw [second, first]
  rfl

theorem upgradeToElectra_pendingFits {pre : BeaconState preset .dencun} {after : BeaconState preset .pectra}
    (computed : upgradeToElectra config pre = .ok after) : PendingFits after (by decide) := by
  intro index
  unfold pendingWithdrawalSum
  rw [partials_upgradeToElectra computed]
  show 0 + _ < _
  have := preset.MIN_ACTIVATION_BALANCE.toNat_lt
  omega

/-- The upgrades due at a slot keep `PendingOk`. -/
theorem processUpgrades_pendingOk {forked after : ForkedBeaconState preset}
    (computed : processUpgrades config checks forked = .ok after) (holds : PendingOk forked) : PendingOk after := by
  refine processUpgrades_induction (property := PendingOk) ?_ holds computed
  intro pre post held stepOk
  obtain ⟨preFork, preState⟩ := pre
  dsimp only [PendingOk] at held
  cases preFork
  all_goals
    simp only [upgradeNext, bind_ok_iff, pure, Except.pure, Except.ok.injEq, throw, throwThe,
      MonadExceptOf.throw, reduceCtorEq] at stepOk
  case phase0 =>
    obtain ⟨a, ok, rfl⟩ := stepOk
    exact fun electra => absurd electra (show ¬ Fork.pectra ≤ Fork.altair by decide)
  case altair =>
    subst stepOk
    exact fun electra => absurd electra (show ¬ Fork.pectra ≤ Fork.bellatrix by decide)
  case bellatrix =>
    subst stepOk
    exact fun electra => absurd electra (show ¬ Fork.pectra ≤ Fork.shapella by decide)
  case shapella =>
    subst stepOk
    exact fun electra => absurd electra (show ¬ Fork.pectra ≤ Fork.dencun by decide)
  case dencun =>
    obtain ⟨a, ok, rfl⟩ := stepOk
    exact fun _ => upgradeToElectra_pendingFits ok
  case pectra =>
    obtain ⟨a, ok, rfl⟩ := stepOk
    simp only [upgradeToFulu, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at ok
    obtain ⟨_, -, rfl⟩ := ok
    exact fun _ index => held (show Fork.pectra ≤ Fork.pectra by decide) index
  case fusaka =>
    obtain ⟨a, ok, rfl⟩ := stepOk
    unfold upgradeToGloas at ok
    obtain ⟨root, -, rest⟩ := bind_ok_iff.mp ok
    obtain ⟨window, -, onboarded⟩ := bind_ok_iff.mp rest
    obtain ⟨⟨builders, pending, rfl⟩, -⟩ := onboardBuildersFromPendingDeposits_spec onboarded
    exact fun _ index => held (show Fork.pectra ≤ Fork.fusaka by decide) index
  case glamsterdam =>
    obtain ⟨a, ok, rfl⟩ := stepOk
    obtain rfl := upgradeToHeze_ok_iff.mp ok
    exact fun _ index => held (show Fork.pectra ≤ Fork.glamsterdam by decide) index

/-- A walk of slots keeps `PendingOk`. -/
theorem advanceSlotsAcross_pendingOk :
    ∀ {count : Nat} {forked after : ForkedBeaconState preset},
      advanceSlotsAcross config checks count forked = .ok after → PendingOk forked → PendingOk after
  | 0, forked, after, computed, holds => by
    simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at computed
    exact computed ▸ holds
  | count + 1, forked, after, computed, holds => by
    simp only [advanceSlotsAcross, bind_ok_iff] at computed
    obtain ⟨next, nextOk, rest⟩ := computed
    obtain ⟨advanced, advancedOk, upgraded⟩ := bind_ok_iff.mp nextOk
    have stepped : PendingOk ⟨forked.fork, advanced⟩ := fun electra =>
      advanceSlot_pendingFits electra advancedOk (holds electra)
    exact advanceSlotsAcross_pendingOk rest (processUpgrades_pendingOk upgraded stepped)

/-- The slots before a block keep `PendingOk`, with the upgrades on the way. -/
theorem processSlotsAcross_pendingOk {forked after : ForkedBeaconState preset} {slot : Consensus.Slot}
    (computed : processSlotsAcross config checks forked slot = .ok after) (holds : PendingOk forked) :
    PendingOk after := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at computed
  obtain ⟨_, _, advanced⟩ := computed
  exact advanceSlotsAcross_pendingOk advanced holds

/-- The withdrawals keep `PendingFits`: they only drop a prefix of the partial withdrawals. -/
theorem pendingStep_processWithdrawals {s t : BeaconState preset fork} {capella : .shapella ≤ fork}
    (electra : .pectra ≤ fork) {payload : Until .glamsterdam fork (ExecutionPayload preset fork)}
    (computed : processWithdrawals s capella payload = .ok t) : PendingStep electra s t :=
  processWithdrawals_of (PendingStep electra) (fun fits => fits) (fun _ applied =>
    applyExpectedWithdrawals_of_updates (PendingStep electra) (fun _ => id) (fun one two => two ∘ one)
      (fun step => QueuesKept.pending (by rw [applyWithdrawal_eq step]; rfl)) (fun _ _ => QueuesKept.pending rfl)
      (fun _ _ _ => QueuesKept.pending rfl) (fun _ _ _ _ => QueuesKept.pending rfl)
      (fun _ _ => QueuesKept.pending rfl) (fun _ _ => QueuesKept.pending rfl)
      (fun s _ count fits index => by
        refine Nat.lt_of_le_of_lt ?_ (fits index)
        unfold pendingWithdrawalSum updatePendingPartialWithdrawals
        simp only [Array.toList_extract, List.extract_eq_take_drop]
        exact Nat.add_le_add_right (List.Sublist.sum_le_sum
          ((((List.take_sublist _ _).trans (List.drop_sublist _ _)).filter _).map _) fun _ _ => Nat.zero_le _) _)
      applied) computed

/-- The payload of the parent keeps `PendingFits`. -/
theorem pendingStep_parentPayload {s t : BeaconState preset fork} {gloas : .glamsterdam ≤ fork}
    {body : BeaconBlockBody preset fork} (electra : .pectra ≤ fork)
    (ok : processParentExecutionPayload config checks s gloas body = .ok t) : PendingStep electra s t := by
  intro fits
  rcases processParentExecutionPayload_ok ok with ⟨-, -, rfl⟩ |
    ⟨-, settled, deposited, withdrawn, consolidated, builderDeposited, exited, bits, hs, hd, hw, hc, hb, he, -, rfl⟩
  · exact fits
  have h0 : PendingFits settled electra := by
    rw [settleParentPayment_eq hs]
    exact fits
  have h1 : PendingFits deposited electra :=
    foldlM_ok_invariant (PendingFits · electra) (fun _ _ _ h ok => pendingFits_depositRequest ok h) h0 hd
  have h2 : PendingFits withdrawn electra :=
    foldlM_ok_invariant (PendingFits · electra) (fun _ _ _ h ok => pendingFits_withdrawalRequest ok h) h1 hw
  have h3 : PendingFits consolidated electra :=
    foldlM_ok_invariant (PendingFits · electra) (fun _ _ _ h ok => pendingFits_consolidationRequest ok h) h2 hc
  have hkeep : ∀ {u u' : BeaconState preset fork}, (∃ b, u' = { u with builders := b }) →
      PendingFits u electra → PendingFits u' electra := by
    rintro u u' ⟨b, rfl⟩ h
    exact h
  have h4 := foldlM_ok_invariant (PendingFits · electra)
    (fun _ _ _ h ok => hkeep (processBuilderDepositRequest_builders ok) h) h3 hb
  have h5 := foldlM_ok_invariant (PendingFits · electra)
    (fun _ _ _ h ok => hkeep (processBuilderExitRequest_builders ok) h) h4 he
  exact h5

/-- Each block operation keeps `PendingFits`. -/
theorem pendingOperationLaws (electra : .pectra ≤ fork) :
    BlockOperationLaws config checks (PendingStep (preset := preset) (fork := fork) electra) where
  refl := fun _ => id
  trans := fun one two => two ∘ one
  proposerSlashing := fun ok =>
    ((stepKept_slashValidator (slashValidator_of_processProposerSlashing ok)).toQueues).pending
  attesterSlashing := fun ok =>
    (foldlM_slashIfSlashable_rel QueuesKept QueuesKept.refl (fun one two => one.trans two)
      (fun _ _ slashed => (stepKept_slashValidator slashed).toQueues)
      (foldlM_slashIfSlashable_of_processAttesterSlashing ok)).pending
  attestation := fun ok => ((stepKept_processAttestation ok).toQueues).pending
  deposit := fun ok => ((stepKept_processDeposit ok).toQueues).pending
  initiateValidatorExit := fun ok => ((stepKept_initiateValidatorExit ok).toQueues).pending
  setValidatorAt := fun _ set _ _ => ((stepKept_setValidatorAt set).toQueues).pending
  executionRequests := fun ok =>
    processExecutionRequests_step_of (PendingStep electra) (fun _ => id) (fun one two => two ∘ one)
      (fun ok => pendingFits_depositRequest ok) (fun ok => pendingFits_withdrawalRequest ok)
      (fun ok => pendingFits_consolidationRequest ok) ok

/-- A change of BLS credentials keeps `PendingFits`. -/
theorem pendingFits_blsChange {s t : BeaconState preset fork} {signed : SignedBLSToExecutionChange}
    (electra : .pectra ≤ fork) (ok : processBlsToExecutionChange config checks s signed = .ok t)
    (fits : PendingFits s electra) : PendingFits t electra :=
  PendingFits.of_queue (by rw [processBlsToExecutionChange_frame ok]) fits

/-- Each step of a block before its operations keeps `PendingFits`. -/
theorem pendingInputLaws (electra : .pectra ≤ fork) :
    BlockInputLaws config checks (PendingStep (preset := preset) (fork := fork) electra) where
  refl := fun _ => id
  trans := fun one two => two ∘ one
  parentPayload := fun paid => pendingStep_parentPayload electra paid
  header := fun headed => by
    obtain ⟨_, _, rfl⟩ := processBlockHeader_eq headed
    exact QueuesKept.pending rfl
  execution := fun executed =>
    processBlockExecution_of_writes (PendingStep electra) (fun fits => fits) (fun one two => two ∘ one)
      (pendingStep_processWithdrawals electra) (fun _ _ => QueuesKept.pending rfl) executed
  randao := fun revealed => by
    obtain ⟨_, rfl⟩ := processRandao_eq revealed
    exact QueuesKept.pending rfl
  eth1 := fun voted => by
    obtain ⟨_, _, rest⟩ := processEth1Data_eq voted
    rw [← rest]
    exact QueuesKept.pending rfl

/-- A block keeps `PendingFits`, from Electra. -/
theorem pendingFits_processBlock {s t : BeaconState preset fork} {engine : ExecutionEngine preset fork}
    {block : BeaconBlock preset fork} (electra : .pectra ≤ fork)
    (computed : processBlock config checks engine s block = .ok t) (fits : PendingFits s electra) :
    PendingFits t electra :=
  (pendingOperationLaws electra).processBlock (fun started => (pendingInputLaws electra).walk started)
    (fun synced => by obtain ⟨_, rfl⟩ := processSyncAggregate_eq synced; exact QueuesKept.pending rfl) computed fits

/-- The slashings, the attestations and the first voluntary exits of a block keep `PendingFits`. -/
theorem pendingFits_exits {u v x : BeaconState preset fork} {body : BeaconBlockBody preset fork}
    {parentSlot : Consensus.Slot} {count : Nat} (electra : .pectra ≤ fork)
    (reached : body.proposerSlashings.data.toList.foldlM (processProposerSlashing config checks) u >>=
      body.attesterSlashings.data.toList.foldlM (processAttesterSlashing config checks) >>=
      body.attestations.data.toList.foldlM (fun st a => processAttestation config checks st parentSlot a) = .ok v)
    (exited : (body.voluntaryExits.data.toList.take count).foldlM (processVoluntaryExit config checks) v = .ok x)
    (fits : PendingFits u electra) : PendingFits x electra := by
  have laws := pendingOperationLaws (config := config) (checks := checks) (preset := preset) electra
  simp only [bind_ok_iff] at reached
  obtain ⟨_, ⟨_, proposersOk, attestersOk⟩, attestedOk⟩ := reached
  have proposed := foldlM_ok_rel _ laws.refl laws.trans (fun _ _ _ ok => laws.proposerSlashing ok) proposersOk
  have slashed := foldlM_ok_rel _ laws.refl laws.trans (fun _ _ _ ok => laws.attesterSlashing ok) attestersOk
  have attested := foldlM_ok_rel _ laws.refl laws.trans (fun _ _ _ ok => laws.attestation ok) attestedOk
  have left := foldlM_ok_rel _ laws.refl laws.trans
    (fun _ _ _ ok => laws.initiateValidatorExit (processVoluntaryExit_initiates ok)) exited
  exact left (attested (slashed (proposed fits)))

/-- The header, the execution part, the RANDAO reveal and the eth1 vote of a block keep `PendingFits`. -/
theorem pendingFits_input {st t u : BeaconState preset fork} {engine : ExecutionEngine preset fork}
    {block : BeaconBlock preset fork} {bellatrix : .bellatrix ≤ fork} {early : fork < .hegota}
    (electra : .pectra ≤ fork) (headed : processBlockHeader st block = .ok t)
    (reached : processBlockExecution config checks engine t block.body bellatrix >>=
      (fun t => processRandao config checks t block.body) >>=
      (fun t => processEth1Data early t block.body) = .ok u)
    (fits : PendingFits st electra) : PendingFits u electra := by
  have laws := pendingInputLaws (config := config) (checks := checks) (preset := preset) electra
  simp only [bind_ok_iff] at reached
  obtain ⟨_, ⟨_, executed, revealed⟩, voted⟩ := reached
  exact laws.eth1 voted (laws.randao revealed (laws.execution executed (laws.header headed fits)))

/-- One slot keeps `PendingOk`, with the upgrades due after it. -/
theorem advanceSlotAcross_pendingOk {forked after : ForkedBeaconState preset}
    (computed : advanceSlotAcross config checks forked = .ok after) (holds : PendingOk forked) : PendingOk after := by
  obtain ⟨advanced, advancedOk, upgraded⟩ := bind_ok_iff.mp computed
  exact processUpgrades_pendingOk upgraded fun electra => advanceSlot_pendingFits electra advancedOk (holds electra)

/-- A run keeps `PendingOk`. -/
theorem Run.pendingOk {first last : ForkedBeaconState preset} (holds : PendingOk first)
    (run : Run config checks first last) : PendingOk last := by
  induction run with
  | nil => exact holds
  | snoc pre step ih =>
    cases step with
    | slot computed => exact advanceSlotAcross_pendingOk computed ih
    | block engine signed due applied =>
      obtain ⟨blockRun, rfl⟩ := applySignedBlock_steps applied
      exact fun electra => pendingFits_processBlock electra blockRun.processedOk (ih electra)

/-- Along a run from genesis, the queued partial withdrawals of each validator sum below `2^64`.

A genesis state is at Phase 0, where there is no queue. -/
theorem pendingOk_of_genesis_run {g x : ForkedBeaconState preset} (genesis : Genesis config checks g)
    (run : Run config checks g x) : PendingOk x :=
  Run.pendingOk (fun electra => absurd (genesis.phase0 ▸ electra) (by decide)) run

end LeanLh.Spec
