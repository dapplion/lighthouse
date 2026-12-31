module

public import LeanLh.Spec.ApplyParentPayload
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.HeaderFrame
public import LeanLh.Spec.HeaderOrder
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.QueuesFit
public import EthLib.Base.Proofs.ByteOrder
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Containers.Misc
public import EthLib.Consensus.Proofs.ForkSchedule
public import EthLib.Consensus.Proofs.Participation
public import EthLib.Consensus.Proofs.Shuffle
public import EthLib.Consensus.Proofs.ShufflePermutation
public import EthLib.Consensus.Proofs.Signing
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.AttesterSlashingEpoch
public import EthLib.Consensus.Proofs.Transition.Block
public import EthLib.Consensus.Proofs.Transition.BuilderPayments
public import EthLib.Consensus.Proofs.Transition.BuilderRequests
public import EthLib.Consensus.Proofs.Transition.EffectiveKept
public import EthLib.Consensus.Proofs.Transition.EpochDecomposition
public import EthLib.Consensus.Proofs.Transition.EpochJustification
public import EthLib.Consensus.Proofs.Transition.EpochParticipation
public import EthLib.Consensus.Proofs.Transition.EpochPending
public import EthLib.Consensus.Proofs.Transition.EpochReads
public import EthLib.Consensus.Proofs.Transition.EpochUpdates
public import EthLib.Consensus.Proofs.Transition.FfgStake
public import EthLib.Consensus.Proofs.Transition.ForkBoundary
public import EthLib.Consensus.Proofs.Transition.InactivityLeakVoter
public import EthLib.Consensus.Proofs.Transition.Invariants
public import EthLib.Consensus.Proofs.Transition.Operations
public import EthLib.Consensus.Proofs.Transition.PayloadInputs
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.Requests
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.SyncAggregate
public import EthLib.Consensus.Proofs.Transition.Totality.Bound
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.PotentialSteps
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proofs.Transition.Totality.SlashValidator
public import EthLib.Consensus.Proofs.Transition.Totality.SupplyBlock
public import EthLib.Consensus.Proofs.Transition.Upgrade
public import EthLib.Consensus.Proofs.Transition.Withdrawals
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.BuilderRequests
public import EthLib.Consensus.Transition.ParentPayload
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# What the payload of the parent keeps

`ParentPayloadFrame` collects the bounds that the later steps of a Gloas block need.
`parentPayloadFrame_at` proves it of `processParentExecutionPayloadAt`.

Source: `Refines/ParentPayloadFrame.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

variable {fork : Fork}

theorem builderWithdrawals_initiateValidatorExit {config : Config} {s t : BeaconState Preset.mainnet fork}
    {index : ValidatorIndex} (ok : initiateValidatorExit config s index = .ok t) : t.builderPendingWithdrawals = s.builderPendingWithdrawals := by
  obtain ⟨_, _, ⟨_, rfl⟩ | ⟨_, _, _, _, queue, _, set⟩⟩ := initiateValidatorExit_ok ok
  · rfl
  · obtain ⟨_, _, rfl⟩ := exitEpochAndUpdateChurnAtFork_eq queue
    obtain ⟨_, rfl⟩ := setValidator_ok set
    rfl

theorem builderWithdrawals_depositRequest {s t : BeaconState Preset.mainnet fork} {electra : .pectra ≤ fork}
    {request : DepositRequest} (ok : processDepositRequest s electra request = .ok t) : t.builderPendingWithdrawals = s.builderPendingWithdrawals := by
  unfold processDepositRequest liftAccessor addPendingDeposit at ok
  simp only [bind_ok_iff, mapError_ok_iff, pure, Except.pure, Except.ok.injEq] at ok
  obtain ⟨a, -, rfl⟩ := ok
  show (recordDepositRequestsStart s request.index).builderPendingWithdrawals = s.builderPendingWithdrawals
  unfold recordDepositRequestsStart
  repeat' split
  all_goals rfl

theorem builderWithdrawals_withdrawalRequest {config : Config} {s t : BeaconState Preset.mainnet fork}
    {electra : .pectra ≤ fork} {request : WithdrawalRequest}
    (ok : processWithdrawalRequest config s electra request = .ok t) : t.builderPendingWithdrawals = s.builderPendingWithdrawals := by
  unfold processWithdrawalRequest at ok
  simp only [bind, Except.bind, pure, Except.pure] at ok
  repeat' split at ok
  all_goals try first
    | (cases ok; rfl)
    | cases ok
  · exact builderWithdrawals_initiateValidatorExit (liftAccessor_ok.mp ok)
  · simp only [requestPartialWithdrawal, bind_ok_iff, liftAccessor_ok, pure, Except.pure] at ok
    obtain ⟨_, _, _, _, ok⟩ := ok
    split at ok
    · simp only [bind_ok_iff, liftAccessor_ok, Except.ok.injEq] at ok
      obtain ⟨⟨_, _⟩, churned, _, _, pending, appended, rfl⟩ := ok
      obtain ⟨run, ⟨⟩⟩ := computeExitEpochAndUpdateChurn_steps churned
      rfl
    · cases ok
      rfl

theorem builderWithdrawals_consolidationRequest {config : Config} {s t : BeaconState Preset.mainnet fork}
    {electra : .pectra ≤ fork} {request : ConsolidationRequest}
    (ok : processConsolidationRequest config s electra request = .ok t) : t.builderPendingWithdrawals = s.builderPendingWithdrawals := by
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
    show run.written.builderPendingWithdrawals = s.builderPendingWithdrawals
    rw [written]
    rfl

theorem foldlM_measure_le {α : Type} {f : BeaconState Preset.mainnet fork → α → Except TransitionError (BeaconState Preset.mainnet fork)}
    (m : BeaconState Preset.mainnet fork → Nat) (hstep : ∀ s a t, f s a = .ok t → m t ≤ m s + 1) (l : List α)
    {s t : BeaconState Preset.mainnet fork} (ok : l.foldlM f s = .ok t) : m t ≤ m s + l.length := by
  induction l generalizing s with
  | nil =>
    cases ok
    exact Nat.le_refl _
  | cons a l ih =>
    simp only [List.foldlM_cons, bind_ok_iff] at ok
    obtain ⟨u, hu, ok⟩ := ok
    have h1 := hstep s a u hu
    have h2 := ih ok
    simp only [List.length_cons]
    omega

theorem builders_size_builderDepositRequest {config : Config} {checks : SignatureChecks}
    {s t : BeaconState Preset.mainnet fork} {gloas : .glamsterdam ≤ fork} {request : BuilderDepositRequest}
    (ok : processBuilderDepositRequest config checks s gloas request = .ok t) :
    (t.builders gloas).data.size ≤ (s.builders gloas).data.size + 1 := by
  unfold processBuilderDepositRequest addBuilderToRegistry at ok
  simp only [bind, Except.bind, pure, Except.pure] at ok
  repeat' split at ok
  all_goals first
    | (cases ok; done)
    | (cases ok; simp [BeaconState.putBuilder])

theorem builders_size_builderExitRequest {config : Config} {s t : BeaconState Preset.mainnet fork}
    {gloas : .glamsterdam ≤ fork} {request : BuilderExitRequest}
    (ok : processBuilderExitRequest config s gloas request = .ok t) :
    (t.builders gloas).data.size = (s.builders gloas).data.size := by
  rcases processBuilderExitRequest_cases ok with rfl | ⟨_, _, _, _, _, exited⟩
  · rfl
  simp only [initiateBuilderExit, bind_ok_iff] at exited
  obtain ⟨_, _, _, _, set⟩ := exited
  obtain ⟨_, rfl⟩ := setBuilder_ok set
  simp [BeaconState.putBuilder]

/-- The bounds that the later steps of a Gloas block need, across the payload of the parent. -/
structure ParentPayloadFrame (s t : BeaconState Preset.mainnet fork) (gloas : .glamsterdam ≤ fork) (deposits : Nat) :
    Prop where
  slot : t.slot = s.slot
  sizes : SameSizes s t
  fit : QueuesFit s (Nat.le_trans (by decide) gloas) → QueuesFit t (Nat.le_trans (by decide) gloas)
  builderWithdrawals : (t.builderPendingWithdrawals gloas).data.size ≤ (s.builderPendingWithdrawals gloas).data.size + 1
  builders : (t.builders gloas).data.size ≤ (s.builders gloas).data.size + deposits

theorem settleParentPayment_builderWithdrawals {s t : BeaconState Preset.mainnet fork} {gloas : .glamsterdam ≤ fork}
    (ok : settleParentPayment s gloas = .ok t) :
    (t.builderPendingWithdrawals gloas).data.size ≤ (s.builderPendingWithdrawals gloas).data.size + 1 := by
  unfold settleParentPayment at ok
  split at ok
  · have ok := liftAccessor_ok.mp ok
    unfold settleBuilderPayment at ok
    dsimp only at ok
    split at ok
    · cases ok
      show (if _ then _ else _ : _root_.Array BuilderPendingWithdrawal).size ≤ _
      split
      · simp
      · omega
    · cases ok
  · dsimp only at ok
    split at ok
    · cases ok
      simp
    · cases ok
      omega

/-- The invariant of the request loops: sizes, queue bounds and the two builder fields. -/
def RequestLoopKept (s base : BeaconState Preset.mainnet fork) (gloas : .glamsterdam ≤ fork)
    (u : BeaconState Preset.mainnet fork) : Prop :=
  SameSizes s u ∧ (QueuesFit s (Nat.le_trans (by decide) gloas) → QueuesFit u (Nat.le_trans (by decide) gloas)) ∧
    u.builderPendingWithdrawals = base.builderPendingWithdrawals ∧ u.builders = base.builders

theorem parentPayloadFrame {config : Config} {checks : SignatureChecks} {s t : BeaconState Preset.mainnet fork}
    {gloas : .glamsterdam ≤ fork} {body : BeaconBlockBody Preset.mainnet fork}
    (ok : processParentExecutionPayload config checks s gloas body = .ok t) :
    ParentPayloadFrame s t gloas ((body.parentExecutionRequests gloas).builderDeposits gloas).data.size := by
  have electra : Fork.pectra ≤ fork := Nat.le_trans (by decide) gloas
  have hslot := (payloadInputs_processParentExecutionPayload (after := t) ok).slot
  rcases processParentExecutionPayload_ok ok with ⟨-, -, rfl⟩ |
    ⟨-, settled, deposited, withdrawn, consolidated, builderDeposited, exited, bits, hs, hd, hw, hc, hb, he, -, rfl⟩
  · exact ⟨rfl, SameSizes.refl _, id, Nat.le_succ _, Nat.le_add_right _ _⟩
  have heq := settleParentPayment_eq hs
  have hbw := settleParentPayment_builderWithdrawals hs
  have h0 : RequestLoopKept s settled gloas settled := by
    refine ⟨?_, ?_, rfl, rfl⟩
    · rw [heq]
      exact ⟨rfl, rfl⟩
    · intro fit
      rw [heq]
      exact fit
  have h1 : RequestLoopKept s settled gloas deposited :=
    foldlM_ok_invariant (RequestLoopKept s settled gloas) (fun u _ u' h ok => by
      obtain ⟨-, hv, hbal, -⟩ := depositRequest_ok ok
      exact ⟨h.1.trans ⟨by rw [hv], by rw [hbal]⟩, fun fit => queuesFit_depositRequest ok (h.2.1 fit),
        (builderWithdrawals_depositRequest ok).trans h.2.2.1, (builders_depositRequest ok).trans h.2.2.2⟩) h0 hd
  have h2 : RequestLoopKept s settled gloas withdrawn :=
    foldlM_ok_invariant (RequestLoopKept s settled gloas) (fun u _ u' h ok =>
      ⟨h.1.trans (sameSizes_processWithdrawalRequest ok), fun fit => queuesFit_withdrawalRequest ok (h.2.1 fit),
        (builderWithdrawals_withdrawalRequest ok).trans h.2.2.1, (builders_withdrawalRequest ok).trans h.2.2.2⟩) h1 hw
  have h3 : RequestLoopKept s settled gloas consolidated :=
    foldlM_ok_invariant (RequestLoopKept s settled gloas) (fun u _ u' h ok =>
      ⟨h.1.trans (sameSizes_processConsolidationRequest ok), fun fit => queuesFit_consolidationRequest ok (h.2.1 fit),
        (builderWithdrawals_consolidationRequest ok).trans h.2.2.1,
        (builders_consolidationRequest ok).trans h.2.2.2⟩) h2 hc
  have hkeep : ∀ {u u' : BeaconState Preset.mainnet fork}, (∃ b, u' = { u with builders := b }) →
      (SameSizes s u ∧ (QueuesFit s electra → QueuesFit u electra) ∧
        u.builderPendingWithdrawals = settled.builderPendingWithdrawals) →
      (SameSizes s u' ∧ (QueuesFit s electra → QueuesFit u' electra) ∧
        u'.builderPendingWithdrawals = settled.builderPendingWithdrawals) := by
    rintro u u' ⟨b, rfl⟩ h
    exact h
  have h4 := foldlM_ok_invariant (fun u => SameSizes s u ∧ (QueuesFit s electra → QueuesFit u electra) ∧
      u.builderPendingWithdrawals = settled.builderPendingWithdrawals)
    (fun u _ u' h ok => hkeep (processBuilderDepositRequest_builders ok) h) ⟨h3.1, h3.2.1, h3.2.2.1⟩ hb
  have h5 := foldlM_ok_invariant (fun u => SameSizes s u ∧ (QueuesFit s electra → QueuesFit u electra) ∧
      u.builderPendingWithdrawals = settled.builderPendingWithdrawals)
    (fun u _ u' h ok => hkeep (processBuilderExitRequest_builders ok) h) h4 he
  have hn4 : (builderDeposited.builders gloas).data.size ≤ (consolidated.builders gloas).data.size +
      ((body.parentExecutionRequests gloas).builderDeposits gloas).data.toList.length :=
    foldlM_measure_le (fun u => (u.builders gloas).data.size)
      (fun _ _ _ ok => builders_size_builderDepositRequest ok) _ hb
  have hn5 : (exited.builders gloas).data.size = (builderDeposited.builders gloas).data.size :=
    foldlM_ok_invariant (fun u => (u.builders gloas).data.size = (builderDeposited.builders gloas).data.size)
      (fun _ _ _ h ok => (builders_size_builderExitRequest ok).trans h) rfl he
  refine ⟨hslot, h5.1, h5.2.1, ?_, ?_⟩
  · show (exited.builderPendingWithdrawals gloas).data.size ≤ _
    rw [h5.2.2]
    exact hbw
  · show (exited.builders gloas).data.size ≤ _
    rw [hn5]
    rw [h3.2.2.2, settleParentPayment_builders hs, Array.length_toList] at hn4
    exact hn4

theorem parentPayloadFrame_at {config : Config} {checks : SignatureChecks} {s t : BeaconState Preset.mainnet fork}
    {gloas : .glamsterdam ≤ fork} {body : BeaconBlockBody Preset.mainnet fork} {parentSlot : Consensus.Slot}
    (ok : processParentExecutionPayloadAt config checks s gloas body parentSlot = .ok t) :
    ParentPayloadFrame s t gloas ((body.parentExecutionRequests gloas).builderDeposits gloas).data.size := by
  have frame := parentPayloadFrame
    (processParentExecutionPayloadAt_ok ok { s.latestBlockHeader with slot := parentSlot } rfl).1
  exact ⟨frame.slot, frame.sizes, frame.fit, frame.builderWithdrawals, frame.builders⟩

theorem participationKept_depositRequest {s t : BeaconState Preset.mainnet fork} {electra : .pectra ≤ fork}
    {request : DepositRequest} (ok : processDepositRequest s electra request = .ok t) : ParticipationKept s t := by
  unfold processDepositRequest liftAccessor addPendingDeposit at ok
  simp only [bind_ok_iff, mapError_ok_iff, pure, Except.pure, Except.ok.injEq] at ok
  obtain ⟨a, -, rfl⟩ := ok
  show ParticipationKept s (recordDepositRequestsStart s request.index)
  unfold recordDepositRequestsStart
  repeat' split
  all_goals exact ⟨rfl, rfl⟩

theorem participationKept_withdrawalRequest {config : Config} {s t : BeaconState Preset.mainnet fork}
    {electra : .pectra ≤ fork} {request : WithdrawalRequest}
    (ok : processWithdrawalRequest config s electra request = .ok t) : ParticipationKept s t := by
  unfold processWithdrawalRequest at ok
  simp only [bind, Except.bind, pure, Except.pure] at ok
  repeat' split at ok
  all_goals try first
    | (cases ok; exact ⟨rfl, rfl⟩)
    | cases ok
  · exact flags_exit (liftAccessor_ok.mp ok)
  · simp only [requestPartialWithdrawal, bind_ok_iff, liftAccessor_ok, pure, Except.pure] at ok
    obtain ⟨_, _, _, _, ok⟩ := ok
    split at ok
    · simp only [bind_ok_iff, liftAccessor_ok, Except.ok.injEq] at ok
      obtain ⟨⟨_, _⟩, churned, _, _, pending, appended, rfl⟩ := ok
      obtain ⟨run, ⟨⟩⟩ := computeExitEpochAndUpdateChurn_steps churned
      exact ⟨rfl, rfl⟩
    · cases ok
      exact ⟨rfl, rfl⟩

theorem participationKept_consolidationRequest {config : Config} {s t : BeaconState Preset.mainnet fork}
    {electra : .pectra ≤ fork} {request : ConsolidationRequest}
    (ok : processConsolidationRequest config s electra request = .ok t) : ParticipationKept s t := by
  unfold processConsolidationRequest at ok
  simp only [bind, Except.bind, pure, Except.pure] at ok
  repeat' split at ok
  all_goals try first
    | (cases ok; exact ⟨rfl, rfl⟩)
    | cases ok
  · have ok := liftAccessor_ok.mp ok
    obtain ⟨run, rfl⟩ := switchToCompoundingValidator_steps ok
    obtain ⟨_, switched⟩ := setValidator_ok run.switchedOk
    obtain ⟨_, queued⟩ := queueExcessActiveBalance_writes run.queuedOk
    rw [SwitchToCompoundingValidatorRun.result, queued, switched]
    exact ⟨rfl, rfl⟩
  · obtain ⟨run, rfl⟩ := queueConsolidation_steps ok
    obtain ⟨_, written⟩ := setValidator_ok run.writtenOk
    show ParticipationKept s run.written
    rw [written]
    exact ⟨rfl, rfl⟩

theorem participationKept_parentPayload {config : Config} {checks : SignatureChecks}
    {s t : BeaconState Preset.mainnet fork} {gloas : .glamsterdam ≤ fork} {body : BeaconBlockBody Preset.mainnet fork}
    (ok : processParentExecutionPayload config checks s gloas body = .ok t) : ParticipationKept s t := by
  rcases processParentExecutionPayload_ok ok with ⟨-, -, rfl⟩ |
    ⟨-, settled, _, _, _, _, _, _, hs, hd, hw, hc, hb, he, -, rfl⟩
  · exact ParticipationKept.refl _
  have settle : ParticipationKept s settled := by
    rw [settleParentPayment_eq hs]
    exact ⟨rfl, rfl⟩
  exact settle.trans <|
    (ParticipationKept.foldlM (fun _ _ _ ok => participationKept_depositRequest ok) hd).trans <|
    (ParticipationKept.foldlM (fun _ _ _ ok => participationKept_withdrawalRequest ok) hw).trans <|
    (ParticipationKept.foldlM (fun _ _ _ ok => participationKept_consolidationRequest ok) hc).trans <|
    (ParticipationKept.foldlM (fun _ _ _ ok => by
      obtain ⟨_, rfl⟩ := processBuilderDepositRequest_builders ok
      exact ⟨rfl, rfl⟩) hb).trans <|
    (ParticipationKept.foldlM (fun _ _ _ ok => by
      obtain ⟨_, rfl⟩ := processBuilderExitRequest_builders ok
      exact ⟨rfl, rfl⟩) he).trans ⟨rfl, rfl⟩

/-- The payload of the parent keeps the participation flags and the slashed flags. -/
theorem parentPayload_flags_at {config : Config} {checks : SignatureChecks} {s t : BeaconState Preset.mainnet fork}
    {gloas : .glamsterdam ≤ fork} {body : BeaconBlockBody Preset.mainnet fork} {parentSlot : Consensus.Slot}
    (ok : processParentExecutionPayloadAt config checks s gloas body parentSlot = .ok t) :
    ParticipationKept s t ∧ SlashedFlagsKept s t := by
  have run := (processParentExecutionPayloadAt_ok ok { s.latestBlockHeader with slot := parentSlot } rfl).1
  have flags := participationKept_parentPayload run
  have slashed := slashedFlagsKept_processParentExecutionPayload run
  exact ⟨⟨flags.1, flags.2⟩, fun position => slashed position⟩

end LeanLh.Spec
