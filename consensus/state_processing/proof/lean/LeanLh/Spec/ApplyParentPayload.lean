module

public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.HeaderFrame
public import LeanLh.Spec.Lemmas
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
# The requests of a parent payload keep the builders

Settling the payment of the parent writes the two builder payment fields only.

Source: `Refines/ApplyParentPayload.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

variable {fork : Fork}

theorem builders_initiateValidatorExit {config : Config} {s t : BeaconState Preset.mainnet fork}
    {index : ValidatorIndex} (ok : initiateValidatorExit config s index = .ok t) : t.builders = s.builders := by
  obtain ⟨_, _, ⟨_, rfl⟩ | ⟨_, _, _, _, queue, _, set⟩⟩ := initiateValidatorExit_ok ok
  · rfl
  · obtain ⟨_, _, rfl⟩ := exitEpochAndUpdateChurnAtFork_eq queue
    obtain ⟨_, rfl⟩ := setValidator_ok set
    rfl

theorem builders_depositRequest {s t : BeaconState Preset.mainnet fork} {electra : .pectra ≤ fork}
    {request : DepositRequest} (ok : processDepositRequest s electra request = .ok t) : t.builders = s.builders := by
  unfold processDepositRequest liftAccessor addPendingDeposit at ok
  simp only [bind_ok_iff, mapError_ok_iff, pure, Except.pure, Except.ok.injEq] at ok
  obtain ⟨a, -, rfl⟩ := ok
  show (recordDepositRequestsStart s request.index).builders = s.builders
  unfold recordDepositRequestsStart
  repeat' split
  all_goals rfl

theorem builders_withdrawalRequest {config : Config} {s t : BeaconState Preset.mainnet fork}
    {electra : .pectra ≤ fork} {request : WithdrawalRequest}
    (ok : processWithdrawalRequest config s electra request = .ok t) : t.builders = s.builders := by
  unfold processWithdrawalRequest at ok
  simp only [bind, Except.bind, pure, Except.pure] at ok
  repeat' split at ok
  all_goals try first
    | (cases ok; rfl)
    | cases ok
  · exact builders_initiateValidatorExit (liftAccessor_ok.mp ok)
  · simp only [requestPartialWithdrawal, bind_ok_iff, liftAccessor_ok, pure, Except.pure] at ok
    obtain ⟨_, _, _, _, ok⟩ := ok
    split at ok
    · simp only [bind_ok_iff, liftAccessor_ok, Except.ok.injEq] at ok
      obtain ⟨⟨_, _⟩, churned, _, _, pending, appended, rfl⟩ := ok
      obtain ⟨run, ⟨⟩⟩ := computeExitEpochAndUpdateChurn_steps churned
      rfl
    · cases ok
      rfl

theorem builders_consolidationRequest {config : Config} {s t : BeaconState Preset.mainnet fork}
    {electra : .pectra ≤ fork} {request : ConsolidationRequest}
    (ok : processConsolidationRequest config s electra request = .ok t) : t.builders = s.builders := by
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
    show run.written.builders = s.builders
    rw [written]
    rfl

/-- Settling the payment of the parent writes the two builder payment fields only. -/
theorem settleParentPayment_shape {s t : BeaconState Preset.mainnet fork} {gloas : .glamsterdam ≤ fork}
    {parentSlot : Consensus.Slot} (ok : settleParentPaymentAt s gloas parentSlot = .ok t) :
    ∃ w p, t = { s with builderPendingWithdrawals := w, builderPendingPayments := p } := by
  unfold settleParentPaymentAt at ok
  split at ok
  · have ok := liftAccessor_ok.mp ok
    unfold settleBuilderPayment at ok
    dsimp only at ok
    split at ok
    · cases ok
      exact ⟨_, _, rfl⟩
    · cases ok
  · dsimp only at ok
    split at ok <;> cases ok
    · exact ⟨_, s.builderPendingPayments, rfl⟩
    · exact ⟨s.builderPendingWithdrawals, s.builderPendingPayments, rfl⟩

open EthLib.Serialization.Ssz EthLib.Base.Uint64

end LeanLh.Spec
