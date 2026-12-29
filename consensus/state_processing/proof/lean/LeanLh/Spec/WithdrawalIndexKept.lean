module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.EpochTargetBefore
public import LeanLh.Spec.Lemmas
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
# Requests keep the next withdrawal index

Source: `Refines/WithdrawalIndexKept.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

variable {preset : Preset} {checks : SignatureChecks} {fork : Base.Fork} {config : Config}

/-- A step that leaves the index of the next withdrawal as it is. -/
def WithdrawalIndexKept (s t : BeaconState preset fork) : Prop :=
  t.nextWithdrawalIndex = s.nextWithdrawalIndex

theorem WithdrawalIndexKept.refl (s : BeaconState preset fork) : WithdrawalIndexKept s s := rfl

theorem WithdrawalIndexKept.trans {a b c : BeaconState preset fork} (one : WithdrawalIndexKept a b) (two : WithdrawalIndexKept b c) :
    WithdrawalIndexKept a c :=
  Eq.trans two one

theorem StepKept.toIndex {s t : BeaconState preset fork} (kept : StepKept s t) : WithdrawalIndexKept s t :=
  kept.index

theorem withdrawalIndexKept_withdrawalRequest {s t : BeaconState preset fork} {electra : .pectra ≤ fork}
    {request : WithdrawalRequest} (computed : processWithdrawalRequest config s electra request = .ok t) :
    WithdrawalIndexKept s t := by
  rcases withdrawalRequest_cases computed with rfl | ⟨_, _, _, exited⟩ | ⟨_, _, _, _, withdrawn⟩
  · rfl
  · exact (stepKept_initiateValidatorExit exited).toIndex
  · simp only [requestPartialWithdrawal, bind_ok_iff, liftAccessor_ok, pure, Except.pure] at withdrawn
    obtain ⟨_, _, _, _, ok⟩ := withdrawn
    split at ok
    · simp only [bind_ok_iff, liftAccessor_ok, Except.ok.injEq] at ok
      obtain ⟨⟨_, _⟩, churned, _, _, _, _, rfl⟩ := ok
      obtain ⟨_, ⟨⟩⟩ := computeExitEpochAndUpdateChurn_steps churned
      rfl
    · cases ok
      rfl

theorem withdrawalIndexKept_consolidationRequest {s t : BeaconState preset fork} {electra : .pectra ≤ fork}
    {request : ConsolidationRequest} (computed : processConsolidationRequest config s electra request = .ok t) :
    WithdrawalIndexKept s t := by
  rcases consolidationRequest_cases computed with rfl | ⟨_, _, _, switched⟩ | ⟨_, _, _, _, accepted, queued⟩
  · rfl
  · obtain ⟨run, rfl⟩ := switchToCompoundingValidator_steps switched
    obtain ⟨_, written⟩ := queueExcessActiveBalance_writes run.queuedOk
    exact ((stepKept_setValidator run.switchedOk).toIndex).trans
      (show WithdrawalIndexKept run.switched run.queued from written ▸ rfl)
  · obtain ⟨run, rfl⟩ := queueConsolidation_steps queued
    exact ((stepKept_setValidator run.writtenOk).toIndex).trans rfl

theorem withdrawalIndexKept_parentPayload {s t : BeaconState preset fork} {gloas : .glamsterdam ≤ fork}
    {body : BeaconBlockBody preset fork}
    (computed : processParentExecutionPayload config checks s gloas body = .ok t) : WithdrawalIndexKept s t := by
  rcases processParentExecutionPayload_ok computed with ⟨-, -, rfl⟩ |
    ⟨-, settled, _, _, _, _, _, _, settledOk, depositsOk, withdrawalsOk, consolidationsOk, buildersOk, exitsOk, -, rfl⟩
  · rfl
  · have settledKept : WithdrawalIndexKept s settled := by rw [settleParentPayment_eq settledOk]; rfl
    have deposits := foldlM_ok_rel (WithdrawalIndexKept (preset := preset) (fork := fork)) WithdrawalIndexKept.refl
      (fun one two => one.trans two)
      (fun _ _ _ ok => by obtain ⟨-, -, -, _, _, rfl⟩ := processDepositRequest_ok ok; rfl) depositsOk
    have withdrawals := foldlM_ok_rel (WithdrawalIndexKept (preset := preset) (fork := fork)) WithdrawalIndexKept.refl
      (fun one two => one.trans two) (fun _ _ _ ok => withdrawalIndexKept_withdrawalRequest ok) withdrawalsOk
    have consolidations := foldlM_ok_rel (WithdrawalIndexKept (preset := preset) (fork := fork)) WithdrawalIndexKept.refl
      (fun one two => one.trans two) (fun _ _ _ ok => withdrawalIndexKept_consolidationRequest ok) consolidationsOk
    have builders := foldlM_ok_rel (WithdrawalIndexKept (preset := preset) (fork := fork)) WithdrawalIndexKept.refl
      (fun one two => one.trans two)
      (fun _ _ _ ok => by obtain ⟨_, rfl⟩ := processBuilderDepositRequest_builders ok; rfl) buildersOk
    have exits := foldlM_ok_rel (WithdrawalIndexKept (preset := preset) (fork := fork)) WithdrawalIndexKept.refl
      (fun one two => one.trans two)
      (fun _ _ _ ok => by obtain ⟨_, rfl⟩ := processBuilderExitRequest_builders ok; rfl) exitsOk
    exact settledKept.trans (deposits.trans (withdrawals.trans (consolidations.trans (builders.trans exits))))

end LeanLh.Spec
