module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.AttestationCommittees
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.EpochNeedsBefore
public import LeanLh.Spec.EpochTargetBefore
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.PtcWindowInside
public import LeanLh.Spec.PtcWindowKept
public import LeanLh.Spec.PtcWindowWalk
public import LeanLh.Spec.SlashValidator
public import LeanLh.Spec.StepKept
public import LeanLh.Spec.TargetKept
public import LeanLh.Spec.TargetTotal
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
# A block keeps the window of payload committees

Source: `Refines/PtcWindowBlock.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

variable {preset : Preset} {checks : SignatureChecks} {fork : Base.Fork} {config : Config}

theorem windowKept_withdrawalRequest {s t : BeaconState preset fork} {electra : .pectra ≤ fork}
    {request : WithdrawalRequest} (computed : processWithdrawalRequest config s electra request = .ok t) :
    WindowKept s t := by
  rcases withdrawalRequest_cases computed with rfl | ⟨_, _, _, exited⟩ | ⟨_, _, _, _, withdrawn⟩
  · rfl
  · exact (stepKept_initiateValidatorExit exited).toWindow
  · simp only [requestPartialWithdrawal, bind_ok_iff, liftAccessor_ok, pure, Except.pure] at withdrawn
    obtain ⟨_, _, _, _, ok⟩ := withdrawn
    split at ok
    · simp only [bind_ok_iff, liftAccessor_ok, Except.ok.injEq] at ok
      obtain ⟨⟨_, _⟩, churned, _, _, _, _, rfl⟩ := ok
      obtain ⟨_, ⟨⟩⟩ := computeExitEpochAndUpdateChurn_steps churned
      rfl
    · cases ok
      rfl

theorem windowKept_consolidationRequest {s t : BeaconState preset fork} {electra : .pectra ≤ fork}
    {request : ConsolidationRequest} (computed : processConsolidationRequest config s electra request = .ok t) :
    WindowKept s t := by
  rcases consolidationRequest_cases computed with rfl | ⟨_, _, _, switched⟩ | ⟨_, _, _, _, accepted, queued⟩
  · rfl
  · obtain ⟨run, rfl⟩ := switchToCompoundingValidator_steps switched
    obtain ⟨_, written⟩ := queueExcessActiveBalance_writes run.queuedOk
    exact ((stepKept_setValidator run.switchedOk).toWindow).trans
      (show WindowKept run.switched run.queued from written ▸ rfl)
  · obtain ⟨run, rfl⟩ := queueConsolidation_steps queued
    exact ((stepKept_setValidator run.writtenOk).toWindow).trans rfl

theorem windowKept_parentPayload {s t : BeaconState preset fork} {gloas : .glamsterdam ≤ fork}
    {body : BeaconBlockBody preset fork}
    (computed : processParentExecutionPayload config checks s gloas body = .ok t) : WindowKept s t := by
  rcases processParentExecutionPayload_ok computed with ⟨-, -, rfl⟩ |
    ⟨-, settled, _, _, _, _, _, _, settledOk, depositsOk, withdrawalsOk, consolidationsOk, buildersOk, exitsOk, -, rfl⟩
  · rfl
  · have settledKept : WindowKept s settled := by rw [settleParentPayment_eq settledOk]; rfl
    have deposits := foldlM_ok_rel (WindowKept (preset := preset) (fork := fork)) WindowKept.refl
      (fun one two => one.trans two)
      (fun _ _ _ ok => by obtain ⟨-, -, -, _, _, rfl⟩ := processDepositRequest_ok ok; rfl) depositsOk
    have withdrawals := foldlM_ok_rel (WindowKept (preset := preset) (fork := fork)) WindowKept.refl
      (fun one two => one.trans two) (fun _ _ _ ok => windowKept_withdrawalRequest ok) withdrawalsOk
    have consolidations := foldlM_ok_rel (WindowKept (preset := preset) (fork := fork)) WindowKept.refl
      (fun one two => one.trans two) (fun _ _ _ ok => windowKept_consolidationRequest ok) consolidationsOk
    have builders := foldlM_ok_rel (WindowKept (preset := preset) (fork := fork)) WindowKept.refl
      (fun one two => one.trans two)
      (fun _ _ _ ok => by obtain ⟨_, rfl⟩ := processBuilderDepositRequest_builders ok; rfl) buildersOk
    have exits := foldlM_ok_rel (WindowKept (preset := preset) (fork := fork)) WindowKept.refl
      (fun one two => one.trans two)
      (fun _ _ _ ok => by obtain ⟨_, rfl⟩ := processBuilderExitRequest_builders ok; rfl) exitsOk
    exact settledKept.trans (deposits.trans (withdrawals.trans (consolidations.trans (builders.trans exits))))

theorem windowKept_processWithdrawals {s t : BeaconState preset fork} {capella : .shapella ≤ fork}
    {payload : Until .glamsterdam fork (ExecutionPayload preset fork)}
    (computed : processWithdrawals s capella payload = .ok t) : WindowKept s t :=
  processWithdrawals_of WindowKept (WindowKept.refl s) (fun _ applied =>
    applyExpectedWithdrawals_of_updates WindowKept WindowKept.refl (fun one two => one.trans two)
      (fun step => by rw [applyWithdrawal_eq step]; rfl) (fun _ _ => rfl) (fun _ _ _ => rfl) (fun _ _ _ _ => rfl)
      (fun _ _ => rfl) (fun _ _ => rfl) (fun _ _ _ => rfl) applied) computed

theorem windowKept_processBlockExecution {s t : BeaconState preset fork} {engine : ExecutionEngine preset fork}
    {body : BeaconBlockBody preset fork} {bellatrix : .bellatrix ≤ fork}
    (computed : processBlockExecution config checks engine s body bellatrix = .ok t) : WindowKept s t :=
  processBlockExecution_of_writes WindowKept (WindowKept.refl s) (fun one two => one.trans two)
    windowKept_processWithdrawals (fun _ _ => rfl) computed

/-- A block keeps the window of payload committees, from Gloas. -/
theorem windowKept_processBlock {s t : BeaconState preset fork} {engine : ExecutionEngine preset fork}
    {block : BeaconBlock preset fork} (gloas : .glamsterdam ≤ fork)
    (computed : processBlock config checks engine s block = .ok t) : WindowKept s t := by
  let laws : BlockOperationLaws config checks (WindowKept (preset := preset) (fork := fork)) :=
    { refl := WindowKept.refl
      trans := fun one two => one.trans two
      proposerSlashing := fun ok => (stepKept_slashValidator (slashValidator_of_processProposerSlashing ok)).toWindow
      attesterSlashing := fun ok =>
        foldlM_slashIfSlashable_rel WindowKept WindowKept.refl (fun one two => one.trans two)
          (fun _ _ slashed => (stepKept_slashValidator slashed).toWindow)
          (foldlM_slashIfSlashable_of_processAttesterSlashing ok)
      attestation := fun ok => (stepKept_processAttestation ok).toWindow
      deposit := fun ok => (stepKept_processDeposit ok).toWindow
      initiateValidatorExit := fun ok => (stepKept_initiateValidatorExit ok).toWindow
      setValidatorAt := fun _ set _ _ => (stepKept_setValidatorAt set).toWindow
      executionRequests := fun {_ _ _ electra} _ => absurd gloas (Nat.not_le_of_lt electra.2) }
  let input : BlockInputLaws config checks (WindowKept (preset := preset) (fork := fork)) :=
    { refl := WindowKept.refl
      trans := fun one two => one.trans two
      parentPayload := fun paid => windowKept_parentPayload paid
      header := fun headed => by
        obtain ⟨_, _, rfl⟩ := processBlockHeader_eq headed
        rfl
      execution := fun executed => windowKept_processBlockExecution executed
      randao := fun revealed => by
        obtain ⟨_, rfl⟩ := processRandao_eq revealed
        rfl
      eth1 := fun voted => by
        obtain ⟨_, _, rest⟩ := processEth1Data_eq voted
        rw [← rest]
        rfl }
  exact laws.processBlock (fun started => input.walk started)
    (fun synced => by obtain ⟨_, rfl⟩ := processSyncAggregate_eq synced; rfl) computed

/-- The slots and the block of one transition keep the window invariant, so it holds before the next block. -/
theorem windowOk_after_block {forked : ForkedBeaconState Preset.mainnet} {slot : Consensus.Slot} {bf : Fork}
    {st d : BeaconState Preset.mainnet bf} {engine : ExecutionEngine Preset.mainnet bf}
    {block : BeaconBlock Preset.mainnet bf}
    (slots : processSlotsAcross config .bls forked slot = .ok ⟨bf, st⟩)
    (applied : processBlock config checks engine st block = .ok d) (within : st.RegistryWithinLimit)
    (nonempty : 0 < forked.state.validators.data.size) (holds : WindowOk forked) : WindowOk ⟨bf, d⟩ :=
  fun gloas notHeze =>
    (processSlotsAcross_windowOk slots within nonempty holds gloas notHeze).of_kept
      (congrFun (windowKept_processBlock gloas applied) gloas) (stepKeeps_processBlock applied).1

end LeanLh.Spec
