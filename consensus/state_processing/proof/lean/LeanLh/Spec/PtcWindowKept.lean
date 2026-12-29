module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.EpochNeedsBefore
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.ListShuffle
public import LeanLh.Spec.PayloadAttestationValid
public import LeanLh.Spec.PtcWindowInside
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
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.PendingDeposits
public import EthLib.Consensus.Proofs.Transition.Totality.PotentialSteps
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoad
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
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
# The window of payload committees through an epoch

Only one stage of an epoch writes the window.
The lemmas below show that every other stage keeps it, and that the whole epoch keeps `PtcWindowInside`.

Source: `Refines/PtcWindowKept.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open Uint64 EpochStage EpochTrace

variable {preset : Preset} {checks : SignatureChecks} {fork : Base.Fork} {config : Config}

/-- A step that leaves the window of payload committees as it is. -/
def WindowKept (s t : BeaconState preset fork) : Prop :=
  t.ptcWindow = s.ptcWindow

theorem WindowKept.refl (s : BeaconState preset fork) : WindowKept s s := rfl

theorem WindowKept.trans {a b c : BeaconState preset fork} (one : WindowKept a b) (two : WindowKept b c) :
    WindowKept a c :=
  Eq.trans two one

theorem StepKept.toWindow {s t : BeaconState preset fork} (kept : StepKept s t) : WindowKept s t :=
  kept.window

/-- Each stage of an epoch but the move of the window keeps the window, from Electra. -/
theorem windowKept_action {stage : EpochStage} {s t : BeaconState preset fork} (electra : .pectra ≤ fork)
    (other : stage ≠ .ptcWindow) (computed : action config checks stage s = .ok t) : WindowKept s t := by
  have edge := action_cases.mp computed
  cases stage <;> simp only [Edge] at edge
  case ptcWindow => exact absurd rfl other
  case justification =>
    rw [processJustificationAndFinalization_eq edge]
    rfl
  case inactivity =>
    split at edge
    · rw [processInactivityUpdates_frame edge]
      rfl
    · subst edge
      rfl
  case rewards =>
    rw [processRewardsAndPenalties_frame edge]
    rfl
  case registry =>
    refine processRegistryUpdates_invariant_of_electra electra (WindowKept s)
      (fun _ _ _ _ _ before ok => before.trans ?_) (WindowKept.refl s) edge
    simp only [updateRegistryEntryElectra, bind_ok_iff, liftAccessor_ok] at ok
    obtain ⟨_, found, ok⟩ := ok
    split at ok
    · simp only [bind_ok_iff, liftAccessor_ok] at ok
      obtain ⟨_, _, set⟩ := ok
      exact (stepKept_setValidatorAt set).toWindow
    split at ok
    · simp only [bind_ok_iff, liftAccessor_ok] at ok
      obtain ⟨_, _, exited⟩ := ok
      exact (stepKept_initiateValidatorExit exited).toWindow
    split at ok
    · exact (stepKept_setValidatorAt (liftAccessor_ok.mp ok)).toWindow
    · simp only [pure, Except.pure, Except.ok.injEq] at ok
      exact ok ▸ WindowKept.refl _
  case slashings =>
    rw [processSlashings_frame edge]
    rfl
  case eth1Reset =>
    split at edge
    · rw [processEth1DataReset_frame edge]
      rfl
    · subst edge
      rfl
  case pendingDeposits =>
    split at edge
    · refine processPendingDeposits_of WindowKept WindowKept.refl (fun one two => one.trans two)
        (fun applied => ?_) (fun _ _ _ => rfl) edge
      rcases applyPendingDeposit_cases applied with rfl | ⟨_, raised⟩ | ⟨_, added⟩
      · rfl
      · exact (stepKept_increaseBalance raised).toWindow
      · exact (stepKept_addValidatorToRegistry added).toWindow
    · exact absurd electra (by assumption)
  case pendingConsolidations =>
    split at edge
    · simp only [processPendingConsolidations, bind_ok_iff, liftAccessor_ok, pure, Except.pure,
        Except.ok.injEq] at edge
      obtain ⟨_, _, ⟨passed, _⟩, pass, rfl⟩ := edge
      exact (passPendingConsolidations_of WindowKept WindowKept.refl (fun one two => one.trans two)
        (fun _ => True)
        (fun _ _ _ lowered raised =>
          ((stepKept_decreaseBalance lowered).toWindow).trans ((stepKept_increaseBalance raised).toWindow))
        (fun _ _ => trivial) pass).2
    · exact absurd electra (by assumption)
  case payments =>
    split at edge
    · rw [processBuilderPendingPayments_eq edge]
      rfl
    · subst edge
      rfl
  case effectiveBalances =>
    rw [processEffectiveBalanceUpdates_frame edge]
    rfl
  case slashingsReset =>
    obtain ⟨_, _, _, _, rfl⟩ := processSlashingsReset_eq edge
    rfl
  case randaoReset =>
    obtain ⟨_, _, _, _, _, _, rfl⟩ := processRandaoMixesReset_eq edge
    rfl
  case history =>
    split at edge
    · unfold processHistoricalSummariesUpdate at edge
      simp only [bind, Except.bind, pure, Except.pure] at edge
      repeat' (split at edge <;> try cases edge)
      all_goals rfl
    · unfold processHistoricalRootsUpdate at edge
      simp only [bind, Except.bind, pure, Except.pure] at edge
      repeat' (split at edge <;> try cases edge)
      all_goals rfl
  case participation =>
    split at edge
    · subst edge
      rfl
    · rename_i early
      exact absurd (Nat.le_trans (by decide) electra) early
  case syncCommittees =>
    split at edge
    · unfold processSyncCommitteeUpdates at edge
      simp only [bind, Except.bind, pure, Except.pure] at edge
      repeat' (split at edge <;> try cases edge)
      all_goals rfl
    · subst edge
      rfl
  case proposerLookahead =>
    split at edge
    · simp only [processProposerLookahead, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at edge
      obtain ⟨_, _, _, _, rfl⟩ := edge
      rfl
    · subst edge
      rfl

/-- One epoch keeps the window invariant.

The stages before the move of the window keep the window, and the epoch never shrinks the registry.
The move itself needs the registry within its limit, which it does not change. -/
theorem PtcWindowInside.epoch {s t : BeaconState Preset.mainnet fork} (gloas : .glamsterdam ≤ fork)
    (within : t.RegistryWithinLimit) (inside : PtcWindowInside s gloas)
    (trace : EpochTrace (EpochAction config) EpochStage.epochStages s t) : PtcWindowInside t gloas := by
  have electra : Fork.pectra ≤ fork := Nat.le_trans (by decide) gloas
  have cut : EpochStage.epochStages = EpochStage.stagesBefore .ptcWindow ++ [.ptcWindow] := by decide
  have whole := trace
  rw [cut] at trace
  obtain ⟨m, head, last⟩ := EpochTrace.append_iff.mp trace
  have kept : WindowKept s m := head.transport WindowKept WindowKept.refl (fun one two => one.trans two)
    (fun k member a b ok => windowKept_action electra (by rintro rfl; revert member; decide) ok)
  cases last with
  | cons moved rest =>
    cases rest
    have edge := action_cases.mp moved
    simp only [Edge] at edge
    split at edge
    · have validators : t.validators = m.validators := by
        have run := edge
        rw [processPtcWindow_eq] at run
        simp only [bind_ok_iff, pure, Except.pure, Except.ok.injEq] at run
        obtain ⟨_, _, _, _, rfl⟩ := run
        rfl
      have computed : processEpoch config SignatureChecks.bls s = .ok t :=
        (processEpoch_eq_run config SignatureChecks.bls s).trans (EpochTrace.run_ok_iff.mpr whole)
      obtain ⟨_, justifiedOk, frame⟩ := processEpoch_frame computed
      have grown : s.validators.data.size ≤ m.validators.data.size := by
        rw [← validators, ← (processJustificationAndFinalization_keeps justifiedOk).2.2.2.2.2.1]
        exact frame.registryGrows
      have withinM : m.RegistryWithinLimit := by
        unfold BeaconState.RegistryWithinLimit
        rw [← validators]
        exact within
      exact PtcWindowInside.processPtcWindow withinM (inside.of_kept (congrFun kept gloas) grown) edge
    · exact absurd gloas (by assumption)

end LeanLh.Spec
