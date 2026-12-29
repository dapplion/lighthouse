module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.EpochBridge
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
# What the stages of an epoch keep

`EpochKept` covers both request queues, the slot, the latest block header, the eth1 votes and the next withdrawal index.

Source: `Refines/QueuesKept.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open Uint64 EpochStage EpochTrace

variable {preset : Preset} {checks : SignatureChecks} {fork : Base.Fork} {config : Config}

/-- A step that leaves the queues of partial withdrawals and of consolidations as they are. -/
def QueuesKept (s t : BeaconState preset fork) : Prop :=
  (t.pendingPartialWithdrawals, t.pendingConsolidations) = (s.pendingPartialWithdrawals, s.pendingConsolidations)

theorem QueuesKept.refl (s : BeaconState preset fork) : QueuesKept s s := rfl

theorem QueuesKept.trans {a b c : BeaconState preset fork} (one : QueuesKept a b) (two : QueuesKept b c) :
    QueuesKept a c :=
  Eq.trans two one

theorem StepKept.toQueues {s t : BeaconState preset fork} (kept : StepKept s t) : QueuesKept s t := by
  unfold QueuesKept
  rw [kept.partials, kept.consolidations]

/-- A step that keeps both queues, the slot, the latest block header, the eth1 votes and the next withdrawal index. -/
def EpochKept (s t : BeaconState preset fork) : Prop :=
  (t.pendingPartialWithdrawals, t.pendingConsolidations, t.slot, t.latestBlockHeader, t.eth1DataVotes,
      t.nextWithdrawalIndex) =
    (s.pendingPartialWithdrawals, s.pendingConsolidations, s.slot, s.latestBlockHeader, s.eth1DataVotes,
      s.nextWithdrawalIndex)

theorem EpochKept.refl (s : BeaconState preset fork) : EpochKept s s := rfl

theorem EpochKept.trans {a b c : BeaconState preset fork} (one : EpochKept a b) (two : EpochKept b c) :
    EpochKept a c :=
  Eq.trans two one

theorem StepKept.toEpoch {s t : BeaconState preset fork} (kept : StepKept s t) : EpochKept s t := by
  unfold EpochKept
  rw [kept.partials, kept.consolidations, kept.slot, kept.header, kept.votes, kept.index]

theorem EpochKept.toQueues {s t : BeaconState preset fork} (kept : EpochKept s t) : QueuesKept s t := by
  unfold EpochKept at kept
  unfold QueuesKept
  simp only [Prod.mk.injEq] at kept ⊢
  exact ⟨kept.1, kept.2.1⟩

/-- Each stage of an epoch keeps the six fields, but the pass over the consolidations and the reset of the votes. -/
theorem epochKept_action {stage : EpochStage} {s t : BeaconState preset fork}
    (other : stage ≠ .pendingConsolidations) (voting : stage ≠ .eth1Reset)
    (computed : action config checks stage s = .ok t) : EpochKept s t := by
  have edge := action_cases.mp computed
  cases stage <;> simp only [Edge] at edge
  case pendingConsolidations => exact absurd rfl other
  case eth1Reset => exact absurd rfl voting
  case ptcWindow =>
    split at edge
    · rw [processPtcWindow_eq] at edge
      simp only [bind_ok_iff, pure, Except.pure, Except.ok.injEq] at edge
      obtain ⟨_, _, _, _, rfl⟩ := edge
      rfl
    · subst edge
      rfl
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
    by_cases electra : .pectra ≤ fork
    · refine processRegistryUpdates_invariant_of_electra electra (EpochKept s)
        (fun _ _ _ _ _ before ok => before.trans ?_) (EpochKept.refl s) edge
      simp only [updateRegistryEntryElectra, bind_ok_iff, liftAccessor_ok] at ok
      obtain ⟨_, found, ok⟩ := ok
      split at ok
      · simp only [bind_ok_iff, liftAccessor_ok] at ok
        obtain ⟨_, _, set⟩ := ok
        exact (stepKept_setValidatorAt set).toEpoch
      split at ok
      · simp only [bind_ok_iff, liftAccessor_ok] at ok
        obtain ⟨_, _, exited⟩ := ok
        exact (stepKept_initiateValidatorExit exited).toEpoch
      split at ok
      · exact (stepKept_setValidatorAt (liftAccessor_ok.mp ok)).toEpoch
      · simp only [pure, Except.pure, Except.ok.injEq] at ok
        exact ok ▸ EpochKept.refl _
    · obtain ⟨_, _, updated, _, activated⟩ := processRegistryUpdates_ok_of_lt_electra (Nat.lt_of_not_le electra) edge
      refine (foldlM_ok_rel EpochKept EpochKept.refl EpochKept.trans (fun _ _ _ ok => ?_) updated).trans
        (foldlM_ok_rel EpochKept EpochKept.refl EpochKept.trans (fun _ _ _ ok => ?_) activated)
      · simp only [updateRegistryEntry, bind_ok_iff, liftAccessor_ok] at ok
        obtain ⟨_, _, _, _, _, set, ok⟩ := ok
        refine (stepKept_setValidatorAt set).toEpoch.trans ?_
        split at ok
        · simp only [bind_ok_iff, liftAccessor_ok] at ok
          obtain ⟨_, _, exited⟩ := ok
          exact (stepKept_initiateValidatorExit exited).toEpoch
        · simp only [pure, Except.pure, Except.ok.injEq] at ok
          exact ok ▸ EpochKept.refl _
      · simp only [activateValidator, bind_ok_iff, liftAccessor_ok] at ok
        obtain ⟨_, _, _, _, set⟩ := ok
        exact (stepKept_setValidator set).toEpoch
  case slashings =>
    rw [processSlashings_frame edge]
    rfl
  case pendingDeposits =>
    split at edge
    · refine processPendingDeposits_of EpochKept EpochKept.refl (fun one two => one.trans two)
        (fun applied => ?_) (fun _ _ _ => rfl) edge
      rcases applyPendingDeposit_cases applied with rfl | ⟨_, raised⟩ | ⟨_, added⟩
      · rfl
      · exact (stepKept_increaseBalance raised).toEpoch
      · exact (stepKept_addValidatorToRegistry added).toEpoch
    · subst edge
      rfl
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
    · cases edge
      rfl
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

/-- Each stage of an epoch but the pass over the consolidations keeps both queues. -/
theorem queuesKept_action {stage : EpochStage} {s t : BeaconState preset fork}
    (other : stage ≠ .pendingConsolidations) (computed : action config checks stage s = .ok t) : QueuesKept s t := by
  by_cases voting : stage = .eth1Reset
  · subst voting
    have edge := action_cases.mp computed
    simp only [Edge] at edge
    split at edge
    · rw [processEth1DataReset_frame edge]
      rfl
    · subst edge
      rfl
  · exact (epochKept_action other voting computed).toQueues

end LeanLh.Spec
