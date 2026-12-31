module

public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.Lemmas
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Participation
public import EthLib.Consensus.Proofs.Shuffle
public import EthLib.Consensus.Proofs.ShufflePermutation
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.BalanceNotRaised
public import EthLib.Consensus.Proofs.Transition.Block
public import EthLib.Consensus.Proofs.Transition.BuilderPayments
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
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.Requests
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.SlashingsHistory
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.Totality.Bound
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.PendingDeposits
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoad
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proofs.Transition.Totality.Shape
public import EthLib.Consensus.Proofs.Transition.Totality.Supply
public import EthLib.Consensus.Proofs.Transition.ValidatorCaps
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.ForkBoundary
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# Steps that keep seven fields of the state

Most writes of a block or an epoch touch balances and validators only.
`StepKept` records that such a step keeps the window of payload committees, the withdrawal index and two queues.
It also keeps the slot, the latest block header and the eth1 votes.

Source: `Refines/StepKept.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

variable {preset : Preset} {checks : SignatureChecks} {fork : Base.Fork} {config : Config}

structure StepKept (s t : BeaconState preset fork) : Prop where
  window : t.ptcWindow = s.ptcWindow
  index : t.nextWithdrawalIndex = s.nextWithdrawalIndex
  partials : t.pendingPartialWithdrawals = s.pendingPartialWithdrawals
  consolidations : t.pendingConsolidations = s.pendingConsolidations
  slot : t.slot = s.slot
  header : t.latestBlockHeader = s.latestBlockHeader
  votes : t.eth1DataVotes = s.eth1DataVotes

theorem StepKept.refl (s : BeaconState preset fork) : StepKept s s := ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

theorem StepKept.trans {a b c : BeaconState preset fork} (one : StepKept a b) (two : StepKept b c) : StepKept a c :=
  ⟨two.window.trans one.window, two.index.trans one.index, two.partials.trans one.partials,
    two.consolidations.trans one.consolidations, two.slot.trans one.slot, two.header.trans one.header,
    two.votes.trans one.votes⟩

theorem stepKept_setBalance {s t : BeaconState preset fork} {index : ValidatorIndex} {balance : Gwei}
    (set : s.setBalance index balance = .ok t) : StepKept s t := by
  obtain ⟨_, rfl⟩ := setBalance_ok set
  exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

theorem stepKept_increaseBalance {s t : BeaconState preset fork} {index : ValidatorIndex} {delta : Gwei}
    (computed : increaseBalance s index delta = .ok t) : StepKept s t := by
  obtain ⟨_, set⟩ := increaseBalance_ok computed
  exact stepKept_setBalance set

theorem stepKept_decreaseBalance {s t : BeaconState preset fork} {index : ValidatorIndex} {delta : Gwei}
    (computed : decreaseBalance s index delta = .ok t) : StepKept s t := by
  obtain ⟨_, set⟩ := decreaseBalance_ok computed
  exact stepKept_setBalance set

theorem stepKept_setValidatorAt {s t : BeaconState preset fork} {position : Nat} {validator : Validator}
    (set : s.setValidatorAt position validator = .ok t) : StepKept s t := by
  obtain ⟨_, rfl⟩ := setValidatorAt_ok set
  exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

theorem stepKept_initiateValidatorExit {s t : BeaconState preset fork} {index : ValidatorIndex}
    (computed : initiateValidatorExit config s index = .ok t) : StepKept s t := by
  obtain ⟨_, _, ⟨_, rfl⟩ | ⟨_, _, _, _, queue, _, set⟩⟩ := initiateValidatorExit_ok computed
  · exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
  · obtain ⟨_, _, rfl⟩ := exitEpochAndUpdateChurnAtFork_eq queue
    obtain ⟨_, rfl⟩ := setValidator_ok set
    exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

theorem stepKept_addValidatorToRegistry {s t : BeaconState preset fork} {pubkey : Cryptography.Bls.BLSPubkey}
    {credentials : Bytes32} {amount : Gwei}
    (computed : addValidatorToRegistry s pubkey credentials amount = .ok t) : StepKept s t := by
  have lifted : ∀ x : Except AccessorError (BeaconState preset fork),
      (∀ u, x = .ok u → StepKept s u) → liftAccessor x = .ok t → StepKept s t := by
    intro x inner ok
    cases x with
    | error e => simp [liftAccessor, Except.mapError] at ok
    | ok u =>
      simp only [liftAccessor, Except.mapError, Except.ok.injEq] at ok
      exact ok ▸ inner u rfl
  unfold addValidatorToRegistry addValidatorToRegistryAltair at computed
  split at computed
  · refine lifted _ (fun u found => ?_) computed
    simp only [bind, Except.bind, pure, Except.pure] at found
    repeat' (split at found <;> try cases found)
    exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
  · obtain ⟨_, _, computed⟩ := bind_ok_iff.mp computed
    split at computed
    · cases computed
      exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
    · cases computed

theorem stepKept_setValidator {s t : BeaconState preset fork} {index : ValidatorIndex} {validator : Validator}
    (set : s.setValidator index validator = .ok t) : StepKept s t := by
  obtain ⟨_, rfl⟩ := setValidator_ok set
  exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

theorem stepKept_slashValidator {s t : BeaconState preset fork} {index : ValidatorIndex}
    {whistleblower : Option ValidatorIndex} (computed : slashValidator config s index whistleblower = .ok t) :
    StepKept s t := by
  obtain ⟨run, rfl⟩ := slashValidator_ok computed
  have exited := stepKept_initiateValidatorExit run.exitedOk
  have marked := stepKept_setValidator run.markedOk
  have lowered := (show StepKept run.marked { run.marked with slashings := run.slashings } from ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩).trans
    (stepKept_decreaseBalance run.loweredOk)
  have raised := stepKept_increaseBalance run.raisedOk
  have last := stepKept_increaseBalance run.whistleblowerPaidOk
  have written : StepKept run.whistleblowerPaid run.result := by
    rw [run.result_writes]
    exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
  exact exited.trans (marked.trans (lowered.trans (raised.trans (last.trans written))))

theorem stepKept_processDeposit {s t : BeaconState preset fork} {deposit : Deposit}
    (computed : processDeposit config checks s deposit = .ok t) : StepKept s t := by
  obtain ⟨_, _, next, _, credited⟩ := processDeposit_ok computed
  have first : StepKept s { s with eth1DepositIndex := next } := ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
  refine first.trans ?_
  rcases applyDeposit_cases credited with rfl | ⟨_, _, _, rfl | ⟨-, added⟩, -, rfl⟩ | ⟨_, applied⟩
  · exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
  · exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
  · exact (stepKept_addValidatorToRegistry added).trans ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
  · rcases applyPendingDeposit_cases applied with rfl | ⟨_, raised⟩ | ⟨_, added⟩
    · exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
    · exact stepKept_increaseBalance raised
    · exact stepKept_addValidatorToRegistry added

theorem stepKept_processAttestation {s t : BeaconState preset fork} {parentSlot : Consensus.Slot}
    {attestation : Attestation preset fork}
    (computed : processAttestation config checks s parentSlot attestation = .ok t) : StepKept s t := by
  by_cases altair : Fork.altair ≤ fork
  · rw [processAttestation_of_altair altair] at computed
    obtain ⟨_, _, _, raised, raisedOk, written⟩ := processAttestationAltair_writes computed
    have flagged : StepKept s (setEpochParticipation s
        (attestation.data.target.epoch == getCurrentEpoch s) (by assumption)) := by
      unfold setEpochParticipation
      split <;> exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
    rw [written]
    exact flagged.trans ((stepKept_increaseBalance raisedOk).trans ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩)
  · obtain ⟨_, _, _, _, _, recorded, _⟩ := processAttestation_records (Nat.lt_of_not_le altair) computed
    have kept := recordPendingAttestation_ok recorded
    split at kept
    all_goals
      obtain ⟨_, rest⟩ := kept
      rw [← rest]
      exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩

end LeanLh.Spec
