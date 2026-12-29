module

public import LeanLh.Refines.EpochRest.Order
public import LeanLh.Spec.EpochNeedsBefore

/-!
# The reset of the votes on the deposit contract can wait

The spec resets the votes before the pending deposits. No later step but the reset itself reads them, so the reset can
be exchanged with each of the steps of the single pass after it.
-/

@[expose] public section

namespace LeanLh.Refines.EpochRest

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.Spec

variable {f : Live} {config : Config}

/-- The spec state at a fork. -/
abbrev State (f : Live) : Type := BeaconState Preset.mainnet f.fork

/-- A step of the spec. -/
abbrev act (config : Config) (stage : EpochStage) : State f → Except TransitionError (State f) :=
  EpochStage.action config SignatureChecks.bls stage

/-! ## The votes on the deposit contract -/

section Votes

/-- A state with the votes after the reset. -/
def votesAfter {fork : Fork} (s : BeaconState Preset.mainnet fork) : BeaconState Preset.mainnet fork :=
  if (getCurrentEpoch s + 1) % Preset.mainnet.EPOCHS_PER_ETH1_VOTING_PERIOD = 0 then
    { s with eth1DataVotes := fun _ => ⟨#[], by simp⟩ }
  else s

theorem eth1Reset_eq (s : State f) :
    act config .eth1Reset s = .ok (withVotes (votesAfter s) s) := by
  have before : f.fork < .hegota := by cases f <;> decide
  simp only [act, EpochStage.action, before, ↓reduceDIte, processEth1DataReset, next_checked, votesAfter, lh]
  split <;> rfl

theorem swap_votes {x : EpochStage}
    (frame : ∀ votes s : State f, act config x (withVotes votes s) = (act config x s).map (withVotes votes)) :
    Swap (act (f := f) config x) (act config .eth1Reset) := by
  refine .of_frame (fun s => .ok (votesAfter s)) withVotes eth1Reset_eq frame fun s m step => ?_
  have votes : m = withVotes s m := by
    have e := frame s s
    rw [show withVotes s s = s from rfl, step] at e
    exact Except.ok.inj e
  have epoch : getCurrentEpoch m = getCurrentEpoch s := by
    rw [getCurrentEpoch, getCurrentEpoch, (EpochStage.action_cases.mp step).slot_eq]
  show Except.ok _ = Except.ok _
  refine congrArg Except.ok ?_
  simp only [votesAfter, epoch]
  split
  · rfl
  · exact (show withVotes m m = m from rfl).trans votes

theorem lookahead_votes (votes s : State f) (fulu : .fusaka ≤ f.fork) :
    processProposerLookahead (withVotes votes s) fulu = (processProposerLookahead s fulu).map (withVotes votes) := by
  unfold processProposerLookahead
  header_frame []

theorem window_votes (votes s : State f) (gloas : .glamsterdam ≤ f.fork) :
    processPtcWindow (withVotes votes s) gloas = (processPtcWindow s gloas).map (withVotes votes) := by
  unfold processPtcWindow
  header_frame []

theorem swap_votes_queues : ∀ x ∈ [EpochStage.pendingDeposits, .pendingConsolidations, .payments, .effectiveBalances,
    .proposerLookahead, .ptcWindow], Swap (act (f := f) config x) (act config .eth1Reset) := by
  have electra : .pectra ≤ f.fork := by cases f <;> decide
  have fulu : .fusaka ≤ f.fork := by cases f <;> decide
  intro x member
  simp only [List.mem_cons, List.not_mem_nil, or_false] at member
  refine swap_votes fun votes s => ?_
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl
  · simp only [act, EpochStage.action, electra, ↓reduceDIte]
    exact processPendingDeposits_votes votes s electra
  · simp only [act, EpochStage.action, electra, ↓reduceDIte]
    exact processPendingConsolidations_votes votes s electra
  · by_cases gloas : .glamsterdam ≤ f.fork
    · simp only [act, EpochStage.action, gloas, ↓reduceDIte, processBuilderPendingPayments_votes, liftAccessor_map]
    · simp only [act, EpochStage.action, gloas, ↓reduceDIte]; rfl
  · exact processEffectiveBalanceUpdates_votes votes s
  · simp only [act, EpochStage.action, fulu, ↓reduceDIte, lookahead_votes, liftAccessor_map]
  · by_cases gloas : .glamsterdam ≤ f.fork
    · simp only [act, EpochStage.action, gloas, ↓reduceDIte, window_votes, liftAccessor_map]
    · simp only [act, EpochStage.action, gloas, ↓reduceDIte]; rfl

end Votes

end LeanLh.Refines.EpochRest
