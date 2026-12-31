module

public import LeanLh.Refines.EpochRest.VotesSwap
public import LeanLh.Refines.EpochLoop.Basics

/-!
# The lookahead and the window do not depend on the steps that Lighthouse does after them

The spec resets the slashings and the mixes, and updates the history, the participation and the sync committees before
it draws the proposers and the payload committees of the epoch after the next one. No draw reads what these steps write:
the new mix is the one of the next epoch, and the draws read the one of the current epoch.
-/

@[expose] public section

namespace LeanLh.Refines.EpochRest

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.Spec

variable {f : Live} {config : Config}

/-! ## The lookahead and the window -/

section Draws

/-- The state `s` with the lookahead of the state `b`. -/
def withLook (b s : State f) : State f := { s with proposerLookahead := b.proposerLookahead }

/-- The state `s` with the window of the state `b`. -/
def withWindow (b s : State f) : State f := { s with ptcWindow := b.ptcWindow }

/-- A step before the lookahead changes nothing that the draws read. -/
structure DrawsSame (s m : State f) : Prop where
  slot : m.slot = s.slot
  validators : m.validators = s.validators
  look : m.proposerLookahead = s.proposerLookahead
  window : m.ptcWindow = s.ptcWindow
  seeds : ∀ epoch domain, epoch.toNat = (getCurrentEpoch s).toNat + 2 → getSeed m epoch domain = getSeed s epoch domain

/-- The epoch after the next one, as the draws compute it. -/
theorem later_epoch (s : State f) {epoch : Epoch}
    (sum : liftArith (do addChecked (← addChecked (getCurrentEpoch s) Preset.mainnet.MIN_SEED_LOOKAHEAD) 1) = .ok epoch) :
    epoch.toNat = (getCurrentEpoch s).toNat + 2 := by
  obtain ⟨first, one, two⟩ := bind_ok_iff.mp (mapError_ok_iff.mp sum)
  have a := (addChecked_ok_iff.mp one).2
  have b := (addChecked_ok_iff.mp two).2
  rw [b, a]
  rfl

theorem window_epoch (s : State f) {epoch : Epoch}
    (sum : liftArith (do
      let epoch ← addChecked (← addChecked (getCurrentEpoch s) Preset.mainnet.MIN_SEED_LOOKAHEAD) 1
      let _ ← epochSlots Preset.mainnet epoch
      return epoch) = .ok epoch) : epoch.toNat = (getCurrentEpoch s).toNat + 2 := by
  obtain ⟨first, one, rest⟩ := bind_ok_iff.mp (mapError_ok_iff.mp sum)
  obtain ⟨last, two, rest⟩ := bind_ok_iff.mp rest
  obtain ⟨_, -, same⟩ := bind_ok_iff.mp rest
  obtain rfl := Except.ok.inj same
  exact later_epoch s (mapError_ok_iff.mpr (bind_ok_iff.mpr ⟨first, one, two⟩))

theorem lookahead_same {s m : State f} (same : DrawsSame s m) (fulu : .fusaka ≤ f.fork) :
    (processProposerLookahead m fulu).map (fun b => withLook b m) =
      (processProposerLookahead s fulu).map fun b => withLook b m := by
  obtain ⟨slot, validators, look, -, seeds⟩ := same
  have current : getCurrentEpoch m = getCurrentEpoch s := by rw [getCurrentEpoch, slot]; rfl
  have active epoch : getActiveValidatorIndicesChecked m epoch = getActiveValidatorIndicesChecked s epoch := by
    simp only [getActiveValidatorIndicesChecked, validators]
  have weighted candidates seed size shuffled : computeBalanceWeightedSelection m candidates seed size shuffled =
      computeBalanceWeightedSelection s candidates seed size shuffled :=
    computeBalanceWeightedSelection_eq_of_eq (congrArg _ validators) .rfl _ _ _ _
  have proposers epoch seed candidates : computeProposerIndices m epoch seed candidates =
      computeProposerIndices s epoch seed candidates := by
    simp only [computeProposerIndices, computeSlotProposer, computeProposerIndex, weighted, validators]
  have candidates list : proposerCandidates m list = proposerCandidates s list := by
    simp only [proposerCandidates, validators]
  have put (b : State f) x : withLook { b with proposerLookahead := x } m = { m with proposerLookahead := x } := rfl
  simp only [processProposerLookahead, map_bind_except, map_pure_except, current, look, put]
  cases sum : liftArith (do addChecked (← addChecked (getCurrentEpoch s) Preset.mainnet.MIN_SEED_LOOKAHEAD) 1) with
  | error e => simp only [lh]
  | ok epoch =>
    simp only [lh, getBeaconProposerIndices, seeds epoch _ (later_epoch s sum), active, proposers, candidates]

theorem window_same {s m : State f} (same : DrawsSame s m) (gloas : .glamsterdam ≤ f.fork) :
    (processPtcWindow m gloas).map (fun b => withWindow b m) =
      (processPtcWindow s gloas).map fun b => withWindow b m := by
  obtain ⟨slot, validators, -, window, seeds⟩ := same
  have current : getCurrentEpoch m = getCurrentEpoch s := by rw [getCurrentEpoch, slot]; rfl
  have active epoch : getActiveValidatorIndicesChecked m epoch = getActiveValidatorIndicesChecked s epoch := by
    simp only [getActiveValidatorIndicesChecked, validators]
  have count epoch : getCommitteeCountPerSlot m epoch = getCommitteeCountPerSlot s epoch := by
    simp only [getCommitteeCountPerSlot, getActiveValidatorIndices, validators]
  have ptc slot seed per active shuffled : computePtcOf m slot seed per active shuffled =
      computePtcOf s slot seed per active shuffled := by
    simp only [computePtcOf, computeBalanceWeightedSelection_eq_of_eq (congrArg _ validators) (Iff.refl (Fork.pectra ≤ f.fork))]
  have put (b : State f) x : withWindow { b with ptcWindow := x } m = { m with ptcWindow := x } := rfl
  simp only [processPtcWindow, map_bind_except, map_pure_except, current, window, put]
  cases sum : liftArith (do
      let epoch ← addChecked (← addChecked (getCurrentEpoch s) Preset.mainnet.MIN_SEED_LOOKAHEAD) 1
      let _ ← epochSlots Preset.mainnet epoch
      return epoch) with
  | error e => simp only [lh]
  | ok epoch =>
    simp only [lh, attesterShuffle, seeds epoch _ (window_epoch s sum), active, count, ptc]

theorem altair_le (f : Live) : Fork.altair ≤ f.fork := by cases f <;> decide
theorem shapella_le (f : Live) : Fork.shapella ≤ f.fork := by cases f <;> decide
theorem fusaka_le (f : Live) : Fork.fusaka ≤ f.fork := by cases f <;> decide

/-! ## The steps before the lookahead -/

/-- The mix that the reset writes is the one of the next epoch. The draws read the one of the current epoch. -/
theorem randaoReset_seeds {s m : State f} (step : processRandaoMixesReset s = .ok m) (epoch : Epoch) (domain : DomainType)
    (later : epoch.toNat = (getCurrentEpoch s).toNat + 2) : getSeed m epoch domain = getSeed s epoch domain := by
  have low := getCurrentEpoch_lt s
  have next := next_toNat s
  simp only [processRandaoMixesReset, next_checked, lh, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at step
  obtain ⟨mix, -, mixes, write, rfl⟩ := step
  have write' : writeCircularRooted s.randaoMixes (getCurrentEpoch s + 1) mix = .ok mixes := mapError_ok_iff.mp write
  have plain := writeCircularRooted_elements s.randaoMixes (getCurrentEpoch s + 1) mix
  rw [write'] at plain
  refine getSeed_eq_of_mix domain fun shifted place => readCircular_writeCircular_of_ne plain.symm fun same => ?_
  have e := congrArg UInt64.toNat same
  have h1 : Preset.mainnet.MIN_SEED_LOOKAHEAD.toNat = 1 := rfl
  have h2 : Preset.mainnet.EPOCHS_PER_HISTORICAL_VECTOR.toNat = 65536 := rfl
  rw [UInt64.toNat_mod, UInt64.toNat_mod, h2, next] at e
  rw [h1, h2, later] at place
  omega

theorem drawsSame_of_step {r : EpochStage}
    (member : r ∈ [EpochStage.slashingsReset, .randaoReset, .history, .participation, .syncCommittees]) {s m : State f}
    (step : act config r s = .ok m) : DrawsSame s m := by
  simp only [List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl
  · simp only [act, EpochStage.action, processSlashingsReset, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at step
    obtain ⟨_, _, _, _, rfl⟩ := step
    exact ⟨rfl, rfl, rfl, rfl, fun _ _ _ => rfl⟩
  · have seeds := randaoReset_seeds step
    simp only [act, EpochStage.action, processRandaoMixesReset, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at step
    obtain ⟨_, _, _, _, _, _, rfl⟩ := step
    exact ⟨rfl, rfl, rfl, rfl, seeds⟩
  · simp only [act, EpochStage.action, shapella_le f, ↓reduceDIte, processHistoricalSummariesUpdate, next_checked, lh] at step
    split at step
    · exact nomatch step
    split at step
    · simp only [bind_ok_iff] at step
      obtain ⟨_, _, _, _, step⟩ := step
      split at step
      · obtain rfl := Except.ok.inj step
        exact ⟨rfl, rfl, rfl, rfl, fun _ _ _ => rfl⟩
      · exact nomatch step
    · obtain rfl := Except.ok.inj step
      exact ⟨rfl, rfl, rfl, rfl, fun _ _ _ => rfl⟩
  · simp only [act, EpochStage.action, altair_le f, ↓reduceDIte] at step
    obtain rfl := Except.ok.inj step
    exact ⟨rfl, rfl, rfl, rfl, fun _ _ _ => rfl⟩
  · simp only [act, EpochStage.action, altair_le f, ↓reduceDIte, processSyncCommitteeUpdates, next_checked, lh] at step
    split at step
    · simp only [bind_ok_iff] at step
      obtain ⟨_, _, step⟩ := step
      obtain rfl := Except.ok.inj step
      exact ⟨rfl, rfl, rfl, rfl, fun _ _ _ => rfl⟩
    · obtain rfl := Except.ok.inj step
      exact ⟨rfl, rfl, rfl, rfl, fun _ _ _ => rfl⟩

theorem look_frame {r : EpochStage}
    (member : r ∈ [EpochStage.slashingsReset, .randaoReset, .history, .participation, .syncCommittees]) (b s : State f) :
    act config r (withLook b s) = (act config r s).map (withLook b) := by
  simp only [List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl
  · simp only [act, EpochStage.action]; unfold processSlashingsReset; header_frame []
  · simp only [act, EpochStage.action]; unfold processRandaoMixesReset; header_frame []
  · simp only [act, EpochStage.action, shapella_le f, ↓reduceDIte]
    unfold processHistoricalSummariesUpdate
    header_frame []
  · simp only [act, EpochStage.action, altair_le f, ↓reduceDIte]; rfl
  · simp only [act, EpochStage.action, altair_le f, ↓reduceDIte]
    unfold processSyncCommitteeUpdates
    header_frame []

theorem window_frame {r : EpochStage}
    (member : r ∈ [EpochStage.slashingsReset, .randaoReset, .history, .participation, .syncCommittees]) (b s : State f) :
    act config r (withWindow b s) = (act config r s).map (withWindow b) := by
  simp only [List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl
  · simp only [act, EpochStage.action]; unfold processSlashingsReset; header_frame []
  · simp only [act, EpochStage.action]; unfold processRandaoMixesReset; header_frame []
  · simp only [act, EpochStage.action, shapella_le f, ↓reduceDIte]
    unfold processHistoricalSummariesUpdate
    header_frame []
  · simp only [act, EpochStage.action, altair_le f, ↓reduceDIte]; rfl
  · simp only [act, EpochStage.action, altair_le f, ↓reduceDIte]
    unfold processSyncCommitteeUpdates
    header_frame []

theorem swap_draws : ∀ r ∈ [EpochStage.slashingsReset, .randaoReset, .history, .participation, .syncCommittees],
    ∀ x ∈ [EpochStage.proposerLookahead, .ptcWindow], Swap (act (f := f) config x) (act config r) := by
  intro r member x draw
  simp only [List.mem_cons, List.not_mem_nil, or_false] at draw
  rcases draw with rfl | rfl
  · refine (Swap.of_frame (act config .proposerLookahead) withLook (fun s => ?_) (look_frame member) fun s m step => ?_).symm
    · simp only [act, EpochStage.action, fusaka_le f, ↓reduceDIte, ← liftAccessor_map]
      unfold processProposerLookahead
      header_frame []
    · simp only [act, EpochStage.action, fusaka_le f, ↓reduceDIte, ← liftAccessor_map]
      rw [lookahead_same (drawsSame_of_step member step)]
  · by_cases gloas : .glamsterdam ≤ f.fork
    · refine (Swap.of_frame (act config .ptcWindow) withWindow (fun s => ?_) (window_frame member) fun s m step => ?_).symm
      · simp only [act, EpochStage.action, gloas, ↓reduceDIte, ← liftAccessor_map]
        unfold processPtcWindow
        header_frame []
      · simp only [act, EpochStage.action, gloas, ↓reduceDIte, ← liftAccessor_map]
        rw [window_same (drawsSame_of_step member step)]
    · intro s u
      have off (t : State f) : act config .ptcWindow t = .ok t := by
        simp only [act, EpochStage.action, gloas, ↓reduceDIte]; rfl
      rw [off]
      show act config r s = .ok u ↔ _
      cases act config r s with
      | error e => exact .rfl
      | ok t =>
        show _ ↔ act config .ptcWindow t = .ok u
        rw [off]

end Draws

/-! ## The whole epoch -/

/-- The steps that Lighthouse does after the single pass. -/
def lateStages : List EpochStage :=
  [.eth1Reset, .slashingsReset, .randaoReset, .history, .participation, .syncCommittees]

/-- The epoch of the spec, in the order of Lighthouse. -/
theorem epoch_order (s : State f) :
    SameOk (processEpoch config SignatureChecks.bls s)
      (act config .justification s >>= SinglePass.runStages config SinglePass.stages >>= SinglePass.runStages config lateStages) := by
  let act := EpochStage.action (preset := Preset.mainnet) (fork := f.fork) config SignatureChecks.bls
  let queue : List EpochStage := SinglePass.queueStages
  let middle : List EpochStage := [.slashingsReset, .randaoReset, .history, .participation, .syncCommittees]
  let draws : List EpochStage := [.proposerLookahead, .ptcWindow]
  have later : ∀ t, SameOk (EpochTrace.run act (.eth1Reset :: queue ++ (middle ++ draws)) t)
      (EpochTrace.run act (queue ++ draws ++ .eth1Reset :: middle) t) := fun t => by
    have one := (SameOk.refl (EpochTrace.run act (.eth1Reset :: queue) t)).bind (run_over (action := act) middle draws swap_draws)
    have two := (run_past (action := act) .eth1Reset (queue ++ draws) swap_votes_queues t).bind
      fun u => .refl (EpochTrace.run act middle u)
    simp only [← run_append] at one two
    simpa [queue, middle, draws, SinglePass.queueStages] using one.trans two
  have whole := (SameOk.refl (EpochTrace.run act (.justification :: SinglePass.loopStages) s)).bind later
  rw [processEpoch_eq_run]
  rw [← run_append, ← run_append] at whole
  have join : (Consensus.EpochStage.action config SignatureChecks.bls .justification s >>= SinglePass.runStages config SinglePass.stages >>=
      SinglePass.runStages config lateStages) =
      EpochTrace.run act (.justification :: SinglePass.stages ++ lateStages) s := by
    rw [run_append, run_cons]
  exact join ▸ whole

end LeanLh.Refines.EpochRest
