module

public import LeanLh.Spec.SlotsWalk

/-!
# The slots before a block keep the genesis time
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

variable {fork : Fork} {config : Config} {checks : SignatureChecks}

theorem genesisTime_advanceSlot {s t : BeaconState Preset.mainnet fork} (ok : advanceSlot config checks s = .ok t) :
    t.genesisTime = s.genesisTime := by
  obtain ⟨run, rfl⟩ := advanceSlot_steps ok
  have cachedFrame := frame_processSlot run.cachedOk
  refine Eq.trans ?_ cachedFrame.genesisTime
  show run.epoched.genesisTime = run.cached.genesisTime
  obtain ⟨_, epochedOk⟩ | ⟨_, same⟩ := epochIfLast_cases run.epochedOk
  · obtain ⟨justified, justifiedOk, frame⟩ := processEpoch_frame epochedOk
    exact frame.genesisTime.trans (processJustificationAndFinalization_keeps justifiedOk).1
  · rw [same]

theorem genesisTime_upgradeToGloas {pre : BeaconState Preset.mainnet .fusaka} {after : BeaconState Preset.mainnet .glamsterdam}
    (computed : upgradeToGloas config checks pre = .ok after) : after.genesisTime = pre.genesisTime := by
  unfold upgradeToGloas at computed
  obtain ⟨root, -, rest⟩ := bind_ok_iff.mp computed
  obtain ⟨window, -, onboarded⟩ := bind_ok_iff.mp rest
  obtain ⟨⟨builders, pending, rfl⟩, -⟩ := onboardBuildersFromPendingDeposits_spec onboarded
  rfl

theorem genesisTime_upgradeNext {pre : ForkedBeaconState Preset.mainnet}
    {post : {post : ForkedBeaconState Preset.mainnet // pre.fork < post.fork}} (fulu : .fusaka ≤ pre.fork)
    (ok : upgradeNext config checks pre = .ok post) : post.val.state.genesisTime = pre.state.genesisTime := by
  obtain ⟨fork, state⟩ := pre
  cases fork
  case fusaka =>
    simp only [upgradeNext, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at ok
    obtain ⟨_, upgraded, rfl⟩ := ok
    exact genesisTime_upgradeToGloas upgraded
  case glamsterdam =>
    simp only [upgradeNext, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at ok
    obtain ⟨_, upgraded, rfl⟩ := ok
    obtain rfl := upgradeToHeze_ok_iff.mp upgraded
    rfl
  all_goals first
    | (dsimp only at fulu; exact absurd fulu (by decide))
    | (simp only [upgradeNext] at ok; cases ok)

/-- The slots before a block keep the genesis time, from Fulu. -/
theorem genesisTime_processSlotsAcross {s t : ForkedBeaconState Preset.mainnet} {slot : Slot} (fulu : .fusaka ≤ s.fork)
    (ok : processSlotsAcross config checks s slot = .ok t) : t.state.genesisTime = s.state.genesisTime :=
  (processSlotsAcross_walk (property := fun x => x.state.genesisTime = s.state.genesisTime)
    (fun _ step held => (genesisTime_advanceSlot step).trans held)
    (fun fulu _ step held => (genesisTime_upgradeNext fulu step).trans held) fulu ok rfl).2

end LeanLh.Spec
