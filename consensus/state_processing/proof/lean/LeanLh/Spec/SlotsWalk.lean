module

public import EthLib.Consensus.Proofs.Transition.ForkBoundary

/-!
# A walk of slots from Fulu, step by step

A property that each slot and each upgrade that is due keeps holds after the slots before a block.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

variable {config : Config} {checks : SignatureChecks}

/-- The upgrades due at a slot keep a property that each of them keeps, and stay from Fulu on. -/
theorem processUpgrades_walk {property : ForkedBeaconState Preset.mainnet → Prop}
    (upgrade : ∀ {pre : ForkedBeaconState Preset.mainnet}
      {post : {post : ForkedBeaconState Preset.mainnet // pre.fork < post.fork}}, .fusaka ≤ pre.fork →
      upgradeDue config pre = true → upgradeNext config checks pre = .ok post → property pre → property post.val)
    {s t : ForkedBeaconState Preset.mainnet} (fulu : .fusaka ≤ s.fork)
    (ok : processUpgrades config checks s = .ok t) (held : property s) : .fusaka ≤ t.fork ∧ property t :=
  processUpgrades_induction_due (property := fun st => .fusaka ≤ st.fork ∧ property st)
    (fun {_ post} due held step => ⟨Nat.le_trans held.1 (Nat.le_of_lt post.property), upgrade held.1 due step held.2⟩)
    ⟨fulu, held⟩ ok

/-- A walk of slots keeps a property that each slot and each upgrade keeps. -/
theorem advanceSlotsAcross_walk {property : ForkedBeaconState Preset.mainnet → Prop}
    (step : ∀ {f : Fork} {s t : BeaconState Preset.mainnet f}, .fusaka ≤ f →
      advanceSlot config checks s = .ok t → property ⟨f, s⟩ → property ⟨f, t⟩)
    (upgrade : ∀ {pre : ForkedBeaconState Preset.mainnet}
      {post : {post : ForkedBeaconState Preset.mainnet // pre.fork < post.fork}}, .fusaka ≤ pre.fork →
      upgradeDue config pre = true → upgradeNext config checks pre = .ok post → property pre → property post.val) :
    ∀ {count : Nat} {s t : ForkedBeaconState Preset.mainnet}, .fusaka ≤ s.fork →
      advanceSlotsAcross config checks count s = .ok t → property s → .fusaka ≤ t.fork ∧ property t
  | 0, s, t, fulu, ok, held => by
    simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at ok
    exact ok ▸ ⟨fulu, held⟩
  | count + 1, s, t, fulu, ok, held => by
    simp only [advanceSlotsAcross, bind_ok_iff] at ok
    obtain ⟨next, nextOk, rest⟩ := ok
    obtain ⟨advanced, advancedOk, upgraded⟩ := bind_ok_iff.mp nextOk
    obtain ⟨later, kept⟩ := processUpgrades_walk (s := ⟨s.fork, advanced⟩) upgrade fulu upgraded
      (step fulu advancedOk held)
    exact advanceSlotsAcross_walk step upgrade later rest kept

/-- The slots before a block keep a property that each slot and each upgrade keeps. -/
theorem processSlotsAcross_walk {property : ForkedBeaconState Preset.mainnet → Prop}
    (step : ∀ {f : Fork} {s t : BeaconState Preset.mainnet f}, .fusaka ≤ f →
      advanceSlot config checks s = .ok t → property ⟨f, s⟩ → property ⟨f, t⟩)
    (upgrade : ∀ {pre : ForkedBeaconState Preset.mainnet}
      {post : {post : ForkedBeaconState Preset.mainnet // pre.fork < post.fork}}, .fusaka ≤ pre.fork →
      upgradeDue config pre = true → upgradeNext config checks pre = .ok post → property pre → property post.val)
    {s t : ForkedBeaconState Preset.mainnet} {slot : Slot} (fulu : .fusaka ≤ s.fork)
    (ok : processSlotsAcross config checks s slot = .ok t) (held : property s) : .fusaka ≤ t.fork ∧ property t := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at ok
  obtain ⟨_, _, advanced⟩ := ok
  exact advanceSlotsAcross_walk step upgrade fulu advanced held

end LeanLh.Spec
