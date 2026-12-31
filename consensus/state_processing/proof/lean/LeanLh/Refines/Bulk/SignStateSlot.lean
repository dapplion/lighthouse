module

public import LeanLh.Refines.Bulk.SignStateEpoch
public import LeanLh.Refines.Slots.UpgradeOrder
public import LeanLh.Refines.Slots.ForkTurn

/-!
# One slot of the spec, on two states that differ only in the state roots

`slotRest` is a slot of the spec after the roots are cached, and `slotRestAcross` has the upgrade too. Both keep
`SameButRoots`.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.Spec
open Availability (foldlM_map)

variable {fork : Base.Fork} (config : Config) (checks : SignatureChecks)

/-! ## The upgrades -/

namespace Roots

variable (a : RootedVector Root Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT.toNat)
  (b : Since .shapella .glamsterdam (SszList HistoricalSummary Preset.mainnet.HISTORICAL_ROOTS_LIMIT.toNat))
  (s : BeaconState Preset.mainnet .glamsterdam)

theorem addBuilder (gloas) (key) (version) (address) (amount) (slot) :
    addBuilderToRegistry (withRoots a b s) gloas key version address amount slot =
      (addBuilderToRegistry s gloas key version address amount slot).map (withRoots a b) := by
  unfold addBuilderToRegistry
  roots_frame []

theorem onboardOne (keys : List Cryptography.Bls.BLSPubkey) (p : BeaconState Preset.mainnet .glamsterdam × Array PendingDeposit)
    (d : PendingDeposit) : onboardDeposit config checks keys (withRoots a b p.1, p.2) d =
      (onboardDeposit config checks keys p d).map (fun p => (withRoots a b p.1, p.2)) := by
  obtain ⟨s, kept⟩ := p
  unfold onboardDeposit
  have same : ∀ gloas, findBuilderByPubkey (withRoots a b s) gloas d.pubkey = findBuilderByPubkey s gloas d.pubkey := fun _ => rfl
  simp only [same]
  split
  · rfl
  · cases findBuilderByPubkey s _ d.pubkey with
    | some i => roots_frame []
    | none => roots_frame [addBuilder]

theorem onboard : onboardBuildersFromPendingDeposits config checks (withRoots a b s) =
      (onboardBuildersFromPendingDeposits config checks s).map (withRoots a b) := by
  unfold onboardBuildersFromPendingDeposits
  simp only [← Array.foldlM_toList]
  have loop := foldlM_map (fun p : BeaconState Preset.mainnet .glamsterdam × Array PendingDeposit => (withRoots a b p.1, p.2))
    (onboardOne config checks a b (s.validators.data.map (·.pubkey)).toList)
    (s.pendingDeposits (by decide)).data.toList (s, #[])
  refine Eq.trans (congrArg (· >>= _) loop) ?_
  roots_frame []

end Roots

theorem SameButRoots.toGloas {s t : BeaconState Preset.mainnet .fusaka} (same : SameButRoots s t) :
    SameOutcome SameButRoots (upgradeToGloas config checks s) (upgradeToGloas config checks t) := by
  obtain ⟨rest, count⟩ := same
  have count := count (by decide)
  revert rest count
  generalize t.stateRoots = a
  generalize t.historicalSummaries = b
  rintro rfl count
  unfold upgradeToGloas
  refine SameOutcome.bind (SameOutcome.refl (R := Eq) (fun _ => rfl) _) ?_
  rintro root _ rfl
  refine SameOutcome.bind (R := Eq) (SameOutcome.refl (R := Eq) (fun _ => rfl) (liftAccessor (initializePtcWindow (upgradeGloasFields config s root)))) ?_
  rintro window _ rfl
  exact IgnoresRoots.same (step := onboardBuildersFromPendingDeposits config checks) (fun a b s => Roots.onboard config checks a b s)
    ⟨rfl, fun _ => count⟩

theorem SameButRoots.toHeze {s t : BeaconState Preset.mainnet .glamsterdam} (same : SameButRoots s t) :
    SameOutcome SameButRoots (upgradeToHeze config s) (upgradeToHeze config t) := by
  obtain ⟨rest, count⟩ := same
  have count := count (by decide)
  revert rest count
  generalize t.stateRoots = a
  generalize t.historicalSummaries = b
  rintro rfl count
  exact ⟨rfl, fun _ => count⟩

theorem SameButRoots.next {s t : BeaconState Preset.mainnet fork} (same : SameButRoots s t) (fulu : .fusaka ≤ fork) :
    SameOutcome (fun x y => SameButRootsAcross x.val y.val) (upgradeNext config checks ⟨fork, s⟩)
      (upgradeNext config checks ⟨fork, t⟩) := by
  cases fork
  all_goals first
    | exact absurd fulu (by decide)
    | exact rfl
    | exact (same.toGloas config checks).bind fun _ _ same => .intro same
    | exact (same.toHeze config).bind fun _ _ same => .intro same

/-- The upgrades keep the relation, from Fulu on. -/
theorem SameButRoots.upgrades {fork : Base.Fork} {s t : BeaconState Preset.mainnet fork} (same : SameButRoots s t) (fulu : .fusaka ≤ fork) :
    SameOutcome SameButRootsAcross (processUpgrades config checks ⟨fork, s⟩) (processUpgrades config checks ⟨fork, t⟩) := by
  have slot : t.slot = s.slot := by rw [same.rest]
  have due : upgradeDue config ⟨fork, t⟩ = upgradeDue config ⟨fork, s⟩ := by simp only [upgradeDue, slot]
  rw [processUpgrades, processUpgrades, due]
  split
  · refine (same.next config checks fulu).bind ?_
    rintro ⟨x, later⟩ ⟨y, later'⟩ related
    dsimp only at related
    cases related with
    | @intro post x y same =>
      have before : fork.ctorIdx < post.ctorIdx := later
      exact SameButRoots.upgrades same (Nat.le_trans fulu (Nat.le_of_lt before))
  · exact .intro same
termination_by Fork.last.ctorIdx + 1 - fork.ctorIdx
decreasing_by
  have bounded : post.ctorIdx ≤ Fork.last.ctorIdx := by cases post <;> decide
  omega

/-! ## The slot -/

/-- The slot of the spec, after its roots are cached. -/
def slotRest (state : BeaconState Preset.mainnet fork) : Except TransitionError (BeaconState Preset.mainnet fork) := do
  let next ← liftAccessor (liftArith (addChecked state.slot 1))
  let state ← processNextPayloadAvailability state
  let state ← processEpochIfLastSlot config checks next state
  return { state with slot := next }

/-- The same with the upgrades. -/
def slotRestAcross (forked : ForkedBeaconState Preset.mainnet) :
    Except TransitionError (ForkedBeaconState Preset.mainnet) := do
  let state ← slotRest config checks forked.state
  processUpgrades config checks ⟨forked.fork, state⟩

theorem slot_of_cacheSlot {s c : BeaconState Preset.mainnet fork} (cached : cacheSlot s = .ok c) : c.slot = s.slot := by
  simp only [cacheSlot, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at cached
  obtain ⟨_, _, _, _, _, _, _, _, rfl⟩ := cached
  rfl

theorem advanceSlot_eq {s c : BeaconState Preset.mainnet fork} (cached : cacheSlot s = .ok c) :
    advanceSlot config checks s = slotRest config checks c := by
  unfold advanceSlot slotRest
  rw [slot_of_cacheSlot cached, processSlot_eq, cached]
  rfl

theorem advanceSlotAcross_eq {s c : BeaconState Preset.mainnet fork} (cached : cacheSlot s = .ok c) :
    advanceSlotAcross config checks ⟨fork, s⟩ = slotRestAcross config checks ⟨fork, c⟩ := by
  unfold advanceSlotAcross slotRestAcross
  rw [advanceSlot_eq config checks cached]

theorem SameButRoots.slotRest {s t : BeaconState Preset.mainnet fork} (same : SameButRoots s t) (fulu : .fusaka ≤ fork) :
    SameOutcome SameButRoots (slotRest config checks s) (slotRest config checks t) := by
  have slot : t.slot = s.slot := by rw [same.rest]
  unfold Bulk.slotRest
  rw [slot]
  refine SameOutcome.bind (SameOutcome.refl (R := Eq) (fun _ => rfl) _) ?_
  rintro next _ rfl
  refine (IgnoresRoots.same (step := processNextPayloadAvailability) (fun a b s => Roots.availability a b s) same).bind
    fun s t same => ?_
  refine SameOutcome.bind (R := SameButRoots) ?_ fun s t same => ?_
  · unfold processEpochIfLastSlot
    split
    · exact same.epoch config checks fulu
    · exact same
  · obtain ⟨rest, count⟩ := same
    exact ⟨by rw [rest], count⟩

/-- One slot, after the roots are cached, keeps the relation. -/
theorem SameButRoots.slotRestAcross {s t : BeaconState Preset.mainnet fork} (same : SameButRoots s t) (fulu : .fusaka ≤ fork) :
    SameOutcome SameButRootsAcross (slotRestAcross config checks ⟨fork, s⟩) (slotRestAcross config checks ⟨fork, t⟩) :=
  (same.slotRest config checks fulu).bind fun _ _ same => same.upgrades config checks fulu

end LeanLh.Refines.Bulk
