module

public import LeanLh.Refines.Slots.Defs
public import LeanLh.Refines.EpochRest.Defs

/-!
# Slots: conditions, and what a step gives to the next one

`EpochKeep` and `ProgressiveCurrent` are of the area `EpochRest`.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry

variable {f : Live}

/-- What one slot gives to the next step. -/
structure SlotKeep (v : View f) (w : AnyView) : Prop where
  slot : w.view.slot.val = v.slot.val + 1
  caches : CachesOk w.view
  bits : BitsShaped w.view
  slashings : SlashingsBuilt v → SlashingsBuilt w.view
  progressive : ProgressiveCurrent v → ProgressiveCurrent w.view
  total : TotalFresh v → TotalFresh w.view
  /-- The first slot of an epoch builds the committees of the state. -/
  committees : LastSlot v.abs → ∀ relative, CommitteesBuilt w.view relative
  pubkeys : PubkeysBuilt v → PubkeysBuilt w.view
  /-- The first slot of an epoch runs `build_caches`. -/
  built : LastSlot v.abs → SlashingsBuilt w.view ∧ PubkeysBuilt w.view
  /-- The fork changes only at the first slot of an epoch. -/
  live : ¬ LastSlot v.abs → w.live = f

/-- What some slots give to the next step. -/
structure SlotsGive (v : View f) (w : AnyView) : Prop where
  later : v.slot.val ≤ w.view.slot.val
  caches : CachesOk w.view
  bits : BitsShaped w.view
  slashings : SlashingsBuilt v → SlashingsBuilt w.view
  progressive : ProgressiveCurrent v → ProgressiveCurrent w.view
  total : TotalFresh v → TotalFresh w.view
  pubkeys : PubkeysBuilt v → PubkeysBuilt w.view
  /-- With an epoch end between them, `build_caches` ran. -/
  built : v.slot.val / 32 < w.view.slot.val / 32 → SlashingsBuilt w.view ∧ PubkeysBuilt w.view
  /-- In one epoch the fork is the same. -/
  live : w.view.slot.val / 32 = v.slot.val / 32 → w.live = f

theorem SlotsGive.refl {v : View f} (caches : CachesOk v) (bits : BitsShaped v) : SlotsGive v ⟨f, v⟩ :=
  ⟨Nat.le_refl _, caches, bits, id, id, id, id, fun h => absurd h (Nat.lt_irrefl _), fun _ => rfl⟩

theorem SlotKeep.gives {v : View f} {w : AnyView} (h : SlotKeep v w) : SlotsGive v w := by
  have last : LastSlot v.abs ↔ (v.slot.val + 1) % 32 = 0 := by unfold LastSlot; rw [View.abs_slot]; rfl
  have next := h.slot
  exact ⟨by omega, h.caches, h.bits, h.slashings, h.progressive, h.total, h.pubkeys, fun turn => h.built (last.mpr (by omega)),
    fun same => h.live fun end' => by have := last.mp end'; omega⟩

theorem SlotsGive.trans {v : View f} {w x : AnyView} (one : SlotsGive v w) (two : SlotsGive w.view x) : SlotsGive v x := by
  have first := one.later
  have second := two.later
  refine ⟨by omega, two.caches, two.bits, two.slashings ∘ one.slashings, two.progressive ∘ one.progressive, two.total ∘ one.total,
    two.pubkeys ∘ one.pubkeys, fun turn => ?_, fun same => (two.live (by omega)).trans (one.live (by omega))⟩
  by_cases late : w.view.slot.val / 32 < x.view.slot.val / 32
  · exact two.built late
  · obtain ⟨slashings, pubkeys⟩ := one.built (by omega)
    exact ⟨two.slashings slashings, two.pubkeys pubkeys⟩

/-- What the slots up to `limit` need of the caches of Lighthouse. A built cache is right, and an empty one is no problem, but for
one: the epoch transition of Gloas reads the slashings cache to choose the proposers, and returns an error when it is not built.
Lighthouse fills it at each block and at each epoch end. So a Gloas state needs it when an epoch end comes before `limit`. A Fulu
state never needs it: see `slashings_cache_needed`. -/
structure SlotsKeep (limit : Nat) (v : View f) : Prop where
  caches : CachesOk v
  bits : BitsShaped v
  total : TotalFresh v
  progressive : ProgressiveCurrent v
  slashings : f = .gloas → v.slot.val / 32 < limit / 32 → SlashingsBuilt v

theorem SlotsKeep.after {limit : Nat} {v : View f} {w : AnyView} (keep : SlotsKeep limit v) (give : SlotsGive v w) :
    SlotsKeep limit w.view := by
  refine ⟨give.caches, give.bits, give.total keep.total, give.progressive keep.progressive, fun gloas early => ?_⟩
  have := give.later
  by_cases turn : v.slot.val / 32 < w.view.slot.val / 32
  · exact (give.built turn).1
  · exact give.slashings (keep.slashings ((give.live (by omega)).symm.trans gloas) (by omega))

/-- At an epoch end before `limit`, the slashings cache is there. -/
theorem SlotsKeep.atEnd {limit : Nat} {v : View f} (keep : SlotsKeep limit v) (before : v.slot.val < limit) (gloas : f = .gloas)
    (last : LastSlot v.abs) : SlashingsBuilt v := by
  unfold LastSlot at last
  rw [View.abs_slot] at last
  have last : (v.slot.val + 1) % 32 = 0 := last
  exact keep.slashings gloas (by omega)

/-- What the upgrade to Gloas needs of the Fulu state. -/
structure UpgradeNeeds (t : BeaconState Preset.mainnet .fusaka) : Prop where
  registry : RegistryFits t
  /-- The key cache rejects a key that two validators have. -/
  keys : (t.validators.data.toList.map (·.pubkey)).Nodup

/-- What the upgrade to Gloas gives to the next step. -/
structure UpgradeKeep (v : View .fulu) (w : View .gloas) : Prop where
  caches : CachesOk w
  bits : BitsShaped w
  slot : w.slot = v.slot
  header : w.latest_block_header = v.latest_block_header
  validators : w.validators.vals = v.validators.vals
  /-- The caches move to the new state. -/
  total : w.total_active_balance = v.total_active_balance
  slashings : w.slashings_cache = v.slashings_cache
  progressive : w.progressive_balances_cache = v.progressive_balances_cache

/-- What one slot needs of the state before it. Only the last slot of an epoch needs more than the schedule.

`epoch` is the theorem of `process_epoch` (`process_epoch_keep_corr` of the area `EpochRest`) for the state with the
roots cached. The bit vectors must keep their length, which `EpochKeep` does not say. -/
structure SlotNeeds (spec : types.core.chain_spec.ChainSpec) (config : Config) (v : View f) : Prop where
  schedule : OnSchedule config v.abs
  /-- Lighthouse adds the length of the buffer of roots to the slot, and rejects an overflow. -/
  room : v.slot.val + 8192 < 2 ^ 64
  epoch : LastSlot v.abs → ∀ c : View f, c.slot = v.slot → CachesOk c → BitsShaped c → cacheSlot v.abs = .ok c.abs →
    (SlashingsBuilt v → SlashingsBuilt c) → (ProgressiveCurrent v → ProgressiveCurrent c) →
    StepCorr (state_processing.per_epoch_processing.process_epoch c.state spec) (processEpoch config .bls c.abs)
      (fun _ w => EpochKeep c w ∧ BitsShaped w)
  /-- `build_caches` builds the committees of the new epoch, and rejects an epoch with no active validator. -/
  registry : LastSlot v.abs → ∀ t, advanceSlot config .bls v.abs = .ok t → RegistryFits t
  /-- The key cache rejects a key that two validators have. -/
  keys : LastSlot v.abs → ∀ t, advanceSlot config .bls v.abs = .ok t → (t.validators.data.toList.map (·.pubkey)).Nodup

/-- One slot of Lighthouse against one slot of the spec, across the fork. -/
abbrev SlotCorr {R E ε : Type} (run : Result (core.result.Result R E × types.state.beacon_state.BeaconState))
    (spec : Except ε (ForkedBeaconState Preset.mainnet)) (Keep : AnyView → Prop) : Prop :=
  Corr run spec (fun r t => ∃ x w, r = (.Ok x, AnyView.state w) ∧ w.forked = t ∧ Keep w) (fun r => ∃ e, r.1 = .Err e)

/-- The loop of `complete_state_advance`: it takes the state root of the first slot, and computes the others. -/
noncomputable def advanceStates (gloas_context : state_processing.upgrade.gloas.GloasVerificationContext)
    (spec : types.core.chain_spec.ChainSpec) :
    Nat → Option (alloy_primitives.bits.fixed.FixedBytes 32#usize) → types.state.beacon_state.BeaconState →
      Result (core.result.Result Unit state_processing.per_slot_processing.Error × types.state.beacon_state.BeaconState)
  | 0, _, state => ok (.Ok (), state)
  | count + 1, passed, state => do
    let (r, state) ← state_processing.per_slot_processing.per_slot_processing state passed gloas_context spec
    match r with
    | .Ok _ => advanceStates gloas_context spec count none state
    | .Err e => ok (.Err e, state)

end LeanLh.Refines
