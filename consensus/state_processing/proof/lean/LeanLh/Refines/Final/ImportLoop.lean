module

public import LeanLh.Refines.Final.Steps
public import LeanLh.Refines.Final.Pieces
public import LeanLh.Refines.Bulk.ImportAdvance
public import LeanLh.Refines.Bulk.ImportDefs

/-!
# The slot loop of the import

The import gives each slot the root of the state before it, and passes its cache of deposit signatures. The run is the one of
`complete_state_advance` with no root and no cache.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {config : Config} {spec : types.core.chain_spec.ChainSpec} {budget scoreBound : Nat} {f : Live}

/-- The error of a slot, as an error of the import. -/
def slotImportError : core.result.Result Unit state_processing.per_slot_processing.Error → core.result.Result Unit ImportError
  | .Ok _ => .Ok ()
  | .Err e => .Err (.slots e)

/-- **The loop with a root for each slot is the loop with none.** `first`: the root in the block of the parent is the one of its
state. `runs`: the loop with no root does not panic, and gives a state of Fulu or Gloas after each slot. -/
theorem importSlots_eq (h64 : System.Platform.numBits = 64) (cache : Option BuildersCache) {parentSlot : types.core.slot_epoch.Slot}
    {stateRoot : B256} : ∀ (count : Nat) (x : AnyView), parentSlot.val ≤ x.view.slot.val →
      (x.view.slot.val = parentSlot.val → SszType.hashTreeRoot x.view.abs = .ok (root stateRoot)) →
      (∀ m ≤ count, ∃ r after, advanceStates .FullVerification spec m none x.state = ok (r, after) ∧
        (r = .Ok () → ∃ w : AnyView, after = w.state ∧ w.view.slot.val = x.view.slot.val + m)) →
      ∀ {r after}, advanceStates .FullVerification spec count none x.state = ok (r, after) →
        importSlots cache parentSlot stateRoot spec count x.state = ok (slotImportError r, after)
  | 0, x, _, _, _, r, after, ran => by
    simp only [advanceStates, Result.ok.injEq, Prod.mk.injEq] at ran
    obtain ⟨rfl, rfl⟩ := ran
    rfl
  | count + 1, x, order, first, runs, r, after, ran => by
    obtain ⟨context, made⟩ := from_cache_ok cache
    have slot : types.state.beacon_state.BeaconState.slot x.state = ok x.view.slot := View.slot_state x.view
    -- The root of this slot is right.
    obtain ⟨b, picked, right⟩ : ∃ b, (if x.view.slot.val = parentSlot.val then ok (.Ok stateRoot, x.state) else
        types.state.beacon_state.BeaconState.canonical_root x.state) = ok (.Ok b, x.state) ∧
        SszType.hashTreeRoot x.view.abs = .ok (root b) := by
      by_cases here : x.view.slot.val = parentSlot.val
      · exact ⟨stateRoot, by rw [ite_eq_left here], first here⟩
      · obtain ⟨b, computed, hashed⟩ := canonical_root_ok h64 x.view
        exact ⟨b, by rw [ite_eq_right here]; exact computed, hashed⟩
    have one : state_processing.per_slot_processing.per_slot_processing x.state (some b) context spec =
        state_processing.per_slot_processing.per_slot_processing x.state none .FullVerification spec :=
      (per_slot_given x.view right context).trans (per_slot_processing_any context x.state none)
    obtain ⟨r1, after1, ran1, view1⟩ := runs 1 (by omega)
    rw [advanceStates] at ran1 ran
    rw [importSlots]
    obtain ⟨⟨q, next⟩, step, rest1⟩ := bind_eq_ok ran1
    rw [step, bind_ok] at ran
    rw [slot, bind_ok, picked, bind_ok]
    show (do
      let context ← state_processing.upgrade.gloas.GloasVerificationContext.from_cache cache
      let (advanced, state2) ← state_processing.per_slot_processing.per_slot_processing x.state (some b) context spec
      match advanced with
      | .Err e => ok (.Err (.slots e), state2)
      | .Ok _ => importSlots cache parentSlot stateRoot spec count state2) = ok (slotImportError r, after)
    rw [made, bind_ok, one, step, bind_ok]
    simp only [uncurry_apply_pair] at ran rest1 ⊢
    cases q with
    | Err e =>
      simp only [Result.ok.injEq, Prod.mk.injEq] at ran
      obtain ⟨rfl, rfl⟩ := ran
      rfl
    | Ok summary =>
      simp only [advanceStates, Result.ok.injEq, Prod.mk.injEq] at rest1
      obtain ⟨rfl, rfl⟩ := rest1
      obtain ⟨w, rfl, reached⟩ := view1 rfl
      refine importSlots_eq h64 cache count w (by omega) (fun here => by omega) (fun m small => ?_) ran
      obtain ⟨r2, after2, ran2, view2⟩ := runs (m + 1) (by omega)
      rw [advanceStates, step, bind_ok] at ran2
      exact ⟨r2, after2, ran2, fun good => by
        obtain ⟨w2, same, far⟩ := view2 good
        exact ⟨w2, same, by omega⟩⟩

/-- **The slots of the import are the slots of the spec.** -/
theorem importSlots_corr (setting : Setting spec config) (steps : AreaSteps spec config budget scoreBound)
    (ready : ConfigReady config budget scoreBound) (cache : Option BuildersCache) {x : AnyView} {slot : types.core.slot_epoch.Slot}
    {parentSlot : types.core.slot_epoch.Slot} {stateRoot : B256}
    (state : SlotsState config (u64 slot).toNat x) (needs : SlotsNeeds config budget scoreBound x.forked (u64 slot))
    (later : x.view.slot.val < slot.val) (order : parentSlot.val ≤ x.view.slot.val)
    (first : x.view.slot.val = parentSlot.val → SszType.hashTreeRoot x.view.abs = .ok (root stateRoot)) :
    Corr (importSlots cache parentSlot stateRoot spec (slot.val - x.view.slot.val) x.state)
      (processSlotsAcross config .bls x.forked (u64 slot))
      (fun r t => ∃ w : AnyView, r = (.Ok (), w.state) ∧ w.forked = t ∧ Advanced (u64 slot) w ∧ SlotsGive x.view w)
      (fun r => ∃ e, r.1 = .Err e) := by
  have size : (u64 slot).toNat = slot.val := u64_toNat slot
  have run := slots_run steps ready state needs
  have runs : ∀ m ≤ slot.val - x.view.slot.val, ∃ r after, advanceStates .FullVerification spec m none x.state = ok (r, after) ∧
      (r = .Ok () → ∃ w : AnyView, after = w.state ∧ w.view.slot.val = x.view.slot.val + m) := by
    intro m small
    rcases run m (by omega) with ⟨r, t, ran, _, value, w, rfl, _, reached, _⟩ | ⟨⟨r, after⟩, _, ran, _, e, stopped⟩
    · exact ⟨_, _, ran, fun _ => ⟨w, rfl, reached⟩⟩
    · exact ⟨r, after, ran, fun good => by
        dsimp only at stopped
        rw [stopped] at good
        exact nomatch good⟩
  have same : processSlotsAcross config .bls x.forked (u64 slot) =
      advanceSlotsAcross config .bls (slot.val - x.view.slot.val) x.forked := by
    unfold processSlotsAcross ensure
    have : x.forked.state.slot < u64 slot := by
      show x.view.abs.slot < _
      rw [UInt64.lt_iff_toNat_lt, View.abs_slot, u64_toNat, u64_toNat]; exact later
    rw [ite_eq_left this]
    show advanceSlotsAcross config .bls ((u64 slot).toNat - x.view.abs.slot.toNat) x.forked = _
    rw [View.abs_slot, u64_toNat, u64_toNat]
  rw [same]
  rcases run (slot.val - x.view.slot.val) (by omega) with
    ⟨r, t, ran, walked, value, w, rfl, landed, reached, give⟩ | ⟨⟨r, after⟩, err, ran, walked, e, stopped⟩
  · refine .inl ⟨_, t, importSlots_eq setting.h64 cache _ x order first runs ran, walked, w, rfl, landed, ⟨?_, give.caches,
      give.bits, give.progressive state.keep.progressive, give.total state.keep.total⟩, give⟩
    apply UInt64.toNat_inj.mp
    rw [View.abs_slot, u64_toNat, u64_toNat]
    omega
  · dsimp only at stopped
    subst stopped
    exact .inr ⟨_, err, importSlots_eq setting.h64 cache _ x order first runs ran, walked, _, rfl⟩

end LeanLh.Refines
