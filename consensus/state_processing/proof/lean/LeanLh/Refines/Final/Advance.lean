module

public import LeanLh.Refines.Slots.Keep

/-!
# `complete_state_advance` is `advanceStates`

The code reads the slot of the state at each turn of its loop. `advanceStates` counts the slots instead. They agree
when each slot moves the state by one.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open LeanLh.StateAbs lean_entry
open state_processing.state_advance

variable {f : Live} {spec : types.core.chain_spec.ChainSpec}

/-- When two steps give a value, the first one does. -/
theorem bind_eq_ok {α β : Type} {x : Result α} {k : α → Result β} {b : β} (h : (x >>= k) = ok b) :
    ∃ a, x = ok a ∧ k a = ok b := by
  cases x with
  | ret a => exact ⟨a, rfl, by rw [← h, bind_tc_ok]⟩
  | vis i j => rw [bind_tc_vis] at h; exact absurd h vis_not_ok
  | div => rw [bind_tc_div] at h; exact absurd h div_not_ok

/-- The error that `complete_state_advance` makes of the one of a slot. -/
def slotError : core.result.Result Unit state_processing.per_slot_processing.Error →
    core.result.Result Unit state_processing.state_advance.Error
  | .Ok () => .Ok ()
  | .Err e => .Err (.PerSlotProcessing e)

/-- After each number of slots up to `count`, the state has moved by as many slots, or a slot failed. -/
def Moves (spec : types.core.chain_spec.ChainSpec) (state : types.state.beacon_state.BeaconState)
    (passed : Option (alloy_primitives.bits.fixed.FixedBytes 32#usize)) (start count : Nat) : Prop :=
  ∀ m ≤ count, ∃ r after, advanceStates .FullVerification spec m passed state = ok (r, after) ∧
    (r = .Ok () → ∃ slot, types.state.beacon_state.BeaconState.slot after = ok slot ∧ slot.val = start + m)

theorem advance_loop_eq (target : types.core.slot_epoch.Slot) :
    ∀ (count start : Nat) (state : types.state.beacon_state.BeaconState)
      (passed : Option (alloy_primitives.bits.fixed.FixedBytes 32#usize)), Moves spec state passed start count →
      target.val = start + count → ∀ r after, advanceStates .FullVerification spec count passed state = ok (r, after) →
      complete_state_advance_loop state passed target none spec = ok (slotError r, after)
  | 0, start, state, passed, moves, here, r, after, run => by
    obtain ⟨_, _, run', slot⟩ := moves 0 (Nat.le_refl _)
    simp only [advanceStates, ok.injEq, Prod.mk.injEq] at run run'
    obtain ⟨rfl, rfl⟩ := run
    obtain ⟨rfl, rfl⟩ := run'
    obtain ⟨slot, read, value⟩ := slot rfl
    have stop : ¬ u64 slot < u64 target := by rw [UInt64.lt_iff_toNat_lt, u64_toNat, u64_toNat]; omega
    rw [complete_state_advance_loop, loop.eq_1]
    simp [complete_state_advance_loop.body, read, lh, stop, slotError]
  | count + 1, start, state, passed, moves, here, r, after, run => by
    obtain ⟨_, _, run', slot⟩ := moves 0 (Nat.zero_le _)
    simp only [advanceStates, ok.injEq, Prod.mk.injEq] at run'
    obtain ⟨rfl, rfl⟩ := run'
    obtain ⟨slot, read, value⟩ := slot rfl
    have go : u64 slot < u64 target := by rw [UInt64.lt_iff_toNat_lt, u64_toNat, u64_toNat]; omega
    rw [advanceStates] at run
    obtain ⟨⟨r1, state1⟩, one, rest⟩ := bind_eq_ok run
    have turn : complete_state_advance_loop state passed target none spec =
        match r1 with
        | .Ok _ => complete_state_advance_loop state1 none target none spec
        | .Err e => ok (.Err (.PerSlotProcessing e), state1) := by
      rw [complete_state_advance_loop, loop.eq_1]
      cases r1 with
      | Ok x =>
        simp [complete_state_advance_loop.body, read, lh, go, one, state_processing.upgrade.gloas.GloasVerificationContext.from_cache,
          core.option.Option.take, complete_state_advance_loop]
      | Err e =>
        simp [complete_state_advance_loop.body, read, lh, go, one, state_processing.upgrade.gloas.GloasVerificationContext.from_cache,
          core.option.Option.take, Error.PerSlotProcessing.as_FnOnce.call_once, Error.PerSlotProcessing.constructor]
    rw [turn]
    cases r1 with
    | Ok x =>
      refine advance_loop_eq target count (start + 1) state1 none ?_ (by omega) r after (by simpa only [uncurry_apply_pair] using rest)
      intro m small
      obtain ⟨r2, after2, run2, slot2⟩ := moves (m + 1) (by omega)
      rw [advanceStates, one] at run2
      refine ⟨r2, after2, by simpa only [lh] using run2, fun good => ?_⟩
      obtain ⟨slot, read, value⟩ := slot2 good
      exact ⟨slot, read, by omega⟩
    | Err e =>
      simp only [uncurry_apply_pair, ok.injEq, Prod.mk.injEq] at rest
      obtain ⟨rfl, rfl⟩ := rest
      rfl

/-- `complete_state_advance` to a slot that is not before the state. -/
theorem complete_state_advance_eq {target slot : types.core.slot_epoch.Slot} {count : Nat}
    {state after : types.state.beacon_state.BeaconState} {r : core.result.Result Unit state_processing.per_slot_processing.Error}
    (read : types.state.beacon_state.BeaconState.slot state = ok slot) (here : target.val = slot.val + count)
    (moves : Moves spec state none slot.val count)
    (run : advanceStates .FullVerification spec count none state = ok (r, after)) :
    complete_state_advance state none target none spec = ok (slotError r, after) := by
  have later : ¬ u64 target < u64 slot := by rw [UInt64.lt_iff_toNat_lt, u64_toNat, u64_toNat]; omega
  rw [complete_state_advance, read]
  simp [check_target_slot, lh, later, advance_loop_eq target count slot.val state none moves here r after run]

end LeanLh.Refines
