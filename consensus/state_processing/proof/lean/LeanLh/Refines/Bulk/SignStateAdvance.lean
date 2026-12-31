module

public import LeanLh.Refines.Bulk.SignStateLoop
public import LeanLh.Refines.Final.Advance

/-!
# `partial_state_advance` is `partialStates`

The code reads the slot of the state at each turn of its loop, and `partialStates` counts the slots. As in
`Final/Advance.lean`, they agree when each slot moves the state by one.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result
open LeanLh.StateAbs lean_entry
open state_processing.state_advance

variable {f : Live} {spec : types.core.chain_spec.ChainSpec}

/-- After each number of slots up to `count`, the state has moved by as many slots, or a slot failed. -/
def PartialMoves (spec : types.core.chain_spec.ChainSpec) (state : types.state.beacon_state.BeaconState)
    (r : alloy_primitives.bits.fixed.FixedBytes 32#usize) (start count : Nat) : Prop :=
  ∀ m ≤ count, ∃ res after, partialStates .FullVerification spec m r state = ok (res, after) ∧
    (res = .Ok () → ∃ slot, types.state.beacon_state.BeaconState.slot after = ok slot ∧ slot.val = start + m)

/-- The translation has one copy of the loop for each way to choose the first root. -/
theorem partial_loop1_eq : partial_state_advance_loop1 = partial_state_advance_loop0 := rfl
theorem partial_loop2_eq : partial_state_advance_loop2 = partial_state_advance_loop0 := rfl
theorem partial_loop3_eq : partial_state_advance_loop3 = partial_state_advance_loop0 := rfl

/-- The loop takes the root that is left, or zero. -/
theorem partial_loop_eq (target : types.core.slot_epoch.Slot) :
    ∀ (count start : Nat) (state : types.state.beacon_state.BeaconState)
      (left : Option (alloy_primitives.bits.fixed.FixedBytes 32#usize)), PartialMoves spec state (left.getD zeroRoot) start count →
      target.val = start + count → ∀ res after,
      partialStates .FullVerification spec count (left.getD zeroRoot) state = ok (res, after) →
      partial_state_advance_loop0 state target none spec left = ok (slotError res, after)
  | 0, start, state, left, moves, here, res, after, run => by
    obtain ⟨_, _, run', slot⟩ := moves 0 (Nat.le_refl _)
    simp only [partialStates, ok.injEq, Prod.mk.injEq] at run run'
    obtain ⟨rfl, rfl⟩ := run
    obtain ⟨rfl, rfl⟩ := run'
    obtain ⟨slot, read, value⟩ := slot rfl
    have stop : ¬ u64 slot < u64 target := by rw [UInt64.lt_iff_toNat_lt, u64_toNat, u64_toNat]; omega
    rw [partial_state_advance_loop0, loop.eq_1]
    simp [partial_state_advance_loop0.body, read, lh, stop, slotError]
  | count + 1, start, state, left, moves, here, res, after, run => by
    obtain ⟨_, _, run', slot⟩ := moves 0 (Nat.zero_le _)
    simp only [partialStates, ok.injEq, Prod.mk.injEq] at run'
    obtain ⟨rfl, rfl⟩ := run'
    obtain ⟨slot, read, value⟩ := slot rfl
    have go : u64 slot < u64 target := by rw [UInt64.lt_iff_toNat_lt, u64_toNat, u64_toNat]; omega
    rw [partialStates] at run
    obtain ⟨⟨r1, state1⟩, one, rest⟩ := bind_eq_ok run
    have taken : core.option.Option.unwrap_or_else
        (fixed_bytes.FixedBytes.zero.as_FnOnce 32#usize) left
        (alloy_primitives.bits.fixed.FixedBytes.Insts.Fixed_bytesFixedBytesExtended.zero 32#usize) =
          ok (left.getD zeroRoot) := by
      cases left <;> rfl
    have turn : partial_state_advance_loop0 state target none spec left =
        match r1 with
        | .Ok _ => partial_state_advance_loop0 state1 target none spec none
        | .Err e => ok (.Err (.PerSlotProcessing e), state1) := by
      rw [partial_state_advance_loop0, loop.eq_1]
      cases r1 with
      | Ok x =>
        simp [partial_state_advance_loop0.body, read, lh, go, one, taken, core.option.Option.take,
          state_processing.upgrade.gloas.GloasVerificationContext.from_cache, partial_state_advance_loop0]
      | Err e =>
        simp [partial_state_advance_loop0.body, read, lh, go, one, taken, core.option.Option.take,
          state_processing.upgrade.gloas.GloasVerificationContext.from_cache,
          Error.PerSlotProcessing.as_FnOnce.call_once, Error.PerSlotProcessing.constructor]
    rw [turn]
    cases r1 with
    | Ok x =>
      refine partial_loop_eq target count (start + 1) state1 none ?_ (by omega) res after (by
        simpa only [uncurry_apply_pair, Option.getD_none] using rest)
      intro m small
      obtain ⟨r2, after2, run2, slot2⟩ := moves (m + 1) (by omega)
      rw [partialStates, one] at run2
      refine ⟨r2, after2, by simpa only [lh, Option.getD_none] using run2, fun good => ?_⟩
      obtain ⟨slot, read, value⟩ := slot2 good
      exact ⟨slot, read, by omega⟩
    | Err e =>
      simp only [uncurry_apply_pair, ok.injEq, Prod.mk.injEq] at rest
      obtain ⟨rfl, rfl⟩ := rest
      rfl

/-- The root that the code takes for the first slot, when the caller gives `r`. -/
def firstRoot (v : View f) (r : alloy_primitives.bits.fixed.FixedBytes 32#usize) :
    alloy_primitives.bits.fixed.FixedBytes 32#usize :=
  if v.latest_block_header.slot.val = v.slot.val ∧ v.latest_block_header.state_root.val ≠ List.replicate 32 0#u8 then
    v.latest_block_header.state_root
  else r

/-- `partial_state_advance` to a slot that is not before the state, with a root for the state. -/
theorem partial_state_advance_eq (v : View f) (r : alloy_primitives.bits.fixed.FixedBytes 32#usize)
    {target : types.core.slot_epoch.Slot} {count : Nat} {after : types.state.beacon_state.BeaconState}
    {res : core.result.Result Unit state_processing.per_slot_processing.Error} (here : target.val = v.slot.val + count)
    (moves : PartialMoves spec v.state (firstRoot v r) v.slot.val count)
    (run : partialStates .FullVerification spec count (firstRoot v r) v.state = ok (res, after)) :
    partial_state_advance v.state (some r) target none spec = ok (slotError res, after) := by
  have later : ¬ u64 target < u64 v.slot := by rw [UInt64.lt_iff_toNat_lt, u64_toNat, u64_toNat]; omega
  have looped := partial_loop_eq target count v.slot.val v.state (some (firstRoot v r)) moves here res after run
  have checked : check_target_slot v.slot target = ok (.Ok ()) := by simp [check_target_slot, lh, later]
  have zero : alloy_primitives.bits.fixed.FixedBytes.is_zero v.latest_block_header.state_root =
      ok (decide (v.latest_block_header.state_root.val = List.replicate 32 0#u8)) := by
    have size : v.latest_block_header.state_root.val.length = 32 := v.latest_block_header.state_root.property
    rw [alloy_primitives.bits.fixed.FixedBytes.is_zero, ok.injEq, Bool.eq_iff_iff]
    simp only [List.all_eq_true, decide_eq_true_eq, List.eq_replicate_iff, size, true_and]
  unfold firstRoot at looped
  rw [partial_state_advance, partial_loop1_eq, partial_loop2_eq, partial_loop3_eq]
  by_cases above : v.latest_block_header.slot.val < v.slot.val
  · have above' : u64 v.latest_block_header.slot < u64 v.slot := by
      rw [UInt64.lt_iff_toNat_lt, u64_toNat, u64_toNat]; exact above
    rw [ite_eq_right (by omega)] at looped
    simp [checked, lh, above', looped, core.option.Option.unwrap_or_else]
  · have above' : ¬ u64 v.latest_block_header.slot < u64 v.slot := by
      rw [UInt64.lt_iff_toNat_lt, u64_toNat, u64_toNat]; exact above
    by_cases same : v.latest_block_header.slot.val = v.slot.val
    · have same' : u64 v.slot = u64 v.latest_block_header.slot := by
        apply UInt64.toNat_inj.mp; rw [u64_toNat, u64_toNat]; exact same.symm
      by_cases empty : v.latest_block_header.state_root.val = List.replicate 32 0#u8
      · rw [ite_eq_right (by simp [empty])] at looped
        simp [checked, lh, same', looped, zero, empty,
          core.option.Option.ok_or]
      · rw [ite_eq_left ⟨same, empty⟩] at looped
        simp [checked, lh, same', looped, zero, empty, -List.reduceReplicate]
    · have same' : ¬ u64 v.slot = u64 v.latest_block_header.slot := by
        intro equal
        have := congrArg UInt64.toNat equal
        rw [u64_toNat, u64_toNat] at this
        exact same this.symm
      rw [ite_eq_right (by simp [same])] at looped
      simp [checked, lh, above', same', looped, core.option.Option.ok_or]

end LeanLh.Refines.Bulk
