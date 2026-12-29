module

public import LeanLh.Refines.Committees.Circular

/-!
# Block roots and state roots

`get_block_root` makes the checks of the spec's `getBlockRootAtSlot`.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs Hashing Committees
open types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem cast_len (h64 : System.Platform.numBits = 64) : UScalar.cast .U64 8192#usize = 8192#u64 := by
  apply UScalar.eq_of_val_eq
  rw [cast_u64_val h64]; rfl

theorem roots_length : u64 8192#u64 = Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT := rfl

/-- What both index functions return: the slot modulo 8192, or an error for a slot that the buffer does not hold. -/
def rootIndex (v : View f) (slot : types.core.slot_epoch.Slot) : core.result.Result Usize BeaconStateError :=
  if u64 slot < u64 v.slot then
    match checked (addChecked (u64 slot) Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT) with
    | .Ok last => if u64 v.slot ≤ u64 last then .Ok (usizeOf (slot.val % 8192)) else .Err .SlotOutOfBounds
    | .Err e => .Err (.ArithError e)
  else .Err .SlotOutOfBounds

theorem get_latest_block_roots_index_eq (setting : Setting spec config) (v : View f) (slot : types.core.slot_epoch.Slot) :
    BeaconState.get_latest_block_roots_index v.state slot = ok (rootIndex v slot) := by
  simp only [BeaconState.get_latest_block_roots_index, rootIndex, lh, milhouse.vector.Vector.len.U8192,
    cast_len setting.h64, roots_length, cast_usize_val setting.h64, show (8192#usize).val = 8192 from rfl,
    OfNat.ofNat_ne_zero, ↓reduceIte]
  split
  · cases checked (addChecked (u64 slot) Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT) <;> simp only [lh]
    split <;> rfl
  · rfl

theorem get_latest_state_roots_index_eq (setting : Setting spec config) (v : View f) (slot : types.core.slot_epoch.Slot) :
    BeaconState.get_latest_state_roots_index v.state slot = ok (rootIndex v slot) := by
  simp only [BeaconState.get_latest_state_roots_index, rootIndex, lh, milhouse.vector.Vector.len.U8192,
    cast_len setting.h64, roots_length, cast_usize_val setting.h64, show (8192#usize).val = 8192 from rfl,
    OfNat.ofNat_ne_zero, ↓reduceIte]
  split
  · cases checked (addChecked (u64 slot) Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT) <;> simp only [lh]
    split <;> rfl
  · rfl

theorem rootIndex_ok {v : View f} {slot : types.core.slot_epoch.Slot}
    (past : slot.val < v.slot.val) (kept : v.slot.val ≤ slot.val + 8192) (fits : slot.val + 8192 < 2 ^ 64) :
    rootIndex v slot = .Ok (usizeOf (slot.val % 8192)) := by
  have sum : addChecked (u64 slot) Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT =
      .ok (u64 slot + Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT) := by simp only [addChecked]; exact ite_eq_left fits
  have under : u64 v.slot ≤ u64 slot + Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT := by
    rw [UInt64.le_iff_toNat_le, UInt64.toNat_add]
    exact Nat.le_trans kept (Nat.le_of_eq (Nat.mod_eq_of_lt fits).symm)
  have before : u64 slot < u64 v.slot := past
  simp only [rootIndex, before, ↓reduceIte, sum, checked_ok, u64_toU64]
  exact ite_eq_left under

theorem get_latest_block_roots_index_ok (setting : Setting spec config) (v : View f) (slot : types.core.slot_epoch.Slot)
    (past : slot.val < v.slot.val) (kept : v.slot.val ≤ slot.val + 8192) (fits : slot.val + 8192 < 2 ^ 64) :
    ∃ i, BeaconState.get_latest_block_roots_index v.state slot = ok (.Ok i) ∧ i.val = slot.val % 8192 :=
  ⟨_, by rw [get_latest_block_roots_index_eq setting, rootIndex_ok past kept fits], usizeOf_u64 setting.h64 (by omega)⟩

theorem get_latest_state_roots_index_ok (setting : Setting spec config) (v : View f) (slot : types.core.slot_epoch.Slot)
    (past : slot.val < v.slot.val) (kept : v.slot.val ≤ slot.val + 8192) (fits : slot.val + 8192 < 2 ^ 64) :
    ∃ i, BeaconState.get_latest_state_roots_index v.state slot = ok (.Ok i) ∧ i.val = slot.val % 8192 :=
  ⟨_, by rw [get_latest_state_roots_index_eq setting, rootIndex_ok past kept fits], usizeOf_u64 setting.h64 (by omega)⟩

theorem get_block_root_corr (setting : Setting spec config) (v : View f) (slot : types.core.slot_epoch.Slot) :
    ReadCorr (BeaconState.get_block_root v.state slot) (getBlockRootAtSlot v.abs (u64 slot))
      (fun r r' => root r = r') := by
  simp only [BeaconState.get_block_root, getBlockRootAtSlot, get_latest_block_roots_index_eq setting, rootIndex, lh,
    View.abs_slot]
  by_cases past : u64 slot < u64 v.slot
  · simp only [past, ↓reduceIte, lh]
    cases addChecked (u64 slot) Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT with
    | error e => obtain ⟨e', failed⟩ := checked_error e; simp only [failed, lh]; exact .stop ⟨_, rfl⟩
    | ok last =>
      simp only [lh, u64_toU64]
      by_cases kept : u64 v.slot ≤ last
      · obtain ⟨r, entry⟩ := fixed_entry v.block_roots (i := slot.val % 8192) (Nat.mod_lt _ (by decide))
        have place : (usizeOf (slot.val % 8192)).val = slot.val % 8192 := usizeOf_u64 setting.h64 (by omega)
        have read : readCircular v.abs.blockRoots.elements (u64 slot) = .ok (root r) := by
          refine readCircular_eq (by decide) _ _ ?_
          rw [View.abs_block_roots]
          show (vec root v.block_roots).toList[slot.val % 8192]? = _
          rw [vec_toList, List.getElem?_map, entry]; rfl
        simp only [kept, ↓reduceIte, lh, milhouse.vector.Vector.get.U8192, place, entry, read]
        exact .both ⟨_, rfl, rfl⟩
      · simp only [kept, ↓reduceIte, lh]
        exact .stop ⟨_, rfl⟩
  · simp only [past, ↓reduceIte, lh]
    exact .stop ⟨_, rfl⟩

/-- Lighthouse's first slot of an epoch saturates where the spec overflows. No state is past that slot. -/
theorem get_block_root_at_epoch_corr (setting : Setting spec config) (v : View f) (epoch : types.core.slot_epoch.Epoch) :
    ReadCorr (BeaconState.get_block_root_at_epoch v.state epoch) (getBlockRoot v.abs (u64 epoch))
      (fun r r' => root r = r') := by
  simp only [BeaconState.get_block_root_at_epoch, getBlockRoot, lh]
  cases computeStartSlotAtEpoch Preset.mainnet (u64 epoch) with
  | ok start =>
    simp only [lh]
    exact get_block_root_corr setting v (toU64 start)
  | error e =>
    have late : ¬ (u64 (toU64 (0 - 1)) < u64 v.slot) := by
      have := (u64 v.slot).toNat_lt
      rw [UInt64.lt_iff_toNat_lt]
      show ¬ (2 ^ 64 - 1 < _)
      omega
    simp only [BeaconState.get_block_root, get_latest_block_roots_index_eq setting, rootIndex, lh, late, ↓reduceIte]
    exact .stop ⟨_, rfl⟩

end LeanLh.Refines
