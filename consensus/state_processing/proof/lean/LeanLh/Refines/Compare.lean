module

public import LeanLh.Refines.Run
public import LeanLh.Refines.Saturating
import all Aeneas.Std.Core.Cmp

/-!
# Comparisons, sizes and `usize` arithmetic

The comparisons of slots and epochs are the comparisons of the numbers of the spec. The checked operations on
`usize` are given on natural numbers, as the spec has no such type.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base.Uint64 LeanLh.StateAbs lean_entry

attribute [lh] decide_eq_true_eq types.core.slot_epoch.Slot.as_u64 types.core.slot_epoch.Epoch.as_u64
  types.core.slot_epoch.Slot.as_usize types.core.slot_epoch.Slot.Insts.CoreCloneClone.clone

/-! ## Slots and epochs -/

section
variable (e g : types.core.slot_epoch.Epoch) (s t : types.core.slot_epoch.Slot) (n : U64)

local macro "compare" : tactic => `(tactic| (
  simp only [core.cmp.PartialOrd.lt.trait_default, core.cmp.PartialOrd.le.trait_default,
    core.cmp.PartialOrd.gt.trait_default, core.cmp.PartialOrd.ge.trait_default, core.cmp.PartialOrd.lt.default,
    core.cmp.PartialOrd.le.default, core.cmp.PartialOrd.gt.default, core.cmp.PartialOrd.ge.default,
    core.cmp.PartialOrd.lt_body, core.cmp.PartialOrd.le_body, core.cmp.PartialOrd.gt_body, core.cmp.PartialOrd.ge_body,
    types.core.slot_epoch.Epoch.Insts.CoreCmpPartialOrdEpoch, types.core.slot_epoch.Slot.Insts.CoreCmpPartialOrdSlot,
    types.core.slot_epoch.Epoch.Insts.CoreCmpPartialOrdEpoch.partial_cmp,
    types.core.slot_epoch.Slot.Insts.CoreCmpPartialOrdSlot.partial_cmp,
    types.core.slot_epoch.Epoch.Insts.CoreCmpOrd.cmp, types.core.slot_epoch.Slot.Insts.CoreCmpOrd.cmp, bind_ok, bind_tc_ok,
    core.cmp.impls.OrdU64.cmp, Option.some.injEq, compare_lt_iff_lt, compare_gt_iff_gt, compare_eq_iff_eq,
    u64_lt_iff, u64_le_iff, gt_iff_lt, ge_iff_le]
  try (congr 2; apply propext; omega)))

@[simp, lh] theorem epoch_lt_eq : core.cmp.PartialOrd.lt.trait_default types.core.slot_epoch.Epoch.Insts.CoreCmpPartialOrdEpoch e g =
    ok (decide (u64 e < u64 g)) := by compare

@[simp, lh] theorem epoch_le_eq : core.cmp.PartialOrd.le.trait_default types.core.slot_epoch.Epoch.Insts.CoreCmpPartialOrdEpoch e g =
    ok (decide (u64 e ≤ u64 g)) := by compare

@[simp, lh] theorem epoch_gt_eq : core.cmp.PartialOrd.gt.trait_default types.core.slot_epoch.Epoch.Insts.CoreCmpPartialOrdEpoch e g =
    ok (decide (u64 e > u64 g)) := by compare

@[simp, lh] theorem epoch_ge_eq : core.cmp.PartialOrd.ge.trait_default types.core.slot_epoch.Epoch.Insts.CoreCmpPartialOrdEpoch e g =
    ok (decide (u64 e ≥ u64 g)) := by compare

@[simp, lh] theorem epoch_eq_eq : types.core.slot_epoch.Epoch.Insts.CoreCmpPartialEqEpoch.eq e g = ok (decide (u64 e = u64 g)) := by
  simp only [types.core.slot_epoch.Epoch.Insts.CoreCmpPartialEqEpoch.eq, u64_eq_iff]

@[simp, lh] theorem epoch_ne_eq : core.cmp.PartialEq.ne.trait_default types.core.slot_epoch.Epoch.Insts.CoreCmpPartialEqEpoch e g =
    ok (decide (u64 e ≠ u64 g)) := by
  simp only [core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default, types.core.slot_epoch.Epoch.Insts.CoreCmpPartialEqEpoch, epoch_eq_eq, bind_ok, bind_tc_ok]
  simp

@[simp, lh] theorem epoch_eq_u64_eq : types.core.slot_epoch.Epoch.Insts.CoreCmpPartialEqU64.eq e n = ok (decide (u64 e = u64 n)) := by
  simp only [types.core.slot_epoch.Epoch.Insts.CoreCmpPartialEqU64.eq, types.core.slot_epoch.Epoch.as_u64, bind_ok, bind_tc_ok, u64_eq_iff]

@[simp, lh] theorem slot_lt_eq : core.cmp.PartialOrd.lt.trait_default types.core.slot_epoch.Slot.Insts.CoreCmpPartialOrdSlot s t =
    ok (decide (u64 s < u64 t)) := by compare

@[simp, lh] theorem slot_le_eq : core.cmp.PartialOrd.le.trait_default types.core.slot_epoch.Slot.Insts.CoreCmpPartialOrdSlot s t =
    ok (decide (u64 s ≤ u64 t)) := by compare

@[simp, lh] theorem slot_gt_eq : core.cmp.PartialOrd.gt.trait_default types.core.slot_epoch.Slot.Insts.CoreCmpPartialOrdSlot s t =
    ok (decide (u64 s > u64 t)) := by compare

@[simp, lh] theorem slot_ge_eq : core.cmp.PartialOrd.ge.trait_default types.core.slot_epoch.Slot.Insts.CoreCmpPartialOrdSlot s t =
    ok (decide (u64 s ≥ u64 t)) := by compare

@[simp, lh] theorem slot_eq_eq : types.core.slot_epoch.Slot.Insts.CoreCmpPartialEqSlot.eq s t = ok (decide (u64 s = u64 t)) := by
  simp only [types.core.slot_epoch.Slot.Insts.CoreCmpPartialEqSlot.eq, u64_eq_iff]

@[simp, lh] theorem slot_ne_eq : core.cmp.PartialEq.ne.trait_default types.core.slot_epoch.Slot.Insts.CoreCmpPartialEqSlot s t =
    ok (decide (u64 s ≠ u64 t)) := by
  simp only [core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default, types.core.slot_epoch.Slot.Insts.CoreCmpPartialEqSlot, slot_eq_eq, bind_ok, bind_tc_ok]
  simp

@[simp, lh] theorem slot_eq_u64_eq : types.core.slot_epoch.Slot.Insts.CoreCmpPartialEqU64.eq s n = ok (decide (u64 s = u64 n)) := by
  simp only [types.core.slot_epoch.Slot.Insts.CoreCmpPartialEqU64.eq, types.core.slot_epoch.Slot.as_u64, bind_ok, bind_tc_ok, u64_eq_iff]
end

/-! ## `usize` -/

/-- A natural number as a `usize`. -/
def usizeOf (n : Nat) : Usize := ⟨BitVec.ofNat _ n⟩

theorem usizeOf_val {n : Nat} (small : n < 2 ^ System.Platform.numBits) : (usizeOf n).val = n := by
  show (BitVec.ofNat _ n).toNat = n
  rw [BitVec.toNat_ofNat]
  exact Nat.mod_eq_of_lt small

theorem usize_ext {a b : Usize} (h : a.val = b.val) : a = b := UScalar.eq_of_val_eq h

theorem usizeOf_eq {n : Nat} {a : Usize} (h : a.val = n) : usizeOf n = a := by
  have small := a.hBounds
  exact usize_ext ((usizeOf_val (h ▸ small)).trans h.symm)

section
variable (a b : Usize)

theorem lt_iff_le_usize_max (n : Nat) : n < 2 ^ System.Platform.numBits ↔ n ≤ Usize.max := by
  have : 0 < 2 ^ System.Platform.numBits := Nat.two_pow_pos _
  simp only [Usize.max, Usize.numBits, UScalarTy.numBits]
  omega

@[lh] theorem usize_safe_add_eq : Usize.Insts.Safe_arithSafeArithUsize.safe_add a b =
    ok (if a.val + b.val < 2 ^ System.Platform.numBits then .Ok (usizeOf (a.val + b.val)) else .Err .Overflow) := by
  have spec := Usize.checked_add_bv_spec a b
  simp only [Usize.Insts.Safe_arithSafeArithUsize.safe_add, lift, bind_ok]
  cases e : Usize.checked_add a b with
  | none =>
    simp only [e] at spec
    rw [if_neg (fun h => absurd ((lt_iff_le_usize_max _).mp h) (Nat.not_le_of_lt spec))]
    rfl
  | some c =>
    simp only [e] at spec
    rw [if_pos ((lt_iff_le_usize_max _).mpr spec.1), usizeOf_eq spec.2.1]
    rfl

@[lh] theorem usize_safe_sub_eq : Usize.Insts.Safe_arithSafeArithUsize.safe_sub a b =
    ok (if b.val ≤ a.val then .Ok (usizeOf (a.val - b.val)) else .Err .Overflow) := by
  have spec := Usize.checked_sub_bv_spec a b
  simp only [Usize.Insts.Safe_arithSafeArithUsize.safe_sub, lift, bind_ok]
  cases e : Usize.checked_sub a b with
  | none =>
    simp only [e] at spec
    rw [if_neg (Nat.not_le_of_lt spec)]
    rfl
  | some c =>
    simp only [e] at spec
    rw [if_pos spec.1, usizeOf_eq spec.2.1]
    rfl

@[lh] theorem usize_safe_mul_eq : Usize.Insts.Safe_arithSafeArithUsize.safe_mul a b =
    ok (if a.val * b.val < 2 ^ System.Platform.numBits then .Ok (usizeOf (a.val * b.val)) else .Err .Overflow) := by
  have spec := Usize.checked_mul_bv_spec a b
  simp only [Usize.Insts.Safe_arithSafeArithUsize.safe_mul, lift, bind_ok]
  cases e : Usize.checked_mul a b with
  | none =>
    simp only [e] at spec
    rw [if_neg (fun h => absurd ((lt_iff_le_usize_max _).mp h) (Nat.not_le_of_lt spec))]
    rfl
  | some c =>
    simp only [e] at spec
    rw [if_pos ((lt_iff_le_usize_max _).mpr spec.1), usizeOf_eq spec.2.1]
    rfl

@[lh] theorem usize_safe_div_eq : Usize.Insts.Safe_arithSafeArithUsize.safe_div a b =
    ok (if b.val = 0 then .Err .DivisionByZero else .Ok (usizeOf (a.val / b.val))) := by
  have spec := Usize.checked_div_bv_spec a b
  simp only [Usize.Insts.Safe_arithSafeArithUsize.safe_div, lift, bind_ok]
  cases e : Usize.checked_div a b with
  | none =>
    simp only [e] at spec
    rw [if_pos (by simpa using spec)]
    rfl
  | some c =>
    simp only [e] at spec
    rw [if_neg (by simpa using spec.1), usizeOf_eq spec.2.1]
    rfl

@[lh] theorem usize_safe_rem_eq : Usize.Insts.Safe_arithSafeArithUsize.safe_rem a b =
    ok (if b.val = 0 then .Err .DivisionByZero else .Ok (usizeOf (a.val % b.val))) := by
  have spec := Usize.checked_rem_bv_spec a b
  simp only [Usize.Insts.Safe_arithSafeArithUsize.safe_rem, lift, bind_ok]
  cases e : Usize.checked_rem a b with
  | none =>
    simp only [e] at spec
    rw [if_pos (by simpa using spec)]
    rfl
  | some c =>
    simp only [e] at spec
    rw [if_neg (by simpa using spec.1), usizeOf_eq spec.2.1]
    rfl
end

end LeanLh.Refines
