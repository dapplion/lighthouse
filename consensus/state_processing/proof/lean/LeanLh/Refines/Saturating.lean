module

public import LeanLh.Refines.Arith
public import LeanLh.Refines.Attr
import all Aeneas.Std.Scalar.SaturatingOps

/-!
# Saturating operations

Aeneas keeps the bodies of its definitions to itself, so this file gives their values.
-/

public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base.Uint64 LeanLh.StateAbs lean_entry

theorem saturating_sub_val (a b : U64) :
    (core.num.U64.saturating_sub a b).val = a.val - b.val := by
  have small : a.val - b.val < 2 ^ 64 := by have := a.hBounds; simp at this; omega
  simp only [core.num.U64.saturating_sub, UScalar.saturating_sub]
  show (BitVec.ofNat 64 _).toNat = _
  rw [BitVec.toNat_ofNat]
  omega

theorem saturating_add_val (a b : U64) :
    (core.num.U64.saturating_add a b).val = min (2 ^ 64 - 1) (a.val + b.val) := by
  simp only [core.num.U64.saturating_add, UScalar.saturating_add]
  show (BitVec.ofNat 64 _).toNat = _
  rw [BitVec.toNat_ofNat]
  have : UScalar.max UScalarTy.U64 = 2 ^ 64 - 1 := by simp [U64.max_eq]
  rw [this]
  omega

theorem saturatingSub_toNat (a b : UInt64) : (saturatingSub a b).toNat = a.toNat - b.toNat := by
  unfold saturatingSub
  split
  · rename_i less
    rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_of_lt less)]
  · rename_i less
    have : a.toNat ≤ b.toNat := by simpa [UInt64.lt_iff_toNat_lt] using less
    simp only [UInt64.toNat_zero]
    omega

@[simp, lh] theorem u64_saturating_sub (a b : U64) :
    u64 (core.num.U64.saturating_sub a b) = saturatingSub (u64 a) (u64 b) :=
  u64_of_val (by rw [saturating_sub_val, saturatingSub_toNat, u64_toNat, u64_toNat])

/-- `Epoch::saturating_sub` with a number. -/
@[simp, lh] theorem epoch_saturating_sub_eq (e : types.core.slot_epoch.Epoch) (b : U64) :
    types.core.slot_epoch.Epoch.saturating_sub (core.convert.IntoFrom types.core.slot_epoch.Epoch.Insts.CoreConvertFromU64) e b =
      ok (core.num.U64.saturating_sub e b) := by
  simp only [types.core.slot_epoch.Epoch.saturating_sub, core.convert.IntoFrom.into, core.convert.FromSame,
    core.convert.FromSame.from, types.core.slot_epoch.Epoch.Insts.CoreConvertFromU64,
    types.core.slot_epoch.Epoch.Insts.CoreConvertFromU64.from, types.core.slot_epoch.Epoch.as_u64,
    types.core.slot_epoch.Epoch.new, bind_ok, bind_tc_ok, lift]

/-- `Epoch::saturating_sub` with an epoch. -/
@[simp, lh] theorem epoch_epoch_saturating_sub_eq (e g : types.core.slot_epoch.Epoch) :
    types.core.slot_epoch.Epoch.saturating_sub (core.convert.IntoFrom (core.convert.FromSame types.core.slot_epoch.Epoch)) e g =
      ok (core.num.U64.saturating_sub e g) := by
  simp only [types.core.slot_epoch.Epoch.saturating_sub, core.convert.IntoFrom.into, core.convert.FromSame,
    core.convert.FromSame.from, types.core.slot_epoch.Epoch.Insts.CoreConvertFromU64,
    types.core.slot_epoch.Epoch.Insts.CoreConvertFromU64.from, types.core.slot_epoch.Epoch.as_u64,
    types.core.slot_epoch.Epoch.new, bind_ok, bind_tc_ok, lift]

@[simp, lh] theorem epoch_saturating_add_eq (e : types.core.slot_epoch.Epoch) (b : U64) :
    types.core.slot_epoch.Epoch.saturating_add (core.convert.IntoFrom types.core.slot_epoch.Epoch.Insts.CoreConvertFromU64) e b =
      ok (core.num.U64.saturating_add e b) := by
  simp only [types.core.slot_epoch.Epoch.saturating_add, core.convert.IntoFrom.into, core.convert.FromSame,
    core.convert.FromSame.from, types.core.slot_epoch.Epoch.Insts.CoreConvertFromU64,
    types.core.slot_epoch.Epoch.Insts.CoreConvertFromU64.from, types.core.slot_epoch.Epoch.as_u64,
    types.core.slot_epoch.Epoch.new, bind_ok, bind_tc_ok, lift]

/-- `Slot::saturating_sub` with a number. -/
@[simp, lh] theorem slot_saturating_sub_eq (s : types.core.slot_epoch.Slot) (b : U64) :
    types.core.slot_epoch.Slot.saturating_sub (core.convert.IntoFrom types.core.slot_epoch.Slot.Insts.CoreConvertFromU64) s b =
      ok (core.num.U64.saturating_sub s b) := by
  simp only [types.core.slot_epoch.Slot.saturating_sub, core.convert.IntoFrom.into, core.convert.FromSame,
    core.convert.FromSame.from, types.core.slot_epoch.Slot.Insts.CoreConvertFromU64,
    types.core.slot_epoch.Slot.Insts.CoreConvertFromU64.from, types.core.slot_epoch.Slot.as_u64,
    types.core.slot_epoch.Slot.new, bind_ok, bind_tc_ok, lift]

/-- `Slot::saturating_sub` with a slot. -/
@[simp, lh] theorem slot_slot_saturating_sub_eq (s t : types.core.slot_epoch.Slot) :
    types.core.slot_epoch.Slot.saturating_sub (core.convert.IntoFrom (core.convert.FromSame types.core.slot_epoch.Slot)) s t =
      ok (core.num.U64.saturating_sub s t) := by
  simp only [types.core.slot_epoch.Slot.saturating_sub, core.convert.IntoFrom.into, core.convert.FromSame,
    core.convert.FromSame.from, types.core.slot_epoch.Slot.Insts.CoreConvertFromU64,
    types.core.slot_epoch.Slot.Insts.CoreConvertFromU64.from, types.core.slot_epoch.Slot.as_u64,
    types.core.slot_epoch.Slot.new, bind_ok, bind_tc_ok, lift]

end LeanLh.Refines
