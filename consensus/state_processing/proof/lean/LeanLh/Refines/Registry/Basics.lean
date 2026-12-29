module

public import LeanLh.Refines.Registry.Ready
public import LeanLh.Refines.Hashing
import all Aeneas.Std.Core.Cmp

/-!
# Registry: small facts that the shared files do not have

The larger and the smaller of two numbers, the comparison of two epochs, the fork of a view, bytes and keys.
-/

@[expose] public section

namespace LeanLh.Refines.Registry

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry

variable {f : Live}

/-! ## Integers -/

theorem lt_iff_u64 (a b : U64) : a < b ↔ u64 a < u64 b := Iff.rfl
theorem le_iff_u64 (a b : U64) : a ≤ b ↔ u64 a ≤ u64 b := Iff.rfl
theorem eq_iff_u64 (a b : U64) : a = b ↔ u64 a = u64 b := (u64_eq_iff a b).symm

theorem toNat_max' (a b : UInt64) : (max a b).toNat = max a.toNat b.toNat := by
  rw [show max a b = if a ≤ b then b else a from rfl]
  split
  · rename_i h; have := UInt64.le_iff_toNat_le.mp h; omega
  · rename_i h; have := mt UInt64.le_iff_toNat_le.mpr h; omega

theorem toNat_min' (a b : UInt64) : (min a b).toNat = min a.toNat b.toNat := by
  rw [show min a b = if a ≤ b then a else b from rfl]
  split
  · rename_i h; have := UInt64.le_iff_toNat_le.mp h; omega
  · rename_i h; have := mt UInt64.le_iff_toNat_le.mpr h; omega

@[lh] theorem u64_max_eq (a b : U64) : core.cmp.max core.cmp.OrdU64 a b = ok (toU64 (max (u64 a) (u64 b))) := by
  have run : core.cmp.max core.cmp.OrdU64 a b = ok (core.cmp.impls.OrdU64.max a b) := by
    simp [liftFun2, core.cmp.max]
  rw [run]
  refine congrArg ok (u64_injective (UInt64.toNat_inj.mp ?_))
  rw [u64_toU64, toNat_max']
  simp

@[lh] theorem u64_min_eq (a b : U64) : core.cmp.min core.cmp.OrdU64 a b = ok (toU64 (min (u64 a) (u64 b))) := by
  have run : core.cmp.min core.cmp.OrdU64 a b = ok (core.cmp.impls.OrdU64.min a b) := by
    simp [liftFun2, core.cmp.min]
  rw [run]
  refine congrArg ok (u64_injective (UInt64.toNat_inj.mp ?_))
  rw [u64_toU64, toNat_min']
  simp

@[lh] theorem epoch_max_eq (a b : types.core.slot_epoch.Epoch) :
    core.cmp.max types.core.slot_epoch.Epoch.Insts.CoreCmpOrd a b = ok (toU64 (max (u64 a) (u64 b))) := by
  show (core.cmp.PartialOrd.lt.trait_default types.core.slot_epoch.Epoch.Insts.CoreCmpPartialOrdEpoch b a >>=
    fun c => if c then ok a else ok b) = _
  simp only [epoch_lt_eq, bind_tc_ok, decide_eq_true_eq]
  rw [show max (u64 a) (u64 b) = if u64 a ≤ u64 b then u64 b else u64 a from rfl]
  by_cases h : u64 b < u64 a
  · rw [ite_eq_left h, ite_eq_right (UInt64.not_le.mpr h)]; rfl
  · rw [ite_eq_right h, ite_eq_left (UInt64.not_lt.mp h)]; rfl

@[lh] theorem epoch_cmp_eq (a b : types.core.slot_epoch.Epoch) :
    types.core.slot_epoch.Epoch.Insts.CoreCmpOrd.cmp a b = ok (compare a.val b.val) := rfl

/-! ## The fork -/

@[lh] theorem fork_name_eq (v : View f) :
    types.state.beacon_state.BeaconState.fork_name_unchecked v.state = ok f.forkName := by cases f <;> rfl

local macro "fork_compare" : tactic => `(tactic| (
  simp only [types.fork.fork_name.ForkName.electra_enabled, types.fork.fork_name.ForkName.gloas_enabled,
    types.fork.fork_name.ForkName.altair_enabled, types.fork.fork_name.ForkName.heze_enabled,
    core.cmp.PartialOrd.ge.trait_default, core.cmp.PartialOrd.ge.default, core.cmp.PartialOrd.ge_body,
    types.fork.fork_name.ForkName.Insts.CoreCmpPartialOrdForkName,
    types.fork.fork_name.ForkName.Insts.CoreCmpPartialOrdForkName.partial_cmp,
    types.fork.fork_name.ForkName.Insts.CoreCmpOrd.cmp, core.cmp.impls.OrdIsize.cmp, bind_ok, bind_tc_ok]
  simp [compare_gt_iff_gt, compare_eq_iff_eq, types.fork.fork_name.ForkName.read_discriminant]))

@[lh] theorem electra_ge_eq :
    core.cmp.PartialOrd.ge.trait_default types.fork.fork_name.ForkName.Insts.CoreCmpPartialOrdForkName f.forkName
      types.fork.fork_name.ForkName.Electra = ok true := by cases f <;> fork_compare

@[lh] theorem electra_enabled_eq : types.fork.fork_name.ForkName.electra_enabled f.forkName = ok true := electra_ge_eq

@[lh] theorem altair_enabled_eq : types.fork.fork_name.ForkName.altair_enabled f.forkName = ok true := by
  cases f <;> fork_compare

@[lh] theorem gloas_enabled_eq :
    types.fork.fork_name.ForkName.gloas_enabled f.forkName = ok (decide (Fork.glamsterdam ≤ f.fork)) := by
  cases f
  · rw [decide_eq_false (show ¬ Fork.glamsterdam ≤ Live.fulu.fork by decide)]; fork_compare
  · rw [decide_eq_true (show Fork.glamsterdam ≤ Live.gloas.fork by decide)]; fork_compare

@[lh] theorem heze_enabled_eq : types.fork.fork_name.ForkName.heze_enabled f.forkName = ok false := by
  cases f <;> fork_compare

/-! ## Bytes and keys -/

theorem byte_injective {a b : U8} (h : byte a = byte b) : a = b := by
  have same := congrArg UInt8.toBitVec h
  cases a; cases b; cases same; rfl

theorem byte_eq_iff (a b : U8) : byte a = byte b ↔ a = b := ⟨byte_injective, congrArg byte⟩

theorem bytes_injective {n : Usize} {a b : Std.Array U8 n} {k : Nat} {ha hb : n.val = k}
    (h : bytes a ha = bytes b hb) : a = b := by
  have same : a.val.map byte = b.val.map byte := by
    have := congrArg (fun v : Vector UInt8 k => v.toArray.toList) h
    simpa [bytes] using this
  exact Aeneas.Std.Array.ext _ _ (List.map_injective_iff.mpr (fun _ _ => byte_injective) same)

theorem pubkey_injective {a b : bls.generic_public_key_bytes.GenericPublicKeyBytes blst.min_pk.PublicKey}
    (h : pubkey a = pubkey b) : a = b := by
  have same := congrArg EthLib.Cryptography.Bls.BLSPubkey.bytes h
  have := bytes_injective (ha := by simp) (hb := by simp) same
  cases a; cases b; simp_all

end LeanLh.Refines.Registry
