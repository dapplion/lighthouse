module

public import LeanLh.Refines.Selection.Defs
public import LeanLh.Refines.Hashing

/-!
# The random value of a draw

The code hashes the seed and the number of the block of draws, and reads two bytes of the hash.
-/

@[expose] public section

namespace LeanLh.Refines.Selection

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Hashing

/-- A `Vec` with the bytes of a seed and 8 bytes. -/
theorem to_vec_eq (s : Slice U8) : alloc.slice.Slice.to_vec core.clone.CloneU8 s = ok ⟨s⟩ := by
  obtain ⟨out, run, same⟩ := spec_imp_exists (alloc.slice.Slice.to_vec_spec core.clone.CloneU8 s (fun _ _ => rfl))
  rw [run, same]

/-- The 8 bytes of a number. -/
noncomputable def le8 (x : U64) : alloc.vec.Vec U8 := (int_to_bytes8_ok x).choose

theorem int_to_bytes8_eq (x : U64) : int_to_bytes.int_to_bytes8 x = ok (le8 x) := (int_to_bytes8_ok x).choose_spec.1

theorem le8_bytes (x : U64) : (le8 x).val.map byte = (ByteOrder.toLE 8 x.val).toList := (int_to_bytes8_ok x).choose_spec.2

theorem le8_length (x : U64) : (le8 x).val.length = 8 := by
  have := congrArg List.length (le8_bytes x)
  simpa using this

theorem usize_max_ge : 2 ^ 32 - 1 ≤ Usize.max := by scalar_tac

theorem append_eq (s : Slice U8) (hs : s.val.length = 32) (x : U64) :
    alloc.vec.Vec.append alloc.alloc.Global ⟨s⟩ (le8 x) =
      ok (.from (s.val ++ (le8 x).val) (by have := usize_max_ge; rw [List.length_append, hs, le8_length]; omega), .new U8) := by
  have fits : (s.val ++ (le8 x).val).length ≤ Usize.max := by
    have := usize_max_ge; rw [List.length_append, hs, le8_length]; omega
  exact dif_pos fits

/-- The hash of a seed and a number of 8 bytes. -/
def seedHash (seed : Bytes32) (x : Nat) : Bytes32 :=
  Cryptography.Hash.Sha256.hash32 ⟨seed.toArray ++ (ByteOrder.toLE 8 x).toArray⟩

/-- The bytes of a root, in a `Vec`. -/
def rootVec (r : Bytes32) : alloc.vec.Vec U8 := .from (toRoot r).val (by have := usize_max_ge; rw [b256_length]; omega)

@[simp] theorem rootVec_val (r : Bytes32) : (rootVec r).val = (toRoot r).val := by simp [rootVec]

theorem hash_eq (s : Slice U8) (hs : s.val.length = 32) (x : U64) (h) :
    ethereum_hashing.hash (alloc.vec.Vec.deref (.from (s.val ++ (le8 x).val) h)) =
      ok (rootVec (seedHash (sliceBytes s hs) x.val)) := by
  simp only [ethereum_hashing.hash, rootVec, seedHash, Model.sha256, alloc.vec.Vec.deref, Slice.from_val,
    alloc.vec.Vec.from_val, List.map_append, le8_bytes, toArray_append, sliceBytes, Vector.toArray_toList]

/-! ## Two bytes of a hash -/

/-- The two bytes of a hash that a draw reads. -/
def pairSlice (r : Bytes32) (a : Nat) (inside : a + 2 ≤ 32) : Slice U8 :=
  .from [toU8 r[a], toU8 r[a + 1]] (by have := usize_max_ge; simp only [List.length_cons, List.length_nil]; omega)

def pairArray (r : Bytes32) (a : Nat) (inside : a + 2 ≤ 32) : Aeneas.Std.Array U8 2#usize :=
  .from [toU8 r[a], toU8 r[a + 1]] rfl

theorem slice_two {α : Type} (l : List α) (a : Nat) (h : a + 2 ≤ l.length) :
    l.slice a (a + 2) = [l[a], l[a + 1]] := by
  simp only [List.slice]
  apply List.ext_getElem?
  intro n
  match n with
  | 0 => simp [List.getElem?_take]
  | 1 => simp [List.getElem?_take]
  | n + 2 => simp

theorem get_pair (r : Bytes32) (a b : Usize) (next : b.val = a.val + 2) (inside : a.val + 2 ≤ 32) :
    core.slice.Slice.get (core.slice.index.SliceIndexRangeUsizeSlice U8) (alloc.vec.Vec.deref (rootVec r))
      { start := a, «end» := b } = ok (some (pairSlice r a.val inside)) := by
  have len : (alloc.vec.Vec.deref (rootVec r)).val = (toRoot r).val := by simp [alloc.vec.Vec.deref]
  simp only [core.slice.Slice.get, core.slice.index.SliceIndexRangeUsizeSlice.get]
  rw [if_pos ⟨by scalar_tac, by simp only [Slice.length, len, b256_length]; omega⟩]
  refine congrArg (fun x => ok (some x)) ((Slice.eq_iff _ _).mpr ?_)
  simp only [Slice.from_val, len, next, pairSlice]
  rw [slice_two _ _ (by rw [b256_length]; exact inside), toRoot_getElem, toRoot_getElem]

theorem try_from_pair (r : Bytes32) (a : Nat) (inside : a + 2 ≤ 32) :
    core.array.TryFromArrayCopySlice.try_from 2#usize core.marker.CopyU8 (pairSlice r a inside) =
      ok (.Ok (pairArray r a inside)) := by
  simp only [core.array.TryFromArrayCopySlice.try_from]
  rw [dif_pos (by simp [pairSlice, Slice.length])]
  refine congrArg (fun x => ok (core.result.Result.Ok x)) (Aeneas.Std.Array.ext _ _ ?_)
  simp [pairSlice, pairArray]

/-- The random value of draw `i`, from the hash of its block. -/
def drawValue (random : Bytes32) (i : Nat) : UInt64 :=
  have small : i % 16 * 2 + 1 < 32 := by have := Nat.mod_lt i (show 16 > 0 by decide); omega
  random[i % 16 * 2].toUInt64 + 256 * random[i % 16 * 2 + 1].toUInt64

theorem drawValue_toNat (r : Bytes32) (i : Nat) (inside : i % 16 * 2 + 2 ≤ 32) :
    (drawValue r i).toNat = r[i % 16 * 2].toNat + 256 * r[i % 16 * 2 + 1].toNat := by
  have := r[i % 16 * 2].toNat_lt
  have := r[i % 16 * 2 + 1].toNat_lt
  simp only [drawValue, UInt64.toNat_add, UInt64.toNat_mul, UInt8.toNat_toUInt64]
  rw [show UInt64.toNat 256 = 256 from rfl]
  omega

theorem u16_from_le_bytes_val (a : Aeneas.Std.Array U8 2#usize) :
    (core.num.U16.from_le_bytes a).val = (BitVec.fromLEBytes (a.val.map U8.bv)).toNat := by
  simp only [core.num.U16.from_le_bytes, UScalar.val, BitVec.toNat_cast]

theorem pair_value (r : Bytes32) (i : Nat) (inside : i % 16 * 2 + 2 ≤ 32) :
    u64 (core.convert.num.FromU64U16.from (core.num.U16.from_le_bytes (pairArray r (i % 16 * 2) inside))) =
      drawValue r i := by
  apply u64_of_val
  rw [core.convert.num.FromU64U16.from_val_eq, drawValue_toNat r i inside]
  rw [u16_from_le_bytes_val, fromLEBytes_toNat]
  simp only [pairArray, Array.from_val, List.map_cons, List.map_nil, List.foldr_cons, List.foldr_nil]
  rfl

end LeanLh.Refines.Selection
