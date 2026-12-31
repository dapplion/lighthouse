module

public import LeanLh.Refines.Operations.Exits
public import LeanLh.Refines.Operations.Builders

/-!
# Changes of BLS credentials: the bytes

The credentials of a validator with a BLS key are the prefix `0x00`, and bytes 1 to 31 of the hash of the key. A change
puts the address of the execution layer in their place.
-/

@[expose] public section

namespace LeanLh.Refines.Operations

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- `a == b` on two byte slices. -/
theorem slices_eq (a b : Slice U8) :
    core.option.Option.Insts.CoreCmpPartialEqOption.eq (core.cmp.PartialEq.Blanket (Slice.Insts.CoreCmpPartialEqSlice core.cmp.PartialEqU8))
      (some a) (some b) = ok (decide (a.val = b.val)) := by
  obtain ⟨r, run, same⟩ := Hashing.spec_imp_exists (core.slice.cmp.PartialEqSlice.eq_homo_spec core.cmp.PartialEqU8
    a b (fun x y => by simp [liftFun2]))
  show core.slice.cmp.PartialEqSlice.eq core.cmp.PartialEqU8 a b = _
  rw [run]
  congr 1
  rw [Bool.eq_iff_iff, decide_eq_true_eq, same]
  exact ⟨fun h => by rw [h], fun h => (Slice.eq_iff a b).mpr h⟩

/-- The bytes of a slice from position 1. -/
theorem from_one (s : Slice U8) (long : 1 ≤ s.val.length) :
    ∃ t, core.slice.Slice.get (core.slice.index.SliceIndexRangeFromUsizeSlice U8) s { start := 1#usize } = ok (some t) ∧
      t.val = s.val.drop 1 := by
  refine ⟨s.drop 1#usize, ?_, by simp⟩
  have inside : (1#usize : Usize) ≤ s.length := by simpa using long
  simp only [core.slice.Slice.get, core.slice.index.SliceIndexRangeFromUsizeSlice.get, inside, ↓reduceIte]

theorem root_get (a : B256) (i : Nat) (h : i < 32) : (root a)[i] = byte (a.val[i]'(by simpa using h)) := by
  simp [root, bytes]

/-- The comparison of bytes 1 to 31, in the code and in the spec. -/
theorem tails_eq (a b : B256) :
    a.val.drop 1 = b.val.drop 1 ↔ ∀ i : Fin 31, (root a)[i.val + 1] = (root b)[i.val + 1] := by
  constructor
  · intro same i
    have at_i : (a.val.drop 1)[i.val]'(by simp) = (b.val.drop 1)[i.val]'(by simp) := by simp only [same]
    rw [List.getElem_drop, List.getElem_drop] at at_i
    rw [root_get, root_get]
    simp only [Nat.add_comm i.val 1, at_i]
  · intro same
    refine List.ext_getElem (by simp) fun i left right => ?_
    have h : i < 31 := by simpa using left
    have at_i := same ⟨i, h⟩
    rw [root_get, root_get, Withdrawals.byte_eq_iff] at at_i
    rw [List.getElem_drop, List.getElem_drop]
    simpa only [Nat.add_comm 1 i] using at_i

/-- The hash of a public key. -/
theorem key_hash_ok {Pub : Type} (k : bls.generic_public_key_bytes.GenericPublicKeyBytes Pub) :
    ∃ d, ethereum_hashing.hash (Std.Array.to_slice k.bytes) = ok d ∧
      d.deref.val = (toRoot (Cryptography.Hash.Sha256.hash32 ⟨(pubkey k).bytes.toArray⟩)).val := by
  refine ⟨_, rfl, ?_⟩
  simp [alloc.vec.Vec.deref, Model.sha256, pubkey, bytes, Std.Array.to_slice]

/-- The part of an array from a position, for a write. -/
theorem index_mut_from (a : B256) (start : Usize) (inside : start.val ≤ 32) :
    ∃ s back, core.array.Array.index_mut
        (core.ops.index.IndexMutSlice (core.slice.index.SliceIndexRangeFromUsizeSlice U8)) a { start } = ok (s, back) ∧
      s.val.length = 32 - start.val ∧ ∀ t : Slice U8, t.val.length = 32 - start.val →
        (back t).val = a.val.take start.val ++ t.val := by
  have fits : start ≤ a.to_slice.length := by simpa [Array.to_slice, Slice.length] using inside
  simp only [core.array.Array.index_mut, core.ops.index.IndexMutSlice, core.slice.index.Slice.index_mut,
    core.slice.index.SliceIndexRangeFromUsizeSlice.index_mut, fits, ↓reduceIte, bind_tc_ok]
  refine ⟨_, _, rfl, by simp, fun t size => ?_⟩
  have whole : (a.val.setSlice! start.val t.val) = a.val.take start.val ++ t.val := by
    have rest : List.take (32 - start.val) t.val = t.val := List.take_of_length_le (Nat.le_of_eq size)
    have over : List.drop (start.val + (32 - start.val)) a.val = [] := List.drop_eq_nil_of_le (by simp; omega)
    simp [List.setSlice!, size, rest, over]
  have length : (a.val.setSlice! start.val t.val).length = 32 := by simp
  rw [Array.from_slice_val _ _ (by simpa [Array.to_slice] using length)]
  simp [Array.to_slice, whole]

/-- The write of the new credentials. -/
theorem change_credentials_ok (setting : Setting spec config) (x : types.validator.validator.Validator)
    (address : alloy_primitives.bits.address.Address) :
    ∃ c, types.validator.validator.Validator.change_withdrawal_credentials x address spec =
        ok { x with withdrawal_credentials := c } ∧
      root c = eth1WithdrawalCredentials (bytes address) := by
  obtain ⟨a, first, a_eq⟩ := Hashing.spec_imp_exists (Array.update_spec (Array.repeat 32#usize 0#u8) 0#usize
    spec.eth1_address_withdrawal_prefix_byte (by simp))
  obtain ⟨s, back, second, size, write⟩ := index_mut_from a 12#usize (by simp)
  have twenty : (Array.to_slice address).val.length = 20 := by simp
  have len : s.len = (Array.to_slice address).len := by
    apply UScalar.eq_of_val_eq
    rw [Slice.len_val, Slice.len_val, Slice.length, Slice.length, size, twenty]
    rfl
  simp only [types.validator.validator.Validator.change_withdrawal_credentials, lh, first, second,
    alloy_primitives.bits.address.Address.Insts.CoreOpsDerefDerefFixedBytes20.deref,
    alloy_primitives.bits.fixed.FixedBytes.as_slice, core.slice.Slice.copy_from_slice, len, ↓reduceIte,
    alloy_primitives.bits.fixed.FixedBytes.Insts.CoreConvertFromArrayU8N.from]
  refine ⟨_, rfl, Vector.ext fun i h => ?_⟩
  have value := write (Array.to_slice address) twenty
  rw [root_get]
  simp only [value, eth1WithdrawalCredentials, Vector.getElem_ofFn, ← setting.fits.eth1_address_withdrawal_prefix_byte]
  by_cases head : i < 12
  · rw [List.getElem_append_left (by simpa using head)]
    by_cases zero : i = 0
    · subst zero
      simp [a_eq]
    · have not_yet : ¬ 12 ≤ i := by omega
      simp [a_eq, zero, not_yet, Array.repeat]
      interval_cases i <;> first | rfl | omega
  · have zero : ¬ i = 0 := by omega
    have there : 12 ≤ i := by omega
    rw [List.getElem_append_right (by simpa using there)]
    simp [zero, there, bytes]

end LeanLh.Refines.Operations
