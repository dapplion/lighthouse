module

public import LeanLh.Extracted.Funs
public import EthLib.Consensus.Shuffle

/-!
# Bytes, hashes and `usize` arithmetic

Lemmas that several parts share: the little-endian bytes of an integer, the SHA-256 models against
EthLib's `hash32`, and each `usize` operation as an equation on natural numbers. Many are adapted from
the Silver proof, files `Lemmas.lean`, `Loop.lean` and `Shuffling.lean`.
-/

@[expose] public section

namespace LeanLh.Refines.Hashing

open Aeneas Aeneas.Std Result core.ops.range core.iter.range
open EthLib EthLib.Base EthLib.Consensus
open lean_entry LeanLh.StateAbs

/-! ## Results that are values -/

theorem spec_imp_exists {α : Type} {m : Result α} {p : α → Prop} (h : WP.spec m p) :
    ∃ v, m = ok v ∧ p v := by
  cases m <;> first
    | exact ⟨_, rfl, (WP.spec_ok _).1 h⟩
    | exact ((WP.spec_vis _ _).1 h).elim
    | exact (WP.spec_div.1 h).elim

/-! ## Arrays and slices -/

section Containers

variable {α : Type} {n : Usize}

theorem index_usize_ok (v : Aeneas.Std.Array α n) (i : Usize) (h : i.val < v.val.length) :
    v.index_usize i = ok v.val[i.val] := by
  obtain ⟨x, hx, rfl⟩ := spec_imp_exists (Aeneas.Std.Array.index_usize_spec v i h)
  exact hx

theorem slice_index_ok (v : Slice α) (i : Usize) (h : i.val < v.val.length) :
    Slice.index_usize v i = ok v.val[i.val] := by
  obtain ⟨x, hx, rfl⟩ := spec_imp_exists (Slice.index_usize_spec v i h)
  exact hx

theorem update_val (v : Aeneas.Std.Array α n) (i : Usize) (x : α) (h : i.val < v.val.length) :
    ∃ v', v.update i x = ok v' ∧ v'.val = v.val.set i.val x := by
  obtain ⟨y, hy, rfl⟩ := spec_imp_exists (Aeneas.Std.Array.update_spec v i x h)
  exact ⟨_, hy, Aeneas.Std.Array.set_val_eq v i x⟩

theorem slice_update_val (s : Slice α) (i : Usize) (x : α) (h : i.val < s.val.length) :
    ∃ s', s.update i x = ok s' ∧ s'.val = s.val.set i.val x := by
  obtain ⟨s', hs', rfl⟩ := spec_imp_exists (Slice.update_spec s i x h)
  exact ⟨_, hs', Slice.set_val_eq s i x⟩

@[simp] theorem to_slice_val (v : Aeneas.Std.Array α n) : (Array.to_slice v).val = v.val := by
  simp [Array.to_slice]

theorem setSlice!_eq (l s : List α) (i : Nat) (h : i + s.length ≤ l.length) :
    l.setSlice! i s = l.take i ++ s ++ l.drop (i + s.length) := by
  simp only [List.setSlice!]
  rw [min_eq_left (by omega), List.take_of_length_le (le_refl _)]

theorem toArray_append (a b : List α) : (a ++ b).toArray = a.toArray ++ b.toArray :=
  Array.toArray_eq_append_iff.mpr rfl

theorem as_ref_ok (v : Aeneas.Std.Array α n) :
    Array.Insts.CoreConvertAsRefSlice.as_ref v = ok (Array.to_slice v) := rfl

/-- `&mut a[..]` of an array. -/
theorem array_full_mut_ok (a : Aeneas.Std.Array α n) :
    core.array.Array.index_mut (core.ops.index.IndexMutSlice (core.slice.index.SliceIndexRangeFullSlice α))
      a () = ok (Array.to_slice a, Array.from_slice a) :=
  bind_ok (Array.to_slice a, fun s => s) _

/-- `&s[0..stop]` of a slice. -/
theorem slice_prefix_ok (s : Slice α) (stop : Usize) (h : stop.val ≤ s.val.length) :
    ∃ s', core.slice.index.SliceIndexRangeUsizeSlice.index { start := 0#usize, «end» := stop } s = ok s' ∧
      s'.val = s.val.take stop.val := by
  obtain ⟨s', run, same, -⟩ := spec_imp_exists
    (core.slice.index.SliceIndexRangeUsizeSlice.index.step_spec { start := 0#usize, «end» := stop } s
      (by simp) h)
  exact ⟨s', run, by rw [same]; simp [List.slice]⟩

/-- `&a[0..stop]` of an array. -/
theorem array_prefix_ok (a : Aeneas.Std.Array α n) (stop : Usize) (h : stop.val ≤ n.val) :
    ∃ s, core.array.Array.index (core.ops.index.IndexSlice (core.slice.index.SliceIndexRangeUsizeSlice α)) a
      { start := 0#usize, «end» := stop } = ok s ∧ s.val = a.val.take stop.val := by
  rw [Array.index_SliceIndexRangeUsizeSlice]
  exact slice_prefix_ok _ _ (by simpa using h) |>.imp fun s hs => ⟨hs.1, by rw [hs.2, to_slice_val]⟩

theorem copy_from_slice_ok (inst : core.marker.Copy α) (s src : Slice α)
    (h : s.val.length = src.val.length) : core.slice.Slice.copy_from_slice inst s src = ok src := by
  obtain ⟨_, run, rfl⟩ := spec_imp_exists (core.slice.Slice.copy_from_slice.step_spec inst s src h)
  exact run

end Containers

/-! ## Machine integers -/

theorem usize_bits (h64 : System.Platform.numBits = 64) : UScalarTy.Usize.numBits = 64 := by
  simp [UScalarTy.numBits, h64]

theorem usize_lt (h64 : System.Platform.numBits = 64) (x : Usize) : x.val < 2 ^ 64 := by
  have := x.hBounds
  rwa [usize_bits h64] at this

theorem usize_max (h64 : System.Platform.numBits = 64) : Usize.max = 2 ^ 64 - 1 := by
  simp [Usize.max, Usize.numBits, UScalarTy.numBits, h64]

theorem usize_add_ok (h64 : System.Platform.numBits = 64) (x y : Usize) (h : x.val + y.val < 2 ^ 64) :
    ∃ z : Usize, x + y = ok z ∧ z.val = x.val + y.val :=
  spec_imp_exists (UScalar.add_spec (x := x) (y := y)
    (by simp only [UScalar.max, UScalarTy.numBits, h64]; omega))

theorem uscalar_sub_ok {ty : UScalarTy} (x y : UScalar ty) (h : y.val ≤ x.val) :
    ∃ z, x - y = ok z ∧ z.val = x.val - y.val := by
  obtain ⟨z, hz, hzv, -⟩ := spec_imp_exists (UScalar.sub_spec h)
  exact ⟨z, hz, hzv⟩

theorem uscalar_rem_ok {ty : UScalarTy} (x y : UScalar ty) (hy : y.val ≠ 0) :
    ∃ z, x % y = ok z ∧ z.val = x.val % y.val :=
  spec_imp_exists (UScalar.rem_spec x hy)

theorem uscalar_div_ok {ty : UScalarTy} (x y : UScalar ty) (hy : y.val ≠ 0) :
    ∃ z, x / y = ok z ∧ z.val = x.val / y.val :=
  UScalar.div_spec x hy

/-- A shift by a constant, which Rust writes as an `i32`. -/
theorem usize_shr_i32 (h64 : System.Platform.numBits = 64) (x : Usize) (y : I32) (k : Nat)
    (hy : y.val = k) (hk : k < 64) : ∃ z : Usize, x >>> y = ok z ∧ z.val = x.val / 2 ^ k := by
  obtain ⟨z, hz, hzv, -⟩ := spec_imp_exists (UScalar.ShiftRight_IScalar_spec x y (by omega)
    (by rw [usize_bits h64]; omega))
  refine ⟨z, hz, ?_⟩
  rw [hzv, Nat.shiftRight_eq_div_pow]
  simp [IScalar.toNat, hy]

theorem uscalar_shr {ty : UScalarTy} (x : UScalar ty) (y : Usize) (h : y.val < ty.numBits) :
    ∃ z, x >>> y = ok z ∧ z.val = x.val >>> y.val := by
  obtain ⟨z, hz, hzv, -⟩ := spec_imp_exists (UScalar.ShiftRight_spec x y h)
  exact ⟨z, hz, hzv⟩

theorem uscalar_and_mask {ty : UScalarTy} (j m : UScalar ty) (k : Nat) (hm : m.val = 2 ^ k - 1) :
    (j &&& m).val = j.val % 2 ^ k := by
  rw [UScalar.val_and, hm, Nat.and_two_pow_sub_one_eq_mod]

theorem cast_usize_val (h64 : System.Platform.numBits = 64) (x : U64) :
    (UScalar.cast .Usize x).val = x.val := by
  rw [UScalar.cast_val_eq, usize_bits h64]
  exact Nat.mod_eq_of_lt (by simpa using x.hBounds)

theorem cast_u64_val (h64 : System.Platform.numBits = 64) (x : Usize) :
    (UScalar.cast .U64 x).val = x.val := by
  rw [UScalar.cast_val_eq]
  exact Nat.mod_eq_of_lt (by simpa [UScalarTy.numBits] using usize_lt h64 x)

/-! ## Ranges -/

theorem lt_usize (a b : Usize) : core.cmp.PartialOrdUsize.lt a b = ok (decide (a.val < b.val)) := by
  simp [core.cmp.impls.PartialOrdUsize.lt, liftFun2]

theorem next_lt_usize (r : Range Usize) (h : r.start.val < r.end.val) :
    ∃ r' : Range Usize, r'.start.val = r.start.val + 1 ∧ r'.end = r.end ∧
      IteratorRange.next StepUsize r = ok (some r.start, r') := by
  obtain ⟨⟨o, r'⟩, hnext, ho, hs, he⟩ := spec_imp_exists
    (IteratorRange.next_UScalar_some_spec (ty := .Usize) (cloneInst := core.clone.CloneUsize)
      (partialOrdInst := core.cmp.PartialOrdUsize) (fun _ => rfl) lt_usize r h)
  exact ⟨r', hs, he, by rw [← ho]; exact hnext⟩

theorem next_ge_usize (r : Range Usize) (h : r.end.val ≤ r.start.val) :
    IteratorRange.next StepUsize r = ok (none, r) := by
  obtain ⟨⟨o, r'⟩, hnext, ho, hr⟩ := spec_imp_exists
    (IteratorRange.next_UScalar_none_spec (ty := .Usize) (cloneInst := core.clone.CloneUsize)
      (partialOrdInst := core.cmp.PartialOrdUsize) lt_usize r h)
  subst ho hr
  exact hnext

theorem lt_u8 (a b : U8) : core.cmp.PartialOrdU8.lt a b = ok (decide (a.val < b.val)) := by
  simp [core.cmp.impls.PartialOrdU8.lt, liftFun2]

theorem next_lt_u8 (r : Range U8) (h : r.start.val < r.end.val) :
    ∃ r' : Range U8, r'.start.val = r.start.val + 1 ∧ r'.end = r.end ∧
      IteratorRange.next StepU8 r = ok (some r.start, r') := by
  obtain ⟨⟨o, r'⟩, hnext, ho, hs, he⟩ := spec_imp_exists
    (IteratorRange.next_UScalar_some_spec (ty := .U8) (cloneInst := core.clone.CloneU8)
      (partialOrdInst := core.cmp.PartialOrdU8) (fun _ => rfl) lt_u8 r h)
  exact ⟨r', hs, he, by rw [← ho]; exact hnext⟩

theorem next_ge_u8 (r : Range U8) (h : r.end.val ≤ r.start.val) :
    IteratorRange.next StepU8 r = ok (none, r) := by
  obtain ⟨⟨o, r'⟩, hnext, ho, hr⟩ := spec_imp_exists
    (IteratorRange.next_UScalar_none_spec (ty := .U8) (cloneInst := core.clone.CloneU8)
      (partialOrdInst := core.cmp.PartialOrdU8) lt_u8 r h)
  subst ho hr
  exact hnext

/-! ## Little-endian bytes -/

theorem byte_ofNat (x : U8) : byte x = UInt8.ofNat x.val := by
  apply UInt8.toNat_inj.1
  show x.bv.toNat = (BitVec.ofNat 8 x.val).toNat
  rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt (by simpa using x.hBounds)]
  rfl

theorem byte_injective : Function.Injective byte := fun a b h => by
  apply (UScalar.eq_equiv_bv_eq _ _).2
  exact congrArg UInt8.toBitVec h

theorem toLEBytes_toNat {w : Nat} (v : BitVec w) (i : Nat) (hi : i < v.toLEBytes.length) :
    (v.toLEBytes[i]).toNat = (v.toNat >>> (8 * i)) % 256 := by
  apply Nat.eq_of_testBit_eq
  intro j
  rw [show (256 : Nat) = 2 ^ 8 from rfl, Nat.testBit_mod_two_pow, Nat.testBit_shiftRight]
  by_cases hj : j < 8
  · by_cases hw : 8 * i + j < w
    · have := BitVec.toLEBytes_getElem_testBit v i j hi ⟨hj, hw⟩
      simp only [Byte.testBit] at this
      rw [this, BitVec.getElem_eq_testBit_toNat]
      simp [hj]
    · have := BitVec.toLEBytes_getElem_testBit_eq_false v i j hi (.inr (by omega))
      simp only [Byte.testBit] at this
      rw [this, Nat.testBit_lt_two_pow
        (Nat.lt_of_lt_of_le v.isLt (Nat.pow_le_pow_right (by decide) (by omega)))]
      simp
  · have := BitVec.toLEBytes_getElem_testBit_eq_false v i j hi (.inl (by omega))
    simp only [Byte.testBit] at this
    rw [this]
    simp [hj]

theorem byte_toLEBytes {w : Nat} (v : BitVec w) (i : Nat) (hi : i < v.toLEBytes.length) :
    UInt8.ofBitVec (v.toLEBytes[i]) = UInt8.ofNat (v.toNat >>> (8 * i)) := by
  apply UInt8.toNat_inj.1
  show (v.toLEBytes[i]).toNat = (BitVec.ofNat 8 (v.toNat >>> (8 * i))).toNat
  rw [BitVec.toNat_ofNat]
  exact toLEBytes_toNat v i hi

theorem u64_le_bytes (x : U64) :
    (core.num.U64.to_le_bytes x).val.map byte = (ByteOrder.toLE 8 x.val).toList := by
  apply List.ext_getElem (by simp [core.num.U64.to_le_bytes, ByteOrder.toLE])
  intro i h1 h2
  simp only [core.num.U64.to_le_bytes, Array.from_val, List.map_map, List.getElem_map, ByteOrder.toLE,
    Vector.toList_ofFn, List.getElem_ofFn]
  exact byte_toLEBytes x.bv i _

theorem u32_le_bytes (x : U32) :
    (core.num.U32.to_le_bytes x).val.map byte = (ByteOrder.toLE 4 x.val).toList := by
  apply List.ext_getElem (by simp [core.num.U32.to_le_bytes, ByteOrder.toLE])
  intro i h1 h2
  simp only [core.num.U32.to_le_bytes, Array.from_val, List.map_map, List.getElem_map, ByteOrder.toLE,
    Vector.toList_ofFn, List.getElem_ofFn]
  exact byte_toLEBytes x.bv i _

theorem usize_le_bytes (h64 : System.Platform.numBits = 64) (x : Usize) :
    (core.num.Usize.to_le_bytes x).val.map byte = (ByteOrder.toLE 8 x.val).toList := by
  rw [core.num.Usize.to_le_bytes, u64_le_bytes, cast_u64_val h64]

/-- The first bytes of a number are its low bytes. -/
theorem toLE_take {n k : Nat} (x : Nat) (h : k ≤ n) :
    (ByteOrder.toLE n x).toList.take k = (ByteOrder.toLE k x).toList := by
  apply List.ext_getElem (by simp; omega)
  intro i h1 h2
  simp [ByteOrder.toLE]

theorem fromLEBytes_toNat (l : List Byte) :
    (BitVec.fromLEBytes l).toNat = l.foldr (fun b acc => b.toNat + 256 * acc) 0 := by
  induction l with
  | nil => simp [BitVec.fromLEBytes]
  | cons b l ih =>
    rw [BitVec.fromLEBytes, BitVec.toNat_or, BitVec.toNat_shiftLeft, BitVec.toNat_setWidth,
      BitVec.toNat_setWidth, ih, List.foldr_cons]
    have hb := b.isLt
    have hl : (BitVec.fromLEBytes l).toNat < 2 ^ (8 * l.length) := (BitVec.fromLEBytes l).isLt
    rw [ih] at hl
    simp only [List.length_cons]
    rw [Nat.mod_eq_of_lt (Nat.lt_of_lt_of_le hb (Nat.pow_le_pow_right (by decide) (by omega))),
      Nat.mod_eq_of_lt (Nat.lt_of_lt_of_le hl (Nat.pow_le_pow_right (by decide) (by omega))),
      Nat.mod_eq_of_lt (by
        rw [Nat.shiftLeft_eq, show 8 * (l.length + 1) = 8 * l.length + 8 by ring, Nat.pow_add]; omega),
      Nat.lor_comm, ← Nat.shiftLeft_add_eq_or_of_lt hb, Nat.shiftLeft_eq]
    ring

/-- The number of the first 8 bytes of a root. -/
theorem le_prefix_val (H : Root) (a : Aeneas.Std.Array U8 8#usize) (h : a.val = (toRoot H).val.take 8) :
    (core.num.U64.from_le_bytes a).val = ByteOrder.ofLE (H.take 8) := by
  simp only [core.num.U64.from_le_bytes, UScalar.val, BitVec.toNat_cast, fromLEBytes_toNat]
  simp only [h, toRoot, toBytes, Array.from_val, List.map_take, List.map_map, ByteOrder.ofLE]
  rw [← Array.foldr_toList, Vector.toList_toArray, Vector.toList_take, ← List.map_take, List.foldr_map]
  rfl

/-- `int_to_bytes4` returns the 4 bytes of the number, least significant first. -/
theorem int_to_bytes4_ok (x : U32) :
    ∃ out, int_to_bytes.int_to_bytes4 x = ok out ∧
      out.val.map byte = (ByteOrder.toLE 4 x.val).toList :=
  ⟨_, rfl, u32_le_bytes x⟩

/-- `int_to_bytes8` returns the 8 bytes of the number, least significant first. -/
theorem int_to_bytes8_ok (x : U64) :
    ∃ out, int_to_bytes.int_to_bytes8 x = ok out ∧
      out.val.map byte = (ByteOrder.toLE 8 x.val).toList := by
  have len : (core.num.U64.to_le_bytes x).val.length ≤ Usize.max := by
    rw [Array.length_eq]; scalar_tac
  obtain ⟨out, run, same⟩ := spec_imp_exists (alloc.slice.Slice.to_vec_spec core.clone.CloneU8
    (Slice.from (core.num.U64.to_le_bytes x).val len) (fun _ _ => rfl))
  refine ⟨out, ?_, ?_⟩
  · simp only [int_to_bytes.int_to_bytes8, bytes.bytes_mut.BytesMut.with_capacity,
      bytes.buf.buf_mut.BufMut.put_u64_le, bytes.bytes_mut.BytesMut.Insts.CoreOpsDerefDerefSliceU8.deref,
      Model.slice, bind_ok, _root_.dite_true, cast_eq, List.nil_append, len]
    exact run
  · rw [show out.val = (core.num.U64.to_le_bytes x).val by
      rw [alloc.vec.Vec.val, ← same]; simp]
    exact u64_le_bytes x

/-! ## Hashes -/

/-- The bytes of a slice of known length. -/
def sliceBytes (s : Slice U8) {k : Nat} (h : s.val.length = k) : Vector UInt8 k :=
  ⟨(s.val.map byte).toArray, by simp [h]⟩

/-- A slice of the bytes of a root. -/
theorem sliceBytes_root (s : Slice U8) (h : s.val.length = 32) (a : B256) (same : s.val = a.val) :
    sliceBytes s h = root a := by
  simp only [sliceBytes, root, bytes, same]

@[simp] theorem byte_toU8 (x : UInt8) : byte (toU8 x) = x := rfl

@[simp] theorem toU8_byte (x : U8) : toU8 (byte x) = x := rfl

@[simp] theorem root_toRoot (r : Root) : root (toRoot r) = r := by
  apply Vector.ext
  intro i hi
  simp [root, bytes, toRoot, toBytes]

@[simp] theorem toRoot_root (a : B256) : toRoot (root a) = a := by
  apply Aeneas.Std.Array.ext
  simp [root, bytes, toRoot, toBytes, Vector.toList, show toU8 ∘ byte = id from rfl]

theorem root_injective : Function.Injective root :=
  Function.LeftInverse.injective toRoot_root

theorem b256_length (a : B256) : a.val.length = 32 := by simp

/-- `hash[..]` of a hash. -/
theorem fixed_index_full (a : B256) :
    alloy_primitives.bits.fixed.FixedBytes.Insts.CoreOpsIndexIndex.index
      (core.ops.index.IndexArray (core.ops.index.IndexSlice (core.slice.index.SliceIndexRangeFullSlice U8)))
      a () = ok (Array.to_slice a) := rfl

/-- `hash[i]` of a hash. -/
theorem fixed_index_ok (a : B256) (i : Usize) (h : i.val < 32) :
    alloy_primitives.bits.fixed.FixedBytes.Insts.CoreOpsIndexIndex.index
      (core.ops.index.IndexArray (core.ops.index.IndexSlice (core.slice.index.SliceIndexUsizeSlice U8)))
      a i = ok (a.val[i.val]'(by rw [b256_length]; exact h)) := by
  refine (slice_index_ok (Array.to_slice a) i (by rw [to_slice_val, b256_length]; exact h)).trans ?_
  simp only [to_slice_val]

theorem toRoot_getElem (r : Root) (j : Nat) (h : j < 32) :
    (toRoot r).val[j]'(by rw [b256_length]; exact h) = toU8 r[j] := by
  simp [toRoot, toBytes]

theorem hash_fixed_ok (s : Slice U8) :
    ethereum_hashing.hash_fixed s = ok (toRoot (Model.sha256 s.val)) := rfl

/-- The hash of two parts, as EthLib hashes a parent from its two children. -/
theorem hash32_concat_ok (a b : Slice U8) :
    ∃ out : B256, ethereum_hashing.hash32_concat a b = ok out ∧
      root out = Cryptography.Hash.Sha256.hash32
        ⟨(a.val.map byte).toArray ++ (b.val.map byte).toArray⟩ :=
  ⟨_, rfl, by rw [root_toRoot, Model.sha256, List.map_append, toArray_append]⟩

theorem from_slice_ok (a : B256) (s : Slice U8) (h : s.val = a.val) :
    alloy_primitives.bits.fixed.FixedBytes.from_slice 32#usize s = ok a := by
  have len : s.val.length = (32#usize).val := by rw [h]; exact a.property
  rw [alloy_primitives.bits.fixed.FixedBytes.from_slice, dite_eq_left len]
  exact congrArg ok (Aeneas.Std.Array.ext _ _ (by simpa using h))

end LeanLh.Refines.Hashing
