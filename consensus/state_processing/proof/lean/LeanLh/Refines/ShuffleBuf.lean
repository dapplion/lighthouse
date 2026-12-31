module

public import LeanLh.Refines.ShuffleHash
public import LeanLh.Refines.ShufflePairs

/-!
# The parts of a round of `shuffle_list`

The 37-byte buffer holds the seed, the round and a bucket number. `masked_swap` swaps two entries when
the bit is set.
-/

@[expose] public section

namespace LeanLh.Refines.ListShuffle

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open lean_entry LeanLh.StateAbs Hashing
open swap_or_not_shuffle

/-! ## The buffer -/

/-- The buffer starts with the seed. -/
def SeedIn (seed : B256) (buf : shuffle_list.Buf) : Prop := buf.val.take 32 = seed.val

/-- The buffer starts with the seed and the round. -/
def RoundIn (seed : B256) (round : U8) (buf : shuffle_list.Buf) : Prop :=
  buf.val.take 33 = seed.val ++ [round]

theorem RoundIn.seedIn {seed : B256} {round : U8} {buf : shuffle_list.Buf} (h : RoundIn seed round buf) :
    SeedIn seed buf := by
  have := congrArg (List.take 32) h
  rwa [List.take_take, show min 32 33 = 32 from rfl, List.take_left' (b256_length seed)] at this

theorem pivot_view_size_ok : ∃ size, shuffle_list.PIVOT_VIEW_SIZE = ok size ∧ size.val = 33 := by
  unfold shuffle_list.PIVOT_VIEW_SIZE shuffle_list.SEED_SIZE shuffle_list.ROUND_SIZE
  obtain ⟨z, hz, hzv⟩ := spec_imp_exists (UScalar.add_spec (x := 32#usize) (y := 1#usize) (by simp; scalar_tac))
  exact ⟨z, hz, hzv⟩

theorem seed_size : shuffle_list.SEED_SIZE = 32#usize := by unfold shuffle_list.SEED_SIZE; rfl

theorem window_size : shuffle_list.POSITION_WINDOW_SIZE = 4#usize := by
  unfold shuffle_list.POSITION_WINDOW_SIZE; rfl

theorem buf_new_ok (seed : B256) (s : Slice U8) (hs : s.val = seed.val) :
    ∃ buf, shuffle_list.Buf.new s = ok buf ∧ SeedIn seed buf := by
  obtain ⟨⟨sl, back⟩, hidx, -, hlen, hback⟩ := spec_imp_exists
    (Array.index_mut_SliceIndexRangeUsizeSlice.step (Array.repeat 37#usize 0#u8)
      { start := 0#usize, «end» := 32#usize } (by simp) (by simp))
  have len : s.val.length = 32 := by rw [hs, b256_length]
  unfold shuffle_list.Buf.new
  simp only [seed_size, hidx, bind_ok, uncurry_apply_pair]
  rw [copy_from_slice_ok _ _ _ (by rw [len]; simpa using hlen), bind_ok]
  refine ⟨_, rfl, ?_⟩
  rw [SeedIn, hback, setSlice!_eq _ _ _ (by simp [len])]
  simp [hs]

theorem set_round_ok (seed : B256) (buf : shuffle_list.Buf) (h : SeedIn seed buf) (round : U8) :
    ∃ buf', shuffle_list.Buf.set_round buf round = ok buf' ∧ RoundIn seed round buf' := by
  obtain ⟨buf', run, same⟩ := update_val buf 32#usize round (by simp)
  refine ⟨buf', by unfold shuffle_list.Buf.set_round; rw [seed_size, run, bind_ok], ?_⟩
  have rest : (buf.val.drop 32).length = 5 := by simp
  rw [RoundIn, same, ← List.take_append_drop 32 buf.val, h]
  match buf.val.drop 32, rest with
  | [_, _, _, _, _], _ => simp [List.set_append_right, List.take_append]

theorem raw_pivot_ok (seed : B256) (round : U8) (buf : shuffle_list.Buf) (h : RoundIn seed round buf) :
    ∃ x, shuffle_list.Buf.raw_pivot buf = ok x ∧
      x.val = ByteOrder.ofLE ((roundHash (root seed) round.val).take 8) := by
  obtain ⟨size, hsize, hsizev⟩ := pivot_view_size_ok
  obtain ⟨view, hview, hviewv⟩ := array_prefix_ok buf size (by rw [hsizev]; decide)
  rw [hsizev, h] at hviewv
  obtain ⟨pre, hpre, hprev⟩ := array_prefix_ok (toRoot (Model.sha256 view.val)) 8#usize (by simp)
  have plen : pre.val.length = 8 := by rw [hprev]; simp
  unfold shuffle_list.Buf.raw_pivot
  simp only [hsize, bind_ok, hview, hash_fixed_ok, core.mem.size_of, ↓reduceIte, hpre,
    array_full_mut_ok, uncurry_apply_pair]
  rw [copy_from_slice_ok _ _ _ (by rw [plen]; simp), bind_ok]
  refine ⟨_, rfl, le_prefix_val _ _ ?_⟩
  rw [Array.from_slice_val _ _ (by rw [plen]; rfl), hprev, hviewv, sha256_round]
  rfl

theorem buf_hash_ok (buf : shuffle_list.Buf) :
    shuffle_list.Buf.hash buf = ok (toRoot (Model.sha256 buf.val)) := by
  unfold shuffle_list.Buf.hash
  simp only [lift, bind_ok, hash_fixed_ok, to_slice_val,
    alloy_primitives.bits.fixed.FixedBytes.Insts.CoreConvertFromArrayU8N.from]

/-- Writing a bucket number and hashing gives EthLib's bits of that bucket. -/
theorem refresh_ok (h64 : System.Platform.numBits = 64) (seed : B256) (round : U8)
    (buf : shuffle_list.Buf) (h : RoundIn seed round buf) (bucket : Usize) :
    ∃ buf', shuffle_list.Buf.mix_in_position buf bucket = ok buf' ∧ RoundIn seed round buf' ∧
      shuffle_list.Buf.hash buf' = ok (toRoot (Shuffle.bucketBits (root seed) round.val bucket.val)) := by
  obtain ⟨size, hsize, hsizev⟩ := pivot_view_size_ok
  obtain ⟨⟨sl, back⟩, hidx, -, hlen, hback⟩ := spec_imp_exists
    (Array.index_mut_SliceIndexRangeFromUsizeSlice buf { start := size } (by
      rw [UScalar.le_equiv, hsizev]; decide))
  obtain ⟨four, h4, h4v⟩ := array_prefix_ok (core.num.Usize.to_le_bytes bucket) 4#usize (by simp)
  rw [show (4#usize).val = 4 from rfl] at h4v
  have len : four.val.length = 4 := by rw [h4v]; simp
  have value : (back four).val = seed.val ++ [round] ++ four.val := by
    rw [hback, hsizev, setSlice!_eq _ _ _ (by simp [len]), h, List.drop_eq_nil_of_le (by simp [len]),
      List.append_nil]
  refine ⟨back four, ?_, ?_, ?_⟩
  · unfold shuffle_list.Buf.mix_in_position
    simp only [hsize, bind_ok, hidx, uncurry_apply_pair, lift, window_size, h4]
    rw [copy_from_slice_ok _ _ _ (by rw [len]; simpa [hsizev] using hlen), bind_ok]
  · rw [RoundIn, value, List.take_left' (by simp)]
  · rw [buf_hash_ok, value, sha256_bucket seed round bucket.val _ (by rw [h4v]; exact bucket_bytes h64 bucket)]

/-! ## The swap -/

theorem xor_swap_left {w : Nat} (x y : BitVec w) : x ^^^ (x ^^^ y) &&& BitVec.allOnes w = y := by
  rw [BitVec.and_allOnes, ← BitVec.xor_assoc, BitVec.xor_self, BitVec.zero_xor]

theorem xor_swap_right {w : Nat} (x y : BitVec w) : y ^^^ (x ^^^ y) &&& BitVec.allOnes w = x := by
  rw [BitVec.and_allOnes, BitVec.xor_comm x y, ← BitVec.xor_assoc, BitVec.xor_self, BitVec.zero_xor]

theorem xor_keep {w : Nat} (x y z : BitVec w) : z ^^^ (x ^^^ y) &&& 0 = z := by
  ext k; simp

/-- The mask of `masked_swap`: every bit for the bit 1, and none for the bit 0. -/
theorem swap_mask (bit : U8) (h : bit.val ≤ 1) :
    (core.num.Usize.wrapping_sub 0#usize (UScalar.cast .Usize bit)).bv =
      if bit.val = 1 then BitVec.allOnes _ else 0 := by
  have cases : bit = 0#u8 ∨ bit = 1#u8 := by
    rcases Nat.le_one_iff_eq_zero_or_eq_one.1 h with e | e
    · exact .inl (UScalar.eq_of_val_eq e)
    · exact .inr (UScalar.eq_of_val_eq e)
  have cast : (UScalar.cast .Usize bit).bv = BitVec.ofNat _ bit.val := by
    apply BitVec.eq_of_toNat_eq
    rw [BitVec.toNat_ofNat]
    exact UScalar.cast_val_eq _ _
  change (0#usize).bv - (UScalar.cast .Usize bit).bv = _
  rw [cast, show (0#usize).bv = BitVec.ofNat _ 0 from BitVec.eq_of_toNat_eq (by simp), BitVec.zero_sub]
  rcases cases with rfl | rfl
  · exact BitVec.neg_zero _
  · exact BitVec.neg_one_eq_allOnes

theorem masked_swap_ok (s : Slice Usize) (i j : Usize) (hij : i.val < j.val) (hj : j.val < s.val.length)
    (bit : U8) (hb : bit.val ≤ 1) :
    ∃ s', shuffle_list.masked_swap s i j bit = ok s' ∧ s'.val.length = s.val.length ∧
      ∀ x, s'.val[x]? = s.val[if bit.val = 1 then swapPos i.val j.val x else x]? := by
  have hi : i.val < s.val.length := by omega
  have mask := swap_mask bit hb
  unfold shuffle_list.masked_swap
  simp only [lift, bind_ok, slice_index_ok _ _ hi, slice_index_ok _ _ hj]
  generalize core.num.Usize.wrapping_sub 0#usize (UScalar.cast .Usize bit) = M at mask ⊢
  generalize ha : s.val[i.val] = a
  generalize hb : s.val[j.val] = b
  obtain ⟨s1, hs1, hs1v⟩ := slice_update_val s i (a ^^^ ((a ^^^ b) &&& M)) hi
  obtain ⟨s2, hs2, hs2v⟩ := slice_update_val s1 j (b ^^^ ((a ^^^ b) &&& M)) (by rw [hs1v]; simpa using hj)
  rw [hs1, bind_ok, hs2]
  refine ⟨s2, rfl, by simp [hs2v, hs1v], fun x => ?_⟩
  rw [hs2v, hs1v]
  by_cases set : bit.val = 1
  · have hX : a ^^^ ((a ^^^ b) &&& M) = b := by
      apply (UScalar.eq_equiv_bv_eq _ _).2
      simp only [UScalar.bv_xor, UScalar.bv_and, mask, set, ↓reduceIte]
      exact xor_swap_left _ _
    have hY : b ^^^ ((a ^^^ b) &&& M) = a := by
      apply (UScalar.eq_equiv_bv_eq _ _).2
      simp only [UScalar.bv_xor, UScalar.bv_and, mask, set, ↓reduceIte]
      exact xor_swap_right _ _
    rw [hX, hY, ite_eq_left set]
    unfold swapPos
    by_cases hxi : x = i.val
    · subst hxi
      rw [List.getElem?_set_ne (by omega), List.getElem?_set_self hi, ite_eq_left rfl,
        List.getElem?_eq_getElem hj, hb]
    · by_cases hxj : x = j.val
      · subst hxj
        rw [List.getElem?_set_self (by simpa using hj), ite_eq_right hxi, ite_eq_left rfl,
          List.getElem?_eq_getElem hi, ha]
      · rw [List.getElem?_set_ne (Ne.symm hxj), List.getElem?_set_ne (Ne.symm hxi), ite_eq_right hxi,
          ite_eq_right hxj]
  · have hX : a ^^^ ((a ^^^ b) &&& M) = a := by
      apply (UScalar.eq_equiv_bv_eq _ _).2
      simp only [UScalar.bv_xor, UScalar.bv_and, mask, set, ↓reduceIte]
      exact xor_keep _ _ _
    have hY : b ^^^ ((a ^^^ b) &&& M) = b := by
      apply (UScalar.eq_equiv_bv_eq _ _).2
      simp only [UScalar.bv_xor, UScalar.bv_and, mask, set, ↓reduceIte]
      exact xor_keep _ _ _
    rw [hX, hY, ite_eq_right set, ← ha, List.set_getElem_self, ← hb, List.set_getElem_self]

end LeanLh.Refines.ListShuffle
