module

public import LeanLh.Refines.ShuffleHash

/-!
# `compute_shuffled_index` is EthLib's `Shuffle.shuffledIndex`

Each pass of the loop is one `Shuffle.indexRound`.
-/

@[expose] public section

namespace LeanLh.Refines.ListShuffle

open Aeneas Aeneas.Std Result core.ops.range core.iter.range
open EthLib EthLib.Base EthLib.Consensus
open lean_entry LeanLh.StateAbs Hashing
open swap_or_not_shuffle

/-- The bound on the size of a list, `2^24`. -/
theorem size_bound (h64 : System.Platform.numBits = 64) :
    ∃ half bound : Usize, core.num.Usize.MAX / 2#usize = ok half ∧ core.num.Usize.pow 2#usize 24#u32 = ok bound ∧
      half.val = 2 ^ 63 - 1 ∧ bound.val = 2 ^ 24 := by
  have max := usize_max h64
  obtain ⟨half, h1, h1v⟩ := uscalar_div_ok core.num.Usize.MAX 2#usize (by simp)
  have fits : (2#usize).val ^ (24#u32).val ≤ Usize.max := by rw [max]; decide
  refine ⟨half, Model.usize _ fits, h1, by rw [core.num.Usize.pow, dite_eq_left fits], ?_, ?_⟩
  · rw [h1v]; simp [max]
  · simp [Model.usize]

theorem hash_with_round_ok (seed : B256) (s : Slice U8) (hs : s.val = seed.val) (round : U8) :
    compute_shuffled_index.hash_with_round s round = ok (toRoot (roundHash (root seed) round.val)) := by
  unfold compute_shuffled_index.hash_with_round
  simp only [ethereum_hashing.DynamicContext.Insts.Ethereum_hashingSha256Context.new,
    ethereum_hashing.DynamicContext.Insts.Ethereum_hashingSha256Context.update,
    ethereum_hashing.DynamicContext.Insts.Ethereum_hashingSha256Context.finalize,
    as_ref_ok, bind_ok, lift, List.nil_append]
  rw [from_slice_ok _ _ (to_slice_val _), to_slice_val, hs, ← sha256_round]
  rfl

theorem hash_with_round_and_position_ok (h64 : System.Platform.numBits = 64) (seed : B256)
    (s : Slice U8) (hs : s.val = seed.val) (round : U8) (position : Usize) :
    compute_shuffled_index.hash_with_round_and_position s round position =
      ok (toRoot (Shuffle.bucketBits (root seed) round.val (position.val / 256))) := by
  obtain ⟨bucket, hb, hbv⟩ := uscalar_div_ok position 256#usize (by simp)
  obtain ⟨four, h4, h4v⟩ := array_prefix_ok (core.num.Usize.to_le_bytes bucket) 4#usize (by simp)
  rw [show (4#usize).val = 4 from rfl] at h4v
  unfold compute_shuffled_index.hash_with_round_and_position
  simp only [ethereum_hashing.DynamicContext.Insts.Ethereum_hashingSha256Context.new,
    ethereum_hashing.DynamicContext.Insts.Ethereum_hashingSha256Context.update,
    ethereum_hashing.DynamicContext.Insts.Ethereum_hashingSha256Context.finalize,
    as_ref_ok, bind_ok, lift, List.nil_append, hb, h4]
  rw [from_slice_ok _ _ (to_slice_val _), to_slice_val, hs, h4v,
    show (Array.make 1#usize [round]).val = [round] from rfl,
    sha256_bucket seed round bucket.val _ (bucket_bytes h64 bucket), hbv]
  rfl

theorem bytes_to_int64_ok (H : Root) (s : Slice U8) (hs : s.val = (toRoot H).val) :
    ∃ x, compute_shuffled_index.bytes_to_int64 s = ok x ∧ x.val = ByteOrder.ofLE (H.take 8) := by
  have len : s.val.length = 32 := by rw [hs, b256_length]
  obtain ⟨pre, hpre, hprev⟩ := slice_prefix_ok s 8#usize (by rw [len]; decide)
  have plen : pre.val.length = 8 := by rw [hprev]; simp [len]
  unfold compute_shuffled_index.bytes_to_int64
  simp only [lift, bind_ok, Array.to_slice_mut, uncurry_apply_pair, core.slice.index.Slice.index, hpre]
  rw [copy_from_slice_ok _ _ _ (by rw [to_slice_val, plen]; simp), bind_ok]
  refine ⟨_, rfl, le_prefix_val H _ ?_⟩
  rw [Array.from_slice_val _ _ (by rw [plen]; rfl), hprev, hs]
  rfl

theorem do_round_ok (h64 : System.Platform.numBits = 64) (seed : B256) (s : Slice U8)
    (hs : s.val = seed.val) (index pivot size : Usize) (round : U8) (hp : pivot.val < size.val)
    (hi : index.val < size.val) (small : size.val ≤ 2 ^ 24) :
    ∃ index', compute_shuffled_index.do_round s index pivot round size = ok index' ∧
      index'.val = Shuffle.swapOrNot size.val pivot.val (roundBit (root seed) round.val) index.val := by
  obtain ⟨i, h1, h1v⟩ := uscalar_sub_ok size index (by omega)
  obtain ⟨i1, h2, h2v⟩ := usize_add_ok h64 pivot i (by omega)
  obtain ⟨flip, h3, h3v⟩ := uscalar_rem_ok i1 size (by omega)
  have flipEq : flip.val = (pivot.val + size.val - index.val) % size.val := by
    rw [h3v, h2v, h1v, Nat.add_sub_assoc (by omega)]
  obtain ⟨position, hmax, posEq⟩ : ∃ position, core.cmp.max core.cmp.OrdUsize index flip = ok position ∧
      position.val = max index.val flip.val := ⟨_, by simp [core.cmp.max], core.cmp.impls.OrdUsize.max_val _ _⟩
  obtain ⟨i2, h4, h4v⟩ := uscalar_rem_ok position 256#usize (by simp)
  obtain ⟨i3, h5, h5v⟩ := uscalar_div_ok i2 8#usize (by simp)
  obtain ⟨i4, h6, h6v⟩ := uscalar_rem_ok position 8#usize (by simp)
  have i3Eq : i3.val = position.val % 256 / 8 := by rw [h5v, h4v]; rfl
  obtain ⟨y, h7, hy⟩ := bucketByte_shr (root seed) round.val position.val i4 (by rw [h6v]; rfl)
  obtain ⟨bit, h8, h8v⟩ := uscalar_rem_ok y 2#u8 (by simp)
  have byteEq : alloy_primitives.bits.fixed.FixedBytes.Insts.CoreOpsIndexIndex.index
      (core.ops.index.IndexArray (core.ops.index.IndexSlice (core.slice.index.SliceIndexUsizeSlice U8)))
      (toRoot (Shuffle.bucketBits (root seed) round.val (position.val / 256))) i3 =
      ok (bucketByte (root seed) round.val position.val) := by
    rw [fixed_index_ok _ _ (by omega), ← bucketByte_getElem]
    simp only [i3Eq]
  unfold compute_shuffled_index.do_round
  simp only [h1, h2, h3, bind_ok, hmax, hash_with_round_and_position_ok h64 seed s hs, h4, h5, byteEq,
    h6, h7, h8]
  have bitEq : bit = 1#u8 ↔ roundBit (root seed) round.val position.val = true := by
    rw [← hy, UScalar.eq_equiv, h8v]
    rfl
  have swap : Shuffle.swapOrNot size.val pivot.val (roundBit (root seed) round.val) index.val =
      if bit = 1#u8 then flip.val else index.val := by
    rw [Shuffle.swapOrNot]
    simp only [← flipEq, ← posEq, bitEq]
  rw [swap]
  by_cases set : bit = 1#u8
  · exact ⟨flip, by rw [ite_eq_left set], by rw [ite_eq_left set]⟩
  · exact ⟨index, by rw [ite_eq_right set], by rw [ite_eq_right set]⟩

theorem index_body_next (h64 : System.Platform.numBits = 64) (seed : B256) (s : Slice U8)
    (hs : s.val = seed.val) (size : Usize) (small : size.val ≤ 2 ^ 24) (iter : Range U8)
    (more : iter.start.val < iter.end.val) (index : Usize) (hi : index.val < size.val) :
    ∃ iter' index', compute_shuffled_index.compute_shuffled_index_loop.body size s iter index =
        ok (.cont (iter', index')) ∧
      iter'.start.val = iter.start.val + 1 ∧ iter'.end = iter.end ∧
      index'.val = Shuffle.indexRound (root seed) size.val iter.start.val index.val := by
  obtain ⟨iter', hs', he', hnext⟩ := next_lt_u8 iter more
  obtain ⟨x, hx, hxv⟩ := bytes_to_int64_ok (roundHash (root seed) iter.start.val)
    (Array.to_slice (toRoot (roundHash (root seed) iter.start.val))) (to_slice_val _)
  obtain ⟨pivot, hp, hpv⟩ := uscalar_rem_ok (UScalar.cast .Usize x) size (by omega)
  rw [cast_usize_val h64, hxv, pivot_eq] at hpv
  have hpn : pivot.val < size.val := by rw [hpv]; exact Nat.mod_lt _ (by omega)
  obtain ⟨index', run, same⟩ := do_round_ok h64 seed s hs index pivot size iter.start hpn hi small
  refine ⟨iter', index', ?_, hs', he', by rw [same, hpv]; rfl⟩
  unfold compute_shuffled_index.compute_shuffled_index_loop.body
  rw [hnext]
  simp only [bind_ok, uncurry_apply_pair, hash_with_round_ok seed s hs, fixed_index_full, hx,
    lift, hp, run]

theorem index_body_done (size : Usize) (s : Slice U8) (iter : Range U8)
    (last : iter.end.val ≤ iter.start.val) (index : Usize) :
    compute_shuffled_index.compute_shuffled_index_loop.body size s iter index = ok (.done index) := by
  unfold compute_shuffled_index.compute_shuffled_index_loop.body
  rw [next_ge_u8 iter last, bind_ok]
  rfl

theorem index_loop_ok (h64 : System.Platform.numBits = 64) (seed : B256) (s : Slice U8)
    (hs : s.val = seed.val) (size : Usize) (small : size.val ≤ 2 ^ 24) :
    ∀ (m : Nat) (iter : Range U8) (index : Usize), iter.end.val - iter.start.val = m →
      index.val < size.val →
      ∃ out, compute_shuffled_index.compute_shuffled_index_loop iter size s index = ok out ∧
        out.val = (List.range' iter.start.val m).foldl
          (fun index r => Shuffle.indexRound (root seed) size.val r index) index.val := by
  intro m
  induction m with
  | zero =>
    intro iter index hm hi
    refine ⟨index, ?_, rfl⟩
    unfold compute_shuffled_index.compute_shuffled_index_loop
    rw [loop.eq_1]
    dsimp only
    rw [index_body_done size s iter (by omega), bind_ok]
  | succ m ih =>
    intro iter index hm hi
    obtain ⟨iter', index', body, hs', he', same⟩ :=
      index_body_next h64 seed s hs size small iter (by omega) index hi
    obtain ⟨out, run, hout⟩ := ih iter' index' (by rw [he', hs']; omega)
      (by rw [same]; exact Shuffle.indexRound_lt hi)
    refine ⟨out, ?_, by rw [hout, List.range'_succ, List.foldl_cons, same, hs']⟩
    unfold compute_shuffled_index.compute_shuffled_index_loop
    rw [loop.eq_1]
    dsimp only
    rw [body, bind_ok]
    exact run

end LeanLh.Refines.ListShuffle
