module

public import LeanLh.Refines.ShuffleList
public import EthLib.Consensus.Proofs.ShufflePermutation

/-!
# Lighthouse's shuffle is EthLib's shuffle

- `compute_shuffled_index` returns `Shuffle.shuffledIndex`.
- `shuffle_list` with `forwards = false` puts at each position the entry at the shuffled position. With
  `forwards = true` it does the inverse.

Both return `None` above `2^24` indices. EthLib shuffles up to `2^40`.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open lean_entry LeanLh.StateAbs Hashing ListShuffle
open swap_or_not_shuffle

/-! ## `compute_shuffled_index` -/

/-- An empty list, an index out of range, or a list above `2^24`, has no shuffled index. -/
theorem compute_shuffled_index_none (h64 : System.Platform.numBits = 64) (index size : Usize)
    (seed : Slice U8) (rounds : U8) (bad : size.val = 0 ∨ size.val ≤ index.val ∨ 2 ^ 24 < size.val) :
    compute_shuffled_index.compute_shuffled_index index size seed rounds = ok none := by
  obtain ⟨half, bound, h1, h2, h1v, h2v⟩ := size_bound h64
  unfold compute_shuffled_index.compute_shuffled_index
  simp only [h1, h2, bind_ok, ge_iff_le, gt_iff_lt, UScalar.le_equiv, UScalar.lt_equiv, h1v, h2v,
    UScalar.eq_equiv]
  split_ifs <;> first
    | rfl
    | (rename_i a b c d; exact absurd bad (by rw [show (0#usize).val = 0 from rfl] at a; omega))

/-- Any other index has one, and it is EthLib's. -/
theorem compute_shuffled_index_some (h64 : System.Platform.numBits = 64) (index size : Usize)
    (seed : Slice U8) (hseed : seed.val.length = 32) (rounds : U8) (inside : index.val < size.val)
    (small : size.val ≤ 2 ^ 24) :
    ∃ i, compute_shuffled_index.compute_shuffled_index index size seed rounds = ok (some i) ∧
      i.val = Shuffle.shuffledIndex rounds.val (sliceBytes seed hseed) size.val index.val := by
  obtain ⟨half, bound, h1, h2, h1v, h2v⟩ := size_bound h64
  have same : seed.val = (Array.from (n := 32#usize) seed.val hseed).val := by simp
  obtain ⟨out, run, hout⟩ := index_loop_ok h64 _ seed same size small _
    { start := 0#u8, «end» := rounds } index rfl inside
  refine ⟨out, ?_, ?_⟩
  · unfold compute_shuffled_index.compute_shuffled_index
    rw [ite_eq_right (fun e => by rw [e] at inside; simp at inside),
      ite_eq_right (by rw [ge_iff_le, UScalar.le_equiv]; omega), h1, bind_ok,
      ite_eq_right (by rw [gt_iff_lt, UScalar.lt_equiv]; omega), h2, bind_ok,
      ite_eq_right (by rw [gt_iff_lt, UScalar.lt_equiv]; omega), run, bind_ok]
  · rw [hout, Shuffle.shuffledIndex_eq_foldl, List.range_eq_range', sliceBytes_root seed hseed _ same]
    rfl

/-- `compute_shuffled_index` returns `None` exactly for the inputs of `compute_shuffled_index_none`. -/
theorem compute_shuffled_index_none_iff (h64 : System.Platform.numBits = 64) (index size : Usize)
    (seed : Slice U8) (hseed : seed.val.length = 32) (rounds : U8) :
    compute_shuffled_index.compute_shuffled_index index size seed rounds = ok none ↔
      size.val = 0 ∨ size.val ≤ index.val ∨ 2 ^ 24 < size.val := by
  refine ⟨fun none => ?_, compute_shuffled_index_none h64 index size seed rounds⟩
  by_contra good
  obtain ⟨i, run, -⟩ := compute_shuffled_index_some h64 index size seed hseed rounds (by omega) (by omega)
  rw [run] at none
  simp at none

/-! ## `shuffle_list` -/

/-- An empty list, a list above `2^24`, or no rounds, gives no shuffled list. -/
theorem shuffle_list_none (h64 : System.Platform.numBits = 64) (input : alloc.vec.Vec Usize) (rounds : U8)
    (seed : Slice U8) (forwards : Bool)
    (bad : input.val.length = 0 ∨ 2 ^ 24 < input.val.length ∨ rounds.val = 0) :
    shuffle_list.shuffle_list input rounds seed forwards = ok none := by
  obtain ⟨half, bound, h1, h2, h1v, h2v⟩ := size_bound h64
  have len : (alloc.vec.Vec.len input).val = input.val.length := by simp
  unfold shuffle_list.shuffle_list alloc.vec.Vec.is_empty
  dsimp only
  rw [bind_ok, h1, h2]
  simp only [bind_ok, gt_iff_lt, UScalar.lt_equiv, h1v, h2v, len]
  split
  · rfl
  rename_i filled
  split
  · rfl
  split
  · rfl
  rename_i small
  split
  · rfl
  rename_i nonzero
  exfalso
  rcases bad with e | e | e
  · exact filled (by simpa using e)
  · exact small e
  · exact nonzero (UScalar.eq_of_val_eq e)

/-- The call of `shuffle_list` on an input that it shuffles: the checks pass and the rounds run. -/
theorem shuffle_list_runs (h64 : System.Platform.numBits = 64) (input : alloc.vec.Vec Usize) (rounds : U8)
    (seed : Slice U8) (forwards : Bool) (some : input.val.length ≠ 0) (small : input.val.length ≤ 2 ^ 24)
    (hr : rounds.val ≠ 0) (buf : shuffle_list.Buf) (new : shuffle_list.Buf.new seed = ok buf)
    (r : U8) (first : (if forwards then ok 0#u8 else rounds - 1#u8) = ok r) (out : alloc.vec.Vec Usize)
    (run : shuffle_list.shuffle_list_loop0 input rounds forwards (alloc.vec.Vec.len input) buf r = ok out) :
    shuffle_list.shuffle_list input rounds seed forwards = ok (.some out) := by
  obtain ⟨half, bound, h1, h2, h1v, h2v⟩ := size_bound h64
  have len : (alloc.vec.Vec.len input).val = input.val.length := by simp
  unfold shuffle_list.shuffle_list alloc.vec.Vec.is_empty
  dsimp only
  rw [bind_ok, ite_eq_right (by simpa using some), h1, bind_ok,
    ite_eq_right (by rw [gt_iff_lt, UScalar.lt_equiv]; omega), h2, bind_ok,
    ite_eq_right (by rw [gt_iff_lt, UScalar.lt_equiv]; omega),
    ite_eq_right (fun e => hr (by rw [e]; rfl)), new, bind_ok, first, bind_ok, run, bind_ok]

/-- `shuffle_list` with `forwards = false`, the only form that the state transition calls: position `i`
of the result holds the entry at the shuffled position of `i`. -/
theorem shuffle_list_backward (h64 : System.Platform.numBits = 64) (input : alloc.vec.Vec Usize) (rounds : U8)
    (seed : Slice U8) (hseed : seed.val.length = 32) (some : input.val.length ≠ 0)
    (small : input.val.length ≤ 2 ^ 24) (hr : rounds.val ≠ 0) :
    ∃ out, shuffle_list.shuffle_list input rounds seed false = ok (.some out) ∧
      out.val.length = input.val.length ∧
      ∀ i < input.val.length, out.val[i]? =
        input.val[Shuffle.shuffledIndex rounds.val (sliceBytes seed hseed) input.val.length i]? := by
  have len : (alloc.vec.Vec.len input).val = input.val.length := by simp
  have same : seed.val = (Array.from (n := 32#usize) seed.val hseed).val := by simp
  obtain ⟨buf, new, hbuf⟩ := buf_new_ok _ seed same
  obtain ⟨r, sub, hrv⟩ := uscalar_sub_ok rounds 1#u8 (by simp; omega)
  have hrv' : r.val = rounds.val - 1 := hrv
  obtain ⟨out, run, hlen, hout⟩ := backward_loop h64 _ (alloc.vec.Vec.len input) (by omega) (by omega) rounds
    input.val (rounds.val - 1) r input buf hrv' (by omega) len.symm (fun x _ => by
      rw [show rounds.val - (rounds.val - 1 + 1) = 0 by omega]; rfl) hbuf
  refine ⟨out, shuffle_list_runs h64 input rounds seed false some small hr buf new r (by simpa using sub) out run,
    by rw [hlen, len], fun i hi => ?_⟩
  rw [hout i (by omega), Shuffle.shuffledIndex_eq_foldl, List.range_eq_range', sliceBytes_root seed hseed _ same,
    len]

/-- `shuffle_list` with `forwards = true` undoes the shuffle: the entry at `i` goes to the shuffled
position of `i`. -/
theorem shuffle_list_forward (h64 : System.Platform.numBits = 64) (input : alloc.vec.Vec Usize) (rounds : U8)
    (seed : Slice U8) (hseed : seed.val.length = 32) (some : input.val.length ≠ 0)
    (small : input.val.length ≤ 2 ^ 24) (hr : rounds.val ≠ 0) :
    ∃ out, shuffle_list.shuffle_list input rounds seed true = ok (.some out) ∧
      out.val.length = input.val.length ∧
      ∀ i < input.val.length,
        out.val[Shuffle.shuffledIndex rounds.val (sliceBytes seed hseed) input.val.length i]? =
          input.val[i]? := by
  have len : (alloc.vec.Vec.len input).val = input.val.length := by simp
  have same : seed.val = (Array.from (n := 32#usize) seed.val hseed).val := by simp
  obtain ⟨buf, new, hbuf⟩ := buf_new_ok _ seed same
  obtain ⟨out, run, hlen, hout⟩ := forward_loop h64 _ (alloc.vec.Vec.len input) (by omega) (by omega) rounds
    input.val (rounds.val - 1) 0#u8 input buf (by simp; omega) len.symm (fun x _ => rfl) hbuf
  refine ⟨out, shuffle_list_runs h64 input rounds seed true some small hr buf new 0#u8 rfl out run,
    by rw [hlen, len], fun i hi => ?_⟩
  rw [hout _ (by rw [len]; exact Shuffle.shuffledIndex_lt hi), len, sliceBytes_root seed hseed _ same]
  exact congrArg (input.val[·]?) (Shuffle.unshuffledIndex_shuffledIndex hi)

/-- `shuffle_list` returns `None` exactly for the inputs of `shuffle_list_none`. -/
theorem shuffle_list_none_iff (h64 : System.Platform.numBits = 64) (input : alloc.vec.Vec Usize) (rounds : U8)
    (seed : Slice U8) (hseed : seed.val.length = 32) (forwards : Bool) :
    shuffle_list.shuffle_list input rounds seed forwards = ok none ↔
      input.val.length = 0 ∨ 2 ^ 24 < input.val.length ∨ rounds.val = 0 := by
  refine ⟨fun none => ?_, shuffle_list_none h64 input rounds seed forwards⟩
  by_contra good
  obtain ⟨out, run⟩ : ∃ out, shuffle_list.shuffle_list input rounds seed forwards = ok (.some out) := by
    cases forwards
    · obtain ⟨out, run, -⟩ :=
        shuffle_list_backward h64 input rounds seed hseed (by omega) (by omega) (by omega)
      exact ⟨out, run⟩
    · obtain ⟨out, run, -⟩ :=
        shuffle_list_forward h64 input rounds seed hseed (by omega) (by omega) (by omega)
      exact ⟨out, run⟩
  rw [run] at none
  simp at none

end LeanLh.Refines
