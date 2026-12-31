module

public import LeanLh.Refines.Hashing
public import EthLib.Serialization.Proofs.Ssz.Merkle.Branch

/-!
# `verify_merkle_proof` is EthLib's `isValidMerkleBranch`

The loop hashes the leaf with each node of the branch, from the leaf upward. Bit `i` of the index says
on which side node `i` goes. EthLib's `climbBranch` does the same.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open lean_entry LeanLh.StateAbs Hashing

namespace MerkleBranch

abbrev BranchIter := core.iter.adapters.take.Take (core.iter.adapters.enumerate.Enumerate
  (core.slice.iter.Iter (alloy_primitives.bits.fixed.FixedBytes 32#usize)))

abbrev node (a : B256) : Bytes := ⟨(root a).toArray⟩

theorem node_eq_iff (a b : B256) : node a = node b ↔ a = b := by
  constructor
  · intro same
    exact root_injective (Vector.toArray_inj.1 (congrArg ByteArray.data same))
  · rintro rfl; rfl

/-- The iterator at node `k` of the branch. -/
structure At (branch : Slice B256) (k : Nat) (iter : BranchIter) : Prop where
  slice : iter.iter.iter.slice = branch
  pos : iter.iter.iter.i = k
  count : iter.iter.count.val = k
  left : iter.n.val = branch.val.length - k

theorem next_none {branch : Slice B256} {k : Nat} {iter : BranchIter} (h : At branch k iter)
    (last : branch.val.length ≤ k) :
    core.iter.adapters.take.IteratorTake.next (core.iter.traits.iterator.IteratorEnumerate
      (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator B256)) iter = ok (none, iter) := by
  unfold core.iter.adapters.take.IteratorTake.next
  rw [ite_eq_left (by rw [h.left]; omega)]

theorem next_some (h64 : System.Platform.numBits = 64) {branch : Slice B256} {k : Nat}
    {iter : BranchIter} (h : At branch k iter) (more : k < branch.val.length) :
    ∃ iter', core.iter.adapters.take.IteratorTake.next (core.iter.traits.iterator.IteratorEnumerate
      (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator B256)) iter =
        ok (some (iter.iter.count, branch.val[k]), iter') ∧ At branch (k + 1) iter' := by
  obtain ⟨⟨⟨slice, pos⟩, count⟩, left⟩ := iter
  obtain ⟨rfl, rfl, hcount, hleft⟩ := h
  dsimp only at more hcount hleft ⊢
  have hlen : slice.val.length < 2 ^ 64 := by
    have := usize_lt h64 slice.len
    simpa using this
  obtain ⟨n', hn, hnv⟩ := uscalar_sub_ok left 1#usize (by simp; omega)
  obtain ⟨c', hc, hcv⟩ := usize_add_ok h64 count 1#usize (by simp; omega)
  refine ⟨⟨⟨⟨slice, pos + 1⟩, c'⟩, n'⟩, ?_, rfl, rfl, by simp [hcv, hcount], by simp [hnv]; omega⟩
  unfold core.iter.adapters.take.IteratorTake.next
  rw [ite_eq_right (by dsimp only; omega)]
  simp only [hn, bind_ok, core.iter.adapters.enumerate.IteratorEnumerate.next,
    core.slice.iter.IteratorSliceIter.next]
  rw [dite_eq_left (by simpa using more)]
  simp only [bind_ok, hc, uncurry_apply_pair]
  rfl

theorem bit_iff {i1 : Usize} {index i : Nat} (h : i1.val = index >>> i) :
    (i1 &&& 1#usize) = 1#usize ↔ gindexBit index i = true := by
  have hv : (i1 &&& 1#usize).val = (index >>> i) % 2 := by
    rw [uscalar_and_mask i1 1#usize 1 rfl, h, Nat.pow_one]
  rw [show ((i1 &&& 1#usize) = 1#usize) ↔ (i1 &&& 1#usize).val = 1 from
    ⟨fun e => by rw [e]; rfl, fun e => UScalar.eq_of_val_eq (by rw [e]; rfl)⟩, hv]
  simp only [gindexBit, Nat.testBit, bne_iff_ne, Nat.one_and_eq_mod_two]
  omega

theorem hash_nodes (a b : B256) :
    ∃ out : B256, ethereum_hashing.hash32_concat (Array.to_slice a) (Array.to_slice b) = ok out ∧
      node out = combine (node a) (node b) := by
  obtain ⟨out, run, hout⟩ := hash32_concat_ok (Array.to_slice a) (Array.to_slice b)
  refine ⟨out, run, ?_⟩
  have joined : node a ++ node b =
      ⟨(a.val.map byte).toArray ++ (b.val.map byte).toArray⟩ := by
    apply ByteArray.ext
    rw [ByteArray.data_append]
    rfl
  rw [to_slice_val, to_slice_val] at hout
  rw [combine, combineM, joined, node, hout]
  rfl

theorem body_done {branch : Slice B256} {k : Nat} (index : Usize) {iter : BranchIter}
    (h : At branch k iter) (last : branch.val.length ≤ k) (current : B256) :
    merkle_proof.merkle_root_from_branch_loop.body index iter current = ok (.done current) := by
  unfold merkle_proof.merkle_root_from_branch_loop.body
  rw [next_none h last, bind_ok]
  rfl

theorem body_next (h64 : System.Platform.numBits = 64) {branch : Slice B256} {k : Nat} (index : Usize)
    {iter : BranchIter} (h : At branch k iter) (more : k < branch.val.length) (deep : k < 64)
    (current : B256) :
    ∃ iter' next, merkle_proof.merkle_root_from_branch_loop.body index iter current =
        ok (.cont (iter', next)) ∧ At branch (k + 1) iter' ∧
      node next = if gindexBit index.val k then combine (node branch.val[k]) (node current)
        else combine (node current) (node branch.val[k]) := by
  obtain ⟨iter', run, at'⟩ := next_some h64 h more
  obtain ⟨i1, hi1, hi1v⟩ := uscalar_shr index iter.iter.count (by rw [h.count, usize_bits h64]; exact deep)
  rw [h.count] at hi1v
  have bit := bit_iff hi1v
  unfold merkle_proof.merkle_root_from_branch_loop.body
  rw [run]
  simp only [bind_ok, uncurry_apply_pair, hi1, lift, alloy_primitives.bits.fixed.FixedBytes.as_slice]
  by_cases side : (i1 &&& 1#usize) = 1#usize
  · obtain ⟨out, hash, same⟩ := hash_nodes branch.val[k] current
    refine ⟨iter', out, ?_, at', by rw [ite_eq_left (bit.1 side), same]⟩
    simp only [side, ↓reduceIte, bind_ok, uncurry_apply_pair, hash]
  · obtain ⟨out, hash, same⟩ := hash_nodes current branch.val[k]
    refine ⟨iter', out, ?_, at', by rw [ite_eq_right (fun b => side (bit.2 b)), same]⟩
    simp only [side, ↓reduceIte, bind_ok, uncurry_apply_pair, hash]

theorem loop_ok (h64 : System.Platform.numBits = 64) (branch : Slice B256) (index : Usize)
    (deep : branch.val.length ≤ 64) : ∀ (m k : Nat) (iter : BranchIter) (current : B256),
      branch.val.length - k = m → At branch k iter →
      ∃ out, merkle_proof.merkle_root_from_branch_loop iter index current = ok out ∧
        node out = climbBranch index.val k (node current) ((branch.val.drop k).map node) := by
  intro m
  induction m with
  | zero =>
    intro k iter current hm h
    refine ⟨current, ?_, ?_⟩
    · unfold merkle_proof.merkle_root_from_branch_loop
      rw [loop.eq_1]
      dsimp only
      rw [body_done index h (by omega), bind_ok]
    · rw [List.drop_eq_nil_of_le (by omega)]
      rfl
  | succ m ih =>
    intro k iter current hm h
    have more : k < branch.val.length := by omega
    obtain ⟨iter', next, body, at', same⟩ := body_next h64 index h more (by omega) current
    obtain ⟨out, run, hout⟩ := ih (k + 1) iter' next (by omega) at'
    refine ⟨out, ?_, ?_⟩
    · unfold merkle_proof.merkle_root_from_branch_loop
      rw [loop.eq_1]
      dsimp only
      rw [body, bind_ok]
      exact run
    · rw [hout, same, List.drop_eq_getElem_cons more, List.map_cons, climbBranch_cons]

end MerkleBranch

/-- A branch whose length is not the depth is not valid. -/
theorem verify_merkle_proof_wrong_length (leaf rt : B256) (branch : Slice B256) (depth index : Usize)
    (other : branch.val.length ≠ depth.val) :
    merkle_proof.verify_merkle_proof leaf branch depth index rt = ok false := by
  unfold merkle_proof.verify_merkle_proof
  dsimp only
  rw [ite_eq_right (fun e => other (by rw [← e]; simp))]

/-- `verify_merkle_proof` never fails, and it accepts what EthLib accepts. -/
theorem verify_merkle_proof_ok (h64 : System.Platform.numBits = 64) (leaf rt : B256)
    (branch : Slice B256) (depth index : Usize) (deep : depth.val ≤ 64) :
    merkle_proof.verify_merkle_proof leaf branch depth index rt =
      ok (isValidMerkleBranch (root leaf) (branch.val.map root) depth.val index.val (root rt)) := by
  by_cases len : branch.val.length = depth.val
  · have len' : Slice.len branch = depth := UScalar.eq_of_val_eq (by simpa using len)
    obtain ⟨out, run, hout⟩ := MerkleBranch.loop_ok h64 branch index (by omega) _ 0
      ⟨⟨⟨branch, 0⟩, 0#usize⟩, depth⟩ leaf rfl ⟨rfl, rfl, rfl, by simp [len]⟩
    unfold merkle_proof.verify_merkle_proof merkle_proof.merkle_root_from_branch
    simp only [len', ↓reduceIte, core.slice.Slice.iter,
      core.iter.traits.iterator.Iterator.enumerate.trait_default,
      core.iter.traits.iterator.Iterator.enumerate.default,
      core.iter.traits.iterator.Iterator.take.trait_default,
      core.iter.traits.iterator.Iterator.take.default, bind_ok]
    rw [run]
    simp only [bind_ok, alloy_primitives.bits.fixed.FixedBytes.Insts.CoreConvertFromArrayU8N.from,
      alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCmpPartialEqFixedBytes.eq]
    congr 1
    rw [Bool.eq_iff_iff, decide_eq_true_iff, isValidMerkleBranch_eq_true_iff, List.length_map,
      List.map_map]
    rw [List.drop_zero] at hout
    change _ ↔ _ ∧ climbBranch index.val 0 (MerkleBranch.node leaf)
      (branch.val.map MerkleBranch.node) = MerkleBranch.node rt
    rw [← hout, MerkleBranch.node_eq_iff, ← Aeneas.Std.Array.eq_iff]
    exact ⟨fun e => ⟨len, e⟩, fun e => e.2⟩
  · rw [verify_merkle_proof_wrong_length leaf rt branch depth index len]
    congr 1
    symm
    rw [Bool.eq_false_iff, Ne, isValidMerkleBranch_eq_true_iff, List.length_map]
    exact fun e => len e.1

end LeanLh.Refines
