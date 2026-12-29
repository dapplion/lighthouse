module

public import LeanLh.Refines.Signatures.Checks
public import EthLib.Consensus.Proofs.Transition.AttesterSlashingEpoch
import all Aeneas.Std.Scalar.EqOrd

/-!
# The order of the indices of an indexed attestation

The code compares each index with the one before. The spec compares the list with its sorted set.
-/

@[expose] public section

namespace LeanLh.Refines.Signatures

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry

open state_processing.per_block_processing

/-! ## Iterators over slices -/

theorem slice_next {T : Type} {s : Slice T} {i : Nat} {x : T} {xs : List T} (rest : s.val.drop i = x :: xs) :
    core.slice.iter.IteratorSliceIter.next ⟨s, i⟩ = ok (some x, ⟨s, i + 1⟩) ∧ s.val.drop (i + 1) = xs := by
  have inside : i < s.val.length := by
    by_contra over
    rw [List.drop_eq_nil_of_le (by omega)] at rest
    cases rest
  rw [List.drop_eq_getElem_cons inside] at rest
  injection rest with here after
  refine ⟨?_, after⟩
  have inside' : i < s.len := by simpa using inside
  simp only [core.slice.iter.IteratorSliceIter.next, inside', ↓reduceDIte]
  rw [← here]
  rfl

theorem slice_end {T : Type} {s : Slice T} {i : Nat} (rest : s.val.drop i = []) :
    core.slice.iter.IteratorSliceIter.next ⟨s, i⟩ = ok (none, ⟨s, i⟩) := by
  have over : ¬ i < s.len := by
    have := List.drop_eq_nil_iff.mp rest
    simpa using this
  simp only [core.slice.iter.IteratorSliceIter.next, over, ↓reduceDIte]

/-! ## The windows -/

/-- The windows of two indices, each with its position. -/
abbrev Windows := core.iter.adapters.enumerate.Enumerate
  (itertools_1.tuple_impl.TupleWindows (core.slice.iter.Iter U64) (U64 × U64) U64 (Aeneas.Std.Array (Option U64) 1#usize))

/-- The iterator over the windows. -/
abbrev windowsNext : core.iter.traits.iterator.Iterator Windows (Usize × (U64 × U64)) :=
  core.iter.traits.iterator.IteratorEnumerate (itertools_1.tuple_impl.TupleWindows.Insts.CoreIterTraitsIteratorIterator
    (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator U64)
    (itertools_1.tuple_impl.HomogeneousTuple.Blanket (Pair.Insts.Itertools_1Tuple_implTupleCollectAArrayOption1 U64))
    (BuiltinClone (U64 × U64)) (core.clone.Clone.Blanket U64))

/-- The check of all the windows that are left. -/
abbrev checkWindows (w : Windows) :=
  core.iter.traits.iterator.Iterator.try_for_each windowsNext
    is_valid_indexed_attestation.is_valid_indexed_attestation.closure.closure.Insts.CoreOpsFunctionFnMutTuplePairUsizePairU64U64ResultTupleBlockOperationErrorIndexedAttestationInvalid
    (core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE Unit (errors.BlockOperationError errors.IndexedAttestationInvalid)) w ()

/-- What a check of the order gives. -/
def OrderCorr {E A : Type} (run : Result (core.result.Result Unit E × A)) (sorted : Prop) : Prop :=
  (∃ a, run = ok (.Ok (), a) ∧ sorted) ∨ ∃ e a, run = ok (.Err e, a) ∧ ¬ sorted

theorem windows_end {s : Slice U64} {i : Nat} (last : U64 × U64) (n : Usize) (rest : s.val.drop i = []) :
    windowsNext.next ⟨⟨⟨s, i⟩, some last⟩, n⟩ = ok (none, ⟨⟨⟨s, i⟩, some last⟩, n⟩) := by
  simp only [core.iter.adapters.enumerate.IteratorEnumerate.next,
    itertools_1.tuple_impl.TupleWindows.Insts.CoreIterTraitsIteratorIterator.next, slice_end rest, lh]

theorem windows_next {s : Slice U64} {i : Nat} {x : U64} {xs : List U64} (a b : U64) (n : Usize)
    (rest : s.val.drop i = x :: xs) (low : n.val < i) :
    ∃ n', n'.val = n.val + 1 ∧ windowsNext.next ⟨⟨⟨s, i⟩, some (a, b)⟩, n⟩ =
      ok (some (n, (b, x)), ⟨⟨⟨s, i + 1⟩, some (b, x)⟩, n'⟩) := by
  have inside : i < s.val.length := by
    by_contra over
    rw [List.drop_eq_nil_of_le (by omega)] at rest
    cases rest
  have most := s.property
  obtain ⟨n', added, value⟩ := Hashing.spec_imp_exists (Usize.add_spec (x := n) (y := 1#usize) (by scalar_tac))
  refine ⟨n', by simpa using value, ?_⟩
  simp only [core.iter.adapters.enumerate.IteratorEnumerate.next,
    itertools_1.tuple_impl.TupleWindows.Insts.CoreIterTraitsIteratorIterator.next, (slice_next rest).1, lh,
    Pair.Insts.Itertools_1Tuple_implTupleCollectAArrayOption1.left_shift_push, added]

theorem u64_lt_eq (x y : U64) : core.cmp.impls.PartialOrdShared.lt core.cmp.PartialOrdU64 x y = ok (decide (x.val < y.val)) := by
  simp [core.cmp.impls.PartialOrdShared.lt]
  rfl

theorem window_call (c) (n : Usize) (b x : U64) :
    (b.val < x.val ∧ is_valid_indexed_attestation.is_valid_indexed_attestation.closure.closure.Insts.CoreOpsFunctionFnMutTuplePairUsizePairU64U64ResultTupleBlockOperationErrorIndexedAttestationInvalid.call_mut
      c (n, (b, x)) = ok (.Ok (), c)) ∨
    ¬ b.val < x.val ∧ ∃ e, is_valid_indexed_attestation.is_valid_indexed_attestation.closure.closure.Insts.CoreOpsFunctionFnMutTuplePairUsizePairU64U64ResultTupleBlockOperationErrorIndexedAttestationInvalid.call_mut
      c (n, (b, x)) = ok (.Err e, c) := by
  by_cases less : b.val < x.val
  · refine .inl ⟨less, ?_⟩
    simp only [is_valid_indexed_attestation.is_valid_indexed_attestation.closure.closure.Insts.CoreOpsFunctionFnMutTuplePairUsizePairU64U64ResultTupleBlockOperationErrorIndexedAttestationInvalid.call_mut,
      lh, u64_lt_eq, less, ↓reduceIte]
  · refine .inr ⟨less, ?_⟩
    simp only [is_valid_indexed_attestation.is_valid_indexed_attestation.closure.closure.Insts.CoreOpsFunctionFnMutTuplePairUsizePairU64U64ResultTupleBlockOperationErrorIndexedAttestationInvalid.call_mut,
      lh, u64_lt_eq, less, ↓reduceIte, is_valid_indexed_attestation.error,
      errors.BlockOperationError.invalid]
    exact ⟨_, rfl⟩

theorem checkWindows_corr (s : Slice U64) (xs : List U64) (i : Nat) (a b : U64) (n : Usize) (rest : s.val.drop i = xs)
    (low : n.val < i) : OrderCorr (checkWindows ⟨⟨⟨s, i⟩, some (a, b)⟩, n⟩) ((b :: xs).IsChain (·.val < ·.val)) := by
  induction xs generalizing i a b n with
  | nil =>
    refine .inl ⟨⟨⟨⟨s, i⟩, some (a, b)⟩, n⟩, ?_, .singleton _⟩
    rw [checkWindows, core.iter.traits.iterator.Iterator.try_for_each, windows_end (a, b) n rest]
    simp only [lh, core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.from_output]
  | cons x xs ih =>
    obtain ⟨n', up, next⟩ := windows_next a b n rest low
    have onward := ih (i + 1) b x n' (slice_next rest).2 (by omega)
    rw [checkWindows, core.iter.traits.iterator.Iterator.try_for_each, next]
    rcases window_call () n b x with ⟨less, call⟩ | ⟨less, e, call⟩
    · simp only [lh, call]
      rcases onward with ⟨a, run, sorted⟩ | ⟨e, a, run, unsorted⟩
      · exact .inl ⟨a, run, .cons_cons less sorted⟩
      · exact .inr ⟨e, a, run, fun sorted => unsorted (List.isChain_cons_cons.mp sorted).2⟩
    · simp only [lh, call]
      exact .inr ⟨e, _, rfl, fun sorted => less (List.isChain_cons_cons.mp sorted).1⟩

/-- The first window needs two indices. -/
theorem windows_first (s : Slice U64) :
    (s.val.length < 2 ∧ ∃ w, windowsNext.next ⟨⟨⟨s, 0⟩, none⟩, 0#usize⟩ = ok (none, w)) ∨
    ∃ a b xs n, s.val = a :: b :: xs ∧ n.val = 1 ∧ windowsNext.next ⟨⟨⟨s, 0⟩, none⟩, 0#usize⟩ =
      ok (some (0#usize, (a, b)), ⟨⟨⟨s, 2⟩, some (a, b)⟩, n⟩) := by
  have two : (2#usize : Usize).val = 2 := rfl
  rcases shape : s.val with _ | ⟨a, _ | ⟨b, xs⟩⟩
  · have start : s.val.drop 0 = [] := shape
    refine .inl ⟨by simp, ⟨⟨⟨s, 0⟩, none⟩, 0#usize⟩, ?_⟩
    simp only [core.iter.adapters.enumerate.IteratorEnumerate.next, lh,
      itertools_1.tuple_impl.TupleWindows.Insts.CoreIterTraitsIteratorIterator.next, slice_end start,
      Pair.Insts.Itertools_1Tuple_implTupleCollectAArrayOption1.num_items, two, Model.positionIterator, Model.pair?,
      Pair.Insts.Itertools_1Tuple_implTupleCollectAArrayOption1.collect_from_iter_no_buf, Model.take, List.getElem?_nil]
  · have start : s.val.drop 0 = [a] := shape
    obtain ⟨next, start'⟩ := slice_next start
    refine .inl ⟨by simp, ⟨⟨⟨s, 1⟩, none⟩, 0#usize⟩, ?_⟩
    simp only [core.iter.adapters.enumerate.IteratorEnumerate.next, lh,
      itertools_1.tuple_impl.TupleWindows.Insts.CoreIterTraitsIteratorIterator.next, next, slice_end start', Nat.zero_add,
      Pair.Insts.Itertools_1Tuple_implTupleCollectAArrayOption1.num_items, two, Model.positionIterator, Model.pair?,
      Pair.Insts.Itertools_1Tuple_implTupleCollectAArrayOption1.collect_from_iter_no_buf, Model.take, List.getElem?_nil,
      List.getElem?_cons_zero, List.getElem?_cons_succ]
  · have start : s.val.drop 0 = a :: b :: xs := shape
    obtain ⟨next, start'⟩ := slice_next start
    obtain ⟨next', -⟩ := slice_next start'
    obtain ⟨n, added, value⟩ := Hashing.spec_imp_exists (Usize.add_spec (x := 0#usize) (y := 1#usize) (by scalar_tac))
    refine .inr ⟨a, b, xs, n, rfl, by simpa using value, ?_⟩
    simp only [core.iter.adapters.enumerate.IteratorEnumerate.next, lh,
      itertools_1.tuple_impl.TupleWindows.Insts.CoreIterTraitsIteratorIterator.next, next, next', Nat.zero_add,
      Pair.Insts.Itertools_1Tuple_implTupleCollectAArrayOption1.num_items, two, Model.positionIterator, Model.pair?,
      Pair.Insts.Itertools_1Tuple_implTupleCollectAArrayOption1.collect_from_iter_no_buf, Model.take,
      List.getElem?_cons_zero, List.getElem?_cons_succ, added]

/-- The closure that checks the order: it accepts exactly the strictly increasing lists. -/
theorem order_call_corr (s : Slice U64) :
    (is_valid_indexed_attestation.is_valid_indexed_attestation.closure.Insts.CoreOpsFunctionFnTupleSliceU64ResultTupleBlockOperationErrorIndexedAttestationInvalid.call
      () s = ok (.Ok ()) ∧ s.val.IsChain (·.val < ·.val)) ∨
    (∃ e, is_valid_indexed_attestation.is_valid_indexed_attestation.closure.Insts.CoreOpsFunctionFnTupleSliceU64ResultTupleBlockOperationErrorIndexedAttestationInvalid.call
      () s = ok (.Err e)) ∧ ¬ s.val.IsChain (·.val < ·.val) := by
  have order : OrderCorr (checkWindows ⟨⟨⟨s, 0⟩, none⟩, 0#usize⟩) (s.val.IsChain (·.val < ·.val)) := by
    rw [checkWindows, core.iter.traits.iterator.Iterator.try_for_each]
    rcases windows_first s with ⟨short, w, first⟩ | ⟨a, b, xs, n, shape, one, first⟩
    · rw [first]
      refine .inl ⟨w, by simp only [lh, core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.from_output], ?_⟩
      rcases shape : s.val with _ | ⟨a, _ | ⟨b, xs⟩⟩
      · exact .nil
      · exact .singleton _
      · rw [shape] at short; simp at short
    · rw [first, shape]
      rcases window_call () 0#usize a b with ⟨less, call⟩ | ⟨less, e, call⟩
      · simp only [lh, call]
        rcases checkWindows_corr s xs 2 a b n (by rw [shape]; rfl) (by omega) with ⟨a, run, sorted⟩ | ⟨e, a, run, unsorted⟩
        · exact .inl ⟨a, run, .cons_cons less sorted⟩
        · exact .inr ⟨e, a, run, fun sorted => unsorted (List.isChain_cons_cons.mp sorted).2⟩
      · simp only [lh, call]
        exact .inr ⟨e, _, rfl, fun sorted => less (List.isChain_cons_cons.mp sorted).1⟩
  unfold is_valid_indexed_attestation.is_valid_indexed_attestation.closure.Insts.CoreOpsFunctionFnTupleSliceU64ResultTupleBlockOperationErrorIndexedAttestationInvalid.call
  simp only [core.slice.Slice.iter, itertools_1.Itertools.tuple_windows, core.iter.traits.iterator.Iterator.enumerate.trait_default,
    core.iter.traits.iterator.Iterator.enumerate.default, lh]
  rcases order with ⟨a, run, sorted⟩ | ⟨e, a, run, unsorted⟩
  · refine .inl ⟨?_, sorted⟩
    unfold checkWindows windowsNext at run
    rw [run]
    simp only [lh]
  · refine .inr ⟨⟨e, ?_⟩, unsorted⟩
    unfold checkWindows windowsNext at run
    rw [run]
    simp only [lh]

/-- The spec says the same of the list as a set. -/
theorem sorted_iff (indices : List U64) :
    indices.map u64 = sortedSet (indices.map u64) ↔ indices.IsChain (·.val < ·.val) := by
  have chain : (indices.map u64).Pairwise (· < ·) ↔ indices.IsChain (·.val < ·.val) := by
    rw [List.pairwise_map, List.isChain_iff_pairwise]
    rfl
  rw [← chain]
  exact ⟨fun same => same ▸ sortedSet_sorted _, fun sorted => (sortedSet_eq_self sorted).symm⟩

/-! ## Sorted lists -/

theorem u64_cmp_eq (x y : U64) : core.cmp.PartialOrdU64.partial_cmp x y = ok (some (compare x.val y.val)) := by
  simp [core.cmp.impls.PartialOrdU64.partial_cmp]

theorem isSorted_ok : ∀ xs : List U64, ∃ b, Model.isSorted core.cmp.PartialOrdU64.partial_cmp xs = ok b ∧
    (b = true ↔ xs.IsChain (·.val ≤ ·.val))
  | [] => ⟨true, rfl, by simp⟩
  | [_] => ⟨true, rfl, by simp⟩
  | x :: y :: ys => by
    obtain ⟨b, run, same⟩ := isSorted_ok (y :: ys)
    rw [Model.isSorted, u64_cmp_eq]
    simp only [lh, List.isChain_cons_cons]
    cases order : compare x.val y.val with
    | lt => exact ⟨b, run, by have := Nat.compare_eq_lt.mp order; rw [same]; exact ⟨fun h => ⟨by omega, h⟩, And.right⟩⟩
    | eq => exact ⟨b, run, by have := Nat.compare_eq_eq.mp order; rw [same]; exact ⟨fun h => ⟨by omega, h⟩, And.right⟩⟩
    | gt => exact ⟨false, rfl, by have := Nat.compare_eq_gt.mp order; simp; omega⟩

/-- `is_sorted`, against the sort of the spec. Repeats are allowed. -/
theorem is_sorted_ok (s : Slice U64) :
    ∃ b, core.slice.Slice.is_sorted core.cmp.PartialOrdU64 s = ok b ∧
      (b = true ↔ s.val.map u64 = (s.val.map u64).mergeSort (· ≤ ·)) := by
  obtain ⟨b, run, same⟩ := isSorted_ok s.val
  refine ⟨b, run, same.trans ?_⟩
  have trans : ∀ a b c : UInt64, decide (a ≤ b) = true → decide (b ≤ c) = true → decide (a ≤ c) = true := by
    intro a b c; simpa using UInt64.le_trans
  have total : ∀ a b : UInt64, (decide (a ≤ b) || decide (b ≤ a)) = true := by
    intro a b; simpa using UInt64.le_total a b
  have pairs : (s.val.map u64).Pairwise (fun a b => decide (a ≤ b) = true) ↔ s.val.IsChain (·.val ≤ ·.val) := by
    rw [List.pairwise_map, List.isChain_iff_pairwise]
    simp only [decide_eq_true_eq]
    rfl
  rw [← pairs]
  constructor
  · intro sorted
    exact (List.mergeSort_of_pairwise sorted).symm
  · intro same
    rw [same]
    exact List.pairwise_mergeSort trans total _

end LeanLh.Refines.Signatures
