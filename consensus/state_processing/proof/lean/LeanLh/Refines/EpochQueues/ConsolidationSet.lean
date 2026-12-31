module

public import LeanLh.Refines.EpochQueues.Lookup

/-!
# `get_validators_in_consolidations`

The set of the sources and the targets of all pending consolidations.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open state_processing.per_epoch_processing.single_pass

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem usize_cmp (a b : Usize) : liftFun2 core.cmp.impls.OrdUsize.cmp a b = ok (compare a.val b.val) := rfl

/-- An insertion keeps the increasing order. -/
theorem insertSorted_usize {cmp : Usize → Usize → Result Ordering} (is : ∀ a b, cmp a b = ok (compare a.val b.val))
    (x : Usize) (xs : List Usize) (sorted : xs.Pairwise (fun i j => i.val < j.val)) :
    ∃ new ys, Model.insertSorted cmp x xs = ok (new, ys) ∧
      ys.Pairwise (fun i j => i.val < j.val) ∧ ∀ i, i ∈ ys ↔ i = x ∨ i ∈ xs := by
  induction xs with
  | nil => exact ⟨true, [x], rfl, List.pairwise_singleton _ _, fun i => by simp⟩
  | cons y ys ih =>
    rw [List.pairwise_cons] at sorted
    simp only [Model.insertSorted, is, bind_ok]
    rcases Nat.lt_trichotomy x.val y.val with lt | eq | gt
    · rw [Nat.compare_eq_lt.mpr lt]
      refine ⟨true, _, rfl, List.pairwise_cons.mpr ⟨fun z member => ?_, List.pairwise_cons.mpr sorted⟩, fun i => List.mem_cons⟩
      rcases List.mem_cons.mp member with rfl | member
      · exact lt
      · exact Nat.lt_trans lt (sorted.1 z member)
    · rw [Nat.compare_eq_eq.mpr eq]
      obtain rfl : x = y := UScalar.eq_of_val_eq eq
      exact ⟨false, _, rfl, List.pairwise_cons.mpr sorted, fun i => by simp⟩
    · rw [Nat.compare_eq_gt.mpr gt]
      obtain ⟨new, zs, run, order, members⟩ := ih sorted.2
      refine ⟨new, y :: zs, by simp only [run, bind_ok, uncurry_apply_pair], List.pairwise_cons.mpr ⟨fun z member => ?_, order⟩, fun i => ?_⟩
      · rcases (members z).mp member with rfl | member
        · exact gt
        · exact sorted.1 z member
      · rw [List.mem_cons, members, List.mem_cons]
        exact or_left_comm

/-- The validators that a list of consolidations names. -/
def named (cs : List types.consolidation.pending_consolidation.PendingConsolidation) (i : Usize) : Prop :=
  ∃ c ∈ cs, c.source_index.val = i.val ∨ c.target_index.val = i.val

theorem set_loop_ok (h64 : System.Platform.numBits = 64)
    (cs : List types.consolidation.pending_consolidation.PendingConsolidation)
    (set : alloc.collections.btree.set.BTreeSet Usize alloc.alloc.Global)
    (sorted : set.vals.Pairwise (fun i j => i.val < j.val)) :
    ∃ set', get_validators_in_consolidations_loop (View.iterOf f cs) set = ok set' ∧
      set'.vals.Pairwise (fun i j => i.val < j.val) ∧ ∀ i, i ∈ set'.vals ↔ i ∈ set.vals ∨ named cs i := by
  induction cs generalizing set with
  | nil =>
    refine ⟨set, ?_, sorted, fun i => by simp [named]⟩
    unfold get_validators_in_consolidations_loop
    rw [loop.eq_1]
    simp only [get_validators_in_consolidations_loop.body, View.iterOf_next_nil, bind_ok, uncurry_apply_pair]
  | cons c cs ih =>
    obtain ⟨_, ys, run, order, members⟩ := insertSorted_usize usize_cmp (UScalar.cast .Usize c.source_index) set.vals sorted
    obtain ⟨_, zs, run', order', members'⟩ := insertSorted_usize usize_cmp (UScalar.cast .Usize c.target_index) ys order
    obtain ⟨set', runs, order'', all⟩ := ih ⟨zs⟩ order'
    refine ⟨set', ?_, order'', fun i => ?_⟩
    · have step : get_validators_in_consolidations_loop.body (View.iterOf f (c :: cs)) set =
          ok (.cont (View.iterOf f cs, ⟨zs⟩)) := by
        simp only [get_validators_in_consolidations_loop.body, View.iterOf_next_cons, bind_ok, uncurry_apply_pair, lift,
          alloc.collections.btree.set.BTreeSet.insert, run, run']
      unfold get_validators_in_consolidations_loop at runs ⊢
      rw [loop.eq_1]
      simp only [step, bind_ok]
      exact runs
    · rw [all, members', members]
      have source : i = UScalar.cast .Usize c.source_index ↔ c.source_index.val = i.val := by
        rw [← Hashing.cast_usize_val h64]; exact ⟨fun h => h ▸ rfl, fun h => UScalar.eq_of_val_eq h.symm⟩
      have target : i = UScalar.cast .Usize c.target_index ↔ c.target_index.val = i.val := by
        rw [← Hashing.cast_usize_val h64]; exact ⟨fun h => h ▸ rfl, fun h => UScalar.eq_of_val_eq h.symm⟩
      rw [source, target]
      simp only [named, List.mem_cons, exists_eq_or_imp]
      simp only [or_assoc, or_comm, or_left_comm]

theorem into_iter262144 {T U : Type} (xs : Model.BoundedList (f.limit 262144) T) :
    milhouse.any_list.IntoIterator.into_iter.U262144 (View.refOf262144 (U := U) xs) = ok (View.iterOf f xs.vals) := by
  cases f <;> rfl

/-- The set of the validators in a pending consolidation, in increasing order. -/
theorem get_validators_in_consolidations_ok (setting : Setting spec config) (v : View f) :
    ∃ set, get_validators_in_consolidations v.state = ok set ∧ set.vals.Pairwise (fun i j => i.val < j.val) ∧
      ∀ i : Usize, i ∈ set.vals ↔ inConsolidation v.abs f.electra' i.val = true := by
  obtain ⟨set, run, order, members⟩ := set_loop_ok (f := f) setting.h64 v.pending_consolidations.vals ⟨[]⟩ List.Pairwise.nil
  refine ⟨set, ?_, order, fun i => ?_⟩
  · simp only [get_validators_in_consolidations, lh, alloc.collections.btree.set.BTreeSetTGlobal.new, into_iter262144]
    exact run
  · rw [members]
    simp only [inConsolidation, View.abs_pending_consolidations_data, List.any_toArray, List.any_map, List.any_eq_true,
      named, List.not_mem_nil, false_or]
    refine exists_congr fun c => and_congr_right fun _ => ?_
    simp only [Function.comp_apply, Bool.or_eq_true, beq_iff_eq]
    exact Iff.rfl

end LeanLh.Refines
