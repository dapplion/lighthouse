module

public import LeanLh.Refines.Attestations.Basics
public import LeanLh.Refines.Operations.Iterators
public import LeanLh.Refines.Committees.SlotCommittees
import all Aeneas.Std.Alloc.Vec.IntoIter

/-!
# Attestations: what iterators collect

`Yields inst xs it` says that the iterator `it` returns the items `xs`. A `Vec`, a `HashSet` without double values and a
sorted list are then given by `xs`.
-/

@[expose] public section

namespace LeanLh.Refines.Attestations

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs LeanLh.Refines.Withdrawals

/-! ## Iterators -/

theorem into_iter_none {T : Type} {iter : alloc.vec.into_iter.IntoIter T} (same : iter.val = []) :
    alloc.vec.into_iter.IteratorIntoIter.next iter = ok (none, iter) := by
  unfold alloc.vec.into_iter.IteratorIntoIter.next
  split
  · rfl
  · rename_i h; rw [same] at h; cases h

theorem into_iter_some {T : Type} {x : T} {xs : List T} {iter : alloc.vec.into_iter.IntoIter T} (same : iter.val = x :: xs) :
    ∃ iter' : alloc.vec.into_iter.IntoIter T, alloc.vec.into_iter.IteratorIntoIter.next iter = ok (some x, iter') ∧
      iter'.val = xs := by
  have small : xs.length ≤ Usize.max := by
    have := iter.property; rw [show iter.val = _ from same, List.length_cons] at this; omega
  refine ⟨alloc.vec.Vec.from xs small, ?_, by simp⟩
  unfold alloc.vec.into_iter.IteratorIntoIter.next
  split
  · rename_i h; rw [same] at h; cases h
  · rename_i h
    rw [same] at h
    injection h with h h'
    subst h h'
    rfl

theorem into_iter_yields {T : Type} (xs : List T) (iter : alloc.vec.into_iter.IntoIter T) (same : iter.val = xs) :
    Yields (core.iter.traits.iterator.IteratorVecIntoIter T) xs iter := by
  induction xs generalizing iter with
  | nil => exact ⟨iter, into_iter_none same⟩
  | cons x xs ih =>
    obtain ⟨iter', next, same'⟩ := into_iter_some same
    exact ⟨iter', next, ih _ same'⟩

theorem bits_yield {T : Type} (bits : List Bool) :
    Yields (ssz.bitfield.BitIter.Insts.CoreIterTraitsIteratorIteratorBool T) bits ⟨bits⟩ := by
  induction bits with
  | nil => exact ⟨⟨[]⟩, rfl⟩
  | cons x xs ih => exact ⟨⟨xs⟩, rfl, ih⟩

/-- The items with their places, counted from `n`. -/
def numbered {T : Type} (n : Nat) (xs : List T) : List (Usize × T) := (xs.zipIdx n).map fun p => (usizeOf p.2, p.1)

theorem enumerate_yields {I T : Type} (inst : core.iter.traits.iterator.Iterator I T) (xs : List T) (it : I)
    (h : Yields inst xs it) (n : Usize) (small : n.val + xs.length ≤ Usize.max) :
    Yields (core.iter.traits.iterator.IteratorEnumerate inst) (numbered n.val xs) ⟨it, n⟩ := by
  induction xs generalizing it n with
  | nil =>
    obtain ⟨it', next⟩ := h
    exact ⟨⟨it', n⟩, by simp [core.iter.adapters.enumerate.IteratorEnumerate.next, next]⟩
  | cons x xs ih =>
    obtain ⟨it', next, rest⟩ := h
    rw [List.length_cons] at small
    obtain ⟨n', sum, value⟩ := Committees.count_succ n rfl (by omega)
    have here : usizeOf n.val = n := usize_ext (usizeOf_val (Nat.lt_of_le_of_lt (by omega : n.val ≤ Usize.max) (by scalar_tac)))
    refine ⟨⟨it', n'⟩, ?_, ?_⟩
    · show core.iter.adapters.enumerate.IteratorEnumerate.next inst ⟨it, n⟩ = _
      simp only [core.iter.adapters.enumerate.IteratorEnumerate.next, next, sum, lh, here]
    · have := ih it' rest n' (by omega)
      rwa [value] at this

theorem enumerate_all_yields {I T : Type} (inst : core.iter.traits.iterator.Iterator I T) (xs : List T) (it : I)
    (h : Yields inst xs it) (small : xs.length ≤ Usize.max) :
    Yields (core.iter.traits.iterator.IteratorEnumerate inst) (numbered 0 xs) ⟨it, 0#usize⟩ :=
  enumerate_yields inst xs it h 0#usize (by simpa using small)

/-! ## Collected values -/

theorem collect_yields {I T : Type} (inst : core.iter.traits.iterator.Iterator I T) (xs : List T) (it : I)
    (h : Yields inst xs it) (acc : List T) :
    alloc.vec.FromIteratorVec.iterToList inst it acc = ok (acc.reverse ++ xs) := by
  induction xs generalizing it acc with
  | nil =>
    obtain ⟨it', next⟩ := h
    rw [alloc.vec.FromIteratorVec.iterToList.eq_1, next]
    simp [lh]
  | cons x xs ih =>
    obtain ⟨it', next, rest⟩ := h
    rw [alloc.vec.FromIteratorVec.iterToList.eq_1, next, bind_ok]
    exact (ih it' rest (x :: acc)).trans (by simp)

theorem collect_eq {I T : Type} (inst : core.iter.traits.iterator.Iterator I T) (xs : List T) (it : I)
    (h : Yields inst xs it) : Model.collect inst it = ok xs := collect_yields inst xs it h []

/-- `collect::<Vec<_>>()`. -/
theorem collect_vec_ok {I T : Type} (inst : core.iter.traits.iterator.Iterator I T) (xs : List T) (it : I)
    (h : Yields inst xs it) (small : xs.length ≤ Usize.max) :
    ∃ v : alloc.vec.Vec T, core.iter.traits.iterator.Iterator.collect.default inst
      (core.iter.traits.collect.FromIteratorVec T) it = ok v ∧ v.val = xs := by
  refine ⟨.from xs small, ?_, by simp⟩
  simp only [core.iter.traits.iterator.Iterator.collect.default, alloc.vec.FromIteratorVec.from_iter,
    core.iter.traits.collect.IntoIterator.Blanket, core.iter.traits.collect.IntoIterator.Blanket.into_iter, bind_ok,
    collect_yields inst xs it h, List.reverse_nil, List.nil_append, small, ↓reduceDIte]

/-! ## Sets -/

theorem any_eq {T : Type} {eq : T → T → Result Bool} (same : ∀ x y, ∃ b, eq x y = ok b ∧ (b = true ↔ x = y)) (x : T)
    (xs : List T) : ∃ b, Model.any (eq x) xs = ok b ∧ (b = true ↔ x ∈ xs) := by
  induction xs with
  | nil => exact ⟨false, rfl, by simp⟩
  | cons y ys ih =>
    obtain ⟨b, run, iff⟩ := same x y
    obtain ⟨b', run', iff'⟩ := ih
    cases b with
    | true => exact ⟨true, by simp only [Model.any, run, lh, ↓reduceIte], by simp [iff.mp rfl]⟩
    | false =>
      have other : x ≠ y := fun h => by simpa using iff.mpr h
      exact ⟨b', by simp only [Model.any, run, lh, Bool.false_eq_true, ↓reduceIte, run'], by simp [iff', other]⟩

/-- A set of values that all differ keeps each of them, in their order. -/
theorem insertNew_eq {T : Type} {eq : T → T → Result Bool} (same : ∀ x y, ∃ b, eq x y = ok b ∧ (b = true ↔ x = y))
    (xs acc : List T) (distinct : (acc ++ xs).Nodup) : Model.insertNew eq acc xs = ok (acc ++ xs) := by
  induction xs generalizing acc with
  | nil => simp [Model.insertNew]
  | cons x xs ih =>
    obtain ⟨b, run, iff⟩ := any_eq same x acc
    have new : x ∉ acc := fun h => (List.disjoint_of_nodup_append distinct) h List.mem_cons_self
    have no : b = false := by simpa using mt iff.mp new
    subst no
    have rest : ((acc ++ [x]) ++ xs).Nodup := by simpa using distinct
    simp only [Model.insertNew, run, lh, Bool.false_eq_true, ↓reduceIte, ih _ rest, List.append_assoc, List.cons_append,
      List.nil_append]

theorem u64_eq_ok (x y : U64) : ∃ b, core.cmp.EqU64.partialEqInst.eq x y = ok b ∧ (b = true ↔ x = y) :=
  ⟨decide (x = y), rfl, by simp⟩

/-! ## Sorted lists -/

theorem insertOrdered_eq (x : U64) (ys : List U64) : ∃ zs, Model.insertOrdered core.cmp.OrdU64.cmp x ys = ok zs ∧
    zs.Perm (x :: ys) ∧ (ys.Pairwise (fun a b => a.val ≤ b.val) → zs.Pairwise fun a b => a.val ≤ b.val) := by
  induction ys with
  | nil => exact ⟨[x], rfl, .refl _, by simp⟩
  | cons y ys ih =>
    obtain ⟨zs, run, perm, sorted⟩ := ih
    have cmp : core.cmp.OrdU64.cmp x y = ok (compare x.val y.val) := rfl
    have later : ∀ {c}, compare x.val y.val = c → c ≠ .lt → Model.insertOrdered core.cmp.OrdU64.cmp x (y :: ys) = ok (y :: zs) := by
      intro c is low
      cases c with
      | lt => exact absurd rfl low
      | eq => simp only [Model.insertOrdered, cmp, is, lh, run]
      | gt => simp only [Model.insertOrdered, cmp, is, lh, run]
    by_cases low : x.val < y.val
    · refine ⟨x :: y :: ys, ?_, .refl _, fun h => ?_⟩
      · simp only [Model.insertOrdered, cmp, compare_lt_iff_lt.mpr low, lh]
      · rw [List.pairwise_cons] at h ⊢
        refine ⟨fun z hz => ?_, List.pairwise_cons.mpr h⟩
        rcases List.mem_cons.mp hz with rfl | hz
        · omega
        · have := h.1 z hz; omega
    · refine ⟨y :: zs, later rfl (fun h => low (compare_lt_iff_lt.mp h)), (perm.cons y).trans (.swap x y ys), fun h => ?_⟩
      rw [List.pairwise_cons] at h ⊢
      refine ⟨fun z hz => ?_, sorted h.2⟩
      rcases List.mem_cons.mp (perm.mem_iff.mp hz) with rfl | hz
      · omega
      · exact h.1 z hz

theorem sort_eq (xs acc : List U64) (h : acc.Pairwise fun a b => a.val ≤ b.val) :
    ∃ zs, Model.sort core.cmp.OrdU64.cmp acc xs = ok zs ∧ zs.Perm (acc ++ xs) ∧ zs.Pairwise fun a b => a.val ≤ b.val := by
  induction xs generalizing acc with
  | nil => exact ⟨acc, rfl, by simp, h⟩
  | cons x xs ih =>
    obtain ⟨acc', run, perm, sorted⟩ := insertOrdered_eq x acc
    obtain ⟨zs, run', perm', sorted'⟩ := ih acc' (sorted h)
    refine ⟨zs, by simp only [Model.sort, run, lh, run'], perm'.trans ?_, sorted'⟩
    exact (perm.append_right xs).trans List.perm_middle.symm

/-- `sort_unstable` of values that all differ is the sorted set of the spec. -/
theorem sort_unstable_ok (s : Slice U64) (distinct : s.val.Nodup) :
    ∃ s', core.slice.Slice.sort_unstable core.cmp.OrdU64 s = ok s' ∧ s'.val.length = s.val.length ∧
      s'.val.map u64 = sortedSet (s.val.map u64) := by
  obtain ⟨zs, run, perm, sorted⟩ := sort_eq s.val [] .nil
  rw [List.nil_append] at perm
  have small : zs.length ≤ Usize.max := by rw [perm.length_eq]; exact s.property
  refine ⟨.from zs small, ?_, by simp [perm.length_eq], ?_⟩
  · simp only [core.slice.Slice.sort_unstable, run, bind_ok, Model.slice, small, ↓reduceDIte]
  · have value : (Slice.from zs small).val = zs := by simp
    rw [value]
    have strict : (zs.map u64).Pairwise (· < ·) := by
      rw [List.pairwise_map]
      refine (sorted.and (perm.nodup_iff.mpr distinct)).imp fun {a b} ⟨le, ne⟩ => ?_
      rw [UInt64.lt_iff_toNat_lt]
      have : a.val ≠ b.val := fun h => ne (UScalar.eq_of_val_eq h)
      show a.val < b.val
      omega
    exact strict.eq_of_mem_iff (sortedSet_sorted _) fun x => ((perm.map u64).mem_iff).trans mem_sortedSet.symm

end LeanLh.Refines.Attestations
