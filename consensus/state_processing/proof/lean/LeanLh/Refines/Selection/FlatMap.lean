module

public import LeanLh.Refines.Selection.Collect

/-!
# Copied and flattened iterators

What `copied` and `flat_map` yield, as lists.
-/

@[expose] public section

namespace LeanLh.Refines.Selection

open Aeneas Aeneas.Std Result
open lean_entry LeanLh.StateAbs

variable {I A B U J F : Type}

/-- What an iterator yields depends only on its next step. -/
theorem Yields.congr {inst : core.iter.traits.iterator.Iterator I A} {i j : I} {xs : List A} (same : inst.next j = inst.next i)
    (h : Yields inst i xs) : Yields inst j xs := by
  cases h with
  | nil stop => exact .nil (same.trans stop)
  | cons give rest => exact .cons (same.trans give) rest

theorem Yields.copied {inst : core.iter.traits.iterator.Iterator I A} {i : I} {xs : List A} (h : Yields inst i xs)
    (copy : core.marker.Copy A) :
    Yields (core.iter.adapters.copied.Copied.Insts.CoreIterTraitsIteratorIterator inst copy) ⟨i⟩ xs := by
  have step : ∀ {i i' : I} {o : Option A}, inst.next i = ok (o, i') →
      (core.iter.adapters.copied.Copied.Insts.CoreIterTraitsIteratorIterator inst copy).next ⟨i⟩ = ok (o, ⟨i'⟩) := by
    intro i i' o run
    show core.iter.adapters.copied.Copied.Insts.CoreIterTraitsIteratorIterator.next inst copy ⟨i⟩ = _
    rw [core.iter.adapters.copied.Copied.Insts.CoreIterTraitsIteratorIterator.next, run, bind_ok]
    rfl
  induction h with
  | nil stop => exact .nil (step stop)
  | cons give rest ih => exact .cons (step give) ih

section
variable {outer : core.iter.traits.iterator.Iterator I A} {into : core.iter.traits.collect.IntoIterator U B J}
  {fn : core.ops.function.FnMut F A U}

/-- The state of the front of a flattened iterator that has no more items. -/
def Spent (into : core.iter.traits.collect.IntoIterator U B J) (front : Option J) : Prop :=
  match front with
  | none => True
  | some j => ∃ j', into.iteratorInst.next j = ok (none, j')

theorem flat_give {i : I} {c : F} {j j' : J} {y : B} (give : into.iteratorInst.next j = ok (some y, j')) :
    (core.iter.adapters.flatten.FlatMap.Insts.CoreIterTraitsIteratorIterator outer into fn).next ⟨i, c, some j⟩ =
      ok (some y, ⟨i, c, some j'⟩) := by
  show core.iter.adapters.flatten.FlatMap.Insts.CoreIterTraitsIteratorIterator.next outer into fn ⟨i, c, some j⟩ = _
  rw [core.iter.adapters.flatten.FlatMap.Insts.CoreIterTraitsIteratorIterator.next.eq_1]
  simp only [give, lh]

theorem flat_stop {i i' : I} {c : F} {front : Option J} (spent : Spent into front) (stop : outer.next i = ok (none, i')) :
    (core.iter.adapters.flatten.FlatMap.Insts.CoreIterTraitsIteratorIterator outer into fn).next ⟨i, c, front⟩ =
      ok (none, ⟨i', c, none⟩) := by
  show core.iter.adapters.flatten.FlatMap.Insts.CoreIterTraitsIteratorIterator.next outer into fn ⟨i, c, front⟩ = _
  rw [core.iter.adapters.flatten.FlatMap.Insts.CoreIterTraitsIteratorIterator.next.eq_1]
  cases front with
  | none => simp only [stop, lh]
  | some j =>
    obtain ⟨j', inner⟩ := spent
    simp only [inner, stop, lh]

theorem flat_next {i i' : I} {c : F} {front : Option J} {x : A} {u : U} {j : J} (spent : Spent into front)
    (give : outer.next i = ok (some x, i')) (run : fn.call_mut c x = ok (u, c)) (start : into.into_iter u = ok j) :
    (core.iter.adapters.flatten.FlatMap.Insts.CoreIterTraitsIteratorIterator outer into fn).next ⟨i, c, front⟩ =
      (core.iter.adapters.flatten.FlatMap.Insts.CoreIterTraitsIteratorIterator outer into fn).next ⟨i', c, some j⟩ := by
  show core.iter.adapters.flatten.FlatMap.Insts.CoreIterTraitsIteratorIterator.next outer into fn ⟨i, c, front⟩ =
    core.iter.adapters.flatten.FlatMap.Insts.CoreIterTraitsIteratorIterator.next outer into fn ⟨i', c, some j⟩
  rw [core.iter.adapters.flatten.FlatMap.Insts.CoreIterTraitsIteratorIterator.next.eq_1]
  cases front with
  | none => simp only [give, run, start, lh]
  | some k =>
    obtain ⟨k', inner⟩ := spent
    simp only [inner, give, run, start, lh]

/-- `flat_map` yields the items of each inner iterator in turn. -/
theorem Yields.flatMap {i : I} {xs : List A} (h : Yields outer i xs) (c : F) (items : A → List B)
    (each : ∀ x ∈ xs, ∃ u j, fn.call_mut c x = ok (u, c) ∧ into.into_iter u = ok j ∧
      Yields into.iteratorInst j (items x)) :
    ∀ front, Spent into front →
      Yields (core.iter.adapters.flatten.FlatMap.Insts.CoreIterTraitsIteratorIterator outer into fn) ⟨i, c, front⟩
        (xs.flatMap items) := by
  induction h with
  | nil stop => intro front spent; exact .nil (flat_stop spent stop)
  | @cons i i' x xs give rest ih =>
    intro front spent
    obtain ⟨u, j, run, start, inner⟩ := each x List.mem_cons_self
    refine .congr (flat_next spent give run start) ?_
    rw [List.flatMap_cons]
    have later := ih fun x mem => each x (List.mem_cons_of_mem _ mem)
    clear run start
    generalize items x = ys at inner
    induction inner with
    | nil stop => exact later _ ⟨_, stop⟩
    | cons giveInner _ ih' => exact .cons (flat_give giveInner) ih'

end

end LeanLh.Refines.Selection
