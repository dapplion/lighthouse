module

public import LeanLh.Refines.Selection.Defs
import all Aeneas.Std.Alloc.Vec.IntoIter

/-!
# Iterators that are collected

`Yields inst i xs`: the iterator `i` gives the values `xs` and then ends. With it, `collect` is a statement about a list.
-/

@[expose] public section

namespace LeanLh.Refines.Selection

open Aeneas Aeneas.Std Result
open lean_entry LeanLh.StateAbs

variable {I A B E ε S F : Type}

/-- The values that an iterator gives before it ends. -/
inductive Yields (inst : core.iter.traits.iterator.Iterator I A) : I → List A → Prop
  | nil {i i' : I} (stop : inst.next i = ok (none, i')) : Yields inst i []
  | cons {i i' : I} {x : A} {xs : List A} (give : inst.next i = ok (some x, i')) (rest : Yields inst i' xs) :
      Yields inst i (x :: xs)

theorem Yields.toList {inst : core.iter.traits.iterator.Iterator I A} {i : I} {xs : List A} (h : Yields inst i xs) :
    ∀ acc, alloc.vec.FromIteratorVec.iterToList inst i acc = ok (acc.reverse ++ xs) := by
  induction h with
  | nil stop => intro acc; rw [alloc.vec.FromIteratorVec.iterToList.eq_1, stop, bind_ok]; simp
  | cons give rest ih =>
    intro acc
    rw [alloc.vec.FromIteratorVec.iterToList.eq_1, give, bind_ok]
    exact (ih _).trans (by simp)

/-- `collect` into a vector. -/
theorem Yields.collect {inst : core.iter.traits.iterator.Iterator I A} {i : I} {xs : List A} (h : Yields inst i xs)
    (small : xs.length ≤ Usize.max) :
    core.iter.traits.iterator.Iterator.collect.default inst (core.iter.traits.collect.FromIteratorVec A) i =
      ok (.from xs small) := by
  simp only [core.iter.traits.iterator.Iterator.collect.default, alloc.vec.FromIteratorVec.from_iter,
    core.iter.traits.collect.IntoIterator.Blanket.into_iter, bind_ok,
    h.toList, List.reverse_nil, List.nil_append, small, ↓reduceDIte]

theorem yields_list (xs : List A) : Yields (Model.listIterator A).iteratorInst xs xs := by
  induction xs with
  | nil => exact .nil rfl
  | cons x xs ih => exact .cons rfl ih

theorem map_stop {inst : core.iter.traits.iterator.Iterator I A} {i i' : I}
    (fn : core.ops.function.FnMut F A B) (c : F) (stop : inst.next i = ok (none, i')) :
    (core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator inst fn).next ⟨i, c⟩ = ok (none, ⟨i', c⟩) := by
  show core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator.next inst fn ⟨i, c⟩ = _
  rw [core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator.next, stop, bind_ok]
  rfl

theorem map_give {inst : core.iter.traits.iterator.Iterator I A} {i i' : I} {x : A} {y : B}
    (fn : core.ops.function.FnMut F A B) (c : F) (give : inst.next i = ok (some x, i'))
    (run : fn.call_mut c x = ok (y, c)) :
    (core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator inst fn).next ⟨i, c⟩ = ok (some y, ⟨i', c⟩) := by
  show core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator.next inst fn ⟨i, c⟩ = _
  rw [core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator.next, give, bind_ok]
  show (fn.call_mut c x >>= fun out => ok (some out.1, (⟨i', out.2⟩ : core.iter.adapters.map.Map I F))) = _
  rw [run, bind_tc_ok]

theorem Yields.map {inst : core.iter.traits.iterator.Iterator I A} {i : I} {xs : List A} (h : Yields inst i xs)
    (fn : core.ops.function.FnMut F A B) (c : F) (value : A → B) (each : ∀ x ∈ xs, fn.call_mut c x = ok (value x, c)) :
    Yields (core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator inst fn) ⟨i, c⟩ (xs.map value) := by
  induction h with
  | nil stop =>
    refine .nil (map_stop fn c stop)
  | cons give rest ih =>
    exact .cons (map_give fn c give (each _ List.mem_cons_self)) (ih fun x mem => each x (List.mem_cons_of_mem _ mem))

/-- The values of a map up to the first error, against the same map in the spec. -/
theorem collectOk_corr {inst : core.iter.traits.iterator.Iterator I A} {i : I} {xs : List A} (h : Yields inst i xs)
    (fn : core.ops.function.FnMut F A (core.result.Result B E)) (c : F) (g : A → Except ε S) (Rel : B → S → Prop)
    (each : ∀ x ∈ xs, Corr (fn.call_mut c x) (g x) (fun r s => ∃ b, r = (.Ok b, c) ∧ Rel b s)
      (fun r => ∃ e, r = (.Err e, c))) :
    ∀ acc, Corr (Model.collectOk (core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator inst fn) ⟨i, c⟩ acc)
      (xs.mapM g) (fun r l => ∃ vs, r = (acc.reverse ++ vs, none) ∧ List.Forall₂ Rel vs l)
      (fun r => ∃ vs e, r = (acc.reverse ++ vs, some e) ∧ vs.length ≤ xs.length) := by
  induction h with
  | nil stop =>
    intro acc
    refine .inl ⟨_, [], ?_, rfl, [], rfl, .nil⟩
    rw [Model.collectOk.eq_1, map_stop fn c stop, bind_ok, List.append_nil]
    rfl
  | @cons i i' x xs give rest ih =>
    intro acc
    rw [Model.collectOk.eq_1, List.mapM_cons]
    have head := each x List.mem_cons_self
    cases value : g x with
    | error err =>
      obtain ⟨r, run, e, rfl⟩ := head.of_spec_error value
      refine .inr ⟨_, err, ?_, rfl, [], e, rfl, by simp⟩
      rw [map_give fn c give run, bind_ok, List.append_nil]
      rfl
    | ok s =>
      obtain ⟨r, run, b, rfl, rel⟩ := head.of_spec_ok value
      rw [map_give fn c give run, bind_ok]
      have tail := ih (fun x mem => each x (List.mem_cons_of_mem _ mem)) (b :: acc)
      cases values : xs.mapM g with
      | error err =>
        obtain ⟨r, run, vs, e, rfl, short⟩ := tail.of_spec_error values
        exact .inr ⟨_, err, run, rfl, b :: vs, e, by simp, by simpa using short⟩
      | ok l =>
        obtain ⟨r, run, vs, rfl, all⟩ := tail.of_spec_ok values
        exact .inl ⟨_, s :: l, run, rfl, b :: vs, by simp, .cons rel all⟩

/-- `collect` of a map into a `Result` of a vector. -/
theorem collect_results_corr {inst : core.iter.traits.iterator.Iterator I A} {i : I} {xs : List A}
    (h : Yields inst i xs) (small : xs.length ≤ Usize.max)
    (fn : core.ops.function.FnMut F A (core.result.Result B E)) (c : F) (g : A → Except ε S) (Rel : B → S → Prop)
    (each : ∀ x ∈ xs, Corr (fn.call_mut c x) (g x) (fun r s => ∃ b, r = (.Ok b, c) ∧ Rel b s)
      (fun r => ∃ e, r = (.Err e, c))) :
    Corr (core.iter.traits.iterator.Iterator.collect.default
        (core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator inst fn)
        (core.result.Result.Insts.CoreIterTraitsCollectFromIteratorResult E (core.iter.traits.collect.FromIteratorVec B))
        ⟨i, c⟩)
      (xs.mapM g) (fun r l => ∃ v, r = .Ok v ∧ List.Forall₂ Rel v.val l) (fun r => ∃ e, r = .Err e) := by
  have run := collectOk_corr h fn c g Rel each []
  have whole : ∀ vs : List B, (small : vs.length ≤ Usize.max) →
      alloc.vec.FromIteratorVec.from_iter (Model.listIterator B) vs = ok (.from vs small) := by
    intro vs small
    simp only [alloc.vec.FromIteratorVec.from_iter, show (Model.listIterator B).into_iter vs = ok vs from rfl, bind_ok,
      (yields_list vs).toList, List.reverse_nil, List.nil_append, small, ↓reduceDIte]
  simp only [core.iter.traits.iterator.Iterator.collect.default,
    core.result.Result.Insts.CoreIterTraitsCollectFromIteratorResult.from_iter,
    core.iter.traits.collect.IntoIterator.Blanket.into_iter, bind_ok]
  cases values : xs.mapM g with
  | error err =>
    obtain ⟨r, run, vs, e, rfl, short⟩ := run.of_spec_error values
    refine .inr ⟨.Err e, err, ?_, rfl, e, rfl⟩
    rw [run]
    simp only [lh, List.reverse_nil, List.nil_append, whole vs (by omega)]
  | ok l =>
    obtain ⟨r, run, vs, rfl, all⟩ := run.of_spec_ok values
    have size : vs.length = xs.length := by
      rw [all.length_eq, EthLib.Base.mapM_ok_length values]
    refine .inl ⟨.Ok (.from vs (by omega)), l, ?_, rfl, _, rfl, by simpa using all⟩
    rw [run]
    simp only [lh, List.reverse_nil, List.nil_append, whole vs (by omega)]

end LeanLh.Refines.Selection
