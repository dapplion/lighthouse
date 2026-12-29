module

public import LeanLh.Refines.Withdrawals.BalanceAfter
public import LeanLh.Refines.Compare
public import LeanLh.Refines.Hashing
public import EthLib.Base.Proofs.Uint64

/-!
# Searches and sums over an iterator

`position` is `findIdx?`, and the checked sum of a `filter_map` is the sum on natural numbers, when it is below `2^64`.
-/

@[expose] public section

namespace LeanLh.Refines.Operations

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Withdrawals

/-! ## Items -/

theorem slice_yields {T : Type} (s : Slice T) :
    Yields (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator T) s.val ⟨s, 0⟩ := slice_yields_from s 0

theorem progressive_yields {T U : Type} (xs : List T) :
    Yields (milhouse.progressive_list.ProgressiveListIter.Insts.CoreIterTraitsIteratorIterator T U) xs ⟨xs⟩ := by
  induction xs with
  | nil => exact ⟨⟨[]⟩, rfl⟩
  | cons x xs ih => exact ⟨⟨xs⟩, rfl, ih⟩

theorem interface_yields {T U : Type} (xs : List T) :
    Yields (milhouse.interface_iter.InterfaceIter.Insts.CoreIterTraitsIteratorIterator T U) xs ⟨xs⟩ := by
  induction xs with
  | nil => exact ⟨⟨[]⟩, rfl⟩
  | cons x xs ih => exact ⟨⟨xs⟩, rfl, ih⟩

theorem filter_map_yields {I F T B : Type} (inst : core.iter.traits.iterator.Iterator I T)
    (fn : core.ops.function.FnMut F T (Option B)) (g : F) (q : T → Option B) (run : ∀ x, fn.call_mut g x = ok (q x, g))
    (xs : List T) (it : I) (h : Yields inst xs it) :
    Yields (core.iter.adapters.filter_map.FilterMap.Insts.CoreIterTraitsIteratorIterator inst fn) (xs.filterMap q)
      ⟨it, g⟩ := by
  have unfolded : ∀ it, (core.iter.adapters.filter_map.FilterMap.Insts.CoreIterTraitsIteratorIterator inst fn).next ⟨it, g⟩ =
      core.iter.adapters.filter_map.FilterMap.Insts.CoreIterTraitsIteratorIterator.next inst fn ⟨it, g⟩ := fun _ => rfl
  induction xs generalizing it with
  | nil =>
    obtain ⟨it', next⟩ := h
    refine ⟨⟨it', g⟩, ?_⟩
    rw [unfolded, core.iter.adapters.filter_map.FilterMap.Insts.CoreIterTraitsIteratorIterator.next]
    simp [next]
  | cons x xs ih =>
    obtain ⟨it', next, rest⟩ := h
    have rest := ih it' rest
    cases keep : q x with
    | some y =>
      rw [List.filterMap_cons_some keep]
      refine ⟨⟨it', g⟩, ?_, rest⟩
      rw [unfolded, core.iter.adapters.filter_map.FilterMap.Insts.CoreIterTraitsIteratorIterator.next]
      simp [next, run, keep]
    | none =>
      rw [List.filterMap_cons_none keep]
      have step : ∀ r, (core.iter.adapters.filter_map.FilterMap.Insts.CoreIterTraitsIteratorIterator inst fn).next ⟨it', g⟩ = r →
          (core.iter.adapters.filter_map.FilterMap.Insts.CoreIterTraitsIteratorIterator inst fn).next ⟨it, g⟩ = r := by
        intro r found
        rw [unfolded] at found ⊢
        rw [core.iter.adapters.filter_map.FilterMap.Insts.CoreIterTraitsIteratorIterator.next]
        simp [next, run, keep, found]
      cases more : xs.filterMap q with
      | nil => rw [more] at rest; exact rest.imp fun _ found => step _ found
      | cons y ys => rw [more] at rest; exact rest.imp fun _ found => ⟨step _ found.1, found.2⟩

/-! ## The position of an item -/

theorem position_ok {I T P : Type} (h64 : System.Platform.numBits = 64) (inst : core.iter.traits.iterator.Iterator I T) (fn : core.ops.function.FnMut P T Bool)
    (p : P) (q : T → Bool) (run : ∀ x, fn.call_mut p x = ok (q x, p)) (xs : List T) (it : I) (h : Yields inst xs it)
    (fits : xs.length < 2 ^ 64) :
    ∃ r it', core.iter.traits.iterator.Iterator.position inst fn it p = ok (r, it') ∧
      r.map (·.val) = xs.findIdx? q := by
  have from_ : ∀ (xs : List T) (it : I) (n : Usize), Yields inst xs it → n.val + xs.length < 2 ^ 64 →
      ∃ r it', Model.position inst.next fn.call_mut it p n = ok (r, it') ∧
        r.map (·.val) = (xs.findIdx? q).map (n.val + ·) := by
    intro xs
    induction xs with
    | nil =>
      rintro it n ⟨it', next⟩ _
      refine ⟨none, it', ?_, rfl⟩
      rw [Model.position]
      simp [next]
    | cons x xs ih =>
      rintro it n ⟨it', next, rest⟩ small
      rw [List.length_cons] at small
      rw [Model.position]
      cases found : q x with
      | true => exact ⟨some n, it', by simp [next, run, found], by simp [List.findIdx?_cons, found]⟩
      | false =>
        obtain ⟨n', sum, value⟩ := Hashing.usize_add_ok h64 n 1#usize (by simp; omega)
        have value : n'.val = n.val + 1 := by simpa using value
        obtain ⟨r, it'', go, eq⟩ := ih it' n' rest (by omega)
        refine ⟨r, it'', by simp [next, run, found, sum, go], ?_⟩
        rw [eq, List.findIdx?_cons, found, value]
        cases xs.findIdx? q <;> simp <;> omega
  obtain ⟨r, it', go, eq⟩ := from_ xs it 0#usize h (by simpa using fits)
  exact ⟨r, it', go, by rw [eq]; cases xs.findIdx? q <;> simp⟩

/-! ## Checked sums -/

/-- A checked sum is the sum on natural numbers when that is below `2^64`, and an error else. -/
theorem sum_checked {T : Type} (g : T → UInt64) (xs : List T) (acc : UInt64) :
    xs.foldlM (fun sum x => addChecked sum (g x)) acc =
      match Uint64.ofNat? (acc.toNat + (xs.map fun x => (g x).toNat).sum) with
      | some total => .ok total
      | none => .error .overflow := by
  induction xs generalizing acc with
  | nil => simp only [List.map_nil, List.sum_nil, Nat.add_zero, ofNat?_toNat]; rfl
  | cons x xs ih =>
    rw [List.foldlM_cons, List.map_cons, List.sum_cons, ← Nat.add_assoc]
    by_cases small : acc.toNat + (g x).toNat < 2 ^ 64
    · rw [addChecked_of_lt small]
      show xs.foldlM _ (acc + g x) = _
      rw [ih, toNat_add_of_lt small]
    · rw [ofNat?_eq_none_iff.mpr (by omega), addChecked, ite_eq_right small]
      rfl

end LeanLh.Refines.Operations
