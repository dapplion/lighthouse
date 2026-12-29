module

public import LeanLh.Refines.Attestations.Lists

/-!
# More iterators

What the adapters `cloned`, `take`, `skip` and `chain` return, for the code after the loop.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open lean_entry LeanLh.Refines.Withdrawals

variable {f : Live} {I T : Type}

theorem list_yields {U : Type} (xs : List T) :
    Yields (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator T U) xs (View.iterOf f xs) := by
  induction xs with
  | nil => exact ⟨_, View.iterOf_next_nil⟩
  | cons x xs ih => exact ⟨_, View.iterOf_next_cons x xs, ih⟩

theorem cloned_yields (inst : core.iter.traits.iterator.Iterator I T) (clone : core.clone.Clone T)
    (same : ∀ x, clone.clone x = ok x) (xs : List T) (it : I) (h : Yields inst xs it) :
    Yields (core.iter.adapters.cloned.Cloned.Insts.CoreIterTraitsIteratorIterator inst clone) xs ⟨it⟩ := by
  have unfolded : ∀ it, (core.iter.adapters.cloned.Cloned.Insts.CoreIterTraitsIteratorIterator inst clone).next ⟨it⟩ =
      core.iter.adapters.cloned.Cloned.Insts.CoreIterTraitsIteratorIterator.next inst clone ⟨it⟩ := fun _ => rfl
  induction xs generalizing it with
  | nil =>
    obtain ⟨it', next⟩ := h
    exact ⟨⟨it'⟩, by simp only [unfolded, core.iter.adapters.cloned.Cloned.Insts.CoreIterTraitsIteratorIterator.next, next, lh]⟩
  | cons x xs ih =>
    obtain ⟨it', next, rest⟩ := h
    exact ⟨⟨it'⟩, by simp only [unfolded, core.iter.adapters.cloned.Cloned.Insts.CoreIterTraitsIteratorIterator.next, next, lh, same],
      ih it' rest⟩

theorem take_yields (inst : core.iter.traits.iterator.Iterator I T) (xs : List T) (it : I) (h : Yields inst xs it)
    (k : Nat) (n : Usize) (value : n.val = k) :
    Yields (core.iter.traits.iterator.IteratorTake inst) (xs.take k) ⟨it, n⟩ := by
  induction k generalizing xs it n with
  | zero =>
    exact ⟨_, by simp only [core.iter.adapters.take.IteratorTake.next, value, ↓reduceIte]; rfl⟩
  | succ k ih =>
    have some_ : n.val ≠ 0 := by omega
    obtain ⟨m, minus, less, -⟩ := Hashing.spec_imp_exists (Usize.sub_spec (x := n) (y := 1#usize) (by scalar_tac))
    cases xs with
    | nil =>
      obtain ⟨it', next⟩ := h
      exact ⟨⟨it', m⟩, by simp only [core.iter.adapters.take.IteratorTake.next, some_, ↓reduceIte, minus, next, lh]⟩
    | cons x xs =>
      obtain ⟨it', next, rest⟩ := h
      exact ⟨⟨it', m⟩, by simp only [core.iter.adapters.take.IteratorTake.next, some_, ↓reduceIte, minus, next, lh],
        ih xs it' rest m (by scalar_tac)⟩

theorem skipNext_yields (inst : core.iter.traits.iterator.Iterator I T) (k : Nat) (xs : List T) (it : I) (h : Yields inst xs it) :
    match xs.drop k with
    | [] => ∃ it', Model.skipNext inst k it = ok (none, it')
    | x :: rest => ∃ it', Model.skipNext inst k it = ok (some x, it') ∧ Yields inst rest it' := by
  induction k generalizing xs it with
  | zero => cases xs with
    | nil => exact h
    | cons x xs => exact h
  | succ k ih => cases xs with
    | nil => obtain ⟨it', next⟩ := h; exact ⟨it', by simp only [Model.skipNext, next, lh]⟩
    | cons x xs =>
      obtain ⟨it', next, rest⟩ := h
      have := ih xs it' rest
      simp only [List.drop_succ_cons, Model.skipNext, next, lh]
      exact this

theorem skip_yields (inst : core.iter.traits.iterator.Iterator I T) (xs : List T) (it : I) (h : Yields inst xs it) (n : Usize) :
    Yields (core.iter.adapters.skip.Skip.Insts.CoreIterTraitsIteratorIterator inst) (xs.drop n.val) ⟨it, n⟩ := by
  have unfolded : ∀ it, (core.iter.adapters.skip.Skip.Insts.CoreIterTraitsIteratorIterator inst).next it =
      core.iter.adapters.skip.Skip.Insts.CoreIterTraitsIteratorIterator.next inst it := fun _ => rfl
  -- After the first step nothing is left to skip.
  have later : ∀ (xs : List T) (it : I), Yields inst xs it →
      Yields (core.iter.adapters.skip.Skip.Insts.CoreIterTraitsIteratorIterator inst) xs ⟨it, 0#usize⟩ := by
    intro xs
    induction xs with
    | nil =>
      rintro it ⟨it', next⟩
      exact ⟨⟨it', 0#usize⟩, by
        simp only [unfolded, core.iter.adapters.skip.Skip.Insts.CoreIterTraitsIteratorIterator.next, Model.skipNext, next, lh,
          UScalar.ofNatCore_val_eq]⟩
    | cons x xs ih =>
      rintro it ⟨it', next, rest⟩
      exact ⟨⟨it', 0#usize⟩, by
        simp only [unfolded, core.iter.adapters.skip.Skip.Insts.CoreIterTraitsIteratorIterator.next, Model.skipNext, next, lh,
          UScalar.ofNatCore_val_eq], ih it' rest⟩
  have first := skipNext_yields inst n.val xs it h
  cases left : xs.drop n.val with
  | nil =>
    rw [left] at first
    obtain ⟨it', next⟩ := first
    exact ⟨⟨it', 0#usize⟩, by
      simp only [unfolded, core.iter.adapters.skip.Skip.Insts.CoreIterTraitsIteratorIterator.next, next, lh]⟩
  | cons x rest =>
    rw [left] at first
    obtain ⟨it', next, more⟩ := first
    exact ⟨⟨it', 0#usize⟩, by
      simp only [unfolded, core.iter.adapters.skip.Skip.Insts.CoreIterTraitsIteratorIterator.next, next, lh], later rest it' more⟩

theorem chain_yields {J : Type} (inst : core.iter.traits.iterator.Iterator I T) (inst' : core.iter.traits.iterator.Iterator J T)
    (xs ys : List T) (it : I) (it' : J) (h : Yields inst xs it) (h' : Yields inst' ys it') :
    Yields (core.iter.adapters.chain.Chain.Insts.CoreIterTraitsIteratorIterator inst inst') (xs ++ ys) ⟨some it, it'⟩ := by
  have unfolded : ∀ it, (core.iter.adapters.chain.Chain.Insts.CoreIterTraitsIteratorIterator inst inst').next it =
      core.iter.adapters.chain.Chain.Insts.CoreIterTraitsIteratorIterator.next inst inst' it := fun _ => rfl
  have second : ∀ (ys : List T) (it' : J), Yields inst' ys it' →
      Yields (core.iter.adapters.chain.Chain.Insts.CoreIterTraitsIteratorIterator inst inst') ys ⟨none, it'⟩ := by
    intro ys
    induction ys with
    | nil =>
      rintro it' ⟨it'', next⟩
      exact ⟨⟨none, it''⟩, by
        simp only [unfolded, core.iter.adapters.chain.Chain.Insts.CoreIterTraitsIteratorIterator.next, next, lh]⟩
    | cons y ys ih =>
      rintro it' ⟨it'', next, rest⟩
      exact ⟨⟨none, it''⟩, by
        simp only [unfolded, core.iter.adapters.chain.Chain.Insts.CoreIterTraitsIteratorIterator.next, next, lh], ih it'' rest⟩
  induction xs generalizing it with
  | nil =>
    obtain ⟨last, next⟩ := h
    cases ys with
    | nil =>
      obtain ⟨it'', next'⟩ := h'
      exact ⟨⟨none, it''⟩, by
        simp only [unfolded, core.iter.adapters.chain.Chain.Insts.CoreIterTraitsIteratorIterator.next, next, next', lh]⟩
    | cons y ys =>
      obtain ⟨it'', next', rest⟩ := h'
      exact ⟨⟨none, it''⟩, by
        simp only [unfolded, core.iter.adapters.chain.Chain.Insts.CoreIterTraitsIteratorIterator.next, next, next', lh],
        second ys it'' rest⟩
  | cons x xs ih =>
    obtain ⟨next_, next, rest⟩ := h
    exact ⟨⟨some next_, it'⟩, by
      simp only [unfolded, core.iter.adapters.chain.Chain.Insts.CoreIterTraitsIteratorIterator.next, next, lh], ih next_ rest⟩

end LeanLh.Refines
