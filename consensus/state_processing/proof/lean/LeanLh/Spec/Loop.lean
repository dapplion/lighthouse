module

public import LeanLh.Spec.Lemmas
public import EthLib.Consensus.Transition.StateTransition

/-!
# Folds over a list, by index

`FoldRoom` says that a condition holds at each turn of a fold.

Source: `Refines/Loop.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

/-- `Room` holds at every turn of the fold of `f` over `xs` from `s`.

A turn is the state before an element, and that element. -/
def FoldRoom {α σ ε : Type} (f : σ → α → Except ε σ) (Room : σ → α → Prop) (xs : List α) (s : σ) : Prop :=
  ∀ j t (hj : j < xs.length), (xs.take j).foldlM f s = .ok t → Room t xs[j]

/-- A fold over one more element of a list, from the fold over the elements before it. -/
theorem foldlM_take_succ {α σ ε : Type} (f : σ → α → Except ε σ) (xs : List α) {s t t' : σ} {j : Nat}
    (hj : j < xs.length) (h : (xs.take j).foldlM f s = .ok t) (h' : f t xs[j] = .ok t') :
    (xs.take (j + 1)).foldlM f s = .ok t' := by
  rw [List.take_succ_eq_append_getElem hj, List.foldlM_append, h, except_ok_bind, List.foldlM_cons, h', except_ok_bind]
  rfl

theorem chunk_of_flatten {α β : Type} (g : α → List β) (n : Nat) (hg : ∀ x, (g x).length = n) :
    ∀ (L : List α) (j : Nat) (hj : j < L.length), ((L.map g).flatten.drop (n * j)).take n = g L[j]
  | [], _, hj => absurd hj (by simp)
  | x :: xs, 0, _ => by
    simp only [List.map_cons, List.flatten_cons, Nat.mul_zero, List.drop_zero, List.getElem_cons_zero]
    exact List.take_left' (hg x)
  | x :: xs, j + 1, hj => by
    simp only [List.map_cons, List.flatten_cons, List.getElem_cons_succ]
    rw [show n * (j + 1) = (g x).length + n * j by rw [hg, Nat.mul_succ, Nat.add_comm], List.drop_append,
      List.drop_eq_nil_of_le (by omega), List.nil_append, Nat.add_sub_cancel_left]
    exact chunk_of_flatten g n hg xs j (by simpa using hj)

/-- A fold over a list, as a fold over the indices of a list it is a suffix of. -/
theorem foldlM_indices {α σ ε : Type} (step : σ → α → Except ε σ) :
    ∀ (l L : List α) (k : Nat) (t : σ), L.drop k = l →
      (List.range' k l.length).foldlM (fun t j => match L[j]? with | some x => step t x | none => .ok t) t =
        l.foldlM step t
  | [], _, _, _, _ => rfl
  | x :: xs, L, k, t, h => by
    have hk : L[k]? = some x := by
      have := congrArg (·[0]?) h
      simpa [List.getElem?_drop] using this
    have hdrop : L.drop (k + 1) = xs := by
      rw [← List.drop_drop, h]
      rfl
    rw [List.length_cons, List.range'_succ, List.foldlM_cons, List.foldlM_cons]
    simp only [hk]
    cases hs : step t x with
    | error e => rfl
    | ok t' =>
      simp only [except_ok_bind]
      exact foldlM_indices step xs L (k + 1) t' hdrop

end LeanLh.Spec
