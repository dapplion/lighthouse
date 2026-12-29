module

public import LeanLh.Spec.Lemmas
public import EthLib.Consensus.Transition.StateTransition

/-!
# Sums over a range, and the hysteresis of the effective balance

Source: `Refines/EffectiveBalance.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

/-- The effective balance `e` after the update, from the balance `b`, at most `cap`. -/
def newEffective (b e cap : Nat) : Nat :=
  if b + 250000000 < e ∨ e + 1250000000 < b then min (b - b % 1000000000) cap else e

/-- Sum of `f i` for `i < n`. -/
def rangeSum (n : Nat) (f : Nat → Nat) : Nat := ((List.range n).map f).sum

theorem rangeSum_succ (n : Nat) (f : Nat → Nat) : rangeSum (n + 1) f = rangeSum n f + f n := by
  simp [rangeSum, List.range_succ]

theorem rangeSum_congr {n : Nat} {f g : Nat → Nat} (h : ∀ i < n, f i = g i) : rangeSum n f = rangeSum n g := by
  induction n with
  | zero => rfl
  | succ n ih => rw [rangeSum_succ, rangeSum_succ, ih (fun i hi => h i (by omega)), h n (by omega)]

theorem rangeSum_le {n : Nat} {f g : Nat → Nat} (h : ∀ i < n, f i ≤ g i) : rangeSum n f ≤ rangeSum n g := by
  induction n with
  | zero => exact Nat.le_refl _
  | succ n ih =>
    rw [rangeSum_succ, rangeSum_succ]
    exact Nat.add_le_add (ih fun i hi => h i (by omega)) (h n (by omega))

theorem rangeSum_add (n : Nat) (f g : Nat → Nat) : rangeSum n (fun i => f i + g i) = rangeSum n f + rangeSum n g := by
  induction n with
  | zero => rfl
  | succ n ih => rw [rangeSum_succ, rangeSum_succ, rangeSum_succ, ih]; omega

/-- Changing one term changes the sum by the difference. -/
theorem rangeSum_update {n j : Nat} {f g : Nat → Nat} (hj : j < n) (h : ∀ i < n, i ≠ j → f i = g i) :
    rangeSum n g + f j = rangeSum n f + g j := by
  induction n with
  | zero => omega
  | succ n ih =>
    rw [rangeSum_succ, rangeSum_succ]
    by_cases hjn : j = n
    · subst hjn
      rw [rangeSum_congr fun i hi => (h i (by omega) (by omega)).symm]
      omega
    · have := ih (by omega) fun i hi hij => h i (by omega) hij
      rw [h n (by omega) (Ne.symm hjn)]
      omega

theorem sum_map_eq_rangeSum {α : Type} (l : List α) (f : α → Nat) :
    (l.map f).sum = rangeSum l.length fun i => (l[i]?.map f).getD 0 := by
  induction l with
  | nil => rfl
  | cons x l ih =>
    simp only [List.map_cons, List.sum_cons, List.length_cons, rangeSum, List.range_succ_eq_map, List.map_cons,
      List.map_map, List.sum_cons]
    rw [ih]
    rfl

theorem newEffective_le (b e cap : Nat) : newEffective b e cap ≤ b + e := by
  unfold newEffective; split <;> omega

theorem newEffective_lt (b e cap : Nat) (hb : b < 2 ^ 64) (he : e < 2 ^ 64) : newEffective b e cap < 2 ^ 64 := by
  unfold newEffective; split <;> omega

end LeanLh.Spec
