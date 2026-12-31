module

public import LeanLh.Spec.Lemmas
public import EthLib.Consensus.Transition.StateTransition
public import Mathlib.Tactic.Zify
public import Mathlib.Tactic.Linarith
public import Mathlib.Data.Nat.Sqrt
public import Mathlib.Tactic.Ring
public import Mathlib.Tactic.Positivity

/-!
# Newton steps for the integer square root

Source: `Refines/Epoch.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

theorem sqrt_le_newton (n y : Nat) (hy : 0 < y) : n.sqrt ≤ (y + n / y) / 2 := by
  have hs := Nat.sqrt_le n
  set s := n.sqrt
  rw [Nat.le_div_iff_mul_le (by decide)]
  by_cases h : 2 * s ≤ y
  · have := Nat.zero_le (n / y); omega
  · have h1 : (2 * s - y) * y ≤ s * s := by
      have : y ≤ 2 * s := by omega
      zify [this]
      nlinarith [sq_nonneg ((s : ℤ) - y)]
    have h2 : 2 * s - y ≤ n / y := by
      rw [Nat.le_div_iff_mul_le hy]; exact le_trans h1 hs
    omega

theorem newton_lt_of_sqrt_lt (n x : Nat) (h : n.sqrt < x) : (x + n / x) / 2 < x := by
  have hx : 0 < x := by omega
  have h1 : n < x * x := Nat.sqrt_lt.1 h
  have h2 : n / x < x := (Nat.div_lt_iff_lt_mul hx).2 h1
  omega

end LeanLh.Spec
