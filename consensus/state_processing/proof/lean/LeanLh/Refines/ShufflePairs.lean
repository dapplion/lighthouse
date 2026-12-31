module

public import EthLib.Consensus.Shuffle

/-!
# A round of swaps in place is a round of swap-or-not

`shuffle_list` swaps the pairs `(i, pivot - i)`, then the pairs `(i, pivot + n - i)` above the pivot.
After both passes, each position holds the value of the position that EthLib's `swapOrNot` gives. Copied
from the Silver proof, file `ListShuffle.lean`.
-/

@[expose] public section

namespace LeanLh.Refines.ListShuffle

open EthLib EthLib.Base EthLib.Consensus

/-- `x` reflected about `c`, when the bit of the greater of the two is set. -/
def mirror (bit : Nat → Bool) (c x : Nat) : Nat :=
  if bit (max x (c - x)) then c - x else x

/-- The positions after the pairs `(i, c - i)` for `lo ≤ i < k` are swapped as `mirror` swaps them. -/
def passed (bit : Nat → Bool) (lo c k x : Nat) : Nat :=
  if (lo ≤ x ∧ x < k) ∨ (c < x + k ∧ x + lo ≤ c) then mirror bit c x else x

def swapPos (i j x : Nat) : Nat :=
  if x = i then j else if x = j then i else x

theorem passed_succ (bit : Nat → Bool) (lo c k : Nat) (hlo : lo ≤ k) (hk : 2 * k < c) (x : Nat) :
    passed bit lo c (k + 1) x = passed bit lo c k (if bit (c - k) then swapPos k (c - k) x else x) := by
  have hmk : max k (c - k) = c - k := Nat.max_eq_right (by omega)
  have hmj : max (c - k) (c - (c - k)) = c - k := by rw [show c - (c - k) = k by omega]; exact Nat.max_eq_left (by omega)
  have hlowk : passed bit lo c k k = k := by unfold passed; rw [ite_eq_right (by omega)]
  have hlowj : passed bit lo c k (c - k) = c - k := by unfold passed; rw [ite_eq_right (by omega)]
  by_cases hxk : x = k
  · subst hxk
    have h1 : passed bit lo c (x + 1) x = mirror bit c x := by unfold passed; rw [ite_eq_left (by omega)]
    rw [h1, mirror, hmk]
    by_cases hb : bit (c - x) = true
    · simp only [hb, ↓reduceIte, swapPos, hlowj]
    · simp only [hb, Bool.false_eq_true, ↓reduceIte, hlowk]
  by_cases hxj : x = c - k
  · subst hxj
    have h1 : passed bit lo c (k + 1) (c - k) = mirror bit c (c - k) := by
      unfold passed; rw [ite_eq_left (by omega)]
    rw [h1, mirror, hmj, show c - (c - k) = k by omega]
    by_cases hb : bit (c - k) = true
    · simp only [hb, ↓reduceIte, swapPos, hxk, hlowk]
    · simp only [hb, Bool.false_eq_true, ↓reduceIte, hlowj]
  · have hs : (if bit (c - k) then swapPos k (c - k) x else x) = x := by
      simp [swapPos, hxk, hxj]
    rw [hs]
    unfold passed
    by_cases hr : (lo ≤ x ∧ x < k) ∨ (c < x + k ∧ x + lo ≤ c)
    · rw [ite_eq_left hr, ite_eq_left (by omega)]
    · rw [ite_eq_right hr, ite_eq_right (by omega)]

theorem mirror_self (bit : Nat → Bool) (c x : Nat) (h : c - x = x) : mirror bit c x = x := by
  unfold mirror
  split <;> omega

theorem passed_first (bit : Nat → Bool) (p x : Nat) :
    passed bit 0 p ((p + 1) / 2) x = if x ≤ p then mirror bit p x else x := by
  unfold passed
  by_cases hx : x ≤ p
  · rw [ite_eq_left hx]
    by_cases hr : (0 ≤ x ∧ x < (p + 1) / 2) ∨ (p < x + (p + 1) / 2 ∧ x + 0 ≤ p)
    · rw [ite_eq_left hr]
    · rw [ite_eq_right hr, mirror_self _ _ _ (by omega)]
  · rw [ite_eq_right hx, ite_eq_right (by omega)]

theorem passed_second (bit : Nat → Bool) (p n x : Nat) :
    passed bit (p + 1) (p + n) ((p + n + 1) / 2) x = if p < x ∧ x < n then mirror bit (p + n) x else x := by
  unfold passed
  by_cases hx : p < x ∧ x < n
  · rw [ite_eq_left hx]
    by_cases hr : (p + 1 ≤ x ∧ x < (p + n + 1) / 2) ∨ (p + n < x + (p + n + 1) / 2 ∧ x + (p + 1) ≤ p + n)
    · rw [ite_eq_left hr]
    · rw [ite_eq_right hr, mirror_self _ _ _ (by omega)]
  · rw [ite_eq_right hx, ite_eq_right (by omega)]

theorem swapOrNot_low (n p : Nat) (bit : Nat → Bool) (x : Nat) (hx : x ≤ p) (hp : p < n) :
    Shuffle.swapOrNot n p bit x = mirror bit p x := by
  have h : (p + n - x) % n = p - x := by
    rw [show p + n - x = (p - x) + n by omega, Nat.add_mod_right, Nat.mod_eq_of_lt (by omega)]
  simp only [Shuffle.swapOrNot, mirror, h]

theorem swapOrNot_high (n p : Nat) (bit : Nat → Bool) (x : Nat) (hx : p < x) (hxn : x < n) :
    Shuffle.swapOrNot n p bit x = mirror bit (p + n) x := by
  have h : (p + n - x) % n = p + n - x := Nat.mod_eq_of_lt (by omega)
  simp only [Shuffle.swapOrNot, mirror, h]

/-- The two passes of a round, the low pairs then the high ones, make EthLib's round on positions. -/
theorem round_passes (n p : Nat) (bit : Nat → Bool) (hp : p < n) (x : Nat) (hx : x < n) :
    passed bit 0 p ((p + 1) / 2) (passed bit (p + 1) (p + n) ((p + n + 1) / 2) x) =
      Shuffle.swapOrNot n p bit x := by
  rw [passed_second]
  by_cases hlow : x ≤ p
  · rw [ite_eq_right (by omega), passed_first, ite_eq_left hlow, swapOrNot_low _ _ _ _ hlow hp]
  · rw [ite_eq_left (by omega), passed_first, swapOrNot_high _ _ _ _ (by omega) hx]
    have : p < mirror bit (p + n) x := by unfold mirror; split <;> omega
    rw [ite_eq_right (by omega)]

theorem passed_empty_low (bit : Nat → Bool) (p x : Nat) : passed bit 0 p 0 x = x := by
  unfold passed; rw [ite_eq_right (by omega)]

theorem passed_empty_high (bit : Nat → Bool) (p n x : Nat) :
    passed bit (p + 1) (p + n) (p + 1) x = x := by
  unfold passed; rw [ite_eq_right (by omega)]

end LeanLh.Refines.ListShuffle
