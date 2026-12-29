module

public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.Shuffling
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.StateTransition

/-!
# One round of the shuffle, in two passes over a list

The passes swap pairs around the pivot, as the round of EthLib does on each position.

Source: `Refines/ListShuffle.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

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

theorem xor_swap_left (x y : BitVec 32) : x ^^^ (x ^^^ y) &&& BitVec.allOnes 32 = y := by
  rw [BitVec.and_allOnes, ← BitVec.xor_assoc, BitVec.xor_self, BitVec.zero_xor]

theorem xor_swap_right (x y : BitVec 32) : y ^^^ (x ^^^ y) &&& BitVec.allOnes 32 = x := by
  rw [BitVec.and_allOnes, BitVec.xor_comm x y, ← BitVec.xor_assoc, BitVec.xor_self, BitVec.zero_xor]

theorem xor_keep (x y z : BitVec 32) : z ^^^ (x ^^^ y) &&& 0 = z := by
  ext k; simp

/-- The bits of round `r` that decide the swaps. -/
abbrev roundBit (seed : Root) (r : Nat) (position : Nat) : Bool :=
  Shuffle.bitAt (Shuffle.bucketBits seed r (position / 256)) position

theorem passed_empty_low (bit : Nat → Bool) (p x : Nat) : passed bit 0 p 0 x = x := by
  unfold passed; rw [ite_eq_right (by omega)]

theorem passed_empty_high (bit : Nat → Bool) (p n x : Nat) :
    passed bit (p + 1) (p + n) (p + 1) x = x := by
  unfold passed; rw [ite_eq_right (by omega)]

/-- The rounds of EthLib's shuffle from round `lo` on, in order. -/
def roundsFrom (seed : Root) (count lo index : Nat) : Nat :=
  (List.range' lo (90 - lo)).foldl (shuffleStep seed count (Shuffle.pivots 90 seed count)) index

theorem roundsFrom_zero (seed : Root) (count index : Nat) :
    roundsFrom seed count 0 index = Shuffle.shuffledIndex 90 seed count index := by
  rw [roundsFrom, Shuffle.shuffledIndex, Shuffle.shuffledIndexBy,
    show (Shuffle.pivots 90 seed count).size = 90 by simp [Shuffle.pivots], List.range_eq_range']
  rfl

theorem roundsFrom_step (seed : Root) (count lo index : Nat) (h : lo < 90) :
    roundsFrom seed count lo index =
      roundsFrom seed count (lo + 1) (Shuffle.swapOrNot count (Shuffle.pivot seed lo count) (roundBit seed lo) index) := by
  have hp : (Shuffle.pivots 90 seed count).getD lo 0 = Shuffle.pivot seed lo count := by simp [Shuffle.pivots, h]
  unfold roundsFrom
  rw [show 90 - lo = 90 - (lo + 1) + 1 by omega, List.range'_succ, List.foldl_cons, shuffleStep, hp]

theorem shuffledIndex_one (seed : Root) : Shuffle.shuffledIndex 90 seed 1 0 = 0 := by
  have hstep : ∀ p bit, Shuffle.swapOrNot 1 p bit 0 = 0 := by
    intro p bit
    simp [Shuffle.swapOrNot, Nat.mod_one]
  unfold Shuffle.shuffledIndex Shuffle.shuffledIndexBy
  generalize List.range _ = l
  induction l with
  | nil => rfl
  | cons q l ih => rw [List.foldl_cons, hstep, ih]

end LeanLh.Spec
