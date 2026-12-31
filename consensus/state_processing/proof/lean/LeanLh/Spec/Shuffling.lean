module

public import LeanLh.Spec.Lemmas
public import EthLib.Base.Proofs.MapM
public import EthLib.Consensus.Proofs.ShufflePermutation
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.StateTransition

/-!
# Shuffled candidates and draws by balance

`shuffleOrder` is the order of the candidates.
`LastDrawRejects` says that a proposer search before Gloas ends before its last draw.
`selection_eq` gives `computeBalanceWeightedSelection` as a search over that order.

Source: `Refines/Shuffling.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

theorem toArray_append {α : Type} (a b : List α) : (a ++ b).toArray = a.toArray ++ b.toArray :=
  Array.toArray_eq_append_iff.mpr rfl

theorem swapOrNot_lt (count pivot : Nat) (bit : Nat → Bool) (index : Nat) (h : index < count) :
    Shuffle.swapOrNot count pivot bit index < count := by
  unfold Shuffle.swapOrNot
  dsimp only
  split
  · exact Nat.mod_lt _ (by omega)
  · exact h

/-- The step of round `r` of EthLib's shuffle of one index. -/
def shuffleStep (seed : Root) (count : Nat) (P : Array Nat) (index r : Nat) : Nat :=
  Shuffle.swapOrNot count (P.getD r 0)
    (fun position => Shuffle.bitAt (Shuffle.bucketBits seed r (position / 256)) position) index

theorem pivots_lt (seed : Root) (count : Nat) (hc : 0 < count) (r : Nat)
    (h : r < (Shuffle.pivots 90 seed count).size) : (Shuffle.pivots 90 seed count)[r] < count := by
  simp only [Shuffle.pivots, Array.getElem_ofFn, Shuffle.pivot]
  exact Nat.mod_lt _ hc

/-- The order of EthLib's candidates: each position through the shuffle of `n` with the seed. -/
abbrev shuffleOrder (seed : Root) (n : Nat) : Nat → Nat :=
  Shuffle.shuffledIndexBy (Shuffle.pivots 90 seed n) seed n

/-- Before Gloas, a proposer search from its last draw finds no proposer.

EthLib returns the candidate the last draw accepts, and Silver fails to count past that draw. -/
def LastDrawRejects (fork : Fork) (validators : Array Validator) (indices : Array UInt64) (seed : Root) : Prop :=
  fork < .glamsterdam →
    ∀ c, proposerSearch Preset.mainnet fork validators indices (shuffleOrder seed indices.size) seed (2 ^ 64 - 1) ≠ .ok c

theorem weighted_search_full (fork : Fork) (indices : Array UInt64) (balances : Array UInt64) (order : Nat → Nat)
    (seed : Root) (size : Nat) (selected : Array UInt64) (full : selected.size = size) (i : Nat)
    (random : { random // random = drawHash fork seed i }) :
    balanceWeightedSearch Preset.mainnet fork indices balances order seed size selected (by omega) i
      random = .ok ⟨selected, full⟩ := by
  rw [balanceWeightedSearch.eq_1]
  simp [full]

theorem list_mapM_ok {α β ε : Type} (f : α → Except ε β) (g : α → β) :
    ∀ l : List α, (∀ x ∈ l, f x = .ok (g x)) → l.mapM f = .ok (l.map g)
  | [], _ => rfl
  | x :: l, h => by
    simp only [List.mapM_cons, h x (by simp), list_mapM_ok f g l (fun y hy => h y (by simp [hy]))]
    rfl

/-- The effective balance at an index, and none outside the registry. -/
def balanceAt (validators : Array Validator) (index : UInt64) : UInt64 :=
  (validators[index.toNat]?.map (·.effectiveBalance)).getD 0

theorem balances_ok {fork : Fork} (s : BeaconState Preset.mainnet fork) (indices : Array UInt64)
    (hin : ∀ p (hp : p < indices.size), (indices[p]).toNat < s.validators.data.size) :
    indices.mapM (fun index => do return (← getValidator s index).effectiveBalance) =
      .ok (indices.map (balanceAt s.validators.data)) := by
  rw [Array.mapM_eq_mapM_toList, list_mapM_ok _ (balanceAt s.validators.data)]
  · simp only [Functor.map, Except.map]
    congr 1
    apply Array.ext'
    simp
  · intro x hx
    obtain ⟨p, hp, rfl⟩ := Array.getElem_of_mem (Array.mem_toList_iff.mp hx)
    have := hin p hp
    simp [getValidator, balanceAt, this, Functor.map, Except.map]

theorem shuffle_round_count : Preset.mainnet.SHUFFLE_ROUND_COUNT.toNat = 90 := by decide

theorem selection_eq {fork : Fork} (s : BeaconState Preset.mainnet fork) (indices : Array UInt64) (seed : Root)
    (hn : 0 < indices.size) (hn40 : indices.size ≤ 2 ^ 40)
    (hin : ∀ p (hp : p < indices.size), (indices[p]).toNat < s.validators.data.size) (size : UInt64) :
    computeBalanceWeightedSelection s indices seed size true =
      balanceWeightedSearch Preset.mainnet fork indices (indices.map (balanceAt s.validators.data))
        (shuffleOrder seed indices.size) seed size.toNat #[] (Nat.zero_le _) 0 ⟨drawHash fork seed 0, rfl⟩ := by
  have hlt : indices.size < 2 ^ 64 := by omega
  unfold computeBalanceWeightedSelection
  simp only [Nat.pos_iff_ne_zero.mp hn, ↓reduceIte, hlt, balances_ok s indices hin]
  simp only [Bind.bind, Except.bind]
  split
  · rename_i h
    omega
  · split
    · rename_i h
      exact absurd h.2.2 (by decide)
    · simp only [shuffle_round_count]

/-- The validator at shuffled position `x`. -/
def memberAt (active shuffled : Array UInt64) (x : Nat) : UInt64 := active.getD (shuffled.getD x 0).toNat 0

/-- A committee below the count is the part of the shuffled validators between its bounds. -/
theorem shuffledCommittee_of_inBounds {active shuffled : Array UInt64} {k count : UInt64} (inside : k.toNat < count.toNat)
    (fits : active.size * (k.toNat + 1) < 2 ^ 64) (bounded : Shuffle.InBounds active.size shuffled) :
    shuffledCommittee active shuffled k count =
      .ok ((List.range (active.size * (k.toNat + 1) / count.toNat - active.size * k.toNat / count.toNat)).map fun j =>
        memberAt active shuffled (active.size * k.toNat / count.toNat + j)).toArray := by
  have nonzero : count ≠ 0 := fun zero => by rw [zero] at inside; exact Nat.not_lt_zero _ inside
  have next : k.toNat + 1 < 2 ^ 64 := Nat.lt_of_le_of_lt inside count.toNat_lt
  have low : active.size * k.toNat < 2 ^ 64 := Nat.lt_of_le_of_lt (Nat.mul_le_mul_left _ (Nat.le_succ _)) fits
  have stop : active.size * (k.toNat + 1) / count.toNat ≤ active.size :=
    Nat.div_le_of_le_mul (by rw [Nat.mul_comm count.toNat]; exact Nat.mul_le_mul_left _ inside)
  have members := mapM_eq_ok_map (f := fun i => (do
      let some position := shuffled[active.size * k.toNat / count.toNat + i]?
        | throw (.indexOutOfRange (UInt64.ofNat (active.size * k.toNat / count.toNat + i)) (UInt64.ofNat shuffled.size))
      let some member := active[position.toNat]?
        | throw (.indexOutOfRange position (UInt64.ofNat active.size))
      return member : Except ShuffleError ValidatorIndex))
    (g := fun j => memberAt active shuffled (active.size * k.toNat / count.toNat + j))
    (xs := List.range (active.size * (k.toNat + 1) / count.toNat - active.size * k.toNat / count.toNat)) (by
      intro i mem
      have := List.mem_range.mp mem
      obtain ⟨position, found, lt⟩ := bounded (active.size * k.toNat / count.toNat + i) (by omega)
      simp only [found, memberAt, Array.getD_eq_getD_getElem?, Option.getD_some, Array.getElem?_eq_getElem lt]
      rfl)
  unfold shuffledCommittee
  rw [ensure_of _ low, ensure_of _ nonzero, ensure_of _ ⟨next, fits⟩]
  simp only [ensure, Nat.not_lt.mpr stop, and_false, not_false_eq_true, ↓reduceIte, except_ok_bind]
  exact (congrArg (List.toArray <$> ·) members).trans rfl

end LeanLh.Spec
