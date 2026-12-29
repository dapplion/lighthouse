module

public import LeanLh.Spec.Lemmas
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
  · simp only [shuffle_round_count]

end LeanLh.Spec
