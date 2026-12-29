module

public import LeanLh.Spec.Lemmas
public import EthLib.Consensus.Proofs.Transition.InactivityLeakVoter
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Transition.StateTransition

/-!
# The inactivity updates as a fold over each position

Source: `Refines/Inactivity.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

/-- EthLib's eligibility test for the previous epoch, once it cannot overflow. -/
def eligibleAt (prev : Epoch) (v : Validator) : Bool :=
  isActiveValidator v prev || (v.slashed && decide (prev.toNat + 1 < v.withdrawableEpoch.toNat))

theorem next_score_ok (config : Config) (hit leak : Bool) (score : UInt64)
    (hfit : score.toNat + config.INACTIVITY_SCORE_BIAS.toNat < 2 ^ 64) :
    ∃ next, nextInactivityScore config hit (.ok leak) score = .ok next := by
  unfold nextInactivityScore
  cases hit
  · simp only [Bool.false_eq_true, ↓reduceIte, liftAccessor, liftArith, addChecked_of_lt hfit]
    exact ⟨_, rfl⟩
  · exact ⟨_, rfl⟩

/-- One step of a fold over every position of `l`: `F` at each element that passes `P`. -/
def stepAt {α σ ε : Type} (P : α → Bool) (l : List α) (F : σ → UInt64 → Except ε σ) (a : σ) (j : Nat) :
    Except ε σ :=
  match l[j]? with
  | some x => if P x then F a j.toUInt64 else pure a
  | none => pure a

/-- A fold over the positions a filter keeps is a fold over every position, skipping the rest. -/
theorem foldlM_filterMap_zipIdx {α σ ε : Type} (P : α → Bool) (g : α × Nat → Option UInt64)
    (hg : ∀ x i, g (x, i) = if P x then some i.toUInt64 else none) (F : σ → UInt64 → Except ε σ)
    (l : List α) (k : Nat) (a : σ) (hk : k ≤ l.length) :
    (((l.drop k).zipIdx k).filterMap g).foldlM F a = (List.range' k (l.length - k)).foldlM (stepAt P l F) a := by
  induction hn : l.length - k generalizing k a with
  | zero =>
    rw [List.drop_eq_nil_of_le (by omega)]
    rfl
  | succ m ih =>
    have hlt : k < l.length := by omega
    rw [List.drop_eq_getElem_cons hlt, List.zipIdx_cons, List.filterMap_cons, hg, List.range'_succ,
      List.foldlM_cons, stepAt, List.getElem?_eq_getElem hlt]
    by_cases hp : P l[k]
    · simp only [hp, ↓reduceIte, List.foldlM_cons]
      congr 1
      funext b
      exact ih (k + 1) b (by omega) (by omega)
    · simp only [hp, Bool.false_eq_true, ↓reduceIte, pure_bind]
      exact ih (k + 1) a (by omega) (by omega)

end LeanLh.Spec
