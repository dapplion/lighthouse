module

public import LeanLh.Spec.Lemmas
public import EthLib.Consensus.Proofs.Transition.InactivityLeakVoter
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Transition.StateTransition

/-!
# The reward and the penalty of a flag, as formulas

Source: `Refines/RewardsSilver.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

theorem foldlM_unit {α : Type} (l : List α) :
    l.foldlM (fun (_ : Unit) (_ : α) => (Except.ok () : Except Unit Unit)) () = .ok () := by
  induction l with
  | nil => rfl
  | cons _ _ ih => simpa [List.foldlM_cons] using ih

def flagWeight (k : Nat) : Nat := [14, 26, 14].getD k 0

def rewardTerm (base F A : Nat) (part leak : Bool) (k : Nat) : Nat :=
  if part = true ∧ leak = false then base * flagWeight k * F / (A * 64) else 0

def penaltyTerm (base : Nat) (part : Bool) (k : Nat) : Nat :=
  if part = false ∧ k ≠ 2 then base * flagWeight k / 64 else 0

end LeanLh.Spec
