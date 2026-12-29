module

public import LeanLh.Spec.Lemmas
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Transition.BuilderPayments
public import EthLib.Consensus.Proofs.Transition.EpochJustification
public import EthLib.Consensus.Proofs.Transition.InactivityLeakVoter
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Transition.StateTransition

/-!
# An element of a rooted vector made from a vector

Source: `Refines/BuilderPayments.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

theorem getElem_ofVector {α : Type} [Serialization.Ssz.SszType α] {n : Nat} (v : Vector α n) (i : Nat)
    (h : i < n) : (Serialization.Ssz.RootedVector.ofVector v)[i] = v[i] :=
  rfl

end LeanLh.Spec
