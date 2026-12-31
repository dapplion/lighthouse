module

public import LeanLh.Spec.Lemmas
public import EthLib.Consensus.Proofs.Transition.EpochJustification
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# The leaf of a root is the root

Source: `Refines/HistoricalSummaries.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz EthLib.Serialization.Ssz.SszType

theorem leafRoot_root (r : Root) : leafRoot r = ⟨r.toArray⟩ := by
  have h := (hashTreeRoot_ok_iff (a := r)).mp (hashTreeRoot_bytes32 r)
  unfold leafRoot
  rw [LawfulSszType.root_eq, h]

end LeanLh.Spec
