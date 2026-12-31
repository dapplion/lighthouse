module

public import LeanLh.Spec.Lemmas
public import EthLib.Base.Proofs.ByteOrder
public import EthLib.Consensus.Transition.StateTransition

/-!
# The SSZ encoding of an eth1 vote

Source: `Refines/Eth1Data.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

/-- The SSZ encoding of a vote: the deposit root, the count in 8 little-endian bytes, the block hash. -/
def eth1DataBytes (d : Eth1Data) : List UInt8 :=
  d.depositRoot.toList ++ (ByteOrder.toLE 8 d.depositCount.toNat).toList ++ d.blockHash.toList

end LeanLh.Spec
