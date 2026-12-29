module

public import LeanLh.Spec.Lemmas
public import EthLib.Base.Proofs.ByteOrder
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Containers.Misc
public import EthLib.Consensus.Proofs.Signing
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.EffectiveKept
public import EthLib.Consensus.Proofs.Transition.EpochDecomposition
public import EthLib.Consensus.Proofs.Transition.EpochJustification
public import EthLib.Consensus.Proofs.Transition.EpochPending
public import EthLib.Consensus.Proofs.Transition.InactivityLeakVoter
public import EthLib.Consensus.Proofs.Transition.Operations
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.Requests
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.StateTransition

/-!
# The offsets in an encoded payload and envelope

Source: `Refines/PayloadReads.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

/-- The SSZ offsets of the payload fields that `verify_execution_payload_envelope` reads. -/
structure PayloadFixedPart {fork : Fork} (bytes : List UInt8) (p : ExecutionPayload Preset.mainnet fork)
    (gloas : .glamsterdam ≤ fork) : Prop where
  parentHash : (bytes.drop 0).take 32 = p.parentHash.toList
  prevRandao : (bytes.drop 372).take 32 = p.prevRandao.toList
  gasLimit : (bytes.drop 412).take 8 = (ByteOrder.toLE 8 p.gasLimit.toNat).toList
  timestamp : (bytes.drop 428).take 8 = (ByteOrder.toLE 8 p.timestamp.toNat).toList
  blockHash : (bytes.drop 472).take 32 = p.blockHash.toList
  slotNumber : (bytes.drop 532).take 8 = (ByteOrder.toLE 8 (p.slotNumber gloas).toNat).toList

/-- The SSZ offsets of the envelope fields that `verify_execution_payload_envelope` reads. -/
structure EnvelopeFixedPart {fork : Fork} (bytes : List UInt8) (e : ExecutionPayloadEnvelope Preset.mainnet fork) :
    Prop where
  builderIndex : (bytes.drop 8).take 8 = (ByteOrder.toLE 8 e.builderIndex.toNat).toList
  parentBeaconBlockRoot : (bytes.drop 48).take 32 = e.parentBeaconBlockRoot.toList

end LeanLh.Spec
