module

public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.Lemmas
public import EthLib.Base.Proofs.ByteOrder
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Containers.Misc
public import EthLib.Consensus.Proofs.Participation
public import EthLib.Consensus.Proofs.Shuffle
public import EthLib.Consensus.Proofs.ShufflePermutation
public import EthLib.Consensus.Proofs.Signing
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.AttesterSlashingEpoch
public import EthLib.Consensus.Proofs.Transition.Block
public import EthLib.Consensus.Proofs.Transition.BuilderPayments
public import EthLib.Consensus.Proofs.Transition.EffectiveKept
public import EthLib.Consensus.Proofs.Transition.EpochDecomposition
public import EthLib.Consensus.Proofs.Transition.EpochJustification
public import EthLib.Consensus.Proofs.Transition.EpochParticipation
public import EthLib.Consensus.Proofs.Transition.EpochPending
public import EthLib.Consensus.Proofs.Transition.EpochReads
public import EthLib.Consensus.Proofs.Transition.EpochUpdates
public import EthLib.Consensus.Proofs.Transition.FfgStake
public import EthLib.Consensus.Proofs.Transition.ForkBoundary
public import EthLib.Consensus.Proofs.Transition.InactivityLeakVoter
public import EthLib.Consensus.Proofs.Transition.Invariants
public import EthLib.Consensus.Proofs.Transition.Operations
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.Requests
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.SyncAggregate
public import EthLib.Consensus.Proofs.Transition.Totality.Bound
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.PotentialSteps
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proofs.Transition.Totality.SlashValidator
public import EthLib.Consensus.Proofs.Transition.Upgrade
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# Payload attestations with no bit set

Source: `Refines/PayloadAttestation.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Base.Uint64 EthLib.Serialization.Ssz

/-- The SSZ encoding of a payload attestation: 512 bits packed into 64 bytes, the vote, then the signature. -/
def payloadAttestationBytes (att : PayloadAttestation Preset.mainnet) : List UInt8 :=
  List.ofFn (fun b : Fin 64 => packByte att.aggregationBits.bits.toArray b.val) ++
    (att.data.beaconBlockRoot.toList ++ ((ByteOrder.toLE 8 att.data.slot.toNat).toList ++
      ([if att.data.payloadPresent then 1 else 0, if att.data.blobDataAvailable then 1 else 0] ++
        att.signature.toList)))

theorem ptcAttesters_nil (committee : PayloadTimelinessCommittee Preset.mainnet)
    (bits : PayloadTimelinessCommitteeBits Preset.mainnet)
    (h : ∀ i, i < 512 → bits.bits.toArray[i]?.getD false = false) : ptcAttesters committee bits = [] := by
  unfold ptcAttesters
  rw [List.filterMap_eq_nil_iff]
  rintro ⟨member, bit⟩ hmem
  obtain ⟨i, hi, hget⟩ := List.getElem_of_mem (List.of_mem_zip hmem).2
  have hlt : i < Preset.mainnet.PTC_SIZE.toNat := by simpa using hi
  have hb : bit = false := by
    have h1 := h i hlt
    rw [Array.getElem?_eq_getElem (by simpa using hlt), Option.getD_some] at h1
    rw [← hget]
    simpa using h1
  simp [hb]

end LeanLh.Spec
