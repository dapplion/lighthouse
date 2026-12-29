module

public import LeanLh.Spec.BodyLayout
public import LeanLh.Spec.ContainerLayout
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
public import EthLib.Consensus.Proofs.Transition.Withdrawals
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.BuilderRequests
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# The SSZ encoding of an envelope

Source: `Refines/EnvelopeLayout.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

/-- An encoded signed envelope is the offset 100, the signature, then the encoded envelope. -/
theorem signedEnvelope_layout {fork : Fork} (signed : SignedExecutionPayloadEnvelope Preset.mainnet fork)
    {e : ByteArray} (h : SszType.encode signed = .ok e) :
    ∃ message, SszType.encode signed.message = .ok message ∧
      e.data.toList = (ByteOrder.toLE 4 100).toList ++ (signed.signature.toList ++ message.data.toList) := by
  have hstruct : encodeStruct (signed.message, signed.signature) = .ok e := h
  unfold encodeStruct at hstruct
  cases hencodes : SszFields.encodes (signed.message, signed.signature) with
  | error err => simp [hencodes, Bind.bind, Except.bind] at hstruct
  | ok l =>
    simp only [hencodes, Bind.bind, Except.bind] at hstruct
    obtain ⟨message, rest, h1, hrest, rfl⟩ := encodes_prod hencodes
    obtain ⟨signature, h2, rfl⟩ := encodes_last hrest
    obtain rfl : signature = ⟨signed.signature.toArray⟩ :=
      (Except.ok.inj ((show SszType.encode signed.signature = .ok ⟨_⟩ from rfl).symm.trans h2)).symm
    have hflags : List.map Desc.isFixed (SszFields.descs
        (ExecutionPayloadEnvelope Preset.mainnet fork × Cryptography.Bls.BLSSignature)) = [false, true] := by
      cases fork <;> rfl
    rw [hflags] at hstruct
    have hlayout := assemble_layout _ _ hstruct
    refine ⟨message, h1, ?_⟩
    simp [headLength, partsHead, partsBodies] at hlayout
    exact hlayout

/-- The 80-byte fixed part of an encoded envelope, given the size of its payload. -/
def envelopeFixedBytes {fork : Fork} (envelope : ExecutionPayloadEnvelope Preset.mainnet fork) (payload : Nat) :
    List UInt8 :=
  (ByteOrder.toLE 4 80).toList ++ ((ByteOrder.toLE 4 (80 + payload)).toList ++
    ((ByteOrder.toLE 8 envelope.builderIndex.toNat).toList ++ (envelope.beaconBlockRoot.toList ++
    envelope.parentBeaconBlockRoot.toList)))

theorem envelopeFixedBytes_length {fork : Fork} (envelope : ExecutionPayloadEnvelope Preset.mainnet fork)
    (payload : Nat) : (envelopeFixedBytes envelope payload).length = 80 := by
  simp [envelopeFixedBytes]

/-- An encoded envelope is its fixed part, then its encoded payload and execution requests. -/
theorem envelope_layout {fork : Fork} (envelope : ExecutionPayloadEnvelope Preset.mainnet fork) {e : ByteArray}
    (h : SszType.encode envelope = .ok e) :
    ∃ pl rq : ByteArray, SszType.encode envelope.payload = .ok pl ∧
      SszType.encode envelope.executionRequests = .ok rq ∧
      e.data.toList = envelopeFixedBytes envelope pl.size ++ (pl.data.toList ++ rq.data.toList) ∧
      e.data.toList.length < 2 ^ 32 := by
  have hstruct : encodeStruct (envelope.payload, envelope.executionRequests, envelope.builderIndex,
      envelope.beaconBlockRoot, envelope.parentBeaconBlockRoot) = .ok e := h
  unfold encodeStruct at hstruct
  cases hencodes : SszFields.encodes (envelope.payload, envelope.executionRequests, envelope.builderIndex,
      envelope.beaconBlockRoot, envelope.parentBeaconBlockRoot) with
  | error err => simp [hencodes, Bind.bind, Except.bind] at hstruct
  | ok l =>
    simp only [hencodes, Bind.bind, Except.bind] at hstruct
    obtain ⟨pl, r1, h1, hr1, rfl⟩ := encodes_prod hencodes
    obtain ⟨rq, r2, h2, hr2, rfl⟩ := encodes_prod hr1
    obtain ⟨e3, r3, h3, hr3, rfl⟩ := encodes_prod hr2
    obtain ⟨e4, r4, h4, hr4, rfl⟩ := encodes_prod hr3
    obtain ⟨e5, h5, rfl⟩ := encodes_last hr4
    obtain rfl : e3 = ⟨(ByteOrder.toLE 8 envelope.builderIndex.toNat).toArray⟩ :=
      (Except.ok.inj ((show SszType.encode envelope.builderIndex = .ok ⟨_⟩ from rfl).symm.trans h3)).symm
    obtain rfl : e4 = ⟨envelope.beaconBlockRoot.toArray⟩ :=
      (Except.ok.inj ((show SszType.encode envelope.beaconBlockRoot = .ok ⟨_⟩ from rfl).symm.trans h4)).symm
    obtain rfl : e5 = ⟨envelope.parentBeaconBlockRoot.toArray⟩ :=
      (Except.ok.inj ((show SszType.encode envelope.parentBeaconBlockRoot = .ok ⟨_⟩ from rfl).symm.trans h5)).symm
    generalize hfl : List.map Desc.isFixed _ = flags at hstruct
    obtain rfl : flags = [false, false, true, true, true] := by
      rw [← hfl]
      cases fork <;> rfl
    have hsmall := assemble_small _ _ hstruct
    have hlayout := assemble_layout _ _ hstruct
    simp only [List.zipWith_cons_cons, List.zipWith_nil_right, headLength, partsBodies, partsHead,
      List.append_nil, Array.length_toList, Vector.size_toArray] at hlayout
    refine ⟨pl, rq, h1, h2, ?_, hsmall⟩
    rw [hlayout]
    unfold envelopeFixedBytes
    repeat rw [List.append_assoc]
    rfl

end LeanLh.Spec
