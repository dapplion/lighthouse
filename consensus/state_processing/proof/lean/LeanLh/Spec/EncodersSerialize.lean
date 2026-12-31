module

public import LeanLh.Spec.AttestationCommittees
public import LeanLh.Spec.AttesterSlashings
public import LeanLh.Spec.BlsChanges
public import LeanLh.Spec.BuilderDeposit
public import LeanLh.Spec.BuilderRequests
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.Eth1Data
public import LeanLh.Spec.ExecutionRequests
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.PayloadAttestation
public import LeanLh.Spec.ProposerSlashings
public import LeanLh.Spec.SyncAggregate
public import LeanLh.Spec.VoluntaryExits
public import LeanLh.Spec.WithdrawalsMatch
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
# The hand-written encodings against EthLib's serializer

Each theorem proves `SszType.serialize` writes the bytes that a `*Bytes` definition states.

Source: `Refines/EncodersSerialize.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

theorem depositRequestBytes_serialize (x : DepositRequest) : SszType.serialize x = .ok ⟨(depositRequestBytes x).toArray⟩ := by
  unfold SszType.serialize SszType.encode
  simp only [instSszTypeDepositRequest, SszType.container]
  simp [encodeStruct, SszFields.encodes, SszFields.descs, SszType.encode, SszType.encodeUint, SszType.desc,
    Serialization.Ssz.assemble, Desc.uint64, headWidth, headWidthFrom, bodyWidth, bodyWidthFrom, bodiesOfFrom,
    headOfFrom, Desc.isFixed, Desc.fixedSize, uintBytes, depositRequestBytes, bytesPerOffset, Bind.bind, Except.bind,
    pure, Except.pure]
  apply ByteArray.ext
  simp only [ByteArray.emptyWithCapacity]
  simp
  rfl

theorem withdrawalRequestBytes_serialize (x : WithdrawalRequest) : SszType.serialize x = .ok ⟨(withdrawalRequestBytes x).toArray⟩ := by
  unfold SszType.serialize SszType.encode
  simp only [instSszTypeWithdrawalRequest, SszType.container]
  simp [encodeStruct, SszFields.encodes, SszFields.descs, SszType.encode, SszType.encodeUint, SszType.desc,
    Serialization.Ssz.assemble, Desc.uint64, headWidth, headWidthFrom, bodyWidth, bodyWidthFrom, bodiesOfFrom,
    headOfFrom, Desc.isFixed, Desc.fixedSize, uintBytes, withdrawalRequestBytes, bytesPerOffset, Bind.bind, Except.bind,
    pure, Except.pure]
  apply ByteArray.ext
  simp only [ByteArray.emptyWithCapacity]
  simp
  rfl

theorem consolidationRequestBytes_serialize (x : ConsolidationRequest) : SszType.serialize x = .ok ⟨(consolidationRequestBytes x).toArray⟩ := by
  unfold SszType.serialize SszType.encode
  simp only [instSszTypeConsolidationRequest, SszType.container]
  simp [encodeStruct, SszFields.encodes, SszFields.descs, SszType.encode, SszType.desc,
    Serialization.Ssz.assemble, headWidth, headWidthFrom, bodyWidth, bodyWidthFrom, bodiesOfFrom,
    headOfFrom, Desc.isFixed, Desc.fixedSize, consolidationRequestBytes, bytesPerOffset, Bind.bind, Except.bind,
    pure, Except.pure]
  apply ByteArray.ext
  simp only [ByteArray.emptyWithCapacity]
  simp
  rfl

theorem eth1DataBytes_serialize (x : Eth1Data) : SszType.serialize x = .ok ⟨(eth1DataBytes x).toArray⟩ := by
  unfold SszType.serialize SszType.encode
  simp only [instSszTypeEth1Data, SszType.container]
  simp [encodeStruct, SszFields.encodes, SszFields.descs, SszType.encode, SszType.encodeUint, SszType.desc,
    Serialization.Ssz.assemble, Desc.uint64, headWidth, headWidthFrom, bodyWidth, bodyWidthFrom, bodiesOfFrom,
    headOfFrom, Desc.isFixed, Desc.fixedSize, uintBytes, eth1DataBytes, bytesPerOffset, Bind.bind, Except.bind,
    pure, Except.pure]
  apply ByteArray.ext
  simp only [ByteArray.emptyWithCapacity]
  simp
  rfl

theorem checkpointBytes_serialize (x : Checkpoint) : SszType.serialize x = .ok ⟨(checkpointBytes x).toArray⟩ := by
  unfold SszType.serialize SszType.encode
  simp only [instSszTypeCheckpoint, SszType.container]
  simp [encodeStruct, SszFields.encodes, SszFields.descs, SszType.encode, SszType.encodeUint, SszType.desc,
    Serialization.Ssz.assemble, Desc.uint64, headWidth, headWidthFrom, bodyWidth, bodyWidthFrom, bodiesOfFrom,
    headOfFrom, Desc.isFixed, Desc.fixedSize, uintBytes, checkpointBytes, bytesPerOffset, Bind.bind, Except.bind,
    pure, Except.pure]
  apply ByteArray.ext
  simp only [ByteArray.emptyWithCapacity]
  simp
  rfl

theorem beaconBlockHeaderBytes_serialize (x : BeaconBlockHeader) : SszType.serialize x = .ok ⟨(beaconBlockHeaderBytes x).toArray⟩ := by
  unfold SszType.serialize SszType.encode
  simp only [instSszTypeBeaconBlockHeader, SszType.container]
  simp [encodeStruct, SszFields.encodes, SszFields.descs, SszType.encode, SszType.encodeUint, SszType.desc,
    Serialization.Ssz.assemble, Desc.uint64, headWidth, headWidthFrom, bodyWidth, bodyWidthFrom, bodiesOfFrom,
    headOfFrom, Desc.isFixed, Desc.fixedSize, uintBytes, beaconBlockHeaderBytes, bytesPerOffset, Bind.bind, Except.bind,
    pure, Except.pure]
  apply ByteArray.ext
  simp only [ByteArray.emptyWithCapacity]
  simp
  rfl

theorem builderDepositRequestBytes_serialize (x : BuilderDepositRequest) : SszType.serialize x = .ok ⟨(builderDepositRequestBytes x).toArray⟩ := by
  unfold SszType.serialize SszType.encode
  simp only [instSszTypeBuilderDepositRequest, SszType.container]
  simp [encodeStruct, SszFields.encodes, SszFields.descs, SszType.encode, SszType.encodeUint, SszType.desc,
    Serialization.Ssz.assemble, Desc.uint64, headWidth, headWidthFrom, bodyWidth, bodyWidthFrom, bodiesOfFrom,
    headOfFrom, Desc.isFixed, Desc.fixedSize, uintBytes, builderDepositRequestBytes, bytesPerOffset, Bind.bind, Except.bind,
    pure, Except.pure]
  apply ByteArray.ext
  simp only [ByteArray.emptyWithCapacity]
  simp
  rfl

theorem builderExitRequestBytes_serialize (x : BuilderExitRequest) : SszType.serialize x = .ok ⟨(builderExitRequestBytes x).toArray⟩ := by
  unfold SszType.serialize SszType.encode
  simp only [instSszTypeBuilderExitRequest, SszType.container]
  simp [encodeStruct, SszFields.encodes, SszFields.descs, SszType.encode, SszType.desc,
    Serialization.Ssz.assemble, headWidth, headWidthFrom, bodyWidth, bodyWidthFrom, bodiesOfFrom,
    headOfFrom, Desc.isFixed, Desc.fixedSize, builderExitRequestBytes, bytesPerOffset, Bind.bind, Except.bind,
    pure, Except.pure]
  apply ByteArray.ext
  simp only [ByteArray.emptyWithCapacity]
  simp
  rfl

theorem signedVoluntaryExitBytes_serialize (x : SignedVoluntaryExit) : SszType.serialize x = .ok ⟨(signedVoluntaryExitBytes x).toArray⟩ := by
  unfold SszType.serialize SszType.encode
  simp only [instSszTypeSignedVoluntaryExit, SszType.container]
  simp [encodeStruct, SszFields.encodes, SszFields.descs, SszType.encode, SszType.encodeUint, SszType.desc,
    Serialization.Ssz.assemble, Desc.uint64, headWidth, headWidthFrom, bodyWidth, bodyWidthFrom, bodiesOfFrom,
    headOfFrom, Desc.isFixed, Desc.fixedSize, Desc.fieldsFixedSize, ByteArray.emptyWithCapacity, ByteArray.size,
    uintBytes, signedVoluntaryExitBytes, bytesPerOffset, Bind.bind, Except.bind,
    pure, Except.pure]
  split
  · rename_i h
    exact absurd h (by decide)
  · refine congrArg Except.ok (ByteArray.ext ?_)
    apply Array.ext'
    first
      | (simp; done)
      | (simp; rfl)

theorem signedBlsChangeBytes_serialize (x : SignedBLSToExecutionChange) : SszType.serialize x = .ok ⟨(signedBlsChangeBytes x).toArray⟩ := by
  unfold SszType.serialize SszType.encode
  simp only [instSszTypeSignedBLSToExecutionChange, SszType.container]
  simp [encodeStruct, SszFields.encodes, SszFields.descs, SszType.encode, SszType.encodeUint, SszType.desc,
    Serialization.Ssz.assemble, Desc.uint64, headWidth, headWidthFrom, bodyWidth, bodyWidthFrom, bodiesOfFrom,
    headOfFrom, Desc.isFixed, Desc.fixedSize, Desc.fieldsFixedSize, ByteArray.emptyWithCapacity, ByteArray.size,
    uintBytes, signedBlsChangeBytes, bytesPerOffset, Bind.bind, Except.bind,
    pure, Except.pure]
  split
  · rename_i h
    exact absurd h (by decide)
  · refine congrArg Except.ok (ByteArray.ext ?_)
    apply Array.ext'
    first
      | (simp; done)
      | (simp; rfl)

theorem attestationDataBytes_serialize (x : AttestationData) : SszType.serialize x = .ok ⟨(attestationDataBytes x).toArray⟩ := by
  unfold SszType.serialize SszType.encode
  simp only [instSszTypeAttestationData, SszType.container]
  simp [encodeStruct, SszFields.encodes, SszFields.descs, SszType.encode, SszType.encodeUint, SszType.desc,
    Serialization.Ssz.assemble, Desc.uint64, headWidth, headWidthFrom, bodyWidth, bodyWidthFrom, bodiesOfFrom,
    headOfFrom, Desc.isFixed, Desc.fixedSize, Desc.fieldsFixedSize, ByteArray.emptyWithCapacity, ByteArray.size,
    uintBytes, attestationDataBytes, checkpointBytes, bytesPerOffset, Bind.bind, Except.bind,
    pure, Except.pure]
  split
  · rename_i h
    exact absurd h (by decide)
  · refine congrArg Except.ok (ByteArray.ext ?_)
    apply Array.ext'
    first
      | (simp; done)
      | (simp; rfl)

theorem signedHeaderBytes_serialize (x : SignedBeaconBlockHeader) :
    SszType.serialize x = .ok ⟨(beaconBlockHeaderBytes x.message ++ x.signature.toList).toArray⟩ := by
  have hheader : ∀ h : BeaconBlockHeader, SszType.encode h = .ok ⟨(beaconBlockHeaderBytes h).toArray⟩ :=
    beaconBlockHeaderBytes_serialize
  have hfixed : (SszType.desc BeaconBlockHeader).isFixed = true := rfl
  have hsignature : ∀ v : Vector UInt8 96, SszType.encode v = .ok ⟨v.toArray⟩ := fun _ => rfl
  have hsigFixed : (SszType.desc (Vector UInt8 96)).isFixed = true := rfl
  unfold SszType.serialize SszType.encode
  simp only [instSszTypeSignedBeaconBlockHeader, SszType.container]
  simp [encodeStruct, SszFields.encodes, SszFields.descs, hheader, hfixed, hsignature, hsigFixed,
    Serialization.Ssz.assemble, headWidth, headWidthFrom, bodyWidth, bodyWidthFrom, bodiesOfFrom,
    headOfFrom, ByteArray.emptyWithCapacity, ByteArray.size,
    beaconBlockHeaderBytes_length, bytesPerOffset, Bind.bind, Except.bind, pure, Except.pure]
  rfl

theorem proposerSlashingBytes_serialize (x : ProposerSlashing) :
    SszType.serialize x = .ok ⟨(proposerSlashingBytes x).toArray⟩ := by
  have hsigned : ∀ h : SignedBeaconBlockHeader, SszType.encode h =
      .ok ⟨(beaconBlockHeaderBytes h.message ++ h.signature.toList).toArray⟩ := signedHeaderBytes_serialize
  have hfixed : (SszType.desc SignedBeaconBlockHeader).isFixed = true := rfl
  unfold SszType.serialize SszType.encode
  simp only [instSszTypeProposerSlashing, SszType.container]
  simp [encodeStruct, SszFields.encodes, SszFields.descs, hsigned, hfixed,
    Serialization.Ssz.assemble, headWidth, headWidthFrom, bodyWidth, bodyWidthFrom, bodiesOfFrom,
    headOfFrom, ByteArray.emptyWithCapacity, ByteArray.size, proposerSlashingBytes,
    beaconBlockHeaderBytes_length, bytesPerOffset, Bind.bind, Except.bind, pure, Except.pure]
  rfl

theorem bitvector_encode (b : Bitvector 512) : SszType.encode b = .ok (packBits b.bits.toArray 64) := by
  show Serialization.Ssz.serialize (.bitVector 512) (.bits b.bits.toArray) = _
  unfold Serialization.Ssz.serialize
  simp
  rfl

theorem syncAggregateBytes_serialize (x : SyncAggregate Preset.mainnet) :
    SszType.serialize x = .ok ⟨(syncAggregateBytes x).toArray⟩ := by
  have hbits : ∀ b : Bitvector Preset.mainnet.SYNC_COMMITTEE_SIZE.toNat, SszType.encode b =
      .ok (packBits b.bits.toArray 64) := bitvector_encode
  have hbitsFixed : (SszType.desc (Bitvector Preset.mainnet.SYNC_COMMITTEE_SIZE.toNat)).isFixed = true := rfl
  have hsize : ∀ bits : Array Bool, (packBits bits 64).data.size = 64 := fun _ => by simp [packBits]
  have hsignature : ∀ v : Cryptography.Bls.BLSSignature, SszType.encode v = .ok ⟨v.toArray⟩ := fun _ => rfl
  have hsigFixed : (SszType.desc Cryptography.Bls.BLSSignature).isFixed = true := rfl
  unfold SszType.serialize SszType.encode
  simp only [instSszTypeSyncAggregate, SszType.container]
  simp [encodeStruct, SszFields.encodes, SszFields.descs, hbits, hbitsFixed, hsize, hsignature, hsigFixed,
    Serialization.Ssz.assemble, headWidth, headWidthFrom, bodyWidth, bodyWidthFrom, bodiesOfFrom,
    headOfFrom, ByteArray.emptyWithCapacity, ByteArray.size, -List.ofFn_succ,
    bytesPerOffset, Bind.bind, Except.bind, pure, Except.pure]
  apply ByteArray.ext
  apply Array.ext'
  simp [syncAggregateBytes, packBits, -List.ofFn_succ]
  rfl

/-- The SSZ encoding of a payload vote: the root, the slot, then one byte for each flag. -/
def payloadAttestationDataBytes (d : PayloadAttestationData) : List UInt8 :=
  d.beaconBlockRoot.toList ++ ((ByteOrder.toLE 8 d.slot.toNat).toList ++
    [if d.payloadPresent then 1 else 0, if d.blobDataAvailable then 1 else 0])

theorem payloadAttestationDataBytes_serialize (x : PayloadAttestationData) :
    SszType.serialize x = .ok ⟨(payloadAttestationDataBytes x).toArray⟩ := by
  have hbool : ∀ b : Bool, Serialization.Ssz.serialize Desc.bool (Value.bool b) = .ok ⟨#[if b then 1 else 0]⟩ :=
    fun b => by unfold Serialization.Ssz.serialize; rfl
  unfold SszType.serialize SszType.encode
  simp only [instSszTypePayloadAttestationData, SszType.container]
  simp [encodeStruct, SszFields.encodes, SszFields.descs, SszType.encode, SszType.encodeUint, SszType.desc,
    Serialization.Ssz.assemble, Desc.uint64, headWidth, headWidthFrom, bodyWidth, bodyWidthFrom, bodiesOfFrom,
    headOfFrom, Desc.isFixed, Desc.fixedSize, uintBytes, payloadAttestationDataBytes, bytesPerOffset, Bind.bind,
    Except.bind, pure, Except.pure, hbool]
  apply ByteArray.ext
  simp only [ByteArray.emptyWithCapacity]
  simp
  rfl

theorem payloadAttestationBytes_serialize (x : PayloadAttestation Preset.mainnet) :
    SszType.serialize x = .ok ⟨(payloadAttestationBytes x).toArray⟩ := by
  have hbits : ∀ b : PayloadTimelinessCommitteeBits Preset.mainnet, SszType.encode b =
      .ok (packBits b.bits.toArray 64) := bitvector_encode
  have hbitsFixed : (SszType.desc (PayloadTimelinessCommitteeBits Preset.mainnet)).isFixed = true := rfl
  have hsize : ∀ bits : Array Bool, (packBits bits 64).data.size = 64 := fun _ => by simp [packBits]
  have hdata : ∀ d : PayloadAttestationData, SszType.encode d = .ok ⟨(payloadAttestationDataBytes d).toArray⟩ :=
    payloadAttestationDataBytes_serialize
  have hdataFixed : (SszType.desc PayloadAttestationData).isFixed = true := rfl
  have hdataSize : ∀ d : PayloadAttestationData, (payloadAttestationDataBytes d).length = 42 := fun _ => by
    simp [payloadAttestationDataBytes]
  have hsignature : ∀ v : Cryptography.Bls.BLSSignature, SszType.encode v = .ok ⟨v.toArray⟩ := fun _ => rfl
  have hsigFixed : (SszType.desc Cryptography.Bls.BLSSignature).isFixed = true := rfl
  unfold SszType.serialize SszType.encode
  simp only [instSszTypePayloadAttestation, SszType.progressiveContainer]
  simp [encodeStruct, SszFields.encodes, SszFields.descs, hbits, hbitsFixed, hsize, hdata, hdataFixed, hdataSize,
    hsignature, hsigFixed, Serialization.Ssz.assemble, headWidth, headWidthFrom, bodyWidth, bodyWidthFrom,
    bodiesOfFrom, headOfFrom, ByteArray.emptyWithCapacity, ByteArray.size, -List.ofFn_succ,
    bytesPerOffset, Bind.bind, Except.bind, pure, Except.pure]
  apply ByteArray.ext
  apply Array.ext'
  simp [payloadAttestationBytes, payloadAttestationDataBytes, packBits, -List.ofFn_succ]
  rfl

/-- A list of fixed-size elements is written as its elements, one after another. -/
theorem forkList_fixed_encode {α : Type} [SszType α] {switch fork : Fork} {limit : Nat} {later : Option Nat} (f : α → List UInt8)
    (width : Nat) (hf : ∀ x : α, SszType.encode x = .ok ⟨(f x).toArray⟩) (hwidth : ∀ x, (f x).length = width)
    (hfixed : (SszType.desc α).isFixed = true) (l : ForkList switch fork α limit later)
    (hsize : width * l.data.size < 2 ^ 32) :
    SszType.encode l = .ok ⟨(l.data.toList.map f).flatten.toArray⟩ := by
  show (if (SszType.desc α).isFixed then SszType.encodeFixedElements l.data else _) = _
  simp only [hfixed, ↓reduceIte]
  unfold SszType.encodeFixedElements
  simp only [encodeElementsOnto_eq f hf l.data _ 0 _ rfl, List.drop_zero, Bind.bind, Except.bind]
  have hempty : ∀ n, (ByteArray.emptyWithCapacity n).data.toList = [] := fun _ => rfl
  simp only [hempty, List.nil_append, List.flatMap_def]
  have hlen : (⟨(l.data.toList.map f).flatten.toArray⟩ : ByteArray).size = width * l.data.size := by
    show (l.data.toList.map f).flatten.toArray.size = _
    rw [List.size_toArray, flatten_map_length f width hwidth, Array.length_toList]
  have hsmall : ¬ (width * l.data.size ≥ 2 ^ (8 * bytesPerOffset)) := by simp [bytesPerOffset]; omega
  simp only [hlen, hsmall, ↓reduceIte]
  rfl

theorem indicesBytes_encode {fork : Fork} {limit : Nat} {later : Option Nat} (l : ForkList .glamsterdam fork ValidatorIndex limit later)
    (hsize : l.data.size < 2 ^ 28) : SszType.encode l = .ok ⟨(indicesBytes l.data.toList).toArray⟩ :=
  forkList_fixed_encode (fun i : ValidatorIndex => (ByteOrder.toLE 8 i.toNat).toList) 8 (fun _ => rfl)
    (fun _ => by simp) rfl l (by omega)

theorem indexedAttestationBytes_serialize {fork : Fork} (x : IndexedAttestation Preset.mainnet fork)
    (hsize : x.attestingIndices.data.size < 2 ^ 28) :
    SszType.serialize x = .ok ⟨(indexedAttestationBytes x).toArray⟩ := by
  have hindices := indicesBytes_encode x.attestingIndices hsize
  have hindicesFixed : (SszType.desc (ForkList .glamsterdam fork ValidatorIndex
      (maxAttesters Preset.mainnet fork) (some (maxAttesters Preset.mainnet fork)))).isFixed = false := by
    show (if Fork.glamsterdam ≤ fork then _ else _ : Desc).isFixed = false
    split <;> rfl
  have hdata : ∀ d : AttestationData, SszType.encode d = .ok ⟨(attestationDataBytes d).toArray⟩ :=
    attestationDataBytes_serialize
  have hdataFixed : (SszType.desc AttestationData).isFixed = true := rfl
  have hsignature : ∀ v : Cryptography.Bls.BLSSignature, SszType.encode v = .ok ⟨v.toArray⟩ := fun _ => rfl
  have hsigFixed : (SszType.desc Cryptography.Bls.BLSSignature).isFixed = true := rfl
  unfold SszType.serialize SszType.encode
  unfold instSszTypeIndexedAttestation SszType.forkContainer
  split
  all_goals
    simp [SszType.progressiveContainer, SszType.container, encodeStruct, SszFields.encodes, SszFields.descs,
      hindices, hindicesFixed, hdata, hdataFixed,
      attestationDataBytes_length, indicesBytes_length, hsignature, hsigFixed, Serialization.Ssz.assemble, headWidth,
      headWidthFrom, bodyWidth, bodyWidthFrom, bodiesOfFrom, headOfFrom, ByteArray.emptyWithCapacity, ByteArray.size,
      bytesPerOffset, Bind.bind, Except.bind, pure, Except.pure]
    split
    · omega
    · refine congrArg Except.ok (ByteArray.ext ?_)
      apply Array.ext'
      simp [indexedAttestationBytes, uintBytes]
      rfl

theorem attesterSlashingBytes_serialize {fork : Fork} (x : AttesterSlashing Preset.mainnet fork)
    (hfirst : x.attestation1.attestingIndices.data.size < 2 ^ 27)
    (hsecond : x.attestation2.attestingIndices.data.size < 2 ^ 27) :
    SszType.serialize x = .ok ⟨(attesterSlashingBytes x).toArray⟩ := by
  have hone : SszType.encode x.attestation1 = .ok ⟨(indexedAttestationBytes x.attestation1).toArray⟩ :=
    indexedAttestationBytes_serialize x.attestation1 (by omega)
  have htwo : SszType.encode x.attestation2 = .ok ⟨(indexedAttestationBytes x.attestation2).toArray⟩ :=
    indexedAttestationBytes_serialize x.attestation2 (by omega)
  have hvariable : (SszType.desc (IndexedAttestation Preset.mainnet fork)).isFixed = false := by
    cases fork <;> rfl
  unfold SszType.serialize SszType.encode
  simp only [instSszTypeAttesterSlashing, SszType.container]
  simp [encodeStruct, SszFields.encodes, SszFields.descs, hone, htwo, hvariable, indexedAttestationBytes_length,
    Serialization.Ssz.assemble, headWidth, headWidthFrom, bodyWidth, bodyWidthFrom, bodiesOfFrom, headOfFrom,
    ByteArray.emptyWithCapacity, ByteArray.size, bytesPerOffset, Bind.bind, Except.bind, pure, Except.pure]
  split
  · omega
  · refine congrArg Except.ok (ByteArray.ext ?_)
    apply Array.ext'
    simp [attesterSlashingBytes, uintBytes, indexedAttestationBytes_length]
    rfl

theorem executionRequestsBytes_serialize {fork : Fork} (x : ExecutionRequests Preset.mainnet fork)
    (before : fork < .glamsterdam) :
    SszType.serialize x = .ok ⟨(executionRequestsBytes x.deposits.data.toList x.withdrawals.data.toList
      x.consolidations.data.toList).toArray⟩ := by
  have hdb : x.deposits.data.size ≤ 8192 := x.deposits.size_le before
  have hwb : x.withdrawals.data.size ≤ 16 := x.withdrawals.size_le before
  have hcb : x.consolidations.data.size ≤ 2 := x.consolidations.size_le before
  have hdl : ∀ r, (depositRequestBytes r).length = 192 := fun _ => by simp [depositRequestBytes]
  have hwl : ∀ r, (withdrawalRequestBytes r).length = 76 := fun _ => by simp [withdrawalRequestBytes]
  have hcl : ∀ r, (consolidationRequestBytes r).length = 116 := fun _ => by simp [consolidationRequestBytes]
  have hds := forkList_fixed_encode depositRequestBytes 192 depositRequestBytes_serialize hdl rfl x.deposits
    (by omega)
  have hws := forkList_fixed_encode withdrawalRequestBytes 76 withdrawalRequestBytes_serialize hwl rfl
    x.withdrawals (by omega)
  have hcs := forkList_fixed_encode consolidationRequestBytes 116 consolidationRequestBytes_serialize hcl rfl
    x.consolidations (by omega)
  have hnot : ¬ Fork.glamsterdam ≤ fork := Nat.not_le.mpr before
  have hvariable : ∀ {α : Type} [SszType α] (limit : Nat) (later : Option Nat),
      (SszType.desc (ForkList .glamsterdam fork α limit later)).isFixed = false := fun _ _ => by
    show (if Fork.glamsterdam ≤ fork then _ else _ : Desc).isFixed = false
    split <;> rfl
  unfold SszType.serialize SszType.encode
  unfold ExecutionRequests.instSszType SszType.forkContainer
  simp [hnot, SszType.container, encodeStruct, SszFields.encodes, SszFields.descs, hds, hws, hcs, hvariable,
    flatten_map_length _ _ hdl, flatten_map_length _ _ hwl, flatten_map_length _ _ hcl,
    Serialization.Ssz.assemble, headWidth, headWidthFrom, bodyWidth, bodyWidthFrom, bodiesOfFrom, headOfFrom,
    ByteArray.emptyWithCapacity, ByteArray.size, bytesPerOffset, Bind.bind, Except.bind, pure, Except.pure]
  split
  · omega
  · refine congrArg Except.ok (ByteArray.ext ?_)
    apply Array.ext'
    simp [executionRequestsBytes, uintBytes, flatten_map_length _ _ hdl, flatten_map_length _ _ hwl]
    rfl

theorem forkBitlist_encode {fork : Fork} {limit : Nat} {later : Option Nat} (b : ForkBitlist .glamsterdam fork limit later) :
    SszType.encode b = .ok (packBitsDelimited b.bits) := by
  show Serialization.Ssz.serialize (if Fork.glamsterdam ≤ fork then _ else _) (.bits b.bits) = _
  split
  · rename_i h
    have within := b.bound
    rw [forkLimit_of_switch h] at within
    unfold Serialization.Ssz.serialize
    rw [boundCheck_of_withinBound later _ within]
    rfl
  · rename_i h
    have hwithin := b.size_le (Nat.not_le.mp h)
    unfold Serialization.Ssz.serialize
    simp [hwithin]

theorem attestationBytes_serialize {fork : Fork} (x : Attestation Preset.mainnet fork) (electra : .pectra ≤ fork)
    (hsize : x.aggregationBits.bits.size < 2 ^ 32) :
    SszType.serialize x = .ok ⟨(attestationBytes x electra).toArray⟩ := by
  have hbits := forkBitlist_encode x.aggregationBits
  have hbitsVariable : (SszType.desc (ForkBitlist .glamsterdam fork (maxAttesters Preset.mainnet fork)
      (some (maxAttesters Preset.mainnet fork)))).isFixed = false := by
    show (if Fork.glamsterdam ≤ fork then _ else _ : Desc).isFixed = false
    split <;> rfl
  have hdata : ∀ d : AttestationData, SszType.encode d = .ok ⟨(attestationDataBytes d).toArray⟩ :=
    attestationDataBytes_serialize
  have hdataFixed : (SszType.desc AttestationData).isFixed = true := rfl
  have hsignature : ∀ v : Cryptography.Bls.BLSSignature, SszType.encode v = .ok ⟨v.toArray⟩ := fun _ => rfl
  have hsigFixed : (SszType.desc Cryptography.Bls.BLSSignature).isFixed = true := rfl
  have hcommittee : ∀ c : Bitvector Preset.mainnet.MAX_COMMITTEES_PER_SLOT.toNat,
      SszType.encode c = .ok (packBits c.bits.toArray 8) := fun c => by
    show Serialization.Ssz.serialize (.bitVector 64) (.bits c.bits.toArray) = _
    unfold Serialization.Ssz.serialize
    simp
    rfl
  have hcommitteeFixed : (SszType.desc (Bitvector Preset.mainnet.MAX_COMMITTEES_PER_SLOT.toNat)).isFixed = true :=
    rfl
  obtain ⟨tail, htail⟩ : ∃ tail : List UInt8, packBitsDelimited x.aggregationBits.bits = ⟨tail.toArray⟩ :=
    ⟨(packBitsDelimited x.aggregationBits.bits).data.toList, rfl⟩
  have htailLength : tail.length = (x.aggregationBits.bits.size + 8) / 8 := by
    have h := congrArg (fun b : ByteArray => b.data.toList.length) htail
    simpa [packBitsDelimited_toList] using h.symm
  rw [htail] at hbits
  have hrhs : attestationBytes x electra = (ByteOrder.toLE 4 236).toList ++ attestationDataBytes x.data ++
      x.signature.toList ++ committeeBitsBytes (x.committeeBits electra) ++ tail := by
    simp [attestationBytes, htail]
  rw [hrhs]
  unfold SszType.serialize SszType.encode
  unfold Attestation.instSszType SszType.forkContainer
  split
  all_goals
    simp [electra, htailLength, SszType.progressiveContainer, SszType.container, encodeStruct, SszFields.encodes,
      SszFields.descs, hbits, hbitsVariable, hdata, hdataFixed, hsignature, hsigFixed, hcommittee, hcommitteeFixed,
      attestationDataBytes_length, Serialization.Ssz.assemble, headWidth, headWidthFrom, bodyWidth, bodyWidthFrom,
      bodiesOfFrom, headOfFrom, ByteArray.emptyWithCapacity, ByteArray.size, bytesPerOffset, Bind.bind, Except.bind,
      pure, Except.pure, packBits]
    split
    · omega
    · refine congrArg Except.ok (ByteArray.ext ?_)
      apply Array.ext'
      simp [uintBytes, committeeBitsBytes]
      rfl

end LeanLh.Spec
