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
# The SSZ encoding of a signed bid

Source: `Refines/ParentSections.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

theorem bid_size {fork : Fork} (bid : ExecutionPayloadBid Preset.mainnet fork) {e : ByteArray}
    (h : SszType.encode bid = .ok e) : 32 ≤ e.size := by
  have hstruct : encodeStruct (bid.parentBlockHash, bid.parentBlockRoot, bid.blockHash, bid.prevRandao,
      bid.feeRecipient, bid.gasLimit, bid.builderIndex, bid.slot, bid.value, bid.executionPayment,
      bid.blobKzgCommitments, bid.executionRequestsRoot, bid.inclusionListBits) = .ok e := h
  unfold encodeStruct at hstruct
  cases hencodes : SszFields.encodes (bid.parentBlockHash, bid.parentBlockRoot, bid.blockHash, bid.prevRandao,
      bid.feeRecipient, bid.gasLimit, bid.builderIndex, bid.slot, bid.value, bid.executionPayment,
      bid.blobKzgCommitments, bid.executionRequestsRoot, bid.inclusionListBits) with
  | error err => simp [hencodes, Bind.bind, Except.bind] at hstruct
  | ok l =>
    simp only [hencodes, Bind.bind, Except.bind] at hstruct
    obtain ⟨e1, rest, h1, -, rfl⟩ := encodes_prod hencodes
    obtain rfl : e1 = ⟨bid.parentBlockHash.toArray⟩ :=
      (Except.ok.inj ((show SszType.encode bid.parentBlockHash = .ok ⟨_⟩ from rfl).symm.trans h1)).symm
    obtain ⟨flags, hflags⟩ : ∃ flags, Serialization.Ssz.assemble (true :: flags)
        (⟨bid.parentBlockHash.toArray⟩ :: rest) = .ok e := ⟨_, hstruct⟩
    have hsize := assemble_size _ _ hflags
    simp only [List.zipWith_cons_cons, headLength] at hsize
    simp at hsize
    omega

theorem bid_head {fork : Fork} (bid : ExecutionPayloadBid Preset.mainnet fork) {e : ByteArray}
    (h : SszType.encode bid = .ok e) : e.data.toList.take 32 = bid.parentBlockHash.toList := by
  have hstruct : encodeStruct (bid.parentBlockHash, bid.parentBlockRoot, bid.blockHash, bid.prevRandao,
      bid.feeRecipient, bid.gasLimit, bid.builderIndex, bid.slot, bid.value, bid.executionPayment,
      bid.blobKzgCommitments, bid.executionRequestsRoot, bid.inclusionListBits) = .ok e := h
  unfold encodeStruct at hstruct
  cases hencodes : SszFields.encodes (bid.parentBlockHash, bid.parentBlockRoot, bid.blockHash, bid.prevRandao,
      bid.feeRecipient, bid.gasLimit, bid.builderIndex, bid.slot, bid.value, bid.executionPayment,
      bid.blobKzgCommitments, bid.executionRequestsRoot, bid.inclusionListBits) with
  | error err => simp [hencodes, Bind.bind, Except.bind] at hstruct
  | ok l =>
    simp only [hencodes, Bind.bind, Except.bind] at hstruct
    obtain ⟨e1, rest, h1, -, rfl⟩ := encodes_prod hencodes
    obtain rfl : e1 = ⟨bid.parentBlockHash.toArray⟩ :=
      (Except.ok.inj ((show SszType.encode bid.parentBlockHash = .ok ⟨_⟩ from rfl).symm.trans h1)).symm
    obtain ⟨flags, hflags⟩ : ∃ flags, Serialization.Ssz.assemble (true :: flags)
        (⟨bid.parentBlockHash.toArray⟩ :: rest) = .ok e := ⟨_, hstruct⟩
    have hlayout := assemble_layout _ _ hflags
    simp only [List.zipWith_cons_cons, partsHead, List.append_assoc] at hlayout
    rw [hlayout]
    have htake : ∀ (s r : List UInt8), s.length = 32 → (s ++ r).take 32 = s := fun s r hs => by
      rw [← hs]
      simp
    exact htake _ _ (by simp)

/-- An encoded signed bid is the offset 100, the signature, then the encoded bid. -/
theorem signedBid_layout {fork : Fork} (signed : SignedExecutionPayloadBid Preset.mainnet fork) {e : ByteArray}
    (h : SszType.encode signed = .ok e) :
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
        (ExecutionPayloadBid Preset.mainnet fork × Cryptography.Bls.BLSSignature)) = [false, true] := by
      cases fork <;> rfl
    rw [hflags] at hstruct
    have hlayout := assemble_layout _ _ hstruct
    refine ⟨message, h1, ?_⟩
    simp [headLength, partsHead, partsBodies] at hlayout
    exact hlayout

/-- An encoded signed bid holds an offset, a signature and at least the first field of the bid. -/
theorem signedBid_size {fork : Fork} (signed : SignedExecutionPayloadBid Preset.mainnet fork) {e : ByteArray}
    (h : SszType.encode signed = .ok e) : 132 ≤ e.size := by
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
        (ExecutionPayloadBid Preset.mainnet fork × Cryptography.Bls.BLSSignature)) = [false, true] := by
      cases fork <;> rfl
    rw [hflags] at hstruct
    have hsize := assemble_size _ _ hstruct
    have hmessage := bid_size signed.message h1
    simp [headLength, partsBodies] at hsize
    simp only [ByteArray.size] at hmessage hsize ⊢
    omega

end LeanLh.Spec
