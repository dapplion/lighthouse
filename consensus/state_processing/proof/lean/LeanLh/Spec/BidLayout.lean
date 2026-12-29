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
# The SSZ encoding of a bid

Source: `Refines/BidLayout.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

/-- The fixed part of an encoded bid, with the offset 224 of its commitments. -/
def bidFixedBytes {fork : Fork} (bid : ExecutionPayloadBid Preset.mainnet fork) : List UInt8 :=
  bid.parentBlockHash.toList ++ (bid.parentBlockRoot.toList ++ (bid.blockHash.toList ++ (bid.prevRandao.toList ++
    (bid.feeRecipient.toList ++ ((ByteOrder.toLE 8 bid.gasLimit.toNat).toList ++
    ((ByteOrder.toLE 8 bid.builderIndex.toNat).toList ++ ((ByteOrder.toLE 8 bid.slot.toNat).toList ++
    ((ByteOrder.toLE 8 bid.value.toNat).toList ++ ((ByteOrder.toLE 8 bid.executionPayment.toNat).toList ++
    ((ByteOrder.toLE 4 224).toList ++ bid.executionRequestsRoot.toList))))))))))

theorem bidFixedBytes_length {fork : Fork} (bid : ExecutionPayloadBid Preset.mainnet fork) :
    (bidFixedBytes bid).length = 224 := by
  simp [bidFixedBytes]

/-- An encoded Gloas bid is its fixed part, then its encoded commitments. -/
theorem bid_layout {bf : Fork} (gloas : .glamsterdam ≤ bf) (before : bf < .hegota)
    (bid : ExecutionPayloadBid Preset.mainnet bf) {e : ByteArray} (h : SszType.encode bid = .ok e) :
    ∃ cs : ByteArray, SszType.encode bid.blobKzgCommitments = .ok cs ∧
      e.data.toList = bidFixedBytes bid ++ cs.data.toList ∧ e.data.toList.length < 2 ^ 32 := by
  cases bf <;> try first | exact absurd gloas (by decide) | exact absurd before (by decide)
  ·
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
      obtain ⟨e1, r1, h1, hr1, rfl⟩ := encodes_prod hencodes
      obtain ⟨e2, r2, h2, hr2, rfl⟩ := encodes_prod hr1
      obtain ⟨e3, r3, h3, hr3, rfl⟩ := encodes_prod hr2
      obtain ⟨e4, r4, h4, hr4, rfl⟩ := encodes_prod hr3
      obtain ⟨e5, r5, h5, hr5, rfl⟩ := encodes_prod hr4
      obtain ⟨e6, r6, h6, hr6, rfl⟩ := encodes_prod hr5
      obtain ⟨e7, r7, h7, hr7, rfl⟩ := encodes_prod hr6
      obtain ⟨e8, r8, h8, hr8, rfl⟩ := encodes_prod hr7
      obtain ⟨e9, r9, h9, hr9, rfl⟩ := encodes_prod hr8
      obtain ⟨e10, r10, h10, hr10, rfl⟩ := encodes_prod hr9
      obtain ⟨cs, r11, h11, hr11, rfl⟩ := encodes_prod hr10
      obtain ⟨e12, r12, h12, hr12, rfl⟩ := encodes_prod hr11
      obtain rfl := encodes_absent_last (by decide) hr12
      obtain rfl : e1 = ⟨bid.parentBlockHash.toArray⟩ :=
        (Except.ok.inj ((show SszType.encode bid.parentBlockHash = .ok ⟨_⟩ from rfl).symm.trans h1)).symm
      obtain rfl : e2 = ⟨bid.parentBlockRoot.toArray⟩ :=
        (Except.ok.inj ((show SszType.encode bid.parentBlockRoot = .ok ⟨_⟩ from rfl).symm.trans h2)).symm
      obtain rfl : e3 = ⟨bid.blockHash.toArray⟩ :=
        (Except.ok.inj ((show SszType.encode bid.blockHash = .ok ⟨_⟩ from rfl).symm.trans h3)).symm
      obtain rfl : e4 = ⟨bid.prevRandao.toArray⟩ :=
        (Except.ok.inj ((show SszType.encode bid.prevRandao = .ok ⟨_⟩ from rfl).symm.trans h4)).symm
      obtain rfl : e5 = ⟨bid.feeRecipient.toArray⟩ :=
        (Except.ok.inj ((show SszType.encode bid.feeRecipient = .ok ⟨_⟩ from rfl).symm.trans h5)).symm
      obtain rfl : e6 = ⟨(ByteOrder.toLE 8 bid.gasLimit.toNat).toArray⟩ :=
        (Except.ok.inj ((show SszType.encode bid.gasLimit = .ok ⟨_⟩ from rfl).symm.trans h6)).symm
      obtain rfl : e7 = ⟨(ByteOrder.toLE 8 bid.builderIndex.toNat).toArray⟩ :=
        (Except.ok.inj ((show SszType.encode bid.builderIndex = .ok ⟨_⟩ from rfl).symm.trans h7)).symm
      obtain rfl : e8 = ⟨(ByteOrder.toLE 8 bid.slot.toNat).toArray⟩ :=
        (Except.ok.inj ((show SszType.encode bid.slot = .ok ⟨_⟩ from rfl).symm.trans h8)).symm
      obtain rfl : e9 = ⟨(ByteOrder.toLE 8 bid.value.toNat).toArray⟩ :=
        (Except.ok.inj ((show SszType.encode bid.value = .ok ⟨_⟩ from rfl).symm.trans h9)).symm
      obtain rfl : e10 = ⟨(ByteOrder.toLE 8 bid.executionPayment.toNat).toArray⟩ :=
        (Except.ok.inj ((show SszType.encode bid.executionPayment = .ok ⟨_⟩ from rfl).symm.trans h10)).symm
      obtain rfl : e12 = ⟨bid.executionRequestsRoot.toArray⟩ :=
        (Except.ok.inj ((show SszType.encode bid.executionRequestsRoot = .ok ⟨_⟩ from rfl).symm.trans h12)).symm
      have hlayout := assemble_parts [(true, bid.parentBlockHash.toList), (true, bid.parentBlockRoot.toList),
        (true, bid.blockHash.toList), (true, bid.prevRandao.toList), (true, bid.feeRecipient.toList),
        (true, (ByteOrder.toLE 8 bid.gasLimit.toNat).toList), (true, (ByteOrder.toLE 8 bid.builderIndex.toNat).toList),
        (true, (ByteOrder.toLE 8 bid.slot.toNat).toList), (true, (ByteOrder.toLE 8 bid.value.toNat).toList),
        (true, (ByteOrder.toLE 8 bid.executionPayment.toNat).toList), (false, cs.data.toList),
        (true, bid.executionRequestsRoot.toList)] (out := e) hstruct
      simp only [headLength, partsBodies, partsHead, List.append_nil, Vector.length_toList] at hlayout
      refine ⟨cs, h11, ?_, ?_⟩
      · rw [hlayout.1]
        simp [bidFixedBytes]
      · rw [hlayout.1]
        have := hlayout.2
        simp at this ⊢
        omega

theorem bid_eq {fork : Fork} (m : ExecutionPayloadBid Preset.mainnet fork) (hnot : ¬ .hegota ≤ fork)
    {a b c d : Root} {e : ExecutionAddress} {f g i j k : UInt64}
    {l : BlobKZGCommitments Preset.mainnet fork} {r : Root} {bits : Since .hegota fork (InclusionListBits Preset.mainnet)}
    (ha : a = m.parentBlockHash) (hb : b = m.parentBlockRoot) (hc : c = m.blockHash) (hd : d = m.prevRandao)
    (he : e = m.feeRecipient) (hf : f = m.gasLimit) (hg : g = m.builderIndex) (hi : i = m.slot)
    (hj : j = m.value) (hk : k = m.executionPayment) (hl : l = m.blobKzgCommitments)
    (hr : r = m.executionRequestsRoot) :
    ({ parentBlockHash := a, parentBlockRoot := b, blockHash := c, prevRandao := d, feeRecipient := e,
       gasLimit := f, builderIndex := g, slot := i, value := j, executionPayment := k, blobKzgCommitments := l,
       executionRequestsRoot := r, inclusionListBits := bits } : ExecutionPayloadBid Preset.mainnet fork) = m := by
  subst ha hb hc hd he hf hg hi hj hk hl hr
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, bits'⟩ := m
  congr
  funext present
  exact absurd present hnot

theorem segment (L pre s post : List UInt8) (o n : Nat) (h : L = pre ++ (s ++ post)) (ho : pre.length = o)
    (hn : s.length = n) : (L.drop o).take n = s := by
  subst h ho hn
  rw [List.drop_left, List.take_left]

end LeanLh.Spec
