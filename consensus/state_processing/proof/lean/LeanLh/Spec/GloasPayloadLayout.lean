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
# The SSZ encoding of a Gloas payload

Source: `Refines/GloasPayloadLayout.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

/-- The 540-byte fixed part of an encoded Gloas payload, given the sizes of its first three variable fields. -/
def gloasPayloadFixedBytes {fork : Fork} (gloas : .glamsterdam ≤ fork) (p : ExecutionPayload Preset.mainnet fork)
    (extra transactions withdrawals : Nat) : List UInt8 :=
  (p.parentHash.toList ++
        (p.feeRecipient.toList ++
        (p.stateRoot.toList ++
        (p.receiptsRoot.toList ++
        (p.logsBloom.toList ++
        (p.prevRandao.toList ++
        ((ByteOrder.toLE 8 p.blockNumber.toNat).toList ++
        ((ByteOrder.toLE 8 p.gasLimit.toNat).toList ++
        ((ByteOrder.toLE 8 p.gasUsed.toNat).toList ++
        ((ByteOrder.toLE 8 p.timestamp.toNat).toList ++
        ((ByteOrder.toLE 4 540).toList ++
        ((ByteOrder.toLE 32 p.baseFeePerGas.toNat).toList ++
        (p.blockHash.toList ++
        ((ByteOrder.toLE 4 (540 + extra)).toList ++
        ((ByteOrder.toLE 4 (540 + extra + transactions)).toList ++
        ((ByteOrder.toLE 8 (p.blobGasUsed (Nat.le_trans (by decide) gloas)).toNat).toList ++
        ((ByteOrder.toLE 8 (p.excessBlobGas (Nat.le_trans (by decide) gloas)).toNat).toList ++
        ((ByteOrder.toLE 4 (540 + extra + transactions + withdrawals)).toList ++
        (ByteOrder.toLE 8 (p.slotNumber gloas).toNat).toList))))))))))))))))))

theorem gloasPayloadFixedBytes_length {fork : Fork} (gloas : .glamsterdam ≤ fork)
    (p : ExecutionPayload Preset.mainnet fork) (extra transactions withdrawals : Nat) :
    (gloasPayloadFixedBytes gloas p extra transactions withdrawals).length = 540 := by
  simp [gloasPayloadFixedBytes]
  rfl

set_option maxHeartbeats 2000000 in
/-- An encoded Gloas payload is its fixed part, then its four variable fields. -/
theorem gloas_payload_layout {fork : Fork} (gloas : .glamsterdam ≤ fork)
    (p : ExecutionPayload Preset.mainnet fork) {e : ByteArray} (h : SszType.encode p = .ok e) :
    ∃ ed tx ws bal : ByteArray, SszType.encode (p.withdrawals (Nat.le_trans (by decide) gloas)) = .ok ws ∧
      e.data.toList = gloasPayloadFixedBytes gloas p ed.data.toList.length tx.data.toList.length
        ws.data.toList.length ++ (ed.data.toList ++ (tx.data.toList ++ (ws.data.toList ++ bal.data.toList))) ∧
      e.data.toList.length < 2 ^ 32 := by
  cases fork <;> try exact absurd gloas (by decide)
  all_goals
    have hstruct : encodeStruct (p.parentHash, p.feeRecipient, p.stateRoot, p.receiptsRoot, p.logsBloom,
        p.prevRandao, p.blockNumber, p.gasLimit, p.gasUsed, p.timestamp, p.extraData, p.baseFeePerGas,
        p.blockHash, p.transactions, p.withdrawals, p.blobGasUsed, p.excessBlobGas, p.blockAccessList,
        p.slotNumber) = .ok e := h
    unfold encodeStruct at hstruct
    cases hencodes : SszFields.encodes (p.parentHash, p.feeRecipient, p.stateRoot, p.receiptsRoot, p.logsBloom,
        p.prevRandao, p.blockNumber, p.gasLimit, p.gasUsed, p.timestamp, p.extraData, p.baseFeePerGas,
        p.blockHash, p.transactions, p.withdrawals, p.blobGasUsed, p.excessBlobGas, p.blockAccessList,
        p.slotNumber) with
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
      obtain ⟨ed, r11, h11, hr11, rfl⟩ := encodes_prod hr10
      obtain ⟨e12, r12, h12, hr12, rfl⟩ := encodes_prod hr11
      obtain ⟨e13, r13, h13, hr13, rfl⟩ := encodes_prod hr12
      obtain ⟨tx, r14, h14, hr14, rfl⟩ := encodes_prod hr13
      obtain ⟨ws, r15, h15, hr15, rfl⟩ := encodes_present (by decide) hr14
      obtain ⟨e16, r16, h16, hr16, rfl⟩ := encodes_present (by decide) hr15
      obtain ⟨e17, r17, h17, hr17, rfl⟩ := encodes_present (by decide) hr16
      obtain ⟨bal, r18, h18, hr18, rfl⟩ := encodes_present (by decide) hr17
      obtain ⟨e19, h19, rfl⟩ := encodes_present_last (by decide) hr18
      obtain rfl : e1 = ⟨p.parentHash.toArray⟩ :=
        (Except.ok.inj ((show SszType.encode p.parentHash = .ok ⟨_⟩ from rfl).symm.trans h1)).symm
      obtain rfl : e2 = ⟨p.feeRecipient.toArray⟩ :=
        (Except.ok.inj ((show SszType.encode p.feeRecipient = .ok ⟨_⟩ from rfl).symm.trans h2)).symm
      obtain rfl : e3 = ⟨p.stateRoot.toArray⟩ :=
        (Except.ok.inj ((show SszType.encode p.stateRoot = .ok ⟨_⟩ from rfl).symm.trans h3)).symm
      obtain rfl : e4 = ⟨p.receiptsRoot.toArray⟩ :=
        (Except.ok.inj ((show SszType.encode p.receiptsRoot = .ok ⟨_⟩ from rfl).symm.trans h4)).symm
      obtain rfl : e5 = ⟨p.logsBloom.toArray⟩ :=
        (Except.ok.inj ((show SszType.encode p.logsBloom = .ok ⟨_⟩ from rfl).symm.trans h5)).symm
      obtain rfl : e6 = ⟨p.prevRandao.toArray⟩ :=
        (Except.ok.inj ((show SszType.encode p.prevRandao = .ok ⟨_⟩ from rfl).symm.trans h6)).symm
      obtain rfl : e7 = ⟨(ByteOrder.toLE 8 p.blockNumber.toNat).toArray⟩ :=
        (Except.ok.inj ((show SszType.encode p.blockNumber = .ok ⟨_⟩ from rfl).symm.trans h7)).symm
      obtain rfl : e8 = ⟨(ByteOrder.toLE 8 p.gasLimit.toNat).toArray⟩ :=
        (Except.ok.inj ((show SszType.encode p.gasLimit = .ok ⟨_⟩ from rfl).symm.trans h8)).symm
      obtain rfl : e9 = ⟨(ByteOrder.toLE 8 p.gasUsed.toNat).toArray⟩ :=
        (Except.ok.inj ((show SszType.encode p.gasUsed = .ok ⟨_⟩ from rfl).symm.trans h9)).symm
      obtain rfl : e10 = ⟨(ByteOrder.toLE 8 p.timestamp.toNat).toArray⟩ :=
        (Except.ok.inj ((show SszType.encode p.timestamp = .ok ⟨_⟩ from rfl).symm.trans h10)).symm
      obtain rfl : e12 = ⟨(ByteOrder.toLE 32 p.baseFeePerGas.toNat).toArray⟩ :=
        (Except.ok.inj ((show SszType.encode p.baseFeePerGas = .ok ⟨_⟩ from rfl).symm.trans h12)).symm
      obtain rfl : e13 = ⟨p.blockHash.toArray⟩ :=
        (Except.ok.inj ((show SszType.encode p.blockHash = .ok ⟨_⟩ from rfl).symm.trans h13)).symm
      obtain rfl : e16 = ⟨(ByteOrder.toLE 8 (p.blobGasUsed (by decide)).toNat).toArray⟩ :=
        (Except.ok.inj ((show SszType.encode (p.blobGasUsed (by decide)) = .ok ⟨_⟩ from rfl).symm.trans h16)).symm
      obtain rfl : e17 = ⟨(ByteOrder.toLE 8 (p.excessBlobGas (by decide)).toNat).toArray⟩ :=
        (Except.ok.inj ((show SszType.encode (p.excessBlobGas (by decide)) = .ok ⟨_⟩ from rfl).symm.trans h17)).symm
      obtain rfl : e19 = ⟨(ByteOrder.toLE 8 (p.slotNumber (by decide)).toNat).toArray⟩ :=
        (Except.ok.inj ((show SszType.encode (p.slotNumber (by decide)) = .ok ⟨_⟩ from rfl).symm.trans h19)).symm
      generalize hfl : List.map Desc.isFixed _ = flags at hstruct
      obtain rfl : flags = [true, true, true, true, true, true, true, true, true, true, false, true, true, false,
          false, true, true, false, true] := by
        rw [← hfl]
        rfl
      have hsmall := assemble_small _ _ hstruct
      have hlayout := assemble_layout _ _ hstruct
      simp only [List.zipWith_cons_cons, List.zipWith_nil_right, headLength, partsBodies, partsHead,
        List.append_nil, Array.length_toList, Vector.size_toArray]
        at hlayout
      refine ⟨ed, tx, ws, bal, h15, ?_, hsmall⟩
      rw [hlayout]
      unfold gloasPayloadFixedBytes
      repeat rw [List.append_assoc]
      rfl

end LeanLh.Spec
