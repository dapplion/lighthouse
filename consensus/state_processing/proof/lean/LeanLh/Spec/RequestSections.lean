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
# The SSZ encoding of the requests of a Gloas block

Source: `Refines/RequestSections.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

set_option maxRecDepth 4000 in
/-- The bytes of serialized Gloas execution requests: five offsets, then the five lists. -/
theorem gloas_requests_layout {bf : Fork} (gloas : .glamsterdam ≤ bf) (before : bf < .hegota)
    (requests : ExecutionRequests Preset.mainnet bf) {out : ByteArray}
    (h : SszType.serialize requests = .ok out) :
    ∃ ds ws cs bds bes : ByteArray,
      SszType.encode requests.deposits = .ok ds ∧ SszType.encode requests.withdrawals = .ok ws ∧
      SszType.encode requests.consolidations = .ok cs ∧
      SszType.encode (requests.builderDeposits gloas) = .ok bds ∧
      SszType.encode (requests.builderExits gloas) = .ok bes ∧
      out.data.toList = partsHead 20 [(false, ds.data.toList), (false, ws.data.toList), (false, cs.data.toList),
        (false, bds.data.toList), (false, bes.data.toList)] ++
        (ds.data.toList ++ ws.data.toList ++ cs.data.toList ++ bds.data.toList ++ bes.data.toList) ∧
      out.data.toList.length < 2 ^ 32 := by
  cases bf <;> try first | exact absurd gloas (by decide) | exact absurd before (by decide)
  ·
    have hstruct : encodeStruct (requests.deposits, requests.withdrawals, requests.consolidations,
        requests.builderDeposits, requests.builderExits) = .ok out := h
    unfold encodeStruct at hstruct
    cases hencodes : SszFields.encodes (requests.deposits, requests.withdrawals, requests.consolidations,
        requests.builderDeposits, requests.builderExits) with
    | error err => simp [hencodes, Bind.bind, Except.bind] at hstruct
    | ok l =>
      simp only [hencodes, Bind.bind, Except.bind] at hstruct
      obtain ⟨ds, r1, h1, hr1, rfl⟩ := encodes_prod hencodes
      obtain ⟨ws, r2, h2, hr2, rfl⟩ := encodes_prod hr1
      obtain ⟨cs, r3, h3, hr3, rfl⟩ := encodes_prod hr2
      obtain ⟨bds, r4, h4, hr4, rfl⟩ := encodes_present (by decide) hr3
      obtain ⟨bes, h5, rfl⟩ := encodes_present_last (by decide) hr4
      have hlayout := assemble_parts [(false, ds.data.toList), (false, ws.data.toList), (false, cs.data.toList),
        (false, bds.data.toList), (false, bes.data.toList)] (out := out) hstruct
      simp only [headLength, partsBodies, List.append_nil] at hlayout
      refine ⟨ds, ws, cs, bds, bes, h1, h2, h3, h4, h5, ?_, ?_⟩
      · simpa using hlayout.1
      · rw [hlayout.1]
        simpa [partsHead_length, headLength] using hlayout.2

end LeanLh.Spec
