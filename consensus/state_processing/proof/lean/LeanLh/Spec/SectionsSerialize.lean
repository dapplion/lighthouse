module

public import LeanLh.Spec.ExecutionRequests
public import LeanLh.Spec.Lemmas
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
# Bounds on the bits and indices of a block before Gloas

Source: `Refines/SectionsSerialize.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

theorem maxAttesters_le (fork : Fork) : maxAttesters Preset.mainnet fork ≤ 131072 := by
  unfold maxAttesters
  split <;> decide

variable {fork : Fork}

theorem attestation_bits_before (before : fork < .glamsterdam) (a : Attestation Preset.mainnet fork) :
    a.aggregationBits.bits.size ≤ 131072 :=
  Nat.le_trans (a.aggregationBits.size_le before) (maxAttesters_le fork)

theorem slashing_indices_before (before : fork < .glamsterdam) (x : AttesterSlashing Preset.mainnet fork) :
    x.attestation1.attestingIndices.data.size ≤ 131072 ∧ x.attestation2.attestingIndices.data.size ≤ 131072 :=
  ⟨Nat.le_trans (x.attestation1.attestingIndices.size_le before) (maxAttesters_le fork),
    Nat.le_trans (x.attestation2.attestingIndices.size_le before) (maxAttesters_le fork)⟩

theorem progressiveList_fixed_encode {α : Type} [SszType α] (f : α → List UInt8) (width : Nat)
    (hf : ∀ x : α, SszType.encode x = .ok ⟨(f x).toArray⟩) (hwidth : ∀ x, (f x).length = width)
    (hfixed : (SszType.desc α).isFixed = true) (l : ProgressiveList α) (hsize : width * l.data.size < 2 ^ 32) :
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

end LeanLh.Spec
