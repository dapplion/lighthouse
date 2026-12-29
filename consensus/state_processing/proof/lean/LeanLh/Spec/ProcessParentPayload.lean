module

public import LeanLh.Spec.HeaderFrame
public import LeanLh.Spec.Lemmas
public import EthLib.Base.Proofs.ByteOrder
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Containers.Misc
public import EthLib.Consensus.Proofs.ForkSchedule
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
public import EthLib.Consensus.Transition.ParentPayload
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# The payload of the parent with too many requests, or with room

`ParentRoom` says that the requests apply without an arithmetic error.

Source: `Refines/ProcessParentPayload.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

theorem applyParentExecutionPayloadAt_over {fork : Fork} (config : Config) (checks : SignatureChecks)
    (s : BeaconState Preset.mainnet fork) (gloas : .glamsterdam ≤ fork) (requests : ExecutionRequests Preset.mainnet fork)
    (hover : ¬ (requests.withdrawals.data.size ≤ 16 ∧ requests.consolidations.data.size ≤ 2 ∧
      (requests.builderDeposits gloas).data.size ≤ 64 ∧ (requests.builderExits gloas).data.size ≤ 16))
    (parentSlot : Consensus.Slot) :
    ∃ err, applyParentExecutionPayloadAt config checks s gloas requests parentSlot = .error err := by
  have h1 : Preset.mainnet.MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD.toNat = 16 := by decide
  have h2 : Preset.mainnet.MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD.toNat = 2 := by decide
  have h3 : Preset.mainnet.MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD.toNat = 64 := by decide
  have h4 : Preset.mainnet.MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD.toNat = 16 := by decide
  unfold applyParentExecutionPayloadAt checkCount
  simp only [bind, Except.bind, ensure, h1, h2, h3, h4]
  by_cases a : requests.withdrawals.data.size ≤ 16
  · by_cases b : requests.consolidations.data.size ≤ 2
    · by_cases c : (requests.builderDeposits gloas).data.size ≤ 64
      · have d : ¬ (requests.builderExits gloas).data.size ≤ 16 := fun d => hover ⟨a, b, c, d⟩
        simp only [a, b, c, d, ↓reduceIte]
        exact ⟨_, rfl⟩
      · simp only [a, b, c, ↓reduceIte]
        exact ⟨_, rfl⟩
    · simp only [a, b, ↓reduceIte]
      exact ⟨_, rfl⟩
  · simp only [a, ↓reduceIte]
    exact ⟨_, rfl⟩

open EthLib.Base.Uint64

variable {fork : Fork}

/-- The spec applies the requests of a full parent without an arithmetic error. -/
def ParentRoom (config : Config) (checks : SignatureChecks) (s : BeaconState Preset.mainnet fork)
    (gloas : .glamsterdam ≤ fork) (body : BeaconBlockBody Preset.mainnet fork) (parentSlot : Consensus.Slot) : Prop :=
  (body.signedExecutionPayloadBid gloas).message.parentBlockHash = (s.latestExecutionPayloadBid gloas).blockHash →
  (body.parentExecutionRequests gloas).withdrawals.data.size ≤ 16 →
  (body.parentExecutionRequests gloas).consolidations.data.size ≤ 2 →
  ((body.parentExecutionRequests gloas).builderDeposits gloas).data.size ≤ 64 →
  ((body.parentExecutionRequests gloas).builderExits gloas).data.size ≤ 16 →
  ∃ after, applyParentExecutionPayloadAt config checks s gloas (body.parentExecutionRequests gloas) parentSlot =
    .ok after

end LeanLh.Spec
