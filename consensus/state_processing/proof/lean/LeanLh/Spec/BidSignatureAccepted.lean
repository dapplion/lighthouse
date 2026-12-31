module

public import LeanLh.Spec.Bid
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.ListShuffle
public import EthLib.Base.Proofs.ByteOrder
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Containers.Bid
public import EthLib.Consensus.Proofs.Containers.Misc
public import EthLib.Consensus.Proofs.Containers.State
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
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# A bid under checks that accept each signature

Source: `Refines/BidSignatureAccepted.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

/-- A bid can be hashed when the count of its blob commitments fits 256 bits. -/
theorem bid_sized {fork : Fork} (message : ExecutionPayloadBid Preset.mainnet fork)
    (count : message.blobKzgCommitments.data.size < 2 ^ 256) : SszType.Sized message := by
  cases fork
  all_goals
    unfold SszType.Sized SszType.desc SszType.toValue ExecutionPayloadBid.instSszType SszType.progressiveContainer
    refine .progressiveContainer fun pair mem => ?_
    simp +decide [SszFields.descs, SszFields.toValues] at mem
    casesm* _ ∨ _
    all_goals subst mem
    all_goals first
      | exact SszType.sized_of_countsBounded (by decide) _
      | refine .progressiveList (by simpa using count) fun value mem => ?_
        obtain ⟨commitment, -, rfl⟩ := List.mem_map.1 mem
        exact SszType.sized_of_countsBounded (by decide) commitment

/-- Checks that accept every signature accept a bid whose builder passes its checks.

Silver batches the signature of the bid, so the payload stage is stated against these checks. -/
theorem bid_signature_accepted {fork : Fork} (config : Config) {t : BeaconState Preset.mainnet fork}
    {gloas : .glamsterdam ≤ fork} (signed : SignedExecutionPayloadBid Preset.mainnet fork)
    (count : signed.message.blobKzgCommitments.data.size < 2 ^ 256)
    (passed : bidBuilderChecks t gloas signed.message.builderIndex signed.message.value = .ok ()) :
    verifyExecutionPayloadBidSignature config SignatureChecks.acceptAll t gloas signed = .ok true := by
  obtain ⟨domain, hd⟩ := getDomain_total config t DOMAIN_BEACON_BUILDER none
  obtain ⟨root, hr⟩ := computeSigningRoot_total signed.message (bid_sized _ count) domain
  cases hb : getBuilder t gloas signed.message.builderIndex with
  | error e =>
    simp [bidBuilderChecks, isActiveBuilder, hb, liftAccessor, Bind.bind, Except.bind, Except.mapError] at passed
  | ok b =>
    simp [verifyExecutionPayloadBidSignature, builderSigningRoot, hb, hd, hr, SignatureChecks.acceptAll, liftAccessor,
      liftSsz, Bind.bind, Except.bind, Except.mapError, pure, Except.pure]

end LeanLh.Spec
