module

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
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# The checks of an execution payload bid

`checkExecutionPayloadBid_eq` splits the check into the builder checks and the rest.
`BidRoom` says that processing the bid has no arithmetic error.

Source: `Refines/Bid.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

/-- The checks `checkBidBuilder` makes of a builder other than the proposer, without the signature. -/
def bidBuilderChecks {fork : Fork} (s : BeaconState Preset.mainnet fork) (gloas : .glamsterdam ≤ fork)
    (i : BuilderIndex) (value : Gwei) : Except TransitionError Unit := do
  let active ← liftAccessor (isActiveBuilder s gloas i)
  ensure (active = true) (.builderNotActive i)
  let version := (← liftAccessor (getBuilder s gloas i)).version
  ensure (version = PAYLOAD_BUILDER_VERSION) (.notPayloadBuilder i)
  let covered ← liftAccessor (canBuilderCoverBid s gloas i value)
  ensure (covered = true) (.bidNotCovered i)

/-- The checks of `checkExecutionPayloadBid` after the builder checks. -/
def bidTailChecks {fork : Fork} (config : Config) (state : BeaconState Preset.mainnet fork)
    (gloas : .glamsterdam ≤ fork) (bid : ExecutionPayloadBid Preset.mainnet fork) : Except TransitionError Unit := do
  let limit := (config.getBlobParameters (getCurrentEpoch state)).maxBlobsPerBlock
  ensure (bid.blobKzgCommitments.data.size ≤ limit.toNat)
    (.tooManyBlobCommitments bid.blobKzgCommitments.data.size limit.toNat)
  ensure (bid.slot = state.slot) (.bidWrongSlot bid.slot state.slot)
  ensure (GENESIS_SLOT < state.slot) .bidAtGenesis
  ensure (bid.parentBlockHash = state.latestBlockHash gloas)
    (.bidWrongParentHash bid.parentBlockHash (state.latestBlockHash gloas))
  ensure (bid.blockHash ≠ bid.parentBlockHash) (.bidRepeatsParentHash bid.blockHash)
  let parentRoot ← liftAccessor (getBlockRootAtSlot state (state.slot - 1))
  ensure (bid.parentBlockRoot = parentRoot) (.bidWrongParentRoot bid.parentBlockRoot parentRoot)
  let mix ← liftAccessor (getRandaoMix state (getCurrentEpoch state))
  ensure (bid.prevRandao = mix) (.bidWrongRandao bid.prevRandao mix)

theorem checkExecutionPayloadBid_eq {fork : Fork} (config : Config) (checks : SignatureChecks)
    (state : BeaconState Preset.mainnet fork) (gloas : .glamsterdam ≤ fork)
    (signed : SignedExecutionPayloadBid Preset.mainnet fork) :
    checkExecutionPayloadBid config checks state gloas signed =
      (do checkBidBuilder config checks state gloas signed; bidTailChecks config state gloas signed.message) := rfl

theorem checkBidBuilder_of_checks {fork : Fork} (config : Config) (checks : SignatureChecks)
    (s : BeaconState Preset.mainnet fork) (gloas : .glamsterdam ≤ fork)
    (signed : SignedExecutionPayloadBid Preset.mainnet fork)
    (hne : ¬ signed.message.builderIndex = BUILDER_INDEX_SELF_BUILD) :
    checkBidBuilder config checks s gloas signed =
      (bidBuilderChecks s gloas signed.message.builderIndex signed.message.value >>= fun _ => do
        let valid ← verifyExecutionPayloadBidSignature config checks s gloas signed
        ensure (valid = true) (.invalidBidSignature signed.message.builderIndex signed.message.slot)) := by
  unfold checkBidBuilder bidBuilderChecks
  simp only [hne, ↓reduceIte, bind_assoc]

/-- What the spec needs of a state to process a bid without an arithmetic error. -/
structure BidRoom {fork : Fork} (s : BeaconState Preset.mainnet fork) (gloas : .glamsterdam ≤ fork)
    (bid : ExecutionPayloadBid Preset.mainnet fork) : Prop where
  owed : ¬ bid.builderIndex = BUILDER_INDEX_SELF_BUILD →
    ∃ total, getPendingBalanceToWithdrawForBuilder s gloas bid.builderIndex = .ok total ∧
      Preset.mainnet.MIN_DEPOSIT_AMOUNT.toNat + total.toNat < 2 ^ 64
  recorded : ∃ t, recordBidPayment s gloas bid = .ok t

end LeanLh.Spec
