module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.ExecutionRequests
public import LeanLh.Spec.HeaderFrame
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.TargetKept
public import LeanLh.Spec.Transition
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
public import EthLib.Consensus.Proofs.Transition.BalanceNotRaisedBlock
public import EthLib.Consensus.Proofs.Transition.Block
public import EthLib.Consensus.Proofs.Transition.BlockLedger
public import EthLib.Consensus.Proofs.Transition.BuilderDebtWithdrawals
public import EthLib.Consensus.Proofs.Transition.BuilderPayments
public import EthLib.Consensus.Proofs.Transition.BuilderRequests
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
public import EthLib.Consensus.Proofs.Transition.ParticipationFrames
public import EthLib.Consensus.Proofs.Transition.PayloadInputs
public import EthLib.Consensus.Proofs.Transition.ProposerLookahead
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.Requests
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.SyncAggregate
public import EthLib.Consensus.Proofs.Transition.Totality.Bound
public import EthLib.Consensus.Proofs.Transition.Totality.ChainBlock
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.PotentialSteps
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proofs.Transition.Totality.Shape
public import EthLib.Consensus.Proofs.Transition.Totality.SlashValidator
public import EthLib.Consensus.Proofs.Transition.Totality.SupplyBlock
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
# What the payload stage of a Gloas block keeps

The RANDAO reveal and the sync aggregate read these fields.

Source: `Refines/BodyGloasNeeds.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

variable {fork : Fork}

/-- What the header and the payload stage keep, as the RANDAO reveal and the sync aggregate read it. -/
structure StageKept (s t0 : BeaconState Preset.mainnet fork) : Prop where
  slot : t0.slot = s.slot
  proposerLookahead : t0.proposerLookahead = s.proposerLookahead
  currentSyncCommittee : t0.currentSyncCommittee = s.currentSyncCommittee
  size : t0.validators.data.size = s.validators.data.size
  keys : validatorKeys t0 = validatorKeys s
  balancesMatch : BalancesMatch s → BalancesMatch t0

theorem stageKept_gloas {config : Config} {checks late : SignatureChecks} {engine : ExecutionEngine Preset.mainnet fork}
    {s t u t0 : BeaconState Preset.mainnet fork} {block : BeaconBlock Preset.mainnet fork}
    {gloas : .glamsterdam ≤ fork} {parentSlot : Consensus.Slot} {bellatrix : .bellatrix ≤ fork}
    (hhdr : processBlockHeader s block = .ok t) (hst : RequestStep t u)
    (ok0 : processParentExecutionPayloadAt config checks t gloas block.body parentSlot = .ok u)
    (ok1 : processBlockExecution config late engine u block.body bellatrix = .ok t0) : StageKept s t0 := by
  obtain ⟨hdr, rfl⟩ := processBlockHeader_ok_shape hhdr
  have run := (processParentExecutionPayloadAt_ok ok0
    { ({ s with latestBlockHeader := hdr } : BeaconState Preset.mainnet fork).latestBlockHeader with
      slot := parentSlot } rfl).1
  have fixed0 := (down_processParentExecutionPayload (index := 0) run).2
  have match0 := (frame_processParentExecutionPayload run).balancesMatch
  have fixed1 := (down_processBlockExecution (index := 0) ok1).2
  have vals1 := processBlockExecution_validators ok1
  have match1 := (frame_processBlockExecution ok1).balancesMatch
  refine ⟨fixed1.1.trans hst.slot, fixed1.2.1.trans fixed0.2.1, fixed1.2.2.1.trans fixed0.2.2.1, ?_, ?_,
    fun h => match1 (match0 h)⟩
  · rw [vals1]
    exact hst.size
  · unfold validatorKeys
    rw [vals1]
    exact hst.keys

end LeanLh.Spec
