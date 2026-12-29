module

public import LeanLh.Spec.EpochBridge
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
public import EthLib.Consensus.Proofs.Transition.PayloadInputs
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
# An accepted bid holds at most the blobs of a block

Source: `Refines/BidOversized.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

/-- A bid that EthLib accepts holds at most the blobs of a block, and the state keeps that bid. -/
theorem processExecutionPayloadBid_commitments {config : Config} {checks : SignatureChecks} {fork : Fork}
    {s after : BeaconState Preset.mainnet fork} {gloas : .glamsterdam ≤ fork}
    {signed : SignedExecutionPayloadBid Preset.mainnet fork}
    (computed : processExecutionPayloadBid config checks s gloas signed = .ok after) :
    (after.latestExecutionPayloadBid gloas).blobKzgCommitments.data.size ≤
      (config.getBlobParameters (getCurrentEpoch s)).maxBlobsPerBlock.toNat := by
  unfold processExecutionPayloadBid at computed
  simp only [bind_ok_iff] at computed
  obtain ⟨_, checked, _, -, kept⟩ := computed
  simp only [pure, Except.pure, Except.ok.injEq] at kept
  rw [← kept]
  unfold checkExecutionPayloadBid at checked
  simp only [bind_ok_iff, ensure_ok_iff] at checked
  obtain ⟨-, -, -, few, -⟩ := checked
  exact few

/-- After a Gloas block, the bid of the state holds at most the blobs of a block at its epoch. -/
theorem processBlock_commitments {config : Config} {checks : SignatureChecks} {fork : Fork}
    {engine : ExecutionEngine Preset.mainnet fork} {s after : BeaconState Preset.mainnet fork}
    (gloas : .glamsterdam ≤ fork) {block : BeaconBlock Preset.mainnet fork}
    (computed : processBlock config checks engine s block = .ok after) :
    (after.latestExecutionPayloadBid gloas).blobKzgCommitments.data.size ≤
      (config.getBlobParameters (getCurrentEpoch after)).maxBlobsPerBlock.toNat := by
  obtain ⟨parented, headed, withdrawn, bidded, payload, -, -, -, biddedOk, slotKept, -, -, bidKept⟩ :=
    processBlock_steps gloas computed
  have few := processExecutionPayloadBid_commitments biddedOk
  have slotBid : bidded.slot = withdrawn.slot := (payloadInputs_processExecutionPayloadBid biddedOk).slot
  have epochKept : getCurrentEpoch after = getCurrentEpoch withdrawn := by
    unfold getCurrentEpoch
    rw [slotKept, slotBid]
  rw [bidKept, epochKept]
  exact few

/-- A valid blob schedule and an Electra limit within the commitment bound keep every blob limit within it. -/
theorem blob_limit_le {preset : Preset} {config : Config} (valid : config.blobScheduleValid preset = true)
    (electra : config.MAX_BLOBS_PER_BLOCK_ELECTRA ≤ preset.MAX_BLOB_COMMITMENTS_PER_BLOCK) (epoch : Epoch) :
    (config.getBlobParameters epoch).maxBlobsPerBlock ≤ preset.MAX_BLOB_COMMITMENTS_PER_BLOCK := by
  obtain ⟨-, bounded⟩ := (Config.blobScheduleValid_iff preset).mp valid
  rcases Config.getBlobParameters_spec (config := config) epoch with ⟨entry, member, -, found, -⟩ | ⟨-, found⟩
  · rw [found]
    exact (bounded entry member).2
  · rw [found]
    exact electra

end LeanLh.Spec
