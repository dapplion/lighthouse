module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.HeaderFrame
public import LeanLh.Spec.HeaderOrder
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.OperationsGloas
public import LeanLh.Spec.PayloadStageGloasRefines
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
# A Gloas block with its header first

EthLib runs the payload of the parent before the header.
`processBlock_gloas` shows that the other order succeeds exactly when it does, with one result.
`GloasRoom` says that no step after the header has an arithmetic error.

Source: `Refines/BodyGloas.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

variable {fork : Fork}

/-- The steps of a Gloas block after its header, in the order of Silver.

`st` is the state before the header.
`early` checks the signatures of the payload of the parent, and `late` those of the later steps.
The bid is one of the later steps. -/
def gloasRestWith (config : Config) (early late : SignatureChecks) (engine : ExecutionEngine Preset.mainnet fork)
    (block : BeaconBlock Preset.mainnet fork) (gloas : .glamsterdam ≤ fork) (before : fork < .hegota)
    (st t : BeaconState Preset.mainnet fork) : Except TransitionError (BeaconState Preset.mainnet fork) :=
  (processParentExecutionPayloadAt config early t gloas block.body st.latestBlockHeader.slot >>= fun u =>
      processBlockExecution config late engine u block.body (Nat.le_trans (by decide) gloas)) >>= fun t0 =>
    processRandao config late t0 block.body >>= fun t1 =>
    processEth1Data before t1 block.body >>= fun t2 =>
    processOperations config late t2 block.body st.latestBlockHeader.slot >>= fun t3 =>
    processSyncAggregate config late t3 (Nat.le_trans (by decide) gloas)
      (block.body.syncAggregate (Nat.le_trans (by decide) gloas))

/-- Silver checks the signatures of the payload of the parent in place, and batches the later ones. -/
abbrev gloasRest (config : Config) (engine : ExecutionEngine Preset.mainnet fork)
    (block : BeaconBlock Preset.mainnet fork) (gloas : .glamsterdam ≤ fork) (before : fork < .hegota)
    (st t : BeaconState Preset.mainnet fork) : Except TransitionError (BeaconState Preset.mainnet fork) :=
  gloasRestWith config .bls .acceptAll engine block gloas before st t

/-- The spec's arithmetic succeeds at each step of a Gloas block after its header.

`st` is the state before the header and `t` the state after it.
Each field speaks of the states the spec reaches before that step.
The signatures of the parent's payload are checked and every later one is accepted. -/
structure GloasRoom (config : Config) (engine : ExecutionEngine Preset.mainnet fork)
    (block : BeaconBlock Preset.mainnet fork) (gloas : .glamsterdam ≤ fork) (before : fork < .hegota)
    (st t : BeaconState Preset.mainnet fork) : Prop where
  payload : PayloadRoom config t gloas block.body st.latestBlockHeader.slot
  voted : ∀ u, (processParentExecutionPayloadAt config .bls t gloas block.body st.latestBlockHeader.slot >>= fun u =>
        processBlockExecution config .acceptAll engine u block.body (Nat.le_trans (by decide) gloas)) >>=
      (fun t => processRandao config .acceptAll t block.body) = .ok u →
    ∃ after, processEth1Data before u block.body = .ok after
  operations : ∀ u, (processParentExecutionPayloadAt config .bls t gloas block.body st.latestBlockHeader.slot >>= fun u =>
        processBlockExecution config .acceptAll engine u block.body (Nat.le_trans (by decide) gloas)) >>=
      (fun t => processRandao config .acceptAll t block.body) >>=
      (fun t => processEth1Data before t block.body) = .ok u →
    GloasOperationsRoom config u block.body st.latestBlockHeader.slot (Nat.le_trans (by decide) gloas)

/-- A Gloas block succeeds exactly when its header and `gloasRestWith` succeed, with one result. -/
theorem processBlock_gloas (config : Config) (checks : SignatureChecks) (engine : ExecutionEngine Preset.mainnet fork)
    (s : BeaconState Preset.mainnet fork) (block : BeaconBlock Preset.mainnet fork) (gloas : .glamsterdam ≤ fork)
    (before : fork < .hegota) (after : BeaconState Preset.mainnet fork) :
    processBlock config checks engine s block = .ok after ↔
      (processBlockHeader s block >>= fun t => gloasRestWith config checks checks engine block gloas before s t) =
        .ok after := by
  have altair : Fork.altair ≤ fork := Nat.le_trans (by decide) gloas
  simp only [processBlock, altair, ↓reduceDIte, processBlockAltair_gloas config checks engine s block gloas before,
    gloasRestWith, bind_assoc]

end LeanLh.Spec
