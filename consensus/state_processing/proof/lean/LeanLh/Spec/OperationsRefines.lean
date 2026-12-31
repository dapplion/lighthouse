module

public import LeanLh.Spec.AttesterSlashings
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.Loop
public import LeanLh.Spec.SlashValidator
public import LeanLh.Spec.VoluntaryExits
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
public import EthLib.Consensus.Proofs.Transition.BalanceNotRaisedBlock
public import EthLib.Consensus.Proofs.Transition.Block
public import EthLib.Consensus.Proofs.Transition.BlockLedger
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
public import EthLib.Consensus.Proofs.Transition.ParticipationFrames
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
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# The operations of a Fulu block have no arithmetic error

`OperationsRoom` is that condition.

Source: `Refines/OperationsRefines.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

variable {fork : Fork}

/-- The spec's arithmetic succeeds at every operation of a block body before Gloas.

Each field speaks of the states the spec reaches before that kind of operation. -/
structure OperationsRoom (config : Config) (s : BeaconState Preset.mainnet fork)
    (body : BeaconBlockBody Preset.mainnet fork) (parentSlot : UInt64) (fulu : .fusaka ≤ fork)
    (before : fork < .glamsterdam) : Prop where
  proposers : FoldRoom (processProposerSlashing config .acceptAll)
    (fun t sl => SlashTotal config t sl.signedHeader1.message.proposerIndex) body.proposerSlashings.data.toList s
  attesters : ∀ t, body.proposerSlashings.data.toList.foldlM (processProposerSlashing config .acceptAll) s = .ok t →
    FoldRoom (processAttesterSlashing config .acceptAll) (SlashingTotal config) body.attesterSlashings.data.toList t
  exits : ∀ t, body.proposerSlashings.data.toList.foldlM (processProposerSlashing config .acceptAll) s >>=
      body.attesterSlashings.data.toList.foldlM (processAttesterSlashing config .acceptAll) >>=
      body.attestations.data.toList.foldlM (fun st a => processAttestation config .acceptAll st parentSlot a) =
        .ok t →
    FoldRoom (processVoluntaryExit config .acceptAll) (fun u e => ExitRoom config u e.message.validatorIndex)
      body.voluntaryExits.data.toList t
  requests : ∀ t, body.proposerSlashings.data.toList.foldlM (processProposerSlashing config .acceptAll) s >>=
      body.attesterSlashings.data.toList.foldlM (processAttesterSlashing config .acceptAll) >>=
      body.attestations.data.toList.foldlM (fun st a => processAttestation config .acceptAll st parentSlot a) >>=
      body.voluntaryExits.data.toList.foldlM (processVoluntaryExit config .acceptAll) >>=
      (body.blsToExecutionChanges (Nat.le_trans (by decide) fulu)).data.toList.foldlM
        (processBlsToExecutionChange config .acceptAll) = .ok t →
    ∃ after, processExecutionRequests config t body ⟨Nat.le_trans (by decide) fulu, before⟩ = .ok after

end LeanLh.Spec
