module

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
public import EthLib.Consensus.Proofs.Transition.BalanceNotRaisedBlock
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
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# The operations of a Fulu block

`processOperations_fulu` writes EthLib's `processOperations` as the six steps `process_operations_chain` joins.

Source: `Refines/OperationsFulu.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

variable {fork : Fork}

/-- From Fulu to Gloas a block holds no deposit, and its operations are six folds in sequence. -/
theorem processOperations_fulu (config : Config) (checks : SignatureChecks) (s : BeaconState Preset.mainnet fork)
    (body : BeaconBlockBody Preset.mainnet fork) (parentSlot : UInt64) (fulu : .fusaka ≤ fork)
    (before : fork < .glamsterdam)
    (hdeposits : (body.deposits (Nat.lt_trans before (by decide))).data.size = 0) :
    processOperations config checks s body parentSlot =
      (body.proposerSlashings.data.toList.foldlM (processProposerSlashing config checks) s >>= fun t1 =>
        body.attesterSlashings.data.toList.foldlM (processAttesterSlashing config checks) t1 >>= fun t2 =>
        body.attestations.data.toList.foldlM (fun st a => processAttestation config checks st parentSlot a) t2 >>=
          fun t3 =>
        body.voluntaryExits.data.toList.foldlM (processVoluntaryExit config checks) t3 >>= fun t4 =>
        (body.blsToExecutionChanges (Nat.le_trans (by decide) fulu)).data.toList.foldlM
          (processBlsToExecutionChange config checks) t4 >>= fun t5 =>
        processExecutionRequests config t5 body ⟨Nat.le_trans (by decide) fulu, before⟩) := by
  have hng : ¬ Fork.glamsterdam ≤ fork := Nat.not_le.2 before
  have hcap : Fork.shapella ≤ fork := Nat.le_trans (by decide) fulu
  have hel : Fork.pectra ≤ fork := Nat.le_trans (by decide) fulu
  have hempty : (body.deposits (Nat.lt_trans before (by decide))).data = #[] := Array.eq_empty_of_size_eq_zero hdeposits
  unfold processOperations
  simp only [hng, ↓reduceDIte, expectedDepositCount, fulu, ↓reduceIte, hempty]
  simp [ensure, processBlsToExecutionChanges, hcap, hel, Array.foldlM_toList]

end LeanLh.Spec
