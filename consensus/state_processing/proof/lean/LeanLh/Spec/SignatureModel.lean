module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.BlockFulu
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.Transition
public import EthLib.Base.Proofs.ByteOrder
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Containers.Misc
public import EthLib.Consensus.Proofs.Containers.State
public import EthLib.Consensus.Proofs.ForkSchedule
public import EthLib.Consensus.Proofs.Participation
public import EthLib.Consensus.Proofs.Shuffle
public import EthLib.Consensus.Proofs.ShufflePermutation
public import EthLib.Consensus.Proofs.Signing
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.AttesterSlashingEpoch
public import EthLib.Consensus.Proofs.Transition.BalanceNotRaised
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
public import EthLib.Consensus.Proofs.Transition.EpochRewards
public import EthLib.Consensus.Proofs.Transition.EpochUpdates
public import EthLib.Consensus.Proofs.Transition.FfgStake
public import EthLib.Consensus.Proofs.Transition.ForkBoundary
public import EthLib.Consensus.Proofs.Transition.InactivityLeakVoter
public import EthLib.Consensus.Proofs.Transition.Invariants
public import EthLib.Consensus.Proofs.Transition.Operations
public import EthLib.Consensus.Proofs.Transition.ParticipationFrames
public import EthLib.Consensus.Proofs.Transition.ProposerLookahead
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.Requests
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.SlashingsHistory
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.SyncAggregate
public import EthLib.Consensus.Proofs.Transition.Totality.Bound
public import EthLib.Consensus.Proofs.Transition.Totality.ChainBlock
public import EthLib.Consensus.Proofs.Transition.Totality.EpochBounds
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.PendingDeposits
public import EthLib.Consensus.Proofs.Transition.Totality.PotentialSteps
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoad
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadChain
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proofs.Transition.Totality.Shape
public import EthLib.Consensus.Proofs.Transition.Totality.SlashValidator
public import EthLib.Consensus.Proofs.Transition.Totality.Supply
public import EthLib.Consensus.Proofs.Transition.Totality.SupplyBlock
public import EthLib.Consensus.Proofs.Transition.Upgrade
public import EthLib.Consensus.Proofs.Transition.ValidatorCaps
public import EthLib.Consensus.Proofs.Transition.Withdrawals
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.BuilderRequests
public import EthLib.Consensus.Transition.ForkBoundary
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# A Fulu block under any signature checks

`stateTransitionAcross_fulu` gives `stateTransitionAcross` from the slots, the block and the root, once the block signature verifies.

Source: `Refines/SignatureModel.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

/-- With `fuluRestWith`, `blockAfterSlots` is `processSlotsAcross`, then `processBlock` under the same checks, then the root. -/
theorem blockAfterSlots_fulu_checks {fork bf : Fork} (config : Config) (checks : SignatureChecks)
    (engine : ExecutionEngine Preset.mainnet bf)
    (s : BeaconState Preset.mainnet fork) (block : BeaconBlock Preset.mainnet bf) (fulu : .fusaka ≤ bf)
    (before : bf < .glamsterdam) :
    blockAfterSlots config s block (fuluRestWith config checks engine block fulu before) =
      processSlotsAcross config .bls ⟨fork, s⟩ block.slot >>= fun adv =>
        if h : adv.fork = bf then
          processBlock config checks engine (h ▸ adv.state) block >>= fun d =>
            liftSsz (SszType.hashTreeRoot d) >>= fun r => pure (d, r)
        else throw (.blockForkMismatch bf adv.fork) := by
  unfold blockAfterSlots
  congr 1
  funext adv
  obtain ⟨af, ast⟩ := adv
  by_cases h : af = bf
  · subst h
    have altair : Fork.altair ≤ af := Nat.le_trans (by decide) fulu
    simp only [↓reduceDIte, processBlock, altair, processBlockAltair_fulu config checks engine ast block fulu before,
      fuluRestWith, bind_assoc, pure_bind]
  · simp only [h, ↓reduceDIte]
    rfl

/-- EthLib's `stateTransitionAcross` is the spec side of the `_bls` block theorems, once the block signature verifies.

Silver checks the block signature in the tile, outside `apply_block`, so it enters as a hypothesis. -/
theorem stateTransitionAcross_fulu {fork bf : Fork} (config : Config) (engine : ExecutionEngine Preset.mainnet bf)
    (s : BeaconState Preset.mainnet fork) (signed : SignedBeaconBlock Preset.mainnet bf)
    (consensus : bf.consensus = bf)
    (verified : ∀ adv (h : adv.fork = bf), processSlotsAcross config .bls ⟨fork, s⟩ signed.message.slot = .ok adv →
      verifyBlockSignature config .bls (h ▸ adv.state) signed = .ok true) :
    stateTransitionAcross config .bls engine ⟨fork, s⟩ signed true =
      (processSlotsAcross config .bls ⟨fork, s⟩ signed.message.slot >>= fun adv =>
        if h : adv.fork = bf then
          processBlock config .bls engine (h ▸ adv.state) signed.message >>= fun d =>
            liftSsz (SszType.hashTreeRoot d) >>= fun r => pure (d, r)
        else throw (.blockForkMismatch bf adv.fork)) >>= stateRootChecked signed.message := by
  unfold stateTransitionAcross
  cases hadv : processSlotsAcross config .bls ⟨fork, s⟩ signed.message.slot with
  | error err => rfl
  | ok adv =>
    obtain ⟨af, ast⟩ := adv
    by_cases h : af = bf
    · subst h
      have hsig := verified ⟨af, ast⟩ rfl hadv
      simp only at hsig
      simp only [except_ok_bind, consensus, and_self, ↓reduceDIte, applySignedBlock, checkBlockSignature, hsig, ensure,
        ↓reduceIte, stateRootChecked_eq]
    · simp only [except_ok_bind, h, false_and, ↓reduceDIte]
      rfl

end LeanLh.Spec
