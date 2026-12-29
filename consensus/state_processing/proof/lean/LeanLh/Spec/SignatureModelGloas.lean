module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.BodyGloas
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.Transition
public import LeanLh.Spec.TransitionGloas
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
public import EthLib.Consensus.Proofs.Transition.BalanceNotRaised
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
public import EthLib.Consensus.Proofs.Transition.EpochRewards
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
public import EthLib.Consensus.Transition.ParentPayload
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# A Gloas block under any signature checks, with its header first

Source: `Refines/SignatureModelGloas.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

/-- With `gloasRestWith`, `blockAfterSlots` succeeds exactly when `processSlotsAcross`, `processBlock` and the root do. -/
theorem blockAfterSlots_gloas_checks {fork bf : Fork} (config : Config) (checks : SignatureChecks)
    (engine : ExecutionEngine Preset.mainnet bf)
    (s : BeaconState Preset.mainnet fork) (block : BeaconBlock Preset.mainnet bf) (gloas : .glamsterdam ≤ bf)
    (before : bf < .hegota) (b : BeaconState Preset.mainnet bf × Root) :
    (processSlotsAcross config .bls ⟨fork, s⟩ block.slot >>= fun adv =>
        if h : adv.fork = bf then
          processBlock config checks engine (h ▸ adv.state) block >>= fun d =>
            liftSsz (SszType.hashTreeRoot d) >>= fun r => pure (d, r)
        else throw (.blockForkMismatch bf adv.fork)) = .ok b ↔
      blockAfterSlots config s block (gloasRestWith config checks checks engine block gloas before) = .ok b := by
  unfold blockAfterSlots
  constructor
  · intro hb
    obtain ⟨⟨af, ast⟩, hadv, h2⟩ := bind_ok_iff.1 hb
    refine bind_ok_iff.2 ⟨⟨af, ast⟩, hadv, ?_⟩
    by_cases h : af = bf
    · subst h
      simp only [↓reduceDIte] at h2
      simp only [↓reduceDIte, bind_assoc, pure_bind]
      exact (processBlock_gloas_bind config checks engine ast block gloas before _ b).1 h2
    · simp only [h, ↓reduceDIte] at h2
      cases h2
  · intro hb
    obtain ⟨⟨af, ast⟩, hadv, h2⟩ := bind_ok_iff.1 hb
    refine bind_ok_iff.2 ⟨⟨af, ast⟩, hadv, ?_⟩
    by_cases h : af = bf
    · subst h
      simp only [↓reduceDIte, bind_assoc, pure_bind] at h2
      simp only [↓reduceDIte]
      exact (processBlock_gloas_bind config checks engine ast block gloas before _ b).2 h2
    · simp only [h, ↓reduceDIte] at h2
      obtain ⟨c, hc, -⟩ := bind_ok_iff.1 h2
      cases hc

end LeanLh.Spec
