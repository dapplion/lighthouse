module

public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.EpochNeedsBefore
public import LeanLh.Spec.Lemmas
public import EthLib.Base.Proofs.ByteOrder
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Containers.Bid
public import EthLib.Consensus.Proofs.Containers.Builder
public import EthLib.Consensus.Proofs.Containers.Misc
public import EthLib.Consensus.Proofs.Containers.State
public import EthLib.Consensus.Proofs.ForkSchedule
public import EthLib.Consensus.Proofs.Participation
public import EthLib.Consensus.Proofs.PayloadTimeliness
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
public import EthLib.Consensus.Proofs.Transition.LookaheadActive
public import EthLib.Consensus.Proofs.Transition.Operations
public import EthLib.Consensus.Proofs.Transition.PartialWithdrawalQueue
public import EthLib.Consensus.Proofs.Transition.ParticipationFrames
public import EthLib.Consensus.Proofs.Transition.PayloadInputs
public import EthLib.Consensus.Proofs.Transition.PaymentReleaseRun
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
public import EthLib.Consensus.Proofs.Transition.WithdrawalsPass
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
# The root of the empty execution requests

Source: `Refines/GloasBlockNeeds.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

/-- The empty execution requests have a root. -/
theorem empty_requests_root :
    ∃ r, SszType.hashTreeRoot (ExecutionRequests.empty Preset.mainnet .glamsterdam) = .ok r := by
  refine SszType.hashTreeRoot_total ?_
  unfold SszType.Sized SszType.desc SszType.toValue ExecutionRequests.instSszType SszType.forkContainer
  simp +decide only [ExecutionRequests.empty]
  refine .progressiveContainer fun pair mem => ?_
  simp +decide [SszFields.descs, SszFields.toValues] at mem
  casesm* _ ∨ _
  all_goals subst mem
  all_goals first
    | (unfold SszType.desc SszType.toValue instSszTypeForkList
       simp +decide only []
       exact .progressiveList (by simp) (fun value mem => by simp at mem))
    | (unfold SszType.desc SszType.toValue instSszTypeLimitedProgressiveList
       simp +decide only []
       exact .progressiveList (by simp) (fun value mem => by simp at mem))

/-- Requests with every list empty are `ExecutionRequests.empty`. -/
theorem requests_eq_empty {fork : Fork} (gloas : .glamsterdam ≤ fork) (r : ExecutionRequests Preset.mainnet fork)
    (h : r.isEmpty gloas = true) : r = ExecutionRequests.empty Preset.mainnet fork := by
  obtain ⟨⟨d, db⟩, ⟨w, wb⟩, ⟨c, cb⟩, bd, be⟩ := r
  simp only [ExecutionRequests.isEmpty, Bool.and_eq_true, Array.isEmpty_iff] at h
  obtain ⟨⟨⟨⟨hd, hw⟩, hc⟩, hbd⟩, hbe⟩ := h
  subst hd hw hc
  unfold ExecutionRequests.empty
  congr 1
  · funext p
    have := hbd
    rcases hx : bd p with ⟨x⟩
    have e : bd gloas = bd p := rfl
    rw [e, hx] at this
    subst this
    rfl
  · funext p
    have := hbe
    rcases hx : be p with ⟨x⟩
    have e : be gloas = be p := rfl
    rw [e, hx] at this
    subst this
    rfl

/-- Requests are empty exactly when their root is the empty root, given that this root has no other preimage. -/
theorem requests_empty_iff {fork : Fork} (gloas : .glamsterdam ≤ fork) (r : ExecutionRequests Preset.mainnet fork)
    {x e : Root} (hx : SszType.hashTreeRoot r = .ok x)
    (he : SszType.hashTreeRoot (ExecutionRequests.empty Preset.mainnet .glamsterdam) = .ok e)
    (unique : x = e → r.isEmpty gloas = true) : r.isEmpty gloas = true ↔ x = e := by
  refine ⟨fun empty => ?_, unique⟩
  have same : SszType.hashTreeRoot (ExecutionRequests.empty Preset.mainnet fork) =
      SszType.hashTreeRoot (ExecutionRequests.empty Preset.mainnet .glamsterdam) := by
    cases fork <;> first | exact absurd gloas (by decide) | rfl
  rw [requests_eq_empty gloas r empty, same, he] at hx
  exact (Except.ok.inj hx).symm

end LeanLh.Spec
