module

public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.Lemmas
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
# The withdrawals that an envelope is checked against

Source: `Refines/EnvelopeChecks.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

/-- The withdrawal step leaves at most 16 expected withdrawals on a mainnet state whose parent block is full. -/
theorem processWithdrawals_expected_size {fork : Fork} {state after : BeaconState Preset.mainnet fork}
    {capella : .shapella ≤ fork} {payload : Until .glamsterdam fork (ExecutionPayload Preset.mainnet fork)}
    (gloas : .glamsterdam ≤ fork) (full : isParentBlockFull state gloas = true)
    (computed : processWithdrawals state capella payload = .ok after) :
    (after.payloadExpectedWithdrawals gloas).data.size ≤ 16 := by
  obtain ⟨expected, found, -, kept⟩ := processWithdrawals_recorded gloas full computed
  rw [kept]
  exact getExpectedWithdrawals_size found

/-- The withdrawal step keeps the bound of 16 expected withdrawals, whether the parent block is full or not. -/
theorem processWithdrawals_keeps_expected_size {fork : Fork} {state after : BeaconState Preset.mainnet fork}
    {capella : .shapella ≤ fork} {payload : Until .glamsterdam fork (ExecutionPayload Preset.mainnet fork)}
    (gloas : .glamsterdam ≤ fork) (bounded : (state.payloadExpectedWithdrawals gloas).data.size ≤ 16)
    (computed : processWithdrawals state capella payload = .ok after) :
    (after.payloadExpectedWithdrawals gloas).data.size ≤ 16 := by
  cases full : isParentBlockFull state gloas with
  | true => exact processWithdrawals_expected_size gloas full computed
  | false =>
    unfold processWithdrawals at computed
    simp only [gloas, ↓reduceDIte, full, Bool.false_eq_true, ↓reduceIte, pure, Except.pure, Except.ok.injEq]
      at computed
    rw [← computed]
    exact bounded

/-- From Gloas, a list of fewer than `2^256` withdrawals has a root. -/
theorem withdrawals_root {fork : Fork} (gloas : .glamsterdam ≤ fork) (w : Withdrawals Preset.mainnet fork)
    (hsize : w.data.size < 2 ^ 256) : ∃ r, SszType.hashTreeRoot w = .ok r := by
  refine SszType.hashTreeRoot_total ?_
  cases fork <;> first
    | exact absurd gloas (by decide)
    | (unfold SszType.Sized SszType.desc SszType.toValue instSszTypeForkList
       simp +decide only []
       refine .progressiveList ?_ (fun value mem => ?_)
       · simp only [List.length_map, Array.length_toList]
         exact hsize
       · obtain ⟨x, -, rfl⟩ := List.mem_map.mp mem
         exact SszType.sized_of_countsBounded (by decide) x)

end LeanLh.Spec
