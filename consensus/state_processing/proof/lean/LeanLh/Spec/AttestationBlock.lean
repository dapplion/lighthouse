module

public import LeanLh.Spec.EpochBridge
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
# What an attestation changes

`SameBut` says that a step changes the participation flags, the builder payments and the balances only.
Committees, attesters, base rewards and the proposer then stay the same.

Source: `Refines/AttestationBlock.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

variable {fork : Fork}

/-- `t` is `s` but for the participation flags, the builder payments and the balances. -/
def SameBut (s t : BeaconState Preset.mainnet fork) : Prop :=
  t = { s with
    currentEpochParticipation := t.currentEpochParticipation,
    previousEpochParticipation := t.previousEpochParticipation,
    builderPendingPayments := t.builderPendingPayments, balances := t.balances }

namespace SameBut

variable {s t u : BeaconState Preset.mainnet fork}

theorem refl (s : BeaconState Preset.mainnet fork) : SameBut s s := rfl

theorem trans (h1 : SameBut s t) (h2 : SameBut t u) : SameBut s u := by
  unfold SameBut at *
  rw [h2, h1]

theorem slot (h : SameBut s t) : t.slot = s.slot := by rw [h]

theorem validators (h : SameBut s t) : t.validators = s.validators := by rw [h]

theorem currentEpoch (h : SameBut s t) : getCurrentEpoch t = getCurrentEpoch s := by rw [h]; rfl

theorem previousEpoch (h : SameBut s t) : getPreviousEpoch t = getPreviousEpoch s := by rw [h]; rfl

theorem availability (h : SameBut s t) : t.executionPayloadAvailability = s.executionPayloadAvailability := by
  rw [h]

theorem shuffle (h : SameBut s t) (e : Epoch) : attesterShuffle t e = attesterShuffle s e := by rw [h]; rfl

theorem countChecked (h : SameBut s t) (e : Epoch) :
    getCommitteeCountPerSlotChecked t e = getCommitteeCountPerSlotChecked s e := by rw [h]; rfl

theorem countPerSlot (h : SameBut s t) (e : Epoch) :
    getCommitteeCountPerSlot t e = getCommitteeCountPerSlot s e := by rw [h]; rfl

theorem totalActive (h : SameBut s t) : getTotalActiveBalance t = getTotalActiveBalance s := by rw [h]; rfl

theorem attesting (h : SameBut s t) (a : Attestation Preset.mainnet fork) :
    getAttestingIndices t a = getAttestingIndices s a := by
  have alone : ∀ slot index, getBeaconCommittee t slot index = getBeaconCommittee s slot index := fun _ _ => by rw [h]; rfl
  have together : ∀ slot bits indices offset, committeesAttesters t slot bits indices offset =
      committeesAttesters s slot bits indices offset := by
    intro slot bits indices
    induction indices with
    | nil => exact fun _ => rfl
    | cons index rest ih => exact fun offset => by simp only [committeesAttesters, alone, ih]
  simp only [getAttestingIndices, h.shuffle, h.countPerSlot, alone, together]

theorem baseReward (h : SameBut s t) (total : Gwei) (i : ValidatorIndex) :
    getBaseReward t total i = getBaseReward s total i := by rw [h]; rfl

theorem balanceSum (h : SameBut s t) : effectiveBalanceSum t = effectiveBalanceSum s := by rw [h]; rfl

theorem proposer (h : SameBut s t) : getBeaconProposerIndex t = getBeaconProposerIndex s := by rw [h]; rfl

end SameBut

end LeanLh.Spec
