module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.ExecutionRequests
public import LeanLh.Spec.Lemmas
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
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# What attestations read is kept by `RequestStep`

Seeds, shuffles, committees, attesters, base rewards and the active total stay the same.

Source: `Refines/AttestationKept.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

variable {fork : Fork} {s t : BeaconState Preset.mainnet fork}

/-- The seed of an epoch misses a write to the mix of that epoch or of the next one. -/
theorem getSeed_of_mixesKeptBut {e written : Epoch} (mixes : MixesKeptBut written s t) (low : e ≤ written)
    (high : written.toNat ≤ e.toNat + 1) (domain : DomainType) : getSeed t e domain = getSeed s e domain := by
  refine getSeed_eq_of_mix domain fun shifted shiftedEq => mixes shifted fun same => ?_
  have lowLe := UInt64.le_iff_toNat_le.mp low
  have same := congrArg UInt64.toNat same
  rw [UInt64.toNat_mod, UInt64.toNat_mod] at same
  have h1 : Preset.mainnet.MIN_SEED_LOOKAHEAD.toNat = 1 := by decide
  have h2 : Preset.mainnet.EPOCHS_PER_HISTORICAL_VECTOR.toNat = 65536 := by decide
  rw [h1, h2] at shiftedEq
  rw [h2] at same
  omega

theorem attesterShuffle_step (h : RequestStep s t) {e : Epoch}
    (hseed : getSeed t e DOMAIN_BEACON_ATTESTER = getSeed s e DOMAIN_BEACON_ATTESTER)
    (he : e ≤ getCurrentEpoch s) : attesterShuffle t e = attesterShuffle s e := by
  unfold attesterShuffle
  rw [hseed, h.active.getActiveValidatorIndicesChecked_eq he]

theorem countChecked_step (h : RequestStep s t) {e : Epoch} (he : e ≤ getCurrentEpoch s) :
    getCommitteeCountPerSlotChecked t e = getCommitteeCountPerSlotChecked s e := by
  unfold getCommitteeCountPerSlotChecked
  rw [h.active.getActiveValidatorIndicesChecked_eq he]

theorem countPerSlot_step (h : RequestStep s t) {e : Epoch} (he : e ≤ getCurrentEpoch s) :
    getCommitteeCountPerSlot t e = getCommitteeCountPerSlot s e := by
  unfold getCommitteeCountPerSlot
  rw [h.active.getActiveValidatorIndices_eq he]

theorem attesting_step (h : RequestStep s t) (a : Attestation Preset.mainnet fork)
    (hseed : getSeed t (computeEpochAtSlot Preset.mainnet a.data.slot) DOMAIN_BEACON_ATTESTER =
      getSeed s (computeEpochAtSlot Preset.mainnet a.data.slot) DOMAIN_BEACON_ATTESTER)
    (he : computeEpochAtSlot Preset.mainnet a.data.slot ≤ getCurrentEpoch s) :
    getAttestingIndices t a = getAttestingIndices s a :=
  getAttestingIndices_eq_of_seed (h.active.getActiveValidatorIndices_eq he)
    (h.active.getActiveValidatorIndicesChecked_eq he) hseed

theorem totalActive_step (h : RequestStep s t) : getTotalActiveBalance t = getTotalActiveBalance s :=
  DirectSafety.total_active_congr h.active h.epoch_eq (fun i _ => h.effective i)

theorem baseReward_step (h : RequestStep s t) (total : Gwei) (i : ValidatorIndex)
    (hi : i.toNat < s.validators.data.size) : getBaseReward t total i = getBaseReward s total i := by
  have ht : i.toNat < t.validators.data.size := by rw [h.size]; exact hi
  have he := h.effective i.toNat
  simp only [effectiveAt, Array.getElem?_eq_getElem hi, Array.getElem?_eq_getElem ht, Option.map_some,
    Option.getD_some] at he
  refine getBaseReward_congr ht ?_
  rw [Array.getElem?_eq_getElem hi, Array.getElem?_eq_getElem ht]
  exact congrArg some (UInt64.toNat_inj.1 he)

theorem effectiveBalanceSum_step (h : RequestStep s t) : effectiveBalanceSum t = effectiveBalanceSum s := by
  unfold effectiveBalanceSum
  congr 1
  apply List.ext_getElem
  · simp [h.size]
  · intro i h1 h2
    simp only [List.length_map, Array.length_toList] at h1 h2
    have he := h.effective i
    simp only [effectiveAt, Array.getElem?_eq_getElem h1, Array.getElem?_eq_getElem h2, Option.map_some,
      Option.getD_some] at he
    simpa using he

end LeanLh.Spec
