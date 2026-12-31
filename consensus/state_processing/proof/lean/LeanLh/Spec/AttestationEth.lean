module

public import LeanLh.Spec.AttestationFlags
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
# The flags that the data of an attestation earns

`flag_indices_eth` gives `getAttestationParticipationFlagIndices` from three tests: source, target and head.

Source: `Refines/AttestationEth.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

variable {fork : Fork}

theorem same_slot_eth (s : BeaconState Preset.mainnet fork) (data : AttestationData) (hr br : Root)
    (hhr : getBlockRootAtSlot s data.slot = .ok hr)
    (hbr : data.slot ≠ 0 → getBlockRootAtSlot s (data.slot - 1) = .ok br) :
    isAttestationSameSlot s data =
      .ok (decide (data.slot = 0) || (data.beaconBlockRoot == hr && data.beaconBlockRoot != br)) := by
  unfold isAttestationSameSlot
  by_cases h0 : data.slot = 0
  · simp [h0]
    rfl
  · simp only [h0, ↓reduceIte, hhr, hbr h0, decide_false, Bool.false_or]
    rfl

theorem payload_matches_eth (s : BeaconState Preset.mainnet fork) (gloas : .glamsterdam ≤ fork)
    (data : AttestationData) (parentSlot : UInt64) (same : Bool) (hsame : isAttestationSameSlot s data = .ok same)
    (avail : Bool)
    (havail : (s.executionPayloadAvailability gloas).bits[(parentSlot %
      Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT).toNat]? = some avail) :
    payloadMatches s gloas data parentSlot =
      if same = true then (if data.index = 0 then .ok true else .error (.sameSlotIndexNotZero data.index))
      else .ok (data.index == if avail = true then 1 else 0) := by
  unfold payloadMatches
  rw [hsame]
  cases same
  · simp only [Bool.false_eq_true, ↓reduceIte, readCircular_ok_iff.mpr havail]
    rfl
  · by_cases hi : data.index = 0
    · simp only [↓reduceIte, hi]
      rfl
    · simp only [↓reduceIte, hi]
      rfl

theorem isqrt_slots : integerSquareroot Preset.mainnet.SLOTS_PER_EPOCH = 5 := by
  apply UInt64.toNat_inj.1
  rw [toNat_integerSquareroot]
  exact (Nat.eq_sqrt'.2 (by decide)).symm

/-- The justified checkpoint an attestation's source must name. -/
def justifiedFor (s : BeaconState Preset.mainnet fork) (data : AttestationData) : Checkpoint :=
  if data.target.epoch = getCurrentEpoch s then s.currentJustifiedCheckpoint else s.previousJustifiedCheckpoint

/-- The Gloas payload check, and `true` before Gloas. -/
def payloadCheck (s : BeaconState Preset.mainnet fork) (data : AttestationData) (parentSlot : UInt64) :
    Except AccessorError Bool :=
  if gloas : .glamsterdam ≤ fork then payloadMatches s gloas data parentSlot else pure true

theorem flag_indices_eth (s : BeaconState Preset.mainnet fork) (data : AttestationData) (delay : UInt64)
    (parentSlot : UInt64) (dencun : .dencun ≤ fork) (hsrc : data.source = justifiedFor s data) (tr hr : Root)
    (htr : getBlockRoot s data.target.epoch = .ok tr) (hhr : getBlockRootAtSlot s data.slot = .ok hr) (pm : Bool)
    (hpm : payloadCheck s data parentSlot = .ok pm) :
    getAttestationParticipationFlagIndices s data delay parentSlot =
      .ok (earnedOf (decide (delay.toNat ≤ 5)) (data.target.root == tr)
        ((data.target.root == tr) && (data.beaconBlockRoot == hr) && pm && decide (delay.toNat = 1))) := by
  have hpm' : (if gloas : .glamsterdam ≤ fork then payloadMatches s gloas data parentSlot else Except.ok true) =
      .ok pm := hpm
  unfold justifiedFor at hsrc
  have hmin : Preset.mainnet.MIN_ATTESTATION_INCLUSION_DELAY = 1 := rfl
  have hle : delay ≤ 5 ↔ delay.toNat ≤ 5 := UInt64.le_iff_toNat_le
  have h1 : (delay == 1) = decide (delay.toNat = 1) := by
    rw [Bool.eq_iff_iff, beq_iff_eq, decide_eq_true_eq]
    exact ⟨fun h => h ▸ rfl, fun h => UInt64.toNat_inj.1 h⟩
  unfold getAttestationParticipationFlagIndices
  simp only [htr, hhr, hpm', ← hsrc, isqrt_slots, hmin, hle, h1, dencun, earnedOf, Bind.bind, Except.bind, pure,
    Except.pure, ↓reduceIte, beq_self_eq_true, Bool.true_and, decide_true, Bool.true_or, Bool.and_true]
  simp

theorem flag_indices_wrong_source (s : BeaconState Preset.mainnet fork) (data : AttestationData) (delay : UInt64)
    (parentSlot : UInt64) (hsrc : data.source ≠ justifiedFor s data) :
    ∃ err, getAttestationParticipationFlagIndices s data delay parentSlot = .error err := by
  unfold justifiedFor at hsrc
  unfold getAttestationParticipationFlagIndices
  simp only [Bind.bind, Except.bind, pure, Except.pure]
  cases getBlockRoot s data.target.epoch with
  | error e => exact ⟨_, rfl⟩
  | ok tr =>
    simp only
    cases (if gloas : .glamsterdam ≤ fork then payloadMatches s gloas data parentSlot else Except.ok true) with
    | error e => exact ⟨_, rfl⟩
    | ok pm =>
      simp only
      cases getBlockRootAtSlot s data.slot with
      | error e => exact ⟨_, rfl⟩
      | ok hr =>
        simp only [hsrc, ↓reduceIte]
        exact ⟨_, rfl⟩

theorem flag_indices_payload_error (s : BeaconState Preset.mainnet fork) (data : AttestationData)
    (delay : UInt64) (parentSlot : UInt64) (e : AccessorError) (hpm : payloadCheck s data parentSlot = .error e) :
    ∃ err, getAttestationParticipationFlagIndices s data delay parentSlot = .error err := by
  unfold payloadCheck at hpm
  unfold getAttestationParticipationFlagIndices
  simp only [Bind.bind, Except.bind, pure, Except.pure] at hpm ⊢
  cases getBlockRoot s data.target.epoch with
  | error e => exact ⟨_, rfl⟩
  | ok tr =>
    simp only [hpm]
    exact ⟨_, rfl⟩

theorem payload_before_gloas (s : BeaconState Preset.mainnet fork) (before : ¬ .glamsterdam ≤ fork)
    (data : AttestationData) (parentSlot : UInt64) : payloadCheck s data parentSlot = .ok true := by
  unfold payloadCheck
  rw [dite_eq_right before]
  rfl

end LeanLh.Spec
