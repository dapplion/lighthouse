module

public import LeanLh.Spec.EffectiveBalance
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.EpochStages
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.Shuffling
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Participation
public import EthLib.Consensus.Proofs.Shuffle
public import EthLib.Consensus.Proofs.ShufflePermutation
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.BuilderPayments
public import EthLib.Consensus.Proofs.Transition.EffectiveKept
public import EthLib.Consensus.Proofs.Transition.EpochDecomposition
public import EthLib.Consensus.Proofs.Transition.EpochJustification
public import EthLib.Consensus.Proofs.Transition.EpochPending
public import EthLib.Consensus.Proofs.Transition.EpochUpdates
public import EthLib.Consensus.Proofs.Transition.FfgStake
public import EthLib.Consensus.Proofs.Transition.ForkBoundary
public import EthLib.Consensus.Proofs.Transition.InactivityLeakVoter
public import EthLib.Consensus.Proofs.Transition.Invariants
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# EthLib's target totals as raw weights

EthLib lists the target participants of an epoch, sums their effective balances,
and raises the sum to one increment.
`rawTarget` takes the same sum position by position, without the floor, as Silver's cache does.

Source: `Refines/TargetTotal.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Consensus.Models

variable {fork : Fork}

def inTarget (t : BeaconState Preset.mainnet fork) (flags : Array ParticipationFlags) (ep : Epoch) (i : Nat) :
    Bool :=
  match t.validators.data[i]? with
  | some x => isActiveValidator x ep && !x.slashed && hasFlag (flags.getD i 0) TIMELY_TARGET_FLAG_INDEX
  | none => false

def rawTarget (t : BeaconState Preset.mainnet fork) (flags : Array ParticipationFlags) (ep : Epoch) : Nat :=
  rangeSum t.validators.data.size fun i => if inTarget t flags ep i then EthLib.Consensus.balanceAt t i else 0

theorem specTargetWeight_eq (t : BeaconState Preset.mainnet fork) (altair : .altair ≤ fork) (ep : Epoch) :
    specTargetWeight t altair ep.toNat = rawTarget t (t.currentEpochParticipation altair).data ep := by
  unfold specTargetWeight rawTarget
  congr 1
  funext i
  cases h : t.validators.data[i]? with
  | none => simp [inTarget, h]
  | some x =>
    simp [inTarget, EthLib.Consensus.balanceAt, h, isActiveValidator, UInt64.le_iff_toNat_le, UInt64.lt_iff_toNat_lt, and_assoc]

theorem rangeSum_eq_sum (n : Nat) (f : Nat → Nat) : rangeSum n f = ∑ i ∈ Finset.range n, f i := by
  induction n with
  | zero => rfl
  | succ n ih =>
    rw [Finset.sum_range_succ, ← ih]
    simp [rangeSum, List.range_succ]

theorem Shaped.within {t : BeaconState Preset.mainnet fork} (h : Shaped t) : t.RegistryWithinLimit := by
  show t.validators.data.size ≤ Preset.mainnet.VALIDATOR_REGISTRY_LIMIT.toNat
  exact Nat.le_of_lt (Nat.lt_of_lt_of_le h.count (by decide))

/-- EthLib's target total of the current or the previous epoch is the raw weight raised to one increment. -/
theorem target_total {t : BeaconState Preset.mainnet fork} (within : t.RegistryWithinLimit)
    (sized : ParticipationMatches t) (altair : .altair ≤ fork) (current : Bool)
    (differ : getPreviousEpoch t ≠ getCurrentEpoch t)
    (fits : rawTarget t (if current then t.currentEpochParticipation altair else t.previousEpochParticipation altair).data
      (if current then getCurrentEpoch t else getPreviousEpoch t) < 2 ^ 64) :
    ∃ P B, getUnslashedParticipatingIndices t altair TIMELY_TARGET_FLAG_INDEX
        (if current then getCurrentEpoch t else getPreviousEpoch t) = .ok P ∧
      getTotalBalance t P = .ok B ∧
      B.toNat = max Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat
        (rawTarget t (if current then t.currentEpochParticipation altair else t.previousEpochParticipation altair).data
          (if current then getCurrentEpoch t else getPreviousEpoch t)) := by
  set flags := (if current then t.currentEpochParticipation altair else t.previousEpochParticipation altair).data
    with hflags
  set ep := if current then getCurrentEpoch t else getPreviousEpoch t with hep
  have recent : ep = getPreviousEpoch t ∨ ep = getCurrentEpoch t := by
    cases current <;> simp [hep]
  obtain ⟨P, hP, hin⟩ := getUnslashedParticipatingIndices_exists_ok within altair TIMELY_TARGET_FLAG_INDEX (by decide)
    recent sized
  have hread : ∀ i : Nat, (if ep = getCurrentEpoch t then (t.currentEpochParticipation altair).data
      else (t.previousEpochParticipation altair).data)[i]? = flags[i]? := by
    intro i
    cases current <;> simp [hep, hflags, differ]
  have hsize : flags.size = t.validators.data.size := by
    cases current <;> simp [hflags, (sized altair).1, (sized altair).2]
  have hmem : ∀ u : ValidatorIndex, u ∈ P ↔ u.toNat < t.validators.data.size ∧ inTarget t flags ep u.toNat = true := by
    intro u
    constructor
    · intro hu
      obtain ⟨hact, ⟨x, hx, hsl⟩, fl, hfl, hflag⟩ := mem_getUnslashedParticipatingIndices hP u hu
      have hx' := getValidator_eq_ok_iff.mp hx
      obtain ⟨y, hy, hyact⟩ := (mem_getActiveValidatorIndices within).mp hact
      rw [hx'] at hy
      cases hy
      rw [hread] at hfl
      refine ⟨hin u hu, ?_⟩
      have hget : flags.getD u.toNat 0 = fl := by
        rw [Array.getD_eq_getD_getElem?, hfl]
        rfl
      simp [inTarget, hx', hyact, hsl, hget, hflag]
    · rintro ⟨hlt, hc⟩
      cases hx : t.validators.data[u.toNat]? with
      | none => simp [inTarget, hx] at hc
      | some x =>
        simp only [inTarget, hx, Bool.and_eq_true, Bool.not_eq_true'] at hc
        obtain ⟨⟨hact, hsl⟩, hflag⟩ := hc
        have hfl : flags[u.toNat]? = some (flags.getD u.toNat 0) := by
          rw [Array.getD_eq_getD_getElem?, Array.getElem?_eq_getElem (by omega)]
          rfl
        exact mem_getUnslashedParticipatingIndices_of_recent_flag current hP differ
          ((mem_getActiveValidatorIndices within).mpr ⟨x, hx, hact⟩) (getValidator_eq_ok_iff.mpr hx) hsl hfl hflag
  have hlimit : t.validators.data.size < 2 ^ 64 :=
    Nat.lt_of_le_of_lt within Preset.mainnet.VALIDATOR_REGISTRY_LIMIT.toNat_lt
  have himage : P.toFinset.image (·.toNat) =
      (Finset.range t.validators.data.size).filter fun i => inTarget t flags ep i = true := by
    ext i
    simp only [Finset.mem_image, List.mem_toFinset, Finset.mem_filter, Finset.mem_range, hmem]
    constructor
    · rintro ⟨u, ⟨hlt, hc⟩, rfl⟩
      exact ⟨hlt, hc⟩
    · rintro ⟨hlt, hc⟩
      have fits : i.toUInt64.toNat = i := by
        rw [Nat.toUInt64_eq, UInt64.toNat_ofNat_of_lt' (by show i < 2 ^ 64; omega)]
      exact ⟨i.toUInt64, ⟨by rw [fits]; exact hlt, by rw [fits]; exact hc⟩, fits⟩
  have hsum : stake (fun index : ValidatorIndex => EthLib.Consensus.balanceAt t index.toNat) P.toFinset = rawTarget t flags ep := by
    unfold stake rawTarget
    rw [rangeSum_eq_sum, ← Finset.sum_filter, ← himage,
      Finset.sum_image fun a _ b _ same => UInt64.toNat_inj.mp same]
  have hmax : max Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat (rawTarget t flags ep) < 2 ^ 64 :=
    max_lt Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat_lt fits
  refine ⟨P, (max Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat (rawTarget t flags ep)).toUInt64, hP, ?_,
    UInt64.toNat_ofNat_of_lt' hmax⟩
  exact getTotalBalance_ok_iff_stake.mpr ⟨hin, by rw [hsum]; exact fits,
    by rw [UInt64.toNat_ofNat_of_lt' hmax, hsum]⟩

end LeanLh.Spec
