module

public import LeanLh.Refines.EpochRest.Weigh
public import LeanLh.Refines.EpochRest.ProgressiveInit
public import LeanLh.Refines.Committees.Totals
public import LeanLh.Spec.TargetTotal

/-!
# `process_justification_and_finalization`

Lighthouse takes the balances of the target votes from the progressive balances, and the spec sums them over the
registry.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open lean_entry.types.state.progressive_balances_cache
open lean_entry.types.state.beacon_state
open lean_entry.state_processing.per_epoch_processing.justification_and_finalization_state
open lean_entry.state_processing.per_epoch_processing.altair.justification_and_finalization

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace EpochRest

/-! ## The votes of the spec -/

/-- The weight that the Silver proof sums by position is the sum of the progressive balances. -/
theorem rawTarget_eq {fork : Fork} (t : BeaconState Preset.mainnet fork) (flags : Array ParticipationFlags) (epoch : Epoch)
    (size : flags.size = t.validators.data.size) :
    Spec.rawTarget t flags epoch = flagSum t.validators.data.toList flags.toList epoch TIMELY_TARGET_FLAG_INDEX := by
  rw [Spec.rawTarget, Spec.rangeSum, flagSum]
  refine congrArg List.sum (List.ext_getElem (by simp [size]) fun j low high => ?_)
  simp only [List.length_map, List.length_range] at low
  simp [Spec.inTarget, Consensus.balanceAt, Array.getElem?_eq_getElem low, Array.getD_eq_getD_getElem?,
    Array.getElem?_eq_getElem (size ▸ low)]

/-- The total balance of the votes for the target of an epoch. -/
theorem target_balance {fork : Fork} (t : BeaconState Preset.mainnet fork) (altair : .altair ≤ fork)
    (within : t.RegistryWithinLimit) (sized : ParticipationMatches t) (differ : getPreviousEpoch t ≠ getCurrentEpoch t)
    (sum : effectiveBalanceSum t < 2 ^ 64) (current : Bool) :
    ∃ votes balance, getUnslashedParticipatingIndices t altair TIMELY_TARGET_FLAG_INDEX
        (if current then getCurrentEpoch t else getPreviousEpoch t) = .ok votes ∧ getTotalBalance t votes = .ok balance ∧
      balance.toNat = max (10 ^ 9) (flagSum t.validators.data.toList
        (if current then t.currentEpochParticipation altair else t.previousEpochParticipation altair).data.toList
        (if current then getCurrentEpoch t else getPreviousEpoch t) TIMELY_TARGET_FLAG_INDEX) := by
  have size : (if current then t.currentEpochParticipation altair else t.previousEpochParticipation altair).data.size =
      t.validators.data.size := by cases current <;> simp [(sized altair).1, (sized altair).2]
  have small := Nat.lt_of_le_of_lt (Nat.le_trans (flagSum_le t.validators.data.toList
    (if current then t.currentEpochParticipation altair else t.previousEpochParticipation altair).data.toList
    (if current then getCurrentEpoch t else getPreviousEpoch t) TIMELY_TARGET_FLAG_INDEX) (activeSum_le _ _)) sum
  rw [← rawTarget_eq t _ _ size] at small ⊢
  exact Spec.target_total within sized altair current differ small

/-! ## The block roots -/

/-- The first slots of the previous and the current epoch are over, and their roots are still kept. -/
theorem getBlockRoot_last (setting : Setting spec config) (v : View f) (last : LastSlot v.abs) (early : v.slot.val + 8192 < 2 ^ 64)
    (epoch : types.core.slot_epoch.Epoch) (recent : u64 epoch = getPreviousEpoch v.abs ∨ u64 epoch = getCurrentEpoch v.abs) :
    ∃ x, BeaconState.get_block_root_at_epoch v.state epoch = ok (.Ok x) ∧ getBlockRoot v.abs (u64 epoch) = .ok (root x) := by
  have now := getCurrentEpoch_val v
  have before := getPreviousEpoch_toNat v.abs
  have low : epoch.val * 32 < v.slot.val ∧ v.slot.val ≤ epoch.val * 32 + 8192 := by
    have ended : (v.slot.val + 1) % 32 = 0 := by simpa only [LastSlot, View.abs_slot, u64_toNat] using last
    rcases recent with e | e <;> · have := congrArg UInt64.toNat e; rw [u64_toNat] at this; omega
  have start : computeStartSlotAtEpoch Preset.mainnet (u64 epoch) = .ok (u64 epoch * 32) := by
    rw [computeStartSlotAtEpoch, mulChecked]
    exact ite_eq_left (show epoch.val * 32 < 2 ^ 64 by omega)
  have value : (u64 epoch * 32).toNat = epoch.val * 32 := by
    rw [UInt64.toNat_mul]; exact Nat.mod_eq_of_lt (show epoch.val * 32 < 2 ^ 64 by omega)
  have sum : addChecked (u64 epoch * 32) Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT =
      .ok (u64 epoch * 32 + Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT) := by
    rw [addChecked]; exact ite_eq_left (by rw [value]; show epoch.val * 32 + 8192 < 2 ^ 64; omega)
  have under : v.abs.slot ≤ u64 epoch * 32 + Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT := by
    rw [UInt64.le_iff_toNat_le, UInt64.toNat_add, value, View.abs_slot, u64_toNat]
    show _ ≤ (epoch.val * 32 + 8192) % 2 ^ 64
    omega
  have past : u64 epoch * 32 < v.abs.slot := by
    rw [UInt64.lt_iff_toNat_lt, value, View.abs_slot, u64_toNat]; exact low.1
  obtain ⟨r, entry⟩ := Committees.fixed_entry v.block_roots (i := epoch.val * 32 % 8192) (Nat.mod_lt _ (by decide))
  have read : readCircular v.abs.blockRoots.elements (u64 epoch * 32) = .ok (root r) := by
    refine Committees.readCircular_eq (by decide) _ _ ?_
    rw [View.abs_block_roots, value]
    show (vec root v.block_roots).toList[epoch.val * 32 % 8192]? = _
    rw [Committees.vec_toList, List.getElem?_map, entry]; rfl
  have spec : getBlockRoot v.abs (u64 epoch) = .ok (root r) := by
    simp only [getBlockRoot, start, getBlockRootAtSlot, past, sum, under, read, ↓reduceIte, lh]
  obtain ⟨_, run, x, rfl, same⟩ := (get_block_root_at_epoch_corr setting v epoch).of_spec_ok spec
  exact ⟨x, run, by rw [spec, same]⟩

theorem copied_new (setting : Setting spec config) (v : View f) (four : v.justification_bits.bits.length = 4)
    (last : LastSlot v.abs) (early : v.slot.val + 8192 < 2 ^ 64) :
    ∃ s, JustificationAndFinalizationState.new v.state = ok s ∧ Copied s v := by
  obtain ⟨x, run, spec⟩ := getBlockRoot_last setting v last early v.previousEpoch (.inl (u64_previousEpoch v))
  obtain ⟨y, run', spec'⟩ := getBlockRoot_last setting v last early v.currentEpoch (.inr (u64_currentEpoch v))
  rw [u64_previousEpoch] at spec
  rw [u64_currentEpoch] at spec'
  refine ⟨⟨v.previousEpoch, .Ok x, v.currentEpoch, .Ok y, v.previous_justified_checkpoint, v.current_justified_checkpoint,
    v.finalized_checkpoint, v.justification_bits⟩, ?_, u64_previousEpoch v, u64_currentEpoch v, ⟨x, rfl, spec⟩,
    ⟨y, rfl, spec'⟩, rfl, rfl, rfl, rfl, four⟩
  simp only [JustificationAndFinalizationState.new, lh, run, run', core.result.ResultShared0TE.copied,
    ssz.bitfield.Bitfield.Insts.CoreCloneClone.clone]

end EpochRest

/-- The result of the function for a view, against the result of the spec. -/
theorem process_justification_and_finalization_corr (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (four : v.justification_bits.bits.length = 4) (last : LastSlot v.abs) (early : v.slot.val + 8192 < 2 ^ 64)
    (within : v.abs.RegistryWithinLimit) (participation : ParticipationMatches v.abs)
    (sum : effectiveBalanceSum v.abs < 2 ^ 64) (total : TotalBuilt v)
    {inner : Inner} (built : v.progressive_balances_cache.inner = some inner) (epoch : inner.current_epoch = v.currentEpoch) :
    EpochRest.WeighCorr v (process_justification_and_finalization v.state) (processJustificationAndFinalization v.abs) := by
  obtain ⟨s, copy, copied⟩ := EpochRest.copied_new setting v four last early
  have second : addChecked (0 : UInt64) 1 = .ok 1 := rfl
  have route : processJustificationAndFinalization v.abs = processJustificationAndFinalizationAltair v.abs f.altair := by
    simp only [processJustificationAndFinalization, f.altair, ↓reduceDIte]
  rw [route, processJustificationAndFinalizationAltair]
  have small := getCurrentEpoch_lt v.abs
  by_cases first : getCurrentEpoch v.abs ≤ 1
  · have first' : getCurrentEpoch v.abs ≤ GENESIS_EPOCH + 1 := first
    simp only [process_justification_and_finalization, copy, lh, second, u64_toU64, first, first', ↓reduceIte]
    have same : EpochRest.written s v = v := by
      rw [EpochRest.written, copied.previousJustified, copied.currentJustified, copied.finalized, copied.bits]
    refine Corr.both ?_
    exact ⟨s, rfl, by rw [same], by rw [copied.bits]; exact four⟩
  · have first' : ¬ getCurrentEpoch v.abs ≤ GENESIS_EPOCH + 1 := first
    have differ : getPreviousEpoch v.abs ≠ getCurrentEpoch v.abs := fun same => by
      have := getPreviousEpoch_toNat v.abs
      rw [same] at this
      rw [UInt64.le_iff_toNat_le, UInt64.toNat_one] at first
      omega
    obtain ⟨previousOk, currentOk⟩ := ProgressiveOk.current (inner := inner) (by
      have := caches.progressive
      rwa [show v.progressive_balances_cache = ⟨some inner⟩ by rw [← built]] at this) epoch
    obtain ⟨a, runA, valueA⟩ := previous_epoch_target_attesting_balance_ok previousOk
    obtain ⟨b, runB, valueB⟩ := current_epoch_target_attesting_balance_ok currentOk
    obtain ⟨c, runC, specC, _⟩ := get_total_active_balance_ok setting v caches total
    obtain ⟨votesA, balanceA, sA, tA, eA⟩ := EpochRest.target_balance v.abs f.altair within participation differ sum false
    obtain ⟨votesB, balanceB, sB, tB, eB⟩ := EpochRest.target_balance v.abs f.altair within participation differ sum true
    simp only [Bool.false_eq_true, ↓reduceIte] at sA tA eA sB tB eB
    have sameA : balanceA = u64 a := UInt64.toNat_inj.mp (by rw [eA, u64_toNat, valueA])
    have sameB : balanceB = u64 b := UInt64.toNat_inj.mp (by rw [eB, u64_toNat, valueB])
    have cache : v.progressive_balances_cache = ⟨some inner⟩ := by rw [← built]
    simp only [process_justification_and_finalization, copy, lh, second, u64_toU64, first, first', ↓reduceIte,
      cache, runA, runB, runC, sA, sB, specC, tA, tB, sameA, sameB]
    exact EpochRest.weigh_ok copied c a b

end LeanLh.Refines
