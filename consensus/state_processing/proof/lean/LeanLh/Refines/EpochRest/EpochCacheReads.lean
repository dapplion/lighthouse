module

public import LeanLh.Refines.EpochRest.EpochCacheInit
public import LeanLh.Refines.Registry.Churn

/-!
# Reading the epoch cache
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open lean_entry.types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem EpochRest.vec_get {α : Type} (xs : alloc.vec.Vec α) (i : Usize) :
    core.slice.Slice.get (core.slice.index.SliceIndexUsizeSlice α) (alloc.vec.Vec.deref xs) i = ok xs.val[i.val]? := by
  show ok (alloc.vec.Vec.deref xs).val[i.val]? = _
  simp [alloc.vec.Vec.deref]

theorem EpochRest.copied_u64 (o : Option U64) : core.option.OptionShared0T.copied core.marker.CopyU64 o = ok o := by
  cases o <;> rfl

/-- The effective balance that the cache gives. -/
theorem get_effective_balance_ok {v : View f} (caches : CachesOk v) {inner : types.state.epoch_cache.Inner} {i : Usize}
    {x : Validator} (cached : CachedValidator v inner i.val x) :
    ∃ b, types.state.epoch_cache.EpochCache.get_effective_balance v.epoch_cache i = ok (.Ok b) ∧ u64 b = x.effectiveBalance := by
  obtain ⟨_, holds⟩ := caches.epoch _ cached.built
  obtain ⟨_, _, balances, _⟩ := holds (.inl (by simp only [cached.epoch, u64_currentEpoch]))
  have started : ¬ getCurrentEpoch v.abs < x.activationEpoch := by
    have := cached.active
    simp only [isActiveValidator, Bool.and_eq_true, decide_eq_true_eq] at this
    exact UInt64.not_lt.mpr this.1
  rcases balances i.val x cached.here with found | ⟨_, late⟩
  · cases e : inner.effective_balances.val[i.val]? with
    | none => rw [e] at found; cases found
    | some b =>
      rw [e] at found
      refine ⟨b, ?_, UInt64.toNat_inj.mp (by simpa using found)⟩
      simp only [types.state.epoch_cache.EpochCache.get_effective_balance, cached.built, lh,
        alloc.rcs.arc.Arc.Insts.CoreOpsDerefDeref.deref, EpochRest.vec_get, EpochRest.copied_u64, e]
  · rw [cached.epoch, u64_currentEpoch] at late
    exact absurd late started

/-- The base reward that the cache gives is the one of the spec. -/
theorem get_base_reward_ok (setting : Setting spec config) {v : View f} (caches : CachesOk v) {inner : types.state.epoch_cache.Inner}
    {i : Usize} {x : Validator} (cached : CachedValidator v inner i.val x)
    (capped : x.effectiveBalance.toNat ≤ 2048 * 10 ^ 9) {total : Gwei}
    (sum : getTotalActiveBalance v.abs = .ok total) :
    ∃ reward, BeaconState.get_base_reward v.state i = ok (.Ok reward) ∧
      getBaseReward v.abs total i.val.toUInt64 = .ok (u64 reward) := by
  obtain ⟨b, read, value⟩ := get_effective_balance_ok caches cached
  obtain ⟨_, holds⟩ := caches.epoch _ cached.built
  obtain ⟨increment, _, _, per, perOk, table⟩ := holds (.inl (by simp only [cached.epoch, u64_currentEpoch]))
  simp only [cached.epoch, u64_currentEpoch] at increment perOk table
  have unit : u64 inner.effective_balance_increment = 1000000000 := UInt64.toNat_inj.mp increment
  have total_eq : total = (max (10 ^ 9) (activeSum v.abs.validators.data.toList (getCurrentEpoch v.abs))).toUInt64 := by
    rw [getTotalActiveBalance_abs setting] at sum
    split at sum
    · exact (Except.ok.inj sum).symm
    · cases sum
  have big : b.val = x.effectiveBalance.toNat := by rw [← value, u64_toNat]
  obtain ⟨reward, found, amount⟩ := table (b.val / 10 ^ 9) (by omega)
  have quotient : (u64 b / 1000000000).toNat = b.val / 10 ^ 9 := by rw [UInt64.toNat_div, u64_toNat]; rfl
  have cast : (UScalar.cast .Usize (toU64 (u64 b / 1000000000)) : Usize).val = b.val / 10 ^ 9 := by
    have := (toU64 (u64 b / 1000000000)).hBounds
    rw [UScalar.cast_val_eq, toU64_val, quotient]
    refine Nat.mod_eq_of_lt ?_
    have : 2 ^ UScalarTy.Usize.numBits = 2 ^ 64 := by simp [setting.h64]
    omega
  refine ⟨reward, ?_, ?_⟩
  · have divided : divChecked (u64 b) (1000000000 : UInt64) = .ok (u64 b / 1000000000) := rfl
    simp only [BeaconState.get_base_reward, types.state.epoch_cache.EpochCache.get_base_reward, cached.built, lh, read,
      alloc.rcs.arc.Arc.Insts.CoreOpsDerefDeref.deref, unit, divided, EpochRest.vec_get, EpochRest.copied_u64, cast, found]
  · have at_i : getValidator v.abs i.val.toUInt64 = .ok x := by
      show getValidator v.abs (index i) = _
      rw [getValidator, index_toNat setting.h64, cached.here]
    have fits := reward.hBounds
    have shape : getBaseReward v.abs total i.val.toUInt64 =
        liftArith (mulChecked (x.effectiveBalance / 1000000000) per) := by
      simp only [getBaseReward, at_i, total_eq, perOk, f.altair, ↓reduceIte]
      rfl
    have product : (x.effectiveBalance / 1000000000).toNat * per.toNat = reward.val := by
      rw [amount, ← value, quotient]
    rw [shape, mulChecked, ite_eq_left (by rw [product]; exact fits)]
    refine congrArg Except.ok (UInt64.toNat_inj.mp ?_)
    rw [UInt64.toNat_mul, product, u64_toNat]
    exact Nat.mod_eq_of_lt fits

end LeanLh.Refines
