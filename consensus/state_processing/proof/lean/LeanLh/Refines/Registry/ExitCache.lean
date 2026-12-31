module

public import LeanLh.Refines.Registry.Written
public import LeanLh.Refines.Committees.ActiveSet

/-!
# Registry: the exit cache

From Electra nothing reads the exit cache, but each exit still counts in it, and an overflow of the counter would
be an error. `ExitsOk` bounds the counter by the number of validators that exit.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Registry
open types.state.exit_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Registry

/-- One more exit: the counter grows by at most one. -/
theorem record_validator_exit_ok (cache : ExitCache) (epoch : types.core.slot_epoch.Epoch)
    (built : cache.initialized = true) (room : cache.max_exit_epoch_churn.val + 1 < 2 ^ 64) :
    ∃ cache', ExitCache.record_validator_exit cache epoch = ok (.Ok (), cache') ∧ cache'.initialized = true ∧
      cache'.max_exit_epoch_churn.val ≤ cache.max_exit_epoch_churn.val + 1 := by
  have sum : addChecked (u64 cache.max_exit_epoch_churn) 1 = .ok (u64 cache.max_exit_epoch_churn + 1) :=
    ite_eq_left (by rw [u64_toNat, UInt64.toNat_one]; exact room)
  have value : (u64 cache.max_exit_epoch_churn + 1).toNat = cache.max_exit_epoch_churn.val + 1 := by
    rw [UInt64.toNat_add, u64_toNat, UInt64.toNat_one, Nat.mod_eq_of_lt room]
  simp only [ExitCache.record_validator_exit, ExitCache.check_initialized, built, ↓reduceIte, lh]
  cases compare epoch.val cache.max_exit_epoch.val with
  | lt => exact ⟨cache, rfl, built, by omega⟩
  | eq =>
    simp only [lh, sum]
    exact ⟨_, rfl, rfl, by show (toU64 _).val ≤ _; rw [toU64_val, value]⟩
  | gt => exact ⟨_, rfl, rfl, by show (1#u64).val ≤ _; simp⟩

theorem usize_max_lt (h64 : System.Platform.numBits = 64) {n : Nat} (h : n ≤ Usize.max) : n < 2 ^ 64 := by
  rw [Hashing.usize_max h64] at h
  omega

/-- The number of validators that exit. -/
def exits (xs : List types.validator.validator.Validator) : Nat :=
  (xs.map validator |>.filter fun v => v.exitEpoch != FAR_FUTURE_EPOCH).length

theorem exits_le (xs : List types.validator.validator.Validator) : exits xs ≤ xs.length := by
  unfold exits
  exact Nat.le_trans (List.length_filter_le _ _) (by simp)

theorem exits_append (xs : List types.validator.validator.Validator) (x) :
    exits (xs ++ [x]) = exits xs + if (validator x).exitEpoch != FAR_FUTURE_EPOCH then 1 else 0 := by
  unfold exits
  rw [List.map_append, List.filter_append, List.length_append]
  by_cases h : ((validator x).exitEpoch != FAR_FUTURE_EPOCH) = true <;> simp [h]

theorem exitsOk_iff (v : View f) (cache : ExitCache) : ExitsOk v.abs cache ↔
    (cache.initialized = true → cache.max_exit_epoch_churn.val ≤ exits v.validators.vals) := by
  unfold ExitsOk exits
  simp

theorem new_loop_ok (setting : Setting spec config) (xs : List types.validator.validator.Validator)
    (small : xs.length < 2 ^ 64) :
    ∃ cache, ExitCache.new_loop
        (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator types.validator.validator.Validator
          (alloc.collections.btree.map.BTreeMap Usize types.validator.validator.Validator alloc.alloc.Global))
        (View.iterOf f xs) spec ⟨true, 0#u64, 0#u64⟩ = ok (.Ok cache) ∧
      cache.initialized = true ∧ cache.max_exit_epoch_churn.val ≤ exits xs := by
  unfold ExitCache.new_loop
  have run := Committees.loop_prefix (all := xs)
    (body := fun (iter, cache) => ExitCache.new_loop.body
        (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator types.validator.validator.Validator
          (alloc.collections.btree.map.BTreeMap Usize types.validator.validator.Validator alloc.alloc.Global)) spec iter cache)
    (Rel := fun before after s => s.1 = View.iterOf f after ∧ s.2.initialized = true ∧
      s.2.max_exit_epoch_churn.val ≤ exits before)
    (Fin := fun r => ∃ cache, r = .Ok cache ∧ cache.initialized = true ∧ cache.max_exit_epoch_churn.val ≤ exits xs)
    ?_ ?_ (View.iterOf f xs, ⟨true, 0#u64, 0#u64⟩) ⟨rfl, rfl, by simp⟩
  · obtain ⟨_, run, cache, rfl, built, count⟩ := run
    exact ⟨cache, run, built, count⟩
  · rintro ⟨iter, cache⟩ ⟨rfl, built, count⟩
    exact ⟨_, by simp only [ExitCache.new_loop.body, lh], cache, rfl, built, count⟩
  · rintro before x after ⟨iter, cache⟩ whole ⟨rfl, built, count⟩
    simp only at built count
    have room : before.length + 1 ≤ xs.length := by rw [← whole]; simp
    have := exits_le before
    rw [exits_append]
    simp only [ExitCache.new_loop.body, lh, setting.fits.far_future_epoch]
    by_cases exiting : u64 x.exit_epoch = FAR_FUTURE_EPOCH
    · have same : ((validator x).exitEpoch != FAR_FUTURE_EPOCH) = false := by simp [validator, exiting]
      simp only [exiting, same]
      exact ⟨_, rfl, rfl, built, by simpa using count⟩
    · have other : ((validator x).exitEpoch != FAR_FUTURE_EPOCH) = true := by simp [validator, exiting]
      obtain ⟨cache', step, built', count'⟩ := record_validator_exit_ok cache x.exit_epoch built (by omega)
      simp only [other, ↓reduceIte]
      refine ⟨(View.iterOf f after, cache'), ?_, rfl, built', by simp only; omega⟩
      simp [exiting, step, lh]

end Registry

theorem build_exit_cache_ok (setting : Setting spec config) (v : View f) (caches : CachesOk v) :
    ∃ cache, types.state.beacon_state.BeaconState.build_exit_cache v.state spec =
        ok (.Ok (), ({ v with exit_cache := cache } : View f).state) ∧
      cache.initialized = true ∧ CachesOk { v with exit_cache := cache } := by
  by_cases built : v.exit_cache.initialized = true
  · refine ⟨v.exit_cache, ?_, built, caches⟩
    simp only [types.state.beacon_state.BeaconState.build_exit_cache, lh, ExitCache.check_initialized, built,
      ↓reduceIte, core.result.Result.is_err]
    rfl
  · have small : v.validators.vals.length < 2 ^ 64 := by
      exact usize_max_lt setting.h64 v.validators.len_le_max
    obtain ⟨cache, run, built', count⟩ := new_loop_ok (f := f) setting v.validators.vals small
    refine ⟨cache, ?_, built', ?_⟩
    · simp only [types.state.beacon_state.BeaconState.build_exit_cache, lh, ExitCache.check_initialized, built,
        ↓reduceIte, core.result.Result.is_err, ExitCache.new, run, Bool.false_eq_true]
    · have exits : ExitsOk v.abs cache := (exitsOk_iff v cache).mpr fun _ => count
      cases f <;> exact ⟨caches.total, caches.committees, caches.progressive, caches.pubkeys, exits, caches.slashed,
        caches.epoch⟩

end LeanLh.Refines
