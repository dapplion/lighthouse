module

public import LeanLh.Spec.Lemmas
public import LeanLh.Refines.Registry.Validator
public import LeanLh.Refines.Committees.Totals

/-!
# Registry: validators by index, and the churn of an epoch

`get_validator` and `get_effective_balance` read the registry. The churn limits read the total active balance
from its cache. `get_activation_churn_limit` reads the committee cache.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Registry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## Validators by index -/

/-- `get_validator` as a value. -/
@[lh] theorem get_validator_eq (v : View f) (i : Usize) :
    types.state.beacon_state.BeaconState.get_validator v.state i =
      ok (match v.validators.vals[i.val]? with | some x => .Ok x | none => .Err (.UnknownValidator i)) := by
  simp only [types.state.beacon_state.BeaconState.get_validator, lh]
  cases v.validators.vals[i.val]? <;> rfl

theorem getValidator_abs (h64 : System.Platform.numBits = 64) (v : View f) (i : Usize) :
    getValidator v.abs (index i) = match v.validators.vals[i.val]? with
      | some x => .ok (validator x)
      | none => .error (.indexOutOfRange (index i)) := by
  simp only [getValidator, index_toNat h64, View.abs_validators_data, List.getElem?_toArray, List.getElem?_map]
  cases v.validators.vals[i.val]? <;> rfl

theorem get_validator_corr (setting : Setting spec config) (v : View f) (i : Usize) :
    ReadCorr (types.state.beacon_state.BeaconState.get_validator v.state i) (getValidator v.abs (index i))
      (fun x y => validator x = y ∧ v.validators.vals[i.val]? = some x) := by
  rw [get_validator_eq, getValidator_abs setting.h64]
  cases v.validators.vals[i.val]? with
  | none => exact .stop ⟨_, rfl⟩
  | some x => exact .both ⟨_, rfl, rfl, rfl⟩

@[lh] theorem get_effective_balance_eq (v : View f) (i : Usize) :
    types.state.beacon_state.BeaconState.get_effective_balance v.state i =
      ok (match v.validators.vals[i.val]? with
        | some x => .Ok x.effective_balance
        | none => .Err (.UnknownValidator i)) := by
  simp only [types.state.beacon_state.BeaconState.get_effective_balance, lh]
  cases v.validators.vals[i.val]? <;> simp only [lh,
    types.state.beacon_state.BeaconState.get_effective_balance.closure.Insts.CoreOpsFunctionFnOnceTupleValidatorU64.call_once]

theorem get_effective_balance_corr (setting : Setting spec config) (v : View f) (i : Usize) :
    ReadCorr (types.state.beacon_state.BeaconState.get_effective_balance v.state i)
      (getValidator v.abs (index i)) (fun x y => u64 x = y.effectiveBalance) := by
  rw [get_effective_balance_eq, getValidator_abs setting.h64]
  cases v.validators.vals[i.val]? with
  | none => exact .stop ⟨_, rfl⟩
  | some x => exact .both ⟨_, rfl, rfl⟩

/-! ## The churn -/

theorem compute_activation_exit_epoch_corr (setting : Setting spec config) (v : View f)
    (e : types.core.slot_epoch.Epoch) :
    ReadCorr (types.state.beacon_state.BeaconState.compute_activation_exit_epoch v.state e spec)
      (computeActivationExitEpoch Preset.mainnet (u64 e)) (fun x y => u64 x = y) := by
  simp only [types.state.beacon_state.BeaconState.compute_activation_exit_epoch,
    types.core.chain_spec.ChainSpec.compute_activation_exit_epoch, lh, computeActivationExitEpoch,
    ← setting.fits.max_seed_lookahead]
  cases first : addChecked (u64 e) 1 with
  | error err =>
    obtain ⟨err', failed⟩ := checked_error err
    simp only [failed, lh]
    exact .stop ⟨_, rfl⟩
  | ok next =>
    simp only [lh, u64_toU64]
    cases second : addChecked next (u64 spec.max_seed_lookahead) with
    | error err =>
      obtain ⟨err', failed⟩ := checked_error err
      simp only [failed, lh]
      exact .stop ⟨_, rfl⟩
    | ok exit =>
      simp only [lh]
      exact .both ⟨_, rfl, rfl⟩

/-- The two steps of the code that round an amount down to an increment, and the rule of the spec. -/
theorem Registry.round_eq (setting : Setting spec config) (x : UInt64) :
    remChecked x (u64 spec.effective_balance_increment) = .ok (x % Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT) ∧
      subChecked x (x % Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT) =
        .ok (x - x % Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT) ∧
      roundToIncrement Preset.mainnet x = .ok (x - x % Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT) := by
  rw [setting.fits.effective_balance_increment]
  refine ⟨ite_eq_right increment_ne_zero', ite_eq_left ?_, LeanLh.Spec.roundToIncrement_eq LeanLh.Spec.increment_ne_zero x⟩
  rw [UInt64.le_iff_toNat_le, UInt64.toNat_mod]
  exact Nat.mod_le _ _

/-- The churn of the current epoch before its split. From Gloas it is the churn of exits. -/
theorem get_balance_churn_limit_corr (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (total : TotalBuilt v) :
    ReadCorr (types.state.beacon_state.BeaconState.get_balance_churn_limit v.state spec)
      (match f with | .fulu => getBalanceChurnLimit config v.abs | .gloas => getExitChurnLimit config v.abs)
      (fun x y => u64 x = y) := by
  obtain ⟨sum, run, spec_run, -⟩ := get_total_active_balance_ok setting v caches total
  simp only [types.state.beacon_state.BeaconState.get_balance_churn_limit, run, lh]
  cases f with
  | fulu =>
    simp only [getBalanceChurnLimit, spec_run, show ¬ Fork.glamsterdam ≤ Live.fulu.fork by decide, decide_false, lh,
      Bool.false_eq_true, ↓reduceIte, ← setting.fits.churn_limit_quotient,
      ← setting.fits.min_per_epoch_churn_limit_electra]
    cases share : divChecked (u64 sum) (u64 spec.churn_limit_quotient) with
    | error err =>
      obtain ⟨err', failed⟩ := checked_error err
      simp only [failed, lh]
      exact .stop ⟨_, rfl⟩
    | ok share =>
      simp only [lh, u64_toU64, round_eq setting]
      exact .inl ⟨_, _, rfl, rfl, _, rfl, rfl⟩
  | gloas =>
    simp only [getExitChurnLimit, spec_run, show Fork.glamsterdam ≤ Live.gloas.fork by decide, decide_true, lh,
      ↓reduceIte, ← setting.fits.churn_limit_quotient_gloas,
      ← setting.fits.min_per_epoch_churn_limit_electra]
    cases share : divChecked (u64 sum) (u64 spec.churn_limit_quotient_gloas) with
    | error err =>
      obtain ⟨err', failed⟩ := checked_error err
      simp only [failed, lh]
      exact .stop ⟨_, rfl⟩
    | ok share =>
      simp only [lh, u64_toU64, round_eq setting]
      exact .inl ⟨_, _, rfl, rfl, _, rfl, rfl⟩

/-- Pending deposits take this churn: activations and exits share it before Gloas, and it is for activations
alone from Gloas. -/
theorem get_activation_exit_churn_limit_corr (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (total : TotalBuilt v) :
    ReadCorr (types.state.beacon_state.BeaconState.get_activation_exit_churn_limit v.state spec)
      (depositChurnLimitAtFork config v.abs) (fun x y => u64 x = y) := by
  have churn := get_balance_churn_limit_corr setting v caches total
  simp only [types.state.beacon_state.BeaconState.get_activation_exit_churn_limit, lh]
  cases f with
  | fulu =>
    simp only [depositChurnLimitAtFork, show ¬ Fork.glamsterdam ≤ Live.fulu.fork by decide, decide_false, lh,
      Bool.false_eq_true, ↓reduceIte, getActivationExitChurnLimit,
      ← setting.fits.max_per_epoch_activation_exit_churn_limit]
    refine Corr.read churn (fun x y same => ?_) fun e => ⟨.Err e, by simp only [lh], e, rfl⟩
    subst same
    simp only [lh]
    exact .inl ⟨_, _, rfl, rfl, _, rfl, rfl⟩
  | gloas =>
    simp only [depositChurnLimitAtFork, show Fork.glamsterdam ≤ Live.gloas.fork by decide, decide_true, lh,
      ↓reduceIte, getActivationChurnLimit,
      ← setting.fits.max_per_epoch_activation_churn_limit_gloas]
    refine Corr.read churn (fun x y same => ?_) fun e => ⟨.Err e, by simp only [lh], e, rfl⟩
    subst same
    simp only [lh]
    exact .inl ⟨_, _, rfl, rfl, _, rfl, rfl⟩

theorem get_consolidation_churn_limit_corr (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (total : TotalBuilt v) :
    ReadCorr (types.state.beacon_state.BeaconState.get_consolidation_churn_limit v.state spec)
      (getConsolidationChurnLimit config v.abs) (fun x y => u64 x = y) := by
  have churn := get_balance_churn_limit_corr setting v caches total
  have shared := get_activation_exit_churn_limit_corr setting v caches total
  simp only [types.state.beacon_state.BeaconState.get_consolidation_churn_limit, lh, getConsolidationChurnLimit]
  cases f with
  | fulu =>
    simp only [show ¬ Fork.glamsterdam ≤ Live.fulu.fork by decide, decide_false, lh, Bool.false_eq_true, ↓reduceIte]
      at shared ⊢
    rcases churn with ⟨_, _, run, spec_run, x, rfl, rfl⟩ | ⟨_, err, run, spec_run, e, rfl⟩
    · simp only [depositChurnLimitAtFork, show ¬ Fork.glamsterdam ≤ Live.fulu.fork by decide, ↓reduceIte,
        getActivationExitChurnLimit, spec_run] at shared
      obtain ⟨_, run', z, rfl, value⟩ := shared.of_spec_ok rfl
      have less : subChecked (u64 x) (u64 z) = .ok (u64 x - u64 z) := by
        refine ite_eq_left ?_
        rw [value, UInt64.le_iff_toNat_le, toNat_min']
        exact Nat.min_le_right _ _
      simp only [run, run', lh, less, getActivationExitChurnLimit, spec_run]
      exact .inl ⟨_, _, rfl, rfl, _, rfl, by show u64 (toU64 _) = _; rw [u64_toU64, value]⟩
    · simp only [run, lh, spec_run]
      exact .inr ⟨_, _, rfl, rfl, _, rfl⟩
  | gloas =>
    obtain ⟨sum, run, spec_run, -⟩ := get_total_active_balance_ok setting v caches total
    simp only [show Fork.glamsterdam ≤ Live.gloas.fork by decide, decide_true, lh, ↓reduceIte, run, spec_run,
      ← setting.fits.consolidation_churn_limit_quotient]
    cases share : divChecked (u64 sum) (u64 spec.consolidation_churn_limit_quotient) with
    | error err =>
      obtain ⟨err', failed⟩ := checked_error err
      simp only [failed, lh]
      exact .stop ⟨_, rfl⟩
    | ok share =>
      simp only [lh, u64_toU64, round_eq setting]
      exact .inl ⟨_, _, rfl, rfl, _, rfl, rfl⟩

/-- The number of validators in a cache is the number of active validators of its epoch. -/
theorem Registry.active_count (setting : Setting spec config) (v : View f) {epoch : Epoch}
    {cache : types.state.committee_cache.CommitteeCache} (h : CacheFor v.abs epoch cache) :
    u64 (UScalar.cast .U64 (alloc.vec.Vec.len cache.shuffling)) =
      (getActiveValidatorIndices v.abs epoch).length.toUInt64 := by
  obtain ⟨active, positions, shuffled, same⟩ := h.shuffle
  obtain ⟨seed, -, computed, -⟩ := attesterShuffle_ok shuffled
  obtain ⟨-, -, rfl⟩ := computeShuffledPermutation_ok computed
  have size := congrArg List.length same
  simp only [List.length_map, Array.length_toList, Shuffle.shuffledPositions_size, List.size_toArray] at size
  have h64 := setting.h64
  refine u64_of_val ?_
  have small := cache.shuffling.property
  rw [UScalar.cast_val_eq, alloc.vec.Vec.len_val]
  show cache.shuffling.val.length % 2 ^ 64 = (UInt64.ofNat _).toNat
  rw [size]
  simp

/-- The cache of the current epoch, when it is built. -/
theorem Registry.current_cache_ok (v : View f) (caches : CachesOk v) (built : CommitteesBuilt v .Current) :
    ∃ cache, types.state.beacon_state.BeaconState.committee_cache v.state .Current = ok (.Ok cache) ∧
      CacheFor v.abs (getCurrentEpoch v.abs) cache.value := by
  obtain ⟨cache, place, epoch⟩ := built
  refine ⟨cache, ?_, caches.cacheFor place epoch⟩
  have at_ : (Array.to_slice v.committee_caches)[1#usize]? = some cache := by
    simpa [placeOf, Std.Array.to_slice] using place
  have key : cache.value.initialized_epoch = some v.currentEpoch := epoch
  simp only [types.state.beacon_state.BeaconState.committee_cache,
    types.state.beacon_state.BeaconState.committee_cache_index,
    types.state.beacon_state.BeaconState.committee_cache_at_index, lh, core.slice.Slice.get, at_,
    alloc.rcs.arc.Arc.Insts.CoreOpsDerefDeref.deref, types.core.relative_epoch.RelativeEpoch.into_epoch,
    types.state.committee_cache.CommitteeCache.is_initialized_at, key,
    core.option.Option.Insts.CoreCmpPartialEqOption.eq, decide_true, ↓reduceIte]

/-- The most validators that an epoch activates before Electra. The code still computes it at each epoch, and
nothing uses it from Electra. -/
theorem get_activation_churn_limit_corr (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (built : CommitteesBuilt v .Current) :
    ReadCorr (types.state.beacon_state.BeaconState.get_activation_churn_limit v.state spec)
      (getValidatorActivationChurnLimit config v.abs) (fun x y => u64 x = y) := by
  obtain ⟨cache, run, good⟩ := current_cache_ok v caches built
  have count := active_count setting v good
  have limit : ReadCorr (types.state.beacon_state.BeaconState.get_validator_churn_limit v.state spec)
      (getValidatorChurnLimit config v.abs) (fun x y => u64 x = y) := by
    simp only [types.state.beacon_state.BeaconState.get_validator_churn_limit, run, lh,
      alloc.rcs.arc.Arc.Insts.CoreOpsDerefDeref.deref,
      types.state.committee_cache.CommitteeCache.active_validator_count, count, getValidatorChurnLimit,
      ← setting.fits.churn_limit_quotient, ← setting.fits.min_per_epoch_churn_limit, epochOf]
    cases share : divChecked (getActiveValidatorIndices v.abs (getCurrentEpoch v.abs)).length.toUInt64
        (u64 spec.churn_limit_quotient) with
    | error err =>
      obtain ⟨err', failed⟩ := checked_error err
      simp only [failed, lh]
      exact .stop ⟨_, rfl⟩
    | ok share =>
      simp only [lh, u64_toU64]
      exact .inl ⟨_, _, rfl, rfl, _, rfl, rfl⟩
  simp only [getValidatorActivationChurnLimit, ← setting.fits.max_per_epoch_activation_churn_limit]
  cases f with
  | fulu =>
    refine Corr.read limit (fun x y same => ?_) fun e => ⟨.Err e, by simp only [lh], e, rfl⟩
    subst same
    simp only [lh]
    exact .inl ⟨_, _, rfl, rfl, _, rfl, rfl⟩
  | gloas =>
    refine Corr.read limit (fun x y same => ?_) fun e => ⟨.Err e, by simp only [lh], e, rfl⟩
    subst same
    simp only [lh]
    exact .inl ⟨_, _, rfl, rfl, _, rfl, rfl⟩

end LeanLh.Refines
