module

public import LeanLh.Refines.Registry.ExitCache
public import LeanLh.Refines.Registry.ChurnUpdate
public import EthLib.Consensus.Proofs.Churn

/-!
# Registry: a validator starts to exit

`initiate_validator_exit` finds the epoch of the exit in the queue, writes the two epochs of the validator, and
counts the exit in the exit cache.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Registry
open types.state.exit_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Registry

/-! ## Writing a validator -/

/-- The view with another validator at one index. -/
def _root_.LeanLh.Refines.View.setValidator (v : View f) (i : Nat) (y : types.validator.validator.Validator) : View f :=
  { v with validators := setAt v.validators i y }

theorem setAt_self {T : Type} {N : Nat} {xs : Model.BoundedList N T} {i : Nat} {x : T} (found : xs.vals[i]? = some x) :
    setAt xs i x = xs := by
  have same : xs.vals.set i x = xs.vals := by simpa using map_set_same id found rfl
  cases xs; simp only [setAt] at same ⊢; congr

theorem setValidator_self {v : View f} {i : Nat} {x} (found : v.validators.vals[i]? = some x) : v.setValidator i x = v := by
  simp only [View.setValidator, setAt_self found]

theorem setValidator_abs (h64 : System.Platform.numBits = 64) (v : View f) (i : Usize) (y)
    (inside : i.val < v.validators.vals.length) :
    v.abs.setValidator (index i) (validator y) = .ok (v.setValidator i.val y).abs := by
  have inside' : (index i).toNat < v.abs.validators.data.size := by
    simpa only [index_toNat h64, View.abs_validators_data, List.size_toArray, List.length_map]
  simp only [BeaconState.setValidator, inside', ↓reduceDIte, BeaconState.putValidator]
  refine congrArg Except.ok (View.with_validators_eq v ?_)
  apply Array.toList_inj.mp
  simp [index_toNat h64]

@[lh] theorem get_validator_mut_eq (v : View f) (i : Usize) :
    types.state.beacon_state.BeaconState.get_validator_mut v.state i =
      ok (match v.validators.vals[i.val]? with
          | some x => .Ok x
          | none => .Err (.UnknownValidator i),
        fun r => match r with
          | .Ok y => (v.setValidator i.val y).state
          | .Err _ => v.state) := by
  simp only [types.state.beacon_state.BeaconState.get_validator_mut, lh]
  cases v.validators.vals[i.val]? <;> refine ok_back fun r => ?_ <;> cases r <;> simp [View.setValidator]

@[lh] theorem get_validator_cow_eq (v : View f) (i : Usize) :
    types.state.beacon_state.BeaconState.get_validator_cow v.state i =
      ok (match v.validators.vals[i.val]? with
          | some x => .Ok ⟨x⟩
          | none => .Err (.UnknownValidator i),
        fun r => match r with
          | .Ok y => (v.setValidator i.val y.value).state
          | .Err _ => v.state) := by
  simp only [types.state.beacon_state.BeaconState.get_validator_cow, lh]
  cases v.validators.vals[i.val]? <;> refine ok_back fun r => ?_ <;> cases r <;> simp [View.setValidator]

/-- `Written` for the views. The other fields that a step writes do not matter to it. -/
theorem written_of_view {v w : View f} {i : Nat} {x y : types.validator.validator.Validator}
    (found : v.validators.vals[i]? = some x) (validators : w.validators.vals = v.validators.vals.set i y)
    (slot : w.slot = v.slot) (mixes : w.randao_mixes = v.randao_mixes) (pubkey : y.pubkey = x.pubkey)
    (balance : y.effective_balance = x.effective_balance) (activation : y.activation_epoch = x.activation_epoch)
    (active : ∀ epoch : Epoch, epoch.toNat ≤ (getCurrentEpoch v.abs).toNat + 1 →
      isActiveValidator (validator y) epoch = isActiveValidator (validator x) epoch) :
    Written v.abs w.abs i (validator x) (validator y) where
  found := by simp [found]
  validators := by simp [validators, List.map_set]
  slot := by simp only [View.abs_slot, slot]
  mixes := by simp only [View.abs_randao_mixes, mixes]; rfl
  pubkey := by simp only [validator, pubkey]
  balance := by simp only [validator, balance]
  activation := by simp only [validator, activation]
  active := active

/-- A write that the caches do not see: everything holds again, if the exit cache is right. -/
theorem ready_of_written {v : View f} {i : Nat} {x y : types.validator.validator.Validator} (ready : RegistryReady v)
    (cache : ExitCache) (written : Written v.abs ({ v with validators := setAt v.validators i y, exit_cache := cache } : View f).abs
      i (validator x) (validator y)) (slashed : y.slashed = x.slashed)
    (exits : ExitsOk ({ v with validators := setAt v.validators i y, exit_cache := cache } : View f).abs cache) :
    RegistryReady { v with validators := setAt v.validators i y, exit_cache := cache } := by
  have caches := ready.caches
  have same : (validator y).slashed = (validator x).slashed := by simp only [validator, slashed]
  refine ⟨⟨written.total caches.total, fun c at_ => written.committees (caches.committees c at_), ?_,
    written.pubkeys caches.pubkeys, exits, written.slashed caches.slashed ?_ same, written.epochCache caches.epoch⟩,
    total_congr ready.total rfl rfl, ?_⟩
  · refine written.progressive caches.progressive ?_ ?_ same <;> cases f <;> rfl
  · cases f <;> rfl
  · refine written.shaped ready.shaped ?_ ?_ ?_ ?_ <;> cases f <;> rfl

/-! ## Counting the exits -/

theorem exits_set {xs : List types.validator.validator.Validator} {i : Nat} {x y : types.validator.validator.Validator}
    (found : xs[i]? = some x) (before : (validator x).exitEpoch = FAR_FUTURE_EPOCH)
    (after : (validator y).exitEpoch ≠ FAR_FUTURE_EPOCH) : exits (xs.set i y) = exits xs + 1 := by
  obtain ⟨inside, at_⟩ := List.getElem?_eq_some_iff.mp found
  unfold exits
  rw [List.map_set, ← List.countP_eq_length_filter, ← List.countP_eq_length_filter,
    List.countP_set (by simpa using inside)]
  simp [at_, before, after]

/-! ## The epoch of the exit -/

theorem first_epoch_le {t t' : BeaconState Preset.mainnet f.fork} {balance : Gwei} {epoch : Epoch}
    (computed : computeExitEpochAndUpdateChurn config t f.electra balance = .ok (t', epoch)) :
    (getCurrentEpoch t).toNat + 1 < epoch.toNat := by
  obtain ⟨run, same⟩ := computeExitEpochAndUpdateChurn_steps computed
  have first := (computeActivationExitEpoch_ok_iff.mp run.firstEpochOk).2
  have later := UInt64.le_iff_toNat_le.mp (placeInChurnQueue_spend run.placed).1
  have bound := toNat_max' (t.earliestExitEpoch f.electra) run.firstEpoch
  have seed : Preset.mainnet.MAX_SEED_LOOKAHEAD.toNat = 4 := by decide
  have : epoch = run.epoch := congrArg Prod.snd same
  rw [this]
  omega

/-- With a delay that is not zero, an exit epoch that leaves room for the delay is not the far future. -/
theorem not_far {epoch delay result : UInt64} (some : delay ≠ 0) (sum : addChecked epoch delay = .ok result) :
    epoch ≠ FAR_FUTURE_EPOCH := by
  rintro rfl
  have positive : 0 < delay.toNat := Nat.pos_of_ne_zero fun zero => some (UInt64.toNat_inj.mp zero)
  have far : FAR_FUTURE_EPOCH.toNat = 2 ^ 64 - 1 := rfl
  unfold addChecked at sum
  split at sum
  · omega
  · cases sum

end Registry

/-- The validator with the two epochs of its exit. -/
abbrev Registry.leaving (x : types.validator.validator.Validator) (exit withdrawable : types.core.slot_epoch.Epoch) :
    types.validator.validator.Validator := { x with exit_epoch := exit, withdrawable_epoch := withdrawable }

/-- The view after the exit. -/
abbrev Registry.exited (v : View f) (i : Nat) (y : types.validator.validator.Validator) (cache : ExitCache) (left : U64)
    (epoch : types.core.slot_epoch.Epoch) : View f :=
  { v with
    validators := setAt v.validators i y, exit_cache := cache, exit_balance_to_consume := left
    earliest_exit_epoch := epoch }

/-- The write of an exit keeps the caches right, once the exit is counted. -/
theorem Registry.exited_ready (h64 : System.Platform.numBits = 64) {v : View f} {i : Usize}
    {x : types.validator.validator.Validator} (found : v.validators.vals[i.val]? = some x)
    (far : u64 x.exit_epoch = FAR_FUTURE_EPOCH) (cache : ExitCache) (initialized : cache.initialized = true)
    (epoch left withdrawable) (ready : RegistryReady
      ({ v with exit_cache := cache, exit_balance_to_consume := left, earliest_exit_epoch := epoch } : View f))
    (later : (getCurrentEpoch v.abs).toNat + 1 < (u64 epoch).toNat) (notFar : u64 epoch ≠ FAR_FUTURE_EPOCH) :
    ∃ cache', ExitCache.record_validator_exit cache epoch = ok (.Ok (), cache') ∧
      RegistryReady (exited v i.val (leaving x epoch withdrawable) cache' left epoch) := by
  have count : cache.max_exit_epoch_churn.val ≤ exits v.validators.vals := by
    have good : ExitsOk v.abs cache := by have := ready.caches.exits; cases f <;> exact this
    exact (exitsOk_iff v cache).mp good initialized
  have more : exits (v.validators.vals.set i.val (leaving x epoch withdrawable)) = exits v.validators.vals + 1 :=
    exits_set found far notFar
  have small := exits_le (v.validators.vals.set i.val (leaving x epoch withdrawable))
  have short := usize_max_lt h64 v.validators.len_le_max
  rw [more, List.length_set] at small
  obtain ⟨cache', recorded, _, churn⟩ := record_validator_exit_ok cache epoch initialized (by omega)
  refine ⟨cache', recorded, ?_⟩
  have written := written_of_view
    (v := { v with exit_cache := cache, exit_balance_to_consume := left, earliest_exit_epoch := epoch })
    (w := exited v i.val (leaving x epoch withdrawable) cache' left epoch)
    (y := leaving x epoch withdrawable) found rfl rfl rfl rfl rfl rfl fun e near => by
      have near : e.toNat ≤ (getCurrentEpoch v.abs).toNat + 1 := by
        simpa only [getCurrentEpoch, View.abs_slot] using near
      have farMax : FAR_FUTURE_EPOCH.toNat = 2 ^ 64 - 1 := rfl
      have := (u64 epoch).toNat_lt
      have a : e < u64 epoch := UInt64.lt_iff_toNat_lt.mpr (by omega)
      have b : e < FAR_FUTURE_EPOCH := UInt64.lt_iff_toNat_lt.mpr (by omega)
      show (decide (u64 x.activation_epoch ≤ e) && decide (e < u64 epoch)) =
        (decide (u64 x.activation_epoch ≤ e) && decide (e < u64 x.exit_epoch))
      rw [far, decide_eq_true a, decide_eq_true b]
  exact ready_of_written ready cache' written rfl ((exitsOk_iff _ _).mpr fun _ => by
    show _ ≤ exits (v.validators.vals.set i.val _)
    rw [more]
    exact Nat.le_trans churn (Nat.succ_le_succ count))

/-- The relation of two steps may also say what the spec returned. -/
theorem Corr.keep_spec {α β ε : Type} {a : Result α} {b : Except ε β} {Rel : α → β → Prop} {Stop : α → Prop}
    (h : Corr a b Rel Stop) : Corr a b (fun x y => Rel x y ∧ b = .ok y) Stop := by
  rcases h with ⟨x, y, run, value, rel⟩ | stopped
  · exact .inl ⟨x, y, run, value, rel, value⟩
  · exact .inr stopped

/-- The exit, and that it does not slash the validator. -/
theorem Registry.initiate_validator_exit_kept (setting : Setting spec config)
    (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0) (v : View f) (ready : RegistryReady v) (i : Usize) :
    StepCorr (state_processing.common.initiate_validator_exit.initiate_validator_exit v.state i spec)
      (initiateValidatorExit config v.abs (index i))
      (fun _ w => (∃ validators exit_cache left epoch,
          w = { v with validators, exit_cache, exit_balance_to_consume := left, earliest_exit_epoch := epoch }) ∧
        RegistryReady w ∧ (w.validators.vals[i.val]?).map (·.slashed) = (v.validators.vals[i.val]?).map (·.slashed)) := by
  have h64 := setting.h64
  simp only [state_processing.common.initiate_validator_exit.initiate_validator_exit, initiateValidatorExit,
    getValidator_abs h64, lh]
  cases found : v.validators.vals[i.val]? with
  | none =>
    simp only [lh]
    exact .err
  | some x =>
    have inside : i.val < v.validators.vals.length := (List.getElem?_eq_some_iff.mp found).1
    simp only [lh, milhouse.cow.Cow.Insts.CoreOpsDerefDeref.deref, setValidator_self found,
      setting.fits.far_future_epoch]
    by_cases far : u64 x.exit_epoch = FAR_FUTURE_EPOCH
    · obtain ⟨cache, built, initialized, caches⟩ := build_exit_cache_ok setting v ready.caches
      have ready1 : RegistryReady { v with exit_cache := cache } :=
        ⟨caches, total_congr ready.total rfl rfl, by rw [View.abs_with_exit_cache]; exact ready.shaped⟩
      have queue := compute_exit_epoch_and_update_churn_corr setting _ ready1 x.effective_balance
      have found1 : ({ v with exit_cache := cache } : View f).validators.vals[i.val]? = some x := found
      rw [View.abs_with_exit_cache] at queue
      have far' : ((validator x).exitEpoch != FAR_FUTURE_EPOCH) = false := by simp [validator, far]
      have eb : (validator x).effectiveBalance = u64 x.effective_balance := rfl
      simp only [far, built, lh, get_effective_balance_eq, found1, far', exitEpochAndUpdateChurnAtFork, f.electra, ↓reduceDIte, eb,
        ne_eq, not_true_eq_false, ↓reduceIte, Bool.false_eq_true]
      refine Corr.bind queue.keep_spec (fun _ _ ⟨⟨epoch, left, run, value, ready2⟩, computed⟩ => ?_) fun r ⟨e, stopped⟩ => ?_
      · subst run; subst value
        have later := first_epoch_le computed
        simp only [lh, found, setting.fits.min_validator_withdrawability_delay]
        cases sum : addChecked (u64 epoch) config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY with
        | error err =>
          obtain ⟨err', failed⟩ := checked_error err
          simp only [failed, lh]
          exact .stop ⟨_, rfl⟩
        | ok after =>
          simp only [lh, u64_toU64]
          obtain ⟨cache', recorded, ready3⟩ :=
            exited_ready h64 found far cache initialized epoch left (toU64 after) ready2 later (not_far delay sum)
          have write := setValidator_abs h64
            ({ v with exit_cache := cache', exit_balance_to_consume := left, earliest_exit_epoch := epoch } : View f)
            i (leaving x epoch (toU64 after)) inside
          simp only [View.setValidator, recorded, lh]
          simp only [validator, u64_toU64, View.setValidator] at write ⊢
          exact .inl ⟨_, _, rfl, Eq.trans (by cases f <;> rfl) write, (), _, rfl, rfl, ⟨_, _, _, _, rfl⟩, ready3, by
            show ((v.validators.vals.set i.val _)[i.val]?).map (·.slashed) = _
            rw [List.getElem?_set_self inside]; rfl⟩
      · obtain ⟨_, s⟩ := r; cases stopped
        exact ⟨_, by simp only [lh]; rfl, _, rfl⟩
    · have other : ((validator x).exitEpoch != FAR_FUTURE_EPOCH) = true := by simp [validator, far]
      simp only [far, ne_eq, not_false_eq_true, ↓reduceIte, other]
      exact .ok ⟨⟨_, _, _, _, rfl⟩, ready, by rw [found]⟩

theorem initiate_validator_exit_corr (setting : Setting spec config)
    (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0) (v : View f) (ready : RegistryReady v) (i : Usize) :
    StepCorr (state_processing.common.initiate_validator_exit.initiate_validator_exit v.state i spec)
      (initiateValidatorExit config v.abs (index i))
      (fun _ w => (∃ validators exit_cache left epoch,
          w = { v with validators, exit_cache, exit_balance_to_consume := left, earliest_exit_epoch := epoch }) ∧
        RegistryReady w) :=
  (initiate_validator_exit_kept setting delay v ready i).mono
    (fun _ _ ⟨x, w, run, same, shape, ready, _⟩ => ⟨x, w, run, same, shape, ready⟩) fun _ stopped => stopped

end LeanLh.Refines
