module

public import LeanLh.Refines.EpochLoop.RegistryCode
public import LeanLh.Refines.EpochLoop.Steps
public import LeanLh.Spec.ActivatedWereQueued

/-!
# `process_single_registry_update`

Lighthouse updates the registry entry of one validator, and the queue of exits, as the spec does. Both reject at
the same time.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs LeanLh.Refines.Registry
open lean_entry.state_processing.per_epoch_processing.single_pass

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The exit cache -/

/-- 1 for a validator that has an exit epoch. -/
def exiting (v : Validator) : Nat := if v.exitEpoch != FAR_FUTURE_EPOCH then 1 else 0

/-- The cache is built, and its counter grows only when the validator starts to exit. -/
structure CacheStep (before after : Validator) (cache cache' : types.state.exit_cache.ExitCache) : Prop where
  initialized : cache'.initialized = true
  count : cache'.max_exit_epoch_churn.val + exiting before ≤ cache.max_exit_epoch_churn.val + exiting after

theorem record_validator_exit_ok {cache : types.state.exit_cache.ExitCache} (initialized : cache.initialized = true)
    (room : cache.max_exit_epoch_churn.val + 1 < 2 ^ 64) (epoch : types.core.slot_epoch.Epoch) :
    ∃ cache', cache.record_validator_exit epoch = ok (.Ok (), cache') ∧ cache'.initialized = true ∧
      cache'.max_exit_epoch_churn.val ≤ cache.max_exit_epoch_churn.val + 1 := by
  unfold types.state.exit_cache.ExitCache.record_validator_exit
    types.state.exit_cache.ExitCache.check_initialized
  simp only [initialized, ↓reduceIte, lh]
  rcases Nat.lt_trichotomy epoch.val cache.max_exit_epoch.val with h | h | h
  · simp only [Nat.compare_eq_lt.mpr h, lh]
    exact ⟨cache, rfl, initialized, Nat.le_succ _⟩
  · have fits := addChecked_fits (a := u64 cache.max_exit_epoch_churn) (b := 1) room
    simp only [Nat.compare_eq_eq.mpr h, fits, lh]
    refine ⟨_, rfl, rfl, ?_⟩
    rw [toU64_val, UInt64.toNat_add]
    exact Nat.mod_le _ _
  · simp only [Nat.compare_eq_gt.mpr h, lh]
    exact ⟨_, rfl, rfl, by simp⟩

/-! ## The exit of one validator -/

theorem initiate_validator_exit_corr (setting : Setting spec config) {ctx : StateContext}
    (named : ctx.fork_name = f.forkName) (x : types.validator.validator.Validator)
    (delay : 0 < config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY.toNat)
    {cache : types.state.exit_cache.ExitCache} (initialized : cache.initialized = true)
    (room : cache.max_exit_epoch_churn.val + 1 < 2 ^ 64)
    (earliest : types.core.slot_epoch.Epoch) (left : U64) :
    Corr (initiate_validator_exit ⟨x⟩ cache ctx (some earliest) (some left) spec)
      (exitRule config Preset.mainnet f.fork (u64 ctx.current_epoch) (u64 ctx.total_active_balance)
        ⟨validator x, u64 earliest, u64 left⟩)
      (fun r after => ∃ x' cache' e l, r = (.Ok (), ⟨x'⟩, cache', some e, some l) ∧
        after = ⟨validator x', u64 e, u64 l⟩ ∧ CacheStep (validator x) (validator x') cache cache')
      (fun r => ∃ e, r.1 = .Err e) := by
  have electra : types.fork.fork_name.ForkName.electra_enabled ctx.fork_name = ok true := by
    rw [named]; exact electra_enabled_eq
  have far : (validator x).exitEpoch = u64 x.exit_epoch := rfl
  simp only [initiate_validator_exit, milhouse.cow.Cow.Insts.CoreOpsDerefDeref.deref, lh, electra, exitRule, far,
    setting.fits.far_future_epoch]
  by_cases started : u64 x.exit_epoch = FAR_FUTURE_EPOCH
  swap
  · simp only [started, bne_iff_ne, ne_eq, not_false_eq_true, ↓reduceIte]
    exact .both ⟨x, cache, earliest, left, rfl, rfl, initialized, Nat.le_refl _⟩
  simp only [started, bne_iff_ne, ne_eq, not_true_eq_false, ↓reduceIte]
  have queue := compute_exit_epoch_corr setting named x earliest left
  have shape : ∀ {α β : Type} (a : Except ArithError α) (b : Except ArithError β)
      (c : α → β → Except ArithError ChurnQueue) (k : ChurnQueue → Except ArithError RegistryEntry),
      (a >>= fun first => b >>= fun churn => c first churn >>= k) =
        ((a >>= fun first => b >>= fun churn => c first churn) >>= k) := by
    intro α β a b c k; cases a <;> cases b <;> rfl
  have split := shape (computeActivationExitEpoch Preset.mainnet (u64 ctx.current_epoch))
    (exitChurn config Preset.mainnet f.fork (u64 ctx.total_active_balance))
    (fun first churn => placeInChurnQueue ⟨u64 earliest, u64 left⟩ first churn (validator x).effectiveBalance)
    (fun q => do
      let withdrawableEpoch ← addChecked q.epoch config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY
      return ⟨{ validator x with exitEpoch := q.epoch, withdrawableEpoch }, q.epoch, q.churnLeft⟩)
  refine Eq.mpr (congrArg (fun y => Corr _ y _ _) split) ?_
  refine Corr.bind queue (fun _ q ⟨e, l, h, same⟩ => ?_) fun a ⟨e, h⟩ => ?_
  · subst h; subst same
    simp only [lh, milhouse.cow.Cow.make_mut, ← setting.fits.min_validator_withdrawability_delay]
    cases later : addChecked (u64 e) (u64 spec.min_validator_withdrawability_delay) with
    | error err =>
      obtain ⟨err', failed⟩ := checked_error err
      simp only [failed, lh]
      exact .stop ⟨_, rfl⟩
    | ok withdrawable =>
      obtain ⟨cache', record, initialized', count⟩ := record_validator_exit_ok initialized room e
      simp only [lh, record]
      refine .both ⟨_, cache', e, l, rfl, ?_, initialized', ?_⟩
      · simp only [validator, u64_toU64]
      · have fits : e.val + spec.min_validator_withdrawability_delay.val < 2 ^ 64 := by
          unfold addChecked at later
          split at later
          · assumption
          · cases later
        have positive : 0 < spec.min_validator_withdrawability_delay.val := by
          rw [← u64_toNat, setting.fits.min_validator_withdrawability_delay]; exact delay
        have new : (u64 e != FAR_FUTURE_EPOCH) = true := bne_iff_ne.mpr fun h => by
          have := congrArg UInt64.toNat h
          rw [u64_toNat, show FAR_FUTURE_EPOCH.toNat = 2 ^ 64 - 1 from rfl] at this
          omega
        simp only [exiting, started, bne_self_eq_false, validator, new, Bool.false_eq_true, ↓reduceIte]
        omega
  · obtain ⟨_, v', e', l'⟩ := a
    subst h
    simp only [lh]
    exact ⟨_, rfl, _, rfl⟩

/-! ## The update of one validator -/

/-- An exit keeps the activation epoch. -/
theorem exitRule_activation {preset : Preset} {fork : Base.Fork} {current : Epoch} {total : Gwei}
    {before after : RegistryEntry} (step : exitRule config preset fork current total before = .ok after) :
    after.validator.activationEpoch = before.validator.activationEpoch := by
  unfold exitRule at step
  split at step
  · rw [← Except.ok.inj step]
  simp only [Bind.bind, Except.bind] at step
  repeat (split at step; · cases step)
  rw [← Except.ok.inj step]

/-- An active validator is past its activation, so it is not activated again. -/
theorem active_not_activated {v w : Validator} {current finalized : Epoch}
    (active : isActiveValidator v current = true) (same : w.activationEpoch = v.activationEpoch) :
    canActivate finalized w = false := by
  simp only [isActiveValidator, Bool.and_eq_true, decide_eq_true_eq] at active
  have low : v.activationEpoch.toNat ≤ current.toNat := active.1
  have high : current.toNat < v.exitEpoch.toNat := active.2
  have limit := v.exitEpoch.toNat_lt
  have : w.activationEpoch ≠ FAR_FUTURE_EPOCH := by
    intro far
    rw [← same, far] at low
    have : FAR_FUTURE_EPOCH.toNat = 2 ^ 64 - 1 := rfl
    omega
  simp [canActivate, this]

/-- The facts under which the three separate `if`s of the code take the branches of the `else if` of the spec. -/
structure BranchFacts (config : Config) (current finalized : Epoch) : Prop where
  /-- So a validator that joins the queue now is not activated at once. -/
  finality : finalized ≤ current
  delay : 0 < config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY.toNat

theorem process_single_registry_update_post_electra_corr (setting : Setting spec config) {ctx : StateContext}
    (named : ctx.fork_name = f.forkName)
    (facts : BranchFacts config (u64 ctx.current_epoch) (u64 ctx.finalized_checkpoint.epoch))
    (x : types.validator.validator.Validator)
    (queued : (validator x).activationEpoch ≠ FAR_FUTURE_EPOCH → (validator x).activationEligibilityEpoch ≠ FAR_FUTURE_EPOCH)
    {cache : types.state.exit_cache.ExitCache} (initialized : cache.initialized = true)
    (room : cache.max_exit_epoch_churn.val + 1 < 2 ^ 64)
    (earliest : types.core.slot_epoch.Epoch) (left : U64) :
    Corr (process_single_registry_update_post_electra ⟨x⟩ cache ctx earliest left spec)
      (registryRule config Preset.mainnet f.fork (u64 ctx.current_epoch) (u64 ctx.finalized_checkpoint.epoch)
        (u64 ctx.total_active_balance) ⟨validator x, u64 earliest, u64 left⟩)
      (fun r after => ∃ x' cache' e l, r = (.Ok (), ⟨x'⟩, cache', e, l) ∧
        after = ⟨validator x', u64 e, u64 l⟩ ∧ CacheStep (validator x) (validator x') cache cache')
      (fun r => ∃ e, r.1 = .Err e) := by
  have low : x.effective_balance ≤ spec.ejection_balance ↔
      (validator x).effectiveBalance ≤ config.EJECTION_BALANCE := by
    rw [← setting.fits.ejection_balance]; exact Iff.rfl
  simp only [process_single_registry_update_post_electra, milhouse.cow.Cow.Insts.CoreOpsDerefDeref.deref, named,
    activation_queue_eq setting, is_active_at_eq, can_activate_eq setting, lh, registryRule,
    milhouse.cow.Cow.make_mut]
  by_cases queue : isEligibleForActivationQueue Preset.mainnet f.fork (validator x) = true
  · simp only [queue, ↓reduceIte]
    cases next : addChecked (u64 ctx.current_epoch) 1 with
    | error err =>
      obtain ⟨err', failed⟩ := checked_error err
      simp only [failed, lh]
      exact .stop ⟨_, rfl⟩
    | ok n =>
      -- The validator has no eligibility epoch, so it has no activation epoch and the second `if` does not eject it.
      have idle : isActiveValidator (validator { x with activation_eligibility_epoch := toU64 n })
          (u64 ctx.current_epoch) = false := by
        have rested : isActiveValidator (validator x) (u64 ctx.current_epoch) = false :=
          LeanLh.Spec.not_active_of_queue queued queue
        exact rested
      have value : n.toNat = (u64 ctx.current_epoch).toNat + 1 := by
        unfold addChecked at next
        split at next
        · rename_i fits
          rw [← Except.ok.inj next, UInt64.toNat_add]
          exact Nat.mod_eq_of_lt fits
        · cases next
      have stays : canActivate (u64 ctx.finalized_checkpoint.epoch)
          (validator { x with activation_eligibility_epoch := toU64 n }) = false := by
        have late : ¬ n ≤ u64 ctx.finalized_checkpoint.epoch := fun h => by
          have := UInt64.le_iff_toNat_le.mp h
          have := UInt64.le_iff_toNat_le.mp facts.finality
          omega
        simp [canActivate, validator, late]
      simp only [lh, idle, stays, ↓reduceIte, Bool.false_eq_true]
      exact .both ⟨_, cache, earliest, left, rfl, by simp only [validator, u64_toU64], initialized, Nat.le_refl _⟩
  simp only [queue, Bool.false_eq_true, ↓reduceIte]
  by_cases active : isActiveValidator (validator x) (u64 ctx.current_epoch) = true
  · by_cases poor : x.effective_balance ≤ spec.ejection_balance
    · simp only [active, poor, low.mp poor, decide_true, Bool.and_self, ↓reduceIte]
      have exit := initiate_validator_exit_corr setting named x facts.delay initialized room earliest left
      rcases exit with ⟨_, _, run, step, x', cache', e, l, rfl, rfl, grown⟩ | ⟨a, err, run, step, e, stopped⟩
      · have stays : canActivate (u64 ctx.finalized_checkpoint.epoch) (validator x') = false :=
          active_not_activated active (exitRule_activation step)
        simp only [run, lh, stays, Bool.false_eq_true, ↓reduceIte, step]
        exact .both ⟨x', cache', e, l, rfl, rfl, grown⟩
      · obtain ⟨_, v', c', e', l'⟩ := a
        subst stopped
        simp only [run, lh, step]
        exact .stop ⟨_, rfl⟩
    · have rich : ¬ (validator x).effectiveBalance ≤ config.EJECTION_BALANCE := fun h => poor (low.mpr h)
      have stays := active_not_activated (finalized := u64 ctx.finalized_checkpoint.epoch) active rfl
      simp only [active, poor, rich, stays, decide_false, Bool.and_false, Bool.false_eq_true, ↓reduceIte]
      exact .both ⟨x, cache, earliest, left, rfl, rfl, initialized, Nat.le_refl _⟩
  · simp only [active, Bool.false_and, Bool.false_eq_true, ↓reduceIte]
    by_cases ready : canActivate (u64 ctx.finalized_checkpoint.epoch) (validator x) = true
    · simp only [ready, ↓reduceIte]
      refine Corr.bind (activation_exit_epoch_corr setting ctx.current_epoch)
        (fun _ b ⟨start, h, same⟩ => ?_) fun _ ⟨e, h⟩ => ?_
      · subst h; subst same
        simp only [lh]
        exact .both ⟨_, cache, earliest, left, rfl, rfl, initialized, Nat.le_refl _⟩
      · subst h; exact ⟨_, by simp only [lh]; rfl, _, rfl⟩
    · simp only [ready, Bool.false_eq_true, ↓reduceIte]
      exact .both ⟨x, cache, earliest, left, rfl, rfl, initialized, Nat.le_refl _⟩

/-- `process_single_registry_update` hands on to the function for Electra and later. -/
theorem process_single_registry_update_corr (setting : Setting spec config) {ctx : StateContext}
    (named : ctx.fork_name = f.forkName)
    (facts : BranchFacts config (u64 ctx.current_epoch) (u64 ctx.finalized_checkpoint.epoch))
    (x : types.validator.validator.Validator) (info : ValidatorInfo)
    (queued : (validator x).activationEpoch ≠ FAR_FUTURE_EPOCH → (validator x).activationEligibilityEpoch ≠ FAR_FUTURE_EPOCH)
    {cache : types.state.exit_cache.ExitCache} (initialized : cache.initialized = true)
    (room : cache.max_exit_epoch_churn.val + 1 < 2 ^ 64)
    (earliest : types.core.slot_epoch.Epoch) (left : U64) :
    Corr (process_single_registry_update ⟨x⟩ info cache none ctx (some earliest) (some left) spec)
      (registryRule config Preset.mainnet f.fork (u64 ctx.current_epoch) (u64 ctx.finalized_checkpoint.epoch)
        (u64 ctx.total_active_balance) ⟨validator x, u64 earliest, u64 left⟩)
      (fun r after => ∃ x' cache' e l, r = (.Ok (), ⟨x'⟩, cache', none, some e, some l) ∧
        after = ⟨validator x', u64 e, u64 l⟩ ∧ CacheStep (validator x) (validator x') cache cache')
      (fun r => ∃ e, r.1 = .Err e) := by
  have electra : types.fork.fork_name.ForkName.electra_enabled ctx.fork_name = ok true := by
    rw [named]; exact electra_enabled_eq
  simp only [process_single_registry_update, electra, lh, ↓reduceIte]
  rcases process_single_registry_update_post_electra_corr setting named facts x queued initialized room earliest left with
    ⟨_, _, run, step, x', cache', e, l, rfl, rfl, grown⟩ | ⟨a, err, run, step, e, stopped⟩
  · simp only [run, lh, step]
    exact .both ⟨x', cache', e, l, rfl, rfl, grown⟩
  · obtain ⟨_, v', c', e', l'⟩ := a
    subst stopped
    simp only [run, lh, step]
    exact .stop ⟨_, rfl⟩

end LeanLh.Refines.SinglePass
