module

public import LeanLh.Spec.Lemmas
public import LeanLh.Refines.EpochLoop.RegistryRule
public import LeanLh.Refines.Registry.ChurnUpdate

/-!
# The exit queue of the single pass

The single pass has its own copy of the churn and of the exit queue, on values that it holds outside of the
state. Each function here does what `registryRule` says, errors included.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs LeanLh.Refines.Registry
open lean_entry.state_processing.per_epoch_processing.single_pass

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## Tests on a validator -/

theorem activation_queue_eq (setting : Setting spec config) (f : Live) (x : types.validator.validator.Validator) :
    types.validator.validator.Validator.is_eligible_for_activation_queue x spec f.forkName =
      ok (isEligibleForActivationQueue Preset.mainnet f.fork (validator x)) := by
  simp only [types.validator.validator.Validator.is_eligible_for_activation_queue, lh,
    types.validator.validator.Validator.is_eligible_for_activation_queue_electra, isEligibleForActivationQueue,
    late_electra f, ↓reduceIte, ← setting.fits.min_activation_balance, setting.fits.far_future_epoch, validator]
  by_cases far : u64 x.activation_eligibility_epoch = FAR_FUTURE_EPOCH
  · simp only [far, decide_true, ↓reduceIte, BEq.rfl, Bool.true_and]
    rfl
  · simp [far]

theorem can_activate_eq (setting : Setting spec config) (x : types.validator.validator.Validator)
    (finalized : types.attestation.checkpoint.Checkpoint) :
    types.validator.validator.Validator.is_eligible_for_activation_with_finalized_checkpoint x finalized spec =
      ok (canActivate (u64 finalized.epoch) (validator x)) := by
  simp only [types.validator.validator.Validator.is_eligible_for_activation_with_finalized_checkpoint, lh,
    canActivate, setting.fits.far_future_epoch, validator]
  by_cases ready : u64 x.activation_eligibility_epoch ≤ u64 finalized.epoch
  · simp only [ready, decide_true, ↓reduceIte, Bool.true_and]
    refine congrArg ok (Bool.eq_iff_iff.mpr ?_)
    simp
  · simp [ready]

/-! ## The churn -/

theorem gloas_of {ctx : StateContext} (named : ctx.fork_name = f.forkName) :
    types.fork.fork_name.ForkName.gloas_enabled ctx.fork_name = ok (decide (Fork.glamsterdam ≤ f.fork)) := by
  rw [named]; exact gloas_enabled_eq

theorem activation_exit_epoch_corr (setting : Setting spec config) (e : types.core.slot_epoch.Epoch) :
    ReadCorr (types.core.chain_spec.ChainSpec.compute_activation_exit_epoch spec e)
      (computeActivationExitEpoch Preset.mainnet (u64 e)) (fun x y => u64 x = y) := by
  simp only [types.core.chain_spec.ChainSpec.compute_activation_exit_epoch, lh, computeActivationExitEpoch,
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

/-- The churn of an epoch before its split. -/
def balanceChurn (config : Config) (preset : Preset) (fork : Base.Fork) (total : Gwei) : Except ArithError Gwei := do
  roundToIncrement preset (max config.MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA
    (← divChecked total (if .glamsterdam ≤ fork then config.CHURN_LIMIT_QUOTIENT_GLOAS else config.CHURN_LIMIT_QUOTIENT)))

theorem balance_churn_corr (setting : Setting spec config) {ctx : StateContext} (named : ctx.fork_name = f.forkName) :
    ReadCorr (get_balance_churn_limit ctx spec)
      (balanceChurn config Preset.mainnet f.fork (u64 ctx.total_active_balance)) (fun x y => u64 x = y) := by
  simp only [get_balance_churn_limit, named, lh, balanceChurn]
  cases f with
  | fulu =>
    simp only [show ¬ Fork.glamsterdam ≤ Live.fulu.fork by decide, decide_false, lh,
      Bool.false_eq_true, ↓reduceIte, ← setting.fits.churn_limit_quotient,
      ← setting.fits.min_per_epoch_churn_limit_electra]
    cases share : divChecked (u64 ctx.total_active_balance) (u64 spec.churn_limit_quotient) with
    | error err =>
      obtain ⟨err', failed⟩ := checked_error err
      simp only [failed, lh]
      exact .stop ⟨_, rfl⟩
    | ok share =>
      simp only [lh, u64_toU64, round_eq setting]
      exact .inl ⟨_, _, rfl, rfl, _, rfl, rfl⟩
  | gloas =>
    simp only [show Fork.glamsterdam ≤ Live.gloas.fork by decide, decide_true, lh,
      ↓reduceIte, ← setting.fits.churn_limit_quotient_gloas,
      ← setting.fits.min_per_epoch_churn_limit_electra]
    cases share : divChecked (u64 ctx.total_active_balance) (u64 spec.churn_limit_quotient_gloas) with
    | error err =>
      obtain ⟨err', failed⟩ := checked_error err
      simp only [failed, lh]
      exact .stop ⟨_, rfl⟩
    | ok share =>
      simp only [lh, u64_toU64, round_eq setting]
      exact .inl ⟨_, _, rfl, rfl, _, rfl, rfl⟩

/-- The churn of exits: with the activations before Gloas, alone from Gloas. -/
theorem exit_churn_corr (setting : Setting spec config) {ctx : StateContext} (named : ctx.fork_name = f.forkName) :
    ReadCorr (match f with | .fulu => get_activation_exit_churn_limit ctx spec | .gloas => get_balance_churn_limit ctx spec)
      (exitChurn config Preset.mainnet f.fork (u64 ctx.total_active_balance)) (fun x y => u64 x = y) := by
  have churn := balance_churn_corr setting named
  have enabled := gloas_of named
  cases f with
  | fulu =>
    simp only [get_activation_exit_churn_limit, enabled, show ¬ Fork.glamsterdam ≤ Live.fulu.fork by decide,
      decide_false, lh, Bool.false_eq_true, ↓reduceIte, exitChurn, balanceChurn,
      ← setting.fits.max_per_epoch_activation_exit_churn_limit] at churn ⊢
    rcases churn with ⟨_, _, run, value, x, rfl, rfl⟩ | ⟨_, err, run, value, e, rfl⟩
    · cases share : divChecked (u64 ctx.total_active_balance) config.CHURN_LIMIT_QUOTIENT with
      | error err => rw [share] at value; cases value
      | ok part =>
        rw [share] at value
        have value : roundToIncrement Preset.mainnet (max config.MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA part) = .ok (u64 x) :=
          value
        simp only [run, lh, value]
        exact .inl ⟨_, _, rfl, rfl, _, rfl, rfl⟩
    · cases share : divChecked (u64 ctx.total_active_balance) config.CHURN_LIMIT_QUOTIENT with
      | error err =>
        simp only [run, lh]
        exact .inr ⟨_, _, rfl, rfl, _, rfl⟩
      | ok share =>
        rw [share] at value
        exact absurd ((LeanLh.Spec.roundToIncrement_eq LeanLh.Spec.increment_ne_zero _).symm.trans value) (by simp)
  | gloas =>
    simp only [show Fork.glamsterdam ≤ Live.gloas.fork by decide, ↓reduceIte, exitChurn, balanceChurn] at churn ⊢
    exact churn

/-! ## The queue -/

/-- One place in the queue. The code for the churn `available`, against `placeInChurnQueue`. From the area `Registry`. -/
local macro "queue_place" balance:term:max perEpoch:ident old:term:max start:ident available:term:max : tactic => `(tactic| (
  by_cases within : u64 $balance ≤ $available
  · have fits : subChecked $available (u64 $balance) = .ok ($available - u64 $balance) := ite_eq_left within
    simp only [gt_iff_lt, lt_iff_u64, UInt64.not_lt.mpr within, within, ↓reduceIte, lh, u64_toU64, fits]
    exact .inl ⟨_, _, rfl, rfl, _, _, rfl, rfl⟩
  · obtain ⟨rest, less, more, covered⟩ := queue_fits (churn := u64 $perEpoch) within
    simp only [gt_iff_lt, lt_iff_u64, UInt64.not_le.mp within, within, ↓reduceIte, lh, u64_toU64, rest, less]
    cases quotient : divChecked (u64 $balance - $available - 1) (u64 $perEpoch) with
    | error err =>
      obtain ⟨err', failed⟩ := checked_error err
      simp only [failed, lh]
      exact .inr ⟨_, _, rfl, rfl, _, rfl⟩
    | ok q =>
      simp only [lh, u64_toU64, more _ quotient]
      cases epochRun : addChecked (max (u64 $old) (u64 $start)) (q + 1) with
      | error err =>
        obtain ⟨err', failed⟩ := checked_error err
        simp only [failed, lh]
        exact .inr ⟨_, _, rfl, rfl, _, rfl⟩
      | ok epoch =>
        simp only [lh, u64_toU64]
        cases productRun : mulChecked (q + 1) (u64 $perEpoch) with
        | error err =>
          obtain ⟨err', failed⟩ := checked_error err
          simp only [failed, lh]
          exact .inr ⟨_, _, rfl, rfl, _, rfl⟩
        | ok product =>
          simp only [lh, u64_toU64]
          cases sumRun : addChecked $available product with
          | error err =>
            obtain ⟨err', failed⟩ := checked_error err
            simp only [failed, lh]
            exact .inr ⟨_, _, rfl, rfl, _, rfl⟩
          | ok sum =>
            simp only [lh, u64_toU64, covered _ _ _ quotient productRun sumRun]
            exact .inl ⟨_, _, rfl, rfl, _, _, rfl, rfl⟩))

/-- An exit takes the place in the queue that `placeInChurnQueue` gives. -/
theorem compute_exit_epoch_corr (setting : Setting spec config) {ctx : StateContext}
    (named : ctx.fork_name = f.forkName) (x : types.validator.validator.Validator)
    (earliest : types.core.slot_epoch.Epoch) (left : U64) :
    Corr (compute_exit_epoch_and_update_churn ⟨x⟩ ctx earliest left spec)
      (do
        let first ← computeActivationExitEpoch Preset.mainnet (u64 ctx.current_epoch)
        let churn ← exitChurn config Preset.mainnet f.fork (u64 ctx.total_active_balance)
        placeInChurnQueue ⟨u64 earliest, u64 left⟩ first churn (u64 x.effective_balance))
      (fun r q => ∃ e l, r = (.Ok e, ⟨x⟩, e, l) ∧ q = ⟨u64 e, u64 l⟩) (fun r => ∃ e, r.1 = .Err e) := by
  have first := activation_exit_epoch_corr setting ctx.current_epoch
  have churn := exit_churn_corr setting named
  have enabled := gloas_of named
  simp only [compute_exit_epoch_and_update_churn, milhouse.cow.Cow.Insts.CoreOpsDerefDeref.deref, lh]
  cases f with
  | fulu =>
    refine Corr.bind first (fun _ b ⟨start, h, same⟩ => ?_) fun _ ⟨e, h⟩ => ?_
    · subst h; subst same
      simp only [lh, enabled, show ¬ Fork.glamsterdam ≤ Live.fulu.fork by decide, decide_false, Bool.false_eq_true,
        ↓reduceIte]
      refine Corr.bind churn (fun _ b ⟨perEpoch, h, same⟩ => ?_) fun _ ⟨e, h⟩ => ?_
      · subst h; subst same
        simp only [lh, placeInChurnQueue, u64_toU64]
        by_cases later : u64 earliest < max (u64 earliest) (u64 start)
        · simp only [later, ↓reduceIte]
          queue_place (x.effective_balance) perEpoch earliest start (u64 perEpoch)
        · simp only [later, ↓reduceIte]
          queue_place (x.effective_balance) perEpoch earliest start (u64 left)
      · subst h; exact ⟨_, by simp only [lh]; rfl, _, rfl⟩
    · subst h; exact ⟨_, by simp only [lh]; rfl, _, rfl⟩
  | gloas =>
    refine Corr.bind first (fun _ b ⟨start, h, same⟩ => ?_) fun _ ⟨e, h⟩ => ?_
    · subst h; subst same
      simp only [lh, enabled, show Fork.glamsterdam ≤ Live.gloas.fork by decide, decide_true, ↓reduceIte]
      refine Corr.bind churn (fun _ b ⟨perEpoch, h, same⟩ => ?_) fun _ ⟨e, h⟩ => ?_
      · subst h; subst same
        simp only [lh, placeInChurnQueue, u64_toU64]
        by_cases later : u64 earliest < max (u64 earliest) (u64 start)
        · simp only [later, ↓reduceIte]
          queue_place (x.effective_balance) perEpoch earliest start (u64 perEpoch)
        · simp only [later, ↓reduceIte]
          queue_place (x.effective_balance) perEpoch earliest start (u64 left)
      · subst h; exact ⟨_, by simp only [lh]; rfl, _, rfl⟩
    · subst h; exact ⟨_, by simp only [lh]; rfl, _, rfl⟩

end LeanLh.Refines.SinglePass
