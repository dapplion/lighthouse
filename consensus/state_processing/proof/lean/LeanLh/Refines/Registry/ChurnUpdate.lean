module

public import LeanLh.Refines.Registry.Churn

/-!
# Registry: the queues of exits and of consolidations

`compute_exit_epoch_and_update_churn` and `compute_consolidation_epoch_and_update_churn` find the epoch of an
amount in a queue, and write the churn that is left. Both do what `placeInChurnQueue` of the spec does.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Registry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Registry

theorem state_fulu (v : View .fulu) : v.state = .Fulu v.toFulu := rfl
theorem state_gloas (v : View .gloas) : v.state = .Gloas v.toGloas := rfl

theorem _root_.LeanLh.Refines.Corr.lift_arith {α : Type} {β : Type} {x : Result α} {y : Except ArithError β}
    {Rel : α → β → Prop} {Stop : α → Prop} (h : Corr x y Rel Stop) : Corr x (liftArith y) Rel Stop := h.map_error _

/-- `k = (rest - 1) / churn + 1` epochs cover the rest. -/
theorem churn_covers (rest churn : Nat) (some : 0 < churn) : rest ≤ ((rest - 1) / churn + 1) * churn := by
  have := Nat.div_add_mod (rest - 1) churn
  have := Nat.mod_lt (rest - 1) some
  rw [Nat.add_mul, Nat.mul_comm (_ / _)]
  omega

/-- The checked operations of the code that the spec does not check, for an amount above the churn left. -/
structure QueueFits (available amount churn : UInt64) : Prop where
  rest : subChecked amount available = .ok (amount - available)
  less : subChecked (amount - available) 1 = .ok (amount - available - 1)
  more : ∀ q, divChecked (amount - available - 1) churn = .ok q → addChecked q 1 = .ok (q + 1)
  covered : ∀ q m a, divChecked (amount - available - 1) churn = .ok q → mulChecked (q + 1) churn = .ok m →
    addChecked available m = .ok a → subChecked a amount = .ok (a - amount)

theorem queue_fits {available amount churn : UInt64} (above : ¬ amount ≤ available) : QueueFits available amount churn := by
  have lt := mt UInt64.le_iff_toNat_le.mpr above
  have small := amount.toNat_lt
  have rest : (amount - available).toNat = amount.toNat - available.toNat :=
    UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by omega))
  have less : (amount - available - 1).toNat = amount.toNat - available.toNat - 1 := by
    rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by rw [rest, UInt64.toNat_one]; omega)), rest]; rfl
  have quotient : ∀ q, divChecked (amount - available - 1) churn = .ok q →
      0 < churn.toNat ∧ q.toNat = (amount.toNat - available.toNat - 1) / churn.toNat ∧
        (q + 1).toNat = (amount.toNat - available.toNat - 1) / churn.toNat + 1 := by
    intro q h
    unfold divChecked at h
    split at h
    · cases h
    · rename_i nonzero
      cases h
      have positive : 0 < churn.toNat := Nat.pos_of_ne_zero fun h => nonzero (UInt64.toNat_inj.mp h)
      have := Nat.div_le_self (amount.toNat - available.toNat - 1) churn.toNat
      have value : ((amount - available - 1) / churn).toNat = (amount.toNat - available.toNat - 1) / churn.toNat := by
        rw [UInt64.toNat_div, less]
      refine ⟨positive, value, ?_⟩
      rw [UInt64.toNat_add, value, UInt64.toNat_one, Nat.mod_eq_of_lt (by omega)]
  refine ⟨ite_eq_left (UInt64.le_iff_toNat_le.mpr (by omega)),
    ite_eq_left (UInt64.le_iff_toNat_le.mpr (by rw [rest, UInt64.toNat_one]; omega)), fun q h => ?_, fun q m a h product total => ?_⟩
  · obtain ⟨-, value, -⟩ := quotient q h
    have := Nat.div_le_self (amount.toNat - available.toNat - 1) churn.toNat
    exact ite_eq_left (by rw [value, UInt64.toNat_one]; omega)
  · obtain ⟨positive, -, value⟩ := quotient q h
    have covers := churn_covers (amount.toNat - available.toNat) churn.toNat positive
    unfold mulChecked at product
    unfold addChecked at total
    split at product
    · cases product
      rename_i fits
      split at total
      · cases total
        rename_i fits'
        refine ite_eq_left (UInt64.le_iff_toNat_le.mpr ?_)
        rw [UInt64.toNat_mul, Nat.mod_eq_of_lt fits, value] at fits'
        rw [UInt64.toNat_add, UInt64.toNat_mul, Nat.mod_eq_of_lt fits, value, Nat.mod_eq_of_lt fits']
        omega
      · cases total
    · cases product

end Registry

/-- One place in the queue: the code for the churn `available`, against `placeInChurnQueue`. -/
local macro "queue_place" balance:ident perEpoch:ident old:term:max start:ident available:term:max keep:term:max : tactic => `(tactic| (
  by_cases within : u64 $balance ≤ $available
  · have fits : subChecked $available (u64 $balance) = .ok ($available - u64 $balance) := ite_eq_left within
    simp only [gt_iff_lt, lt_iff_u64, UInt64.not_lt.mpr within, within, ↓reduceIte, lh, u64_toU64, fits]
    exact .inl ⟨_, _, rfl, rfl, _, _, rfl, rfl, $keep:term _ _⟩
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
            exact .inl ⟨_, _, rfl, rfl, _, _, rfl, rfl, $keep:term _ _⟩))

theorem compute_exit_epoch_and_update_churn_corr (setting : Setting spec config) (v : View f)
    (ready : RegistryReady v) (balance : U64) :
    Corr (types.state.beacon_state.BeaconState.compute_exit_epoch_and_update_churn v.state balance spec)
      (computeExitEpochAndUpdateChurn config v.abs f.electra (u64 balance))
      (fun r t => ∃ epoch left, r = (.Ok epoch,
          ({ v with exit_balance_to_consume := left, earliest_exit_epoch := epoch } : View f).state) ∧
        t = (({ v with exit_balance_to_consume := left, earliest_exit_epoch := epoch } : View f).abs,
          u64 epoch) ∧
        RegistryReady { v with exit_balance_to_consume := left, earliest_exit_epoch := epoch })
      (fun r => ∃ e, r.1 = .Err e) := by
  have first := compute_activation_exit_epoch_corr setting v v.currentEpoch
  have keep : ∀ epoch left, RegistryReady { v with exit_balance_to_consume := left, earliest_exit_epoch := epoch } :=
    fun epoch left => (ready.with_exit_balance_to_consume left).with_earliest_exit_epoch epoch
  simp only [types.state.beacon_state.BeaconState.compute_exit_epoch_and_update_churn, lh]
  simp only [computeExitEpochAndUpdateChurn, View.abs_earliest_exit_epoch, View.abs_exit_balance_to_consume]
  cases f with
  | fulu =>
    have churn := get_activation_exit_churn_limit_corr setting v ready.caches ready.total
    simp only [show ¬ Fork.glamsterdam ≤ Live.fulu.fork by decide, decide_false, Bool.false_eq_true, ↓reduceIte,
      exitChurnLimitAtFork, depositChurnLimitAtFork, types.state.beacon_state.BeaconState.get_exit_churn_limit, state_fulu] at churn ⊢
    simp only [← state_fulu] at churn ⊢
    refine Corr.bind first.lift_arith (fun _ b ⟨start, h, same⟩ => ?_) fun _ ⟨e, h⟩ => ?_
    · subst h; subst same
      simp only [lh]
      refine Corr.bind churn (fun _ b ⟨perEpoch, h, same⟩ => ?_) fun _ ⟨e, h⟩ => ?_
      · subst h; subst same
        simp only [lh, placeInChurnQueue, u64_toU64]
        by_cases later : u64 v.earliest_exit_epoch < max (u64 v.earliest_exit_epoch) (u64 start)
        · simp only [later, ↓reduceIte]
          queue_place balance perEpoch v.earliest_exit_epoch start (u64 perEpoch) keep
        · simp only [later, ↓reduceIte]
          queue_place balance perEpoch v.earliest_exit_epoch start (u64 v.exit_balance_to_consume) keep
      · subst h; exact ⟨_, by simp only [lh]; rfl, _, rfl⟩
    · subst h; exact ⟨_, by simp only [lh]; rfl, _, rfl⟩
  | gloas =>
    have churn := get_balance_churn_limit_corr setting v ready.caches ready.total
    simp only [show Fork.glamsterdam ≤ Live.gloas.fork by decide, decide_true, ↓reduceIte,
      exitChurnLimitAtFork, depositChurnLimitAtFork, types.state.beacon_state.BeaconState.get_exit_churn_limit, state_gloas] at churn ⊢
    simp only [← state_gloas] at churn ⊢
    refine Corr.bind first.lift_arith (fun _ b ⟨start, h, same⟩ => ?_) fun _ ⟨e, h⟩ => ?_
    · subst h; subst same
      simp only [lh]
      refine Corr.bind churn (fun _ b ⟨perEpoch, h, same⟩ => ?_) fun _ ⟨e, h⟩ => ?_
      · subst h; subst same
        simp only [lh, placeInChurnQueue, u64_toU64]
        by_cases later : u64 v.earliest_exit_epoch < max (u64 v.earliest_exit_epoch) (u64 start)
        · simp only [later, ↓reduceIte]
          queue_place balance perEpoch v.earliest_exit_epoch start (u64 perEpoch) keep
        · simp only [later, ↓reduceIte]
          queue_place balance perEpoch v.earliest_exit_epoch start (u64 v.exit_balance_to_consume) keep
      · subst h; exact ⟨_, by simp only [lh]; rfl, _, rfl⟩
    · subst h; exact ⟨_, by simp only [lh]; rfl, _, rfl⟩

theorem compute_consolidation_epoch_and_update_churn_corr (setting : Setting spec config) (v : View f)
    (ready : RegistryReady v) (balance : U64) :
    Corr (types.state.beacon_state.BeaconState.compute_consolidation_epoch_and_update_churn v.state balance spec)
      (computeConsolidationEpochAndUpdateChurn config v.abs f.electra (u64 balance))
      (fun r t => ∃ epoch left, r = (.Ok epoch,
          ({ v with consolidation_balance_to_consume := left, earliest_consolidation_epoch := epoch } : View f).state) ∧
        t = (({ v with consolidation_balance_to_consume := left, earliest_consolidation_epoch := epoch } : View f).abs,
          u64 epoch) ∧
        RegistryReady { v with consolidation_balance_to_consume := left, earliest_consolidation_epoch := epoch })
      (fun r => ∃ e, r.1 = .Err e) := by
  have first := compute_activation_exit_epoch_corr setting v v.currentEpoch
  have keep : ∀ epoch left, RegistryReady { v with consolidation_balance_to_consume := left, earliest_consolidation_epoch := epoch } :=
    fun epoch left => (ready.with_consolidation_balance_to_consume left).with_earliest_consolidation_epoch epoch
  simp only [types.state.beacon_state.BeaconState.compute_consolidation_epoch_and_update_churn, lh]
  simp only [computeConsolidationEpochAndUpdateChurn, View.abs_earliest_consolidation_epoch, View.abs_consolidation_balance_to_consume]
  cases f with
  | fulu =>
    have churn := get_consolidation_churn_limit_corr setting v ready.caches ready.total
    simp only [state_fulu] at churn ⊢
    simp only [← state_fulu] at churn ⊢
    refine Corr.bind first.lift_arith (fun _ b ⟨start, h, same⟩ => ?_) fun _ ⟨e, h⟩ => ?_
    · subst h; subst same
      simp only [lh]
      refine Corr.bind churn (fun _ b ⟨perEpoch, h, same⟩ => ?_) fun _ ⟨e, h⟩ => ?_
      · subst h; subst same
        simp only [lh, placeInChurnQueue, u64_toU64]
        by_cases later : u64 v.earliest_consolidation_epoch < max (u64 v.earliest_consolidation_epoch) (u64 start)
        · simp only [later, ↓reduceIte]
          queue_place balance perEpoch v.earliest_consolidation_epoch start (u64 perEpoch) keep
        · simp only [later, ↓reduceIte]
          queue_place balance perEpoch v.earliest_consolidation_epoch start (u64 v.consolidation_balance_to_consume) keep
      · subst h; exact ⟨_, by simp only [lh]; rfl, _, rfl⟩
    · subst h; exact ⟨_, by simp only [lh]; rfl, _, rfl⟩
  | gloas =>
    have churn := get_consolidation_churn_limit_corr setting v ready.caches ready.total
    simp only [state_gloas] at churn ⊢
    simp only [← state_gloas] at churn ⊢
    refine Corr.bind first.lift_arith (fun _ b ⟨start, h, same⟩ => ?_) fun _ ⟨e, h⟩ => ?_
    · subst h; subst same
      simp only [lh]
      refine Corr.bind churn (fun _ b ⟨perEpoch, h, same⟩ => ?_) fun _ ⟨e, h⟩ => ?_
      · subst h; subst same
        simp only [lh, placeInChurnQueue, u64_toU64]
        by_cases later : u64 v.earliest_consolidation_epoch < max (u64 v.earliest_consolidation_epoch) (u64 start)
        · simp only [later, ↓reduceIte]
          queue_place balance perEpoch v.earliest_consolidation_epoch start (u64 perEpoch) keep
        · simp only [later, ↓reduceIte]
          queue_place balance perEpoch v.earliest_consolidation_epoch start (u64 v.consolidation_balance_to_consume) keep
      · subst h; exact ⟨_, by simp only [lh]; rfl, _, rfl⟩
    · subst h; exact ⟨_, by simp only [lh]; rfl, _, rfl⟩

end LeanLh.Refines
