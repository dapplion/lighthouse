module

public import LeanLh.Refines.Committees.ActiveSet

/-!
# The total active balance

The spec marks the active validators and adds the marked balances. The code adds the balances of the active
validators as it walks the registry. Both fail when the sum does not fit in 64 bits.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs Hashing Committees
open types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The spec -/

namespace Committees

theorem increment_toNat : (Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT : UInt64).toNat = 10 ^ 9 := rfl

theorem activeSum_cons (x : Validator) (xs : List Validator) (epoch : Epoch) :
    activeSum (x :: xs) epoch = (if isActiveValidator x epoch then x.effectiveBalance.toNat else 0) + activeSum xs epoch := by
  simp only [activeSum, List.map_cons, List.sum_cons]

/-- The marked sum of the active indices is the sum over the active validators. -/
theorem sumMarked_active {fork : Base.Fork} (t : BeaconState Preset.mainnet fork) (indexable : t.RegistryIndexable)
    (epoch : Epoch) :
    sumMarked t.validators.data (markIndices t.validators.data.size (getActiveValidatorIndices t epoch)) =
      activeSum t.validators.data.toList epoch := by
  rw [sumMarked_eq_sum, activeSum]
  refine congrArg List.sum (List.ext_getElem (by simp) fun j low high => ?_)
  simp only [List.length_map, List.length_range] at low
  simp only [List.getElem_map, List.getElem_range, getElem?_markIndices, low, ↓reduceIte, Option.getD_some,
    Array.getElem_toList, Array.getElem?_eq_getElem low, Option.map_some]
  refine if_congr ?_ rfl rfl
  rw [List.any_eq_true]
  constructor
  · rintro ⟨i, member, same⟩
    obtain ⟨x, at_, active⟩ := (mem_getActiveValidatorIndices_of_indexable indexable).mp member
    rw [beq_iff_eq.mp same, Array.getElem?_eq_getElem low] at at_
    rw [Option.some.inj at_]; exact active
  · intro active
    have value := toNat_toUInt64_of_indexable indexable low
    exact ⟨j.toUInt64, (mem_getActiveValidatorIndices_of_indexable indexable).mpr
      ⟨_, by rw [value]; exact Array.getElem?_eq_getElem low, active⟩, by rw [value]; exact beq_self_eq_true j⟩

theorem max_increment {n : Nat} (small : n < 2 ^ 64) :
    max Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT n.toUInt64 = (max (10 ^ 9) n).toUInt64 := by
  apply UInt64.toNat_inj.mp
  rw [toNat_max, increment_toNat, toNat_toUInt64 small, toNat_toUInt64 (by omega)]

end Committees

/-- The total balance of the validators active in an epoch, as a sum over the registry. -/
theorem getTotalBalance_active {fork : Base.Fork} (t : BeaconState Preset.mainnet fork) (indexable : t.RegistryIndexable)
    (epoch : Epoch) :
    getTotalBalance t (getActiveValidatorIndices t epoch) =
      if activeSum t.validators.data.toList epoch < 2 ^ 64 then
        .ok (max (10 ^ 9) (activeSum t.validators.data.toList epoch)).toUInt64
      else .error (.balanceOverflow (activeSum t.validators.data.toList epoch)) := by
  have inside : (getActiveValidatorIndices t epoch).find? (t.validators.data.size ≤ ·.toNat) = none := by
    rw [List.find?_eq_none]
    intro i member
    simpa using lt_size_of_mem_getActiveValidatorIndices member
  split
  · rename_i small
    exact getTotalBalance_ok_iff.mpr ⟨fun i => lt_size_of_mem_getActiveValidatorIndices, by
      rw [sumMarked_active t indexable]; exact small, by rw [sumMarked_active t indexable, max_increment small]⟩
  · rename_i big
    simp only [getTotalBalance, inside, sumMarked_active t indexable]
    simp only [Nat.not_lt.mp big, ↓reduceIte]
    rfl

theorem getTotalActiveBalance_abs (setting : Setting spec config) (v : View f) :
    getTotalActiveBalance v.abs =
      if activeSum v.abs.validators.data.toList (getCurrentEpoch v.abs) < 2 ^ 64 then
        .ok (max (10 ^ 9) (activeSum v.abs.validators.data.toList (getCurrentEpoch v.abs))).toUInt64
      else .error (.balanceOverflow (activeSum v.abs.validators.data.toList (getCurrentEpoch v.abs))) := by
  simp only [getTotalActiveBalance, active_checked setting, lh]
  exact getTotalBalance_active v.abs (registry_indexable setting v) _

/-! ## The code -/

namespace Committees

theorem increment_val (setting : Setting spec config) : spec.effective_balance_increment.val = 10 ^ 9 :=
  congrArg UInt64.toNat setting.fits.effective_balance_increment

/-- One step of the sum: an inactive validator adds nothing. -/
theorem total_step_inactive {epoch : types.core.slot_epoch.Epoch} {x : types.validator.validator.Validator}
    (xs : List types.validator.validator.Validator) (sum : U64)
    (on : isActiveValidator (validator x) (u64 epoch) = false) :
    BeaconState.compute_total_active_balance_slow_loop.body spec epoch (View.iterOf f (x :: xs)) sum =
      ok (.cont (View.iterOf f xs, sum)) := by
  simp only [BeaconState.compute_total_active_balance_slow_loop.body, lh, is_active_at_eq, on, Bool.false_eq_true,
    ↓reduceIte]

/-- One step of the sum: an active validator adds its effective balance. -/
theorem total_step_active {epoch : types.core.slot_epoch.Epoch} {x : types.validator.validator.Validator}
    (xs : List types.validator.validator.Validator) (sum : U64)
    (on : isActiveValidator (validator x) (u64 epoch) = true)
    (fits : (u64 sum).toNat + (u64 x.effective_balance).toNat < 2 ^ 64) :
    BeaconState.compute_total_active_balance_slow_loop.body spec epoch (View.iterOf f (x :: xs)) sum =
      ok (.cont (View.iterOf f xs, toU64 (u64 sum + u64 x.effective_balance))) := by
  simp only [BeaconState.compute_total_active_balance_slow_loop.body, lh, is_active_at_eq, on, ↓reduceIte,
    show addChecked (u64 sum) (u64 x.effective_balance) = .ok (u64 sum + u64 x.effective_balance) from ite_eq_left fits]

/-- The code's sum, when it fits in 64 bits. -/
theorem total_loop_ok (epoch : types.core.slot_epoch.Epoch) (xs : List types.validator.validator.Validator) (sum : U64)
    (small : sum.val + activeSum (xs.map validator) (u64 epoch) < 2 ^ 64) :
    ∃ total, BeaconState.compute_total_active_balance_slow_loop (View.iterOf f xs) spec epoch sum = ok (.Ok total) ∧
      total.val = max (sum.val + activeSum (xs.map validator) (u64 epoch)) spec.effective_balance_increment.val := by
  unfold BeaconState.compute_total_active_balance_slow_loop
  induction xs generalizing sum with
  | nil =>
    refine ⟨core.cmp.impls.OrdU64.max sum spec.effective_balance_increment, ?_, by
      rw [core.cmp.impls.OrdU64.max_val]; rfl⟩
    rw [loop.eq_1]
    simp only [BeaconState.compute_total_active_balance_slow_loop.body, lh, core.cmp.max]
  | cons x xs ih =>
    rw [List.map_cons, activeSum_cons] at small ⊢
    rw [loop.eq_1]
    cases on : isActiveValidator (validator x) (u64 epoch) with
    | false =>
      simp only [on, Bool.false_eq_true, ↓reduceIte, Nat.zero_add] at small ⊢
      simp only [total_step_inactive xs sum on, bind_ok]
      exact ih sum small
    | true =>
      simp only [on, ↓reduceIte] at small ⊢
      have effective : (validator x).effectiveBalance.toNat = x.effective_balance.val := rfl
      have fits : (u64 sum).toNat + (u64 x.effective_balance).toNat < 2 ^ 64 := by
        simp only [u64_toNat]; omega
      obtain ⟨total, run, value⟩ := ih (toU64 (u64 sum + u64 x.effective_balance)) (by
        rw [toU64_val, UInt64.toNat_add, Nat.mod_eq_of_lt fits]; simp only [u64_toNat]; omega)
      rw [toU64_val, UInt64.toNat_add, Nat.mod_eq_of_lt fits] at value
      simp only [total_step_active xs sum on fits, bind_ok]
      exact ⟨total, run, by rw [value]; simp only [u64_toNat]; omega⟩

/-- The code's sum fails when it does not fit in 64 bits. -/
theorem total_loop_err (epoch : types.core.slot_epoch.Epoch) (xs : List types.validator.validator.Validator) (sum : U64)
    (big : 2 ^ 64 ≤ sum.val + activeSum (xs.map validator) (u64 epoch)) :
    ∃ e, BeaconState.compute_total_active_balance_slow_loop (View.iterOf f xs) spec epoch sum = ok (.Err e) := by
  unfold BeaconState.compute_total_active_balance_slow_loop
  induction xs generalizing sum with
  | nil =>
    have := (u64 sum).toNat_lt
    simp only [List.map_nil, activeSum, List.sum_nil, u64_toNat] at big this
    omega
  | cons x xs ih =>
    rw [List.map_cons, activeSum_cons] at big
    rw [loop.eq_1]
    cases on : isActiveValidator (validator x) (u64 epoch) with
    | false =>
      simp only [on, Bool.false_eq_true, ↓reduceIte, Nat.zero_add] at big ⊢
      simp only [total_step_inactive xs sum on, bind_ok]
      exact ih sum big
    | true =>
      simp only [on, ↓reduceIte] at big ⊢
      have effective : (validator x).effectiveBalance.toNat = x.effective_balance.val := rfl
      by_cases fits : (u64 sum).toNat + (u64 x.effective_balance).toNat < 2 ^ 64
      · simp only [total_step_active xs sum on fits, bind_ok]
        refine ih _ ?_
        rw [toU64_val, UInt64.toNat_add, Nat.mod_eq_of_lt fits]; simp only [u64_toNat]; omega
      · obtain ⟨e, failed⟩ : ∃ e, addChecked (u64 sum) (u64 x.effective_balance) = .error e :=
          ⟨_, by simp only [addChecked]; exact ite_eq_right fits⟩
        obtain ⟨e', failed'⟩ := checked_error e
        simp only [BeaconState.compute_total_active_balance_slow_loop.body, lh, is_active_at_eq, on, ↓reduceIte,
          failed, failed']
        exact ⟨_, rfl⟩

end Committees

/-- The code's sum over the registry. -/
theorem compute_total_active_balance_slow_ok (setting : Setting spec config) (v : View f)
    (small : activeSum v.abs.validators.data.toList (getCurrentEpoch v.abs) < 2 ^ 64) :
    ∃ total, BeaconState.compute_total_active_balance_slow v.state spec = ok (.Ok total) ∧
      total.val = max (10 ^ 9) (activeSum v.abs.validators.data.toList (getCurrentEpoch v.abs)) := by
  simp only [View.abs_validators_data] at small ⊢
  obtain ⟨total, run, value⟩ := total_loop_ok (f := f) (spec := spec) v.currentEpoch v.validators.vals 0#u64
    (by simpa [View.currentEpoch] using small)
  refine ⟨total, ?_, ?_⟩
  · simp only [BeaconState.compute_total_active_balance_slow, lh]
    exact run
  · rw [value, increment_val setting, max_comm]; simp [View.currentEpoch]

theorem compute_total_active_balance_slow_corr (setting : Setting spec config) (v : View f) :
    ReadCorr (BeaconState.compute_total_active_balance_slow v.state spec) (getTotalActiveBalance v.abs)
      (fun total total' => u64 total = total') := by
  rw [getTotalActiveBalance_abs setting]
  split
  · rename_i small
    obtain ⟨total, run, value⟩ := compute_total_active_balance_slow_ok setting v small
    rw [run]
    exact .both ⟨_, rfl, by apply UInt64.toNat_inj.mp; rw [u64_toNat, value, toNat_toUInt64 (by omega)]⟩
  · rename_i big
    simp only [View.abs_validators_data] at big
    obtain ⟨e, run⟩ := total_loop_err (f := f) (spec := spec) v.currentEpoch v.validators.vals 0#u64
      (by simpa [View.currentEpoch] using big)
    simp only [BeaconState.compute_total_active_balance_slow, lh]
    exact run ▸ .stop ⟨_, rfl⟩

/-! ## The cached total -/

/-- The cached total is the spec's. -/
theorem get_total_active_balance_ok (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (built : TotalBuilt v) :
    ∃ total, BeaconState.get_total_active_balance v.state = ok (.Ok total) ∧
      getTotalActiveBalance v.abs = .ok (u64 total) ∧
      total.val = max (10 ^ 9) (activeSum v.abs.validators.data.toList (getCurrentEpoch v.abs)) := by
  obtain ⟨total, cached⟩ := built
  have value := (caches.total _ _ cached).2 (.inl (by simp [View.currentEpoch]))
  rw [View.currentEpoch, u64_toU64] at value
  have small : activeSum v.abs.validators.data.toList (getCurrentEpoch v.abs) < 2 ^ 64 := by
    have := (u64 total).toNat_lt; rw [u64_toNat] at this; omega
  refine ⟨total, ?_, ?_, value⟩
  · simp only [BeaconState.get_total_active_balance, BeaconState.get_total_active_balance_at_epoch, lh, cached,
      core.option.Option.ok_or, ↓reduceIte, decide_true]
  · rw [getTotalActiveBalance_abs setting, ite_eq_left small]
    exact congrArg Except.ok (UInt64.toNat_inj.mp (by rw [u64_toNat, value, toNat_toUInt64 (by omega)]))

/-- A total of the current epoch that agrees with the registry. -/
theorem TotalOk.of_current {v : View f} {total : U64}
    (value : total.val = max (10 ^ 9) (activeSum v.abs.validators.data.toList (getCurrentEpoch v.abs))) :
    TotalOk v.abs (some (v.currentEpoch, total)) := by
  intro epoch balance same
  obtain ⟨rfl, rfl⟩ := Prod.mk.inj (Option.some.inj same)
  simp only [View.currentEpoch, u64_toU64]
  exact ⟨Nat.le_succ _, fun _ => value⟩

theorem BuildsFrom.of_total {v : View f} {total : U64}
    (value : total.val = max (10 ^ 9) (activeSum v.abs.validators.data.toList (getCurrentEpoch v.abs))) :
    BuildsFrom v { v with total_active_balance := some (v.currentEpoch, total) } ∧
      TotalBuilt { v with total_active_balance := some (v.currentEpoch, total) } := by
  have epoch : View.currentEpoch { v with total_active_balance := some (v.currentEpoch, total) } = v.currentEpoch := by
    simp only [View.currentEpoch]; rw [abs_with_caches v v.committee_caches]
  have built : TotalBuilt { v with total_active_balance := some (v.currentEpoch, total) } := ⟨total, by rw [epoch]⟩
  refine ⟨⟨⟨_, _, rfl⟩, fun h => h.with_committees h.committees (.of_current value), ?_, fun _ => built⟩, built⟩
  rintro relative ⟨cache, place, same⟩
  exact ⟨cache, place, by rw [abs_with_caches v v.committee_caches]; exact same⟩

theorem force_build_total_active_balance_cache_ok (setting : Setting spec config) (v : View f)
    (small : activeSum v.abs.validators.data.toList (getCurrentEpoch v.abs) < 2 ^ 64) :
    ∃ w, BeaconState.force_build_total_active_balance_cache v.state spec = ok (.Ok (), View.state w) ∧
      BuildsFrom v w ∧ TotalBuilt w := by
  obtain ⟨total, run, value⟩ := compute_total_active_balance_slow_ok setting v small
  refine ⟨{ v with total_active_balance := some (v.currentEpoch, total) }, ?_, BuildsFrom.of_total value⟩
  simp only [BeaconState.force_build_total_active_balance_cache, run, lh]

theorem build_total_active_balance_cache_ok (setting : Setting spec config) (v : View f)
    (small : activeSum v.abs.validators.data.toList (getCurrentEpoch v.abs) < 2 ^ 64) :
    ∃ w, BeaconState.build_total_active_balance_cache v.state spec = ok (.Ok (), View.state w) ∧
      BuildsFrom v w ∧ TotalBuilt w := by
  obtain ⟨w, run, builds, built⟩ := force_build_total_active_balance_cache_ok setting v small
  by_cases already : TotalBuilt v
  · obtain ⟨total, cached⟩ := already
    refine ⟨v, ?_, .refl v, ⟨total, cached⟩⟩
    simp only [BeaconState.build_total_active_balance_cache, BeaconState.get_total_active_balance_at_epoch, lh, cached,
      core.option.Option.ok_or, core.result.Result.is_err, ↓reduceIte]
    rfl
  · refine ⟨w, ?_, builds, built⟩
    have failed : ∃ e, BeaconState.get_total_active_balance_at_epoch v.state v.currentEpoch = ok (.Err e) := by
      cases cached : v.total_active_balance with
      | none =>
        simp only [BeaconState.get_total_active_balance_at_epoch, lh, cached, core.option.Option.ok_or]
        exact ⟨_, rfl⟩
      | some pair =>
        obtain ⟨epoch, total⟩ := pair
        have other : ¬ (u64 epoch = getCurrentEpoch v.abs) := fun same =>
          already ⟨total, by rw [cached, View.currentEpoch, ← same, toU64_u64]⟩
        simp only [BeaconState.get_total_active_balance_at_epoch, lh, cached, core.option.Option.ok_or, other, decide_false,
          Bool.false_eq_true, ↓reduceIte]
        exact ⟨_, rfl⟩
    obtain ⟨e, failed⟩ := failed
    simp only [BeaconState.build_total_active_balance_cache, failed, lh, core.result.Result.is_err, run]
    rfl

/-- The caller must show `TotalOk` of the new value. -/
theorem set_total_active_balance_ok (setting : Setting spec config) (v : View f) (epoch : types.core.slot_epoch.Epoch)
    (balance : U64) :
    ∃ total : U64, BeaconState.set_total_active_balance v.state epoch balance spec =
        ok (View.state { v with total_active_balance := some (epoch, total) }) ∧
      total.val = max (10 ^ 9) balance.val := by
  refine ⟨core.cmp.impls.OrdU64.max balance spec.effective_balance_increment, ?_, by
    rw [core.cmp.impls.OrdU64.max_val, increment_val setting, max_comm]⟩
  simp only [BeaconState.set_total_active_balance, lh, core.cmp.max]

end LeanLh.Refines
