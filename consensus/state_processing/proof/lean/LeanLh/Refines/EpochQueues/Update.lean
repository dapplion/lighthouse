module

public import LeanLh.Refines.EpochQueues.Effective

/-!
# `process_single_effective_balance_update`
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open state_processing.per_epoch_processing.single_pass state_processing.epoch_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The new validator, whether the value changes or not. -/
theorem refresh_validator (fork : Fork) (x : types.validator.validator.Validator) (balance : Gwei) {n : U64}
    (value : u64 n = newEffective Preset.mainnet fork (validator x) balance) :
    validator { x with effective_balance := n } = refresh Preset.mainnet fork (validator x) balance := by
  rw [refresh, ← value]; rfl

theorem StateContextOk.nextEq {v : View f} {ctxt : StateContext} (context : StateContextOk v ctxt) :
    u64 ctxt.next_epoch = getCurrentEpoch v.abs + 1 := by
  have small := (u64 ctxt.next_epoch).toNat_lt
  rw [u64_toNat, context.next] at small
  refine UInt64.toNat_inj.mp ?_
  rw [u64_toNat, context.next, UInt64.toNat_add, UInt64.toNat_one, Nat.mod_eq_of_lt small]

/-- The update of one effective balance, with its two caches. `validators` is the registry before the update, and
the cache for the next epoch covers its first `covered` validators. In the loop the cache grows by one with each
validator. After the loop the update writes an entry again, or adds the entry of a new validator. -/
theorem process_single_effective_balance_update_ok (setting : Setting spec config) (v : View f)
    {ctxt : StateContext} (context : StateContextOk v ctxt) {band : EffectiveBalancesContext} (banded : BandOk band)
    {validators : List Validator} {flags : List ParticipationFlags} {covered : Nat} (i : Usize)
    (x : types.validator.validator.Validator) (here : validators[i.val]? = some (validator x))
    (p : types.attestation.participation_flags.ParticipationFlags) (flag : flags[i.val]? = some (participation p))
    (active : participation p ≠ 0 → isActiveValidator (validator x) (getCurrentEpoch v.abs) = true)
    (balance : U64) (inside : i.val ≤ covered) (room : validators.length < 2 ^ 63)
    {cache : PreEpochCache} (next : NextCacheOk (validators.take covered) (getCurrentEpoch v.abs + 1) cache)
    {progressive : types.state.progressive_balances_cache.ProgressiveBalancesCache}
    (current : CurrentTotalsOk validators flags (getCurrentEpoch v.abs) progressive)
    (sum : (validators.map (·.effectiveBalance.toNat)).sum < 2 ^ 63) (small : balance.val < 2 ^ 63) :
    ∃ y cache' progressive', process_single_effective_balance_update i balance ⟨x⟩ p cache progressive band ctxt spec =
        ok (.Ok (), ⟨y⟩, cache', progressive') ∧
      validator y = refresh Preset.mainnet f.fork (validator x) (u64 balance) ∧
      NextCacheOk ((validators.set i.val (validator y)).take (max covered (i.val + 1))) (getCurrentEpoch v.abs + 1) cache' ∧
      CurrentTotalsOk (validators.set i.val (validator y)) flags (getCurrentEpoch v.abs) progressive' ∧
      cache'.epoch_key = cache.epoch_key := by
  obtain ⟨progressive⟩ := progressive
  obtain ⟨inner, is, epoch, totals⟩ := current
  obtain rfl : progressive = some inner := is
  have low : (u64 balance).toNat + (u64 band.downward_threshold).toNat < 2 ^ 64 := by
    rw [u64_toNat, u64_toNat, banded.downward]; omega
  have member : (validator x).effectiveBalance.toNat ≤ (validators.map (·.effectiveBalance.toNat)).sum :=
    le_sum (i := i.val) (by simp [here])
  have high : (validator x).effectiveBalance.toNat + (u64 band.upward_threshold).toNat < 2 ^ 64 := by
    rw [u64_toNat, banded.upward]; omega
  have addLow : addChecked (u64 balance) (u64 band.downward_threshold) = .ok (u64 balance + u64 band.downward_threshold) := by
    rw [addChecked, ite_eq_left low]
  have addHigh : addChecked (u64 x.effective_balance) (u64 band.upward_threshold) =
      .ok (u64 x.effective_balance + u64 band.upward_threshold) := by
    rw [addChecked, ite_eq_left]; exact high
  have value := newEffective_eq f.fork (validator x) (u64 balance) (down := u64 band.downward_threshold)
    (up := u64 band.upward_threshold) (u64_of_val (by rw [banded.downward, down_val])) (u64_of_val (by rw [banded.upward, up_val])) low high
  have bound := newEffective_le f.fork (validator x) (u64 balance) (by rw [u64_toNat]; omega) (by omega)
  -- Both writes, for any new value within the bound.
  have len : i.val < validators.length := (List.getElem?_eq_some_iff.mp here).1
  have activeLe : ∀ e, activeSum (validators.take covered) e ≤ (validators.map (·.effectiveBalance.toNat)).sum := fun e => by
    refine (activeSum_le _ _).trans ?_
    conv => rhs; rw [← List.take_append_drop covered validators, List.map_append, List.sum_append]
    omega
  have taken : i.val < covered → (validators.take covered)[i.val]? = some (validator x) := fun h => by
    rw [List.getElem?_take_of_lt h, here]
  have cacheOk : ∀ n : U64, n.val ≤ max balance.val (validator x).effectiveBalance.toNat →
      ∃ cache', PreEpochCache.update_effective_balance cache i n
          (isActiveValidator (validator x) (getCurrentEpoch v.abs + 1)) = ok (.Ok (), cache') ∧
        cache'.epoch_key = cache.epoch_key ∧
        NextCacheOk ((validators.set i.val { validator x with effectiveBalance := u64 n }).take (max covered (i.val + 1)))
          (getCurrentEpoch v.abs + 1) cache' := fun n le => by
    obtain ⟨cache', run, key, held⟩ := update_next_ok setting next i { validator x with effectiveBalance := u64 n } n rfl
      (by rw [List.length_take]; omega)
      (by
        rcases Nat.lt_or_ge i.val covered with h | h
        · exact .inr ⟨_, taken h, rfl⟩
        · exact .inl (by rw [List.length_take]; omega))
      (by have := activeLe (getCurrentEpoch v.abs + 1); omega)
    refine ⟨cache', run, key, ?_⟩
    convert held using 1
    rcases Nat.lt_or_ge i.val covered with h | h
    · rw [ite_eq_right (by rw [List.length_take]; omega), show max covered (i.val + 1) = covered by omega, List.take_set]
    · rw [ite_eq_left (by rw [List.length_take]; omega), show max covered (i.val + 1) = i.val + 1 by omega,
        show covered = i.val by omega, List.take_add_one, List.take_set_of_le (Nat.le_refl _)]
      simp [len]
  have progressiveOk : ∀ n : U64, n.val ≤ max balance.val (validator x).effectiveBalance.toNat →
      ∃ progressive', types.state.progressive_balances_cache.ProgressiveBalancesCache.on_effective_balance_change
          ⟨some inner⟩ x.slashed p x.effective_balance n = ok (.Ok (), progressive') ∧
        CurrentTotalsOk (validators.set i.val { validator x with effectiveBalance := u64 n }) flags
          (getCurrentEpoch v.abs) progressive' := fun n le => by
    obtain ⟨totals', run, held⟩ := progressive_on_effective_balance_change_ok totals here flag active x.effective_balance n rfl
      (by have := activeSum_le validators (getCurrentEpoch v.abs); omega)
    exact ⟨_, run, _, rfl, epoch, held⟩
  have same : validators.set i.val { validator x with effectiveBalance := u64 x.effective_balance } = validators := by
    rw [show ({ validator x with effectiveBalance := u64 x.effective_balance } : Validator) = validator x from rfl,
      ← (List.getElem?_eq_some_iff.mp here).2, List.set_getElem_self]
  have remainder : remChecked (u64 balance) (u64 spec.effective_balance_increment) =
      .ok (u64 balance % Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT) := by
    rw [setting.fits.effective_balance_increment, remChecked, ite_eq_right Registry.increment_ne_zero']
  have round : subChecked (u64 balance) (u64 balance % Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT) =
      .ok (u64 balance - u64 balance % Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT) := by
    rw [subChecked, ite_eq_left]
    rw [UInt64.le_iff_toNat_le, UInt64.toNat_mod]; exact Nat.mod_le _ _
  -- The code writes the value `n`, when it is new, and then the caches.
  have write : ∀ n : U64, u64 n = newEffective Preset.mainnet f.fork (validator x) (u64 balance) →
      ∃ y cache' progressive', (if n != x.effective_balance then
          types.state.progressive_balances_cache.ProgressiveBalancesCache.on_effective_balance_change
            ⟨some inner⟩ x.slashed p x.effective_balance n = ok (.Ok (), progressive') ∧
            y = { x with effective_balance := n } else progressive' = ⟨some inner⟩ ∧ y = x) ∧
        PreEpochCache.update_effective_balance cache i n
          (isActiveValidator (validator x) (getCurrentEpoch v.abs + 1)) = ok (.Ok (), cache') ∧
        validator y = refresh Preset.mainnet f.fork (validator x) (u64 balance) ∧
        NextCacheOk ((validators.set i.val (validator y)).take (max covered (i.val + 1))) (getCurrentEpoch v.abs + 1) cache' ∧
        CurrentTotalsOk (validators.set i.val (validator y)) flags (getCurrentEpoch v.abs) progressive' ∧
        cache'.epoch_key = cache.epoch_key := fun n is => by
    have le : n.val ≤ max balance.val (validator x).effectiveBalance.toNat := by
      rw [← is] at bound; exact bound
    obtain ⟨cache', run, key, held⟩ := cacheOk n le
    obtain ⟨progressive', run', held'⟩ := progressiveOk n le
    have value := refresh_validator f.fork x (u64 balance) is
    by_cases changed : n = x.effective_balance
    · subst changed
      refine ⟨x, cache', ⟨some inner⟩, ?_, run, value, held, ?_, key⟩
      · rw [ite_eq_right (by simp)]; exact ⟨rfl, rfl⟩
      · rw [show validators.set i.val (validator x) = validators from same]
        exact ⟨inner, rfl, epoch, totals⟩
    · refine ⟨_, cache', progressive', ?_, run, value, held, held', key⟩
      rw [ite_eq_left (by simpa using changed)]; exact ⟨run', rfl⟩
  unfold process_single_effective_balance_update
  simp only [context.fork, get_max_effective_balance_eq setting, addLow, addHigh, lh, context.nextEq,
    milhouse.cow.Cow.Insts.CoreOpsDerefDeref.deref, milhouse.cow.Cow.make_mut]
  by_cases below : u64 balance + u64 band.downward_threshold < (validator x).effectiveBalance
  · have below' : toU64 (u64 balance + u64 band.downward_threshold) < x.effective_balance := below
    rw [ite_eq_left (.inl below)] at value
    obtain ⟨y, cache', progressive', new, run, facts⟩ := write (toU64 (min (u64 balance - u64 balance % Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT)
      (withdrawalMaxEffectiveBalance Preset.mainnet f.fork (validator x)))) value.symm
    refine ⟨y, cache', progressive', ?_, facts⟩
    simp only [below', ↓reduceIte, remainder, lh, u64_toU64, round, run]
    split at new
    · next changed => simp only [changed, ↓reduceIte, new.1, new.2, lh]
    · next changed => simp only [changed, Bool.false_eq_true, ↓reduceIte, new.1, new.2, lh]
  have below' : ¬ toU64 (u64 balance + u64 band.downward_threshold) < x.effective_balance := below
  by_cases above : (validator x).effectiveBalance + u64 band.upward_threshold < u64 balance
  · have above' : toU64 (u64 x.effective_balance + u64 band.upward_threshold) < balance := above
    rw [ite_eq_left (.inr above)] at value
    obtain ⟨y, cache', progressive', new, run, facts⟩ := write (toU64 (min (u64 balance - u64 balance % Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT)
      (withdrawalMaxEffectiveBalance Preset.mainnet f.fork (validator x)))) value.symm
    refine ⟨y, cache', progressive', ?_, facts⟩
    simp only [below', above', ↓reduceIte, remainder, lh, u64_toU64, round, run]
    split at new
    · next changed => simp only [changed, ↓reduceIte, new.1, new.2, lh]
    · next changed => simp only [changed, Bool.false_eq_true, ↓reduceIte, new.1, new.2, lh]
  · have above' : ¬ toU64 (u64 x.effective_balance + u64 band.upward_threshold) < balance := above
    rw [ite_eq_right (by simp only [below, above, or_self, not_false_eq_true])] at value
    obtain ⟨y, cache', progressive', new, run, facts⟩ := write x.effective_balance value.symm
    refine ⟨y, cache', progressive', ?_, facts⟩
    simp only [below', above', ↓reduceIte, lh, run]
    split at new
    · next changed => exact absurd changed (by simp)
    · next changed => simp only [changed, Bool.false_eq_true, ↓reduceIte, new.1, new.2, lh]

/-- The same for a validator in a pending consolidation: only the cache for the next epoch grows. -/
theorem process_single_dummy_effective_balance_update_ok (setting : Setting spec config) (v : View f)
    {ctxt : StateContext} (context : StateContextOk v ctxt) {validators : List Validator} (i : Usize)
    (x : types.validator.validator.Validator) (here : validators[i.val]? = some (validator x))
    {cache : PreEpochCache} (next : NextCacheOk (validators.take i.val) (getCurrentEpoch v.abs + 1) cache)
    (sum : (validators.map (·.effectiveBalance.toNat)).sum < 2 ^ 63) (room : validators.length < 2 ^ 63) :
    ∃ cache', process_single_dummy_effective_balance_update i ⟨x⟩ cache ctxt = ok (.Ok (), cache') ∧
      NextCacheOk (validators.take (i.val + 1)) (getCurrentEpoch v.abs + 1) cache' ∧
      cache'.epoch_key = cache.epoch_key := by
  have len : i.val < validators.length := (List.getElem?_eq_some_iff.mp here).1
  have member : (validator x).effectiveBalance.toNat ≤ (validators.map (·.effectiveBalance.toNat)).sum :=
    le_sum (i := i.val) (by simp [here])
  have activeLe : activeSum (validators.take i.val) (getCurrentEpoch v.abs + 1) ≤ (validators.map (·.effectiveBalance.toNat)).sum := by
    refine (activeSum_le _ _).trans ?_
    conv => rhs; rw [← List.take_append_drop i.val validators, List.map_append, List.sum_append]
    omega
  have size : (validators.take i.val).length = i.val := by rw [List.length_take]; omega
  obtain ⟨cache', run, key, held⟩ := update_next_ok setting next i (validator x) x.effective_balance rfl
    (by rw [List.length_take]; omega) (.inl size.symm)
    (by have : x.effective_balance.val = (validator x).effectiveBalance.toNat := rfl; omega)
  refine ⟨cache', ?_, ?_, key⟩
  · unfold process_single_dummy_effective_balance_update
    simp only [lh, context.nextEq, milhouse.cow.Cow.Insts.CoreOpsDerefDeref.deref, run]
  · rw [ite_eq_left size.symm] at held
    rw [List.take_add_one, here]; exact held

end LeanLh.Refines
