module

public import LeanLh.Refines.EpochQueues.Lookup
public import LeanLh.Refines.EpochRest.Progressive

/-!
# The update of one effective balance

`process_single_effective_balance_update` writes the new effective balance of a validator. It also keeps the cache of
the effective balances for the next epoch, and the totals of the current epoch.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open state_processing.per_epoch_processing.single_pass state_processing.epoch_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The value -/

theorem down_val : (250000000 : UInt64).toNat = 250000000 := by decide
theorem up_val : (1250000000 : UInt64).toNat = 1250000000 := by decide

theorem leavesBand_eq {balance effective down up : Gwei} (low : balance.toNat + down.toNat < 2 ^ 64)
    (high : effective.toNat + up.toNat < 2 ^ 64) :
    leavesBand balance effective down up =
      .ok (decide (balance + down < effective ∨ effective + up < balance)) := by
  have one : addChecked balance down = .ok (balance + down) := by rw [addChecked, ite_eq_left low]
  have two : addChecked effective up = .ok (effective + up) := by rw [addChecked, ite_eq_left high]
  unfold leavesBand
  simp only [one, two, liftArith_ok, liftAccessor_ok, spec_ok_bind, spec_pure]
  by_cases below : balance + down < effective
  · simp only [below, ↓reduceIte, true_or, decide_true]
  · simp only [below, ↓reduceIte, false_or]

theorem updatedEffectiveBalance_eq' {preset : Preset} {largest balance effective step down up : Gwei}
    (stepEq : divChecked preset.EFFECTIVE_BALANCE_INCREMENT preset.HYSTERESIS_QUOTIENT = .ok step)
    (increment : preset.EFFECTIVE_BALANCE_INCREMENT ≠ 0)
    (downEq : mulChecked step preset.HYSTERESIS_DOWNWARD_MULTIPLIER = .ok down)
    (upEq : mulChecked step preset.HYSTERESIS_UPWARD_MULTIPLIER = .ok up)
    (low : balance.toNat + down.toNat < 2 ^ 64) (high : effective.toNat + up.toNat < 2 ^ 64) :
    updatedEffectiveBalance preset largest balance effective =
      .ok (if balance + down < effective ∨ effective + up < balance then
        min (balance - balance % preset.EFFECTIVE_BALANCE_INCREMENT) largest else effective) := by
  unfold updatedEffectiveBalance
  simp only [stepEq, downEq, upEq, liftArith_ok, liftAccessor_ok, spec_ok_bind, spec_pure, leavesBand_eq low high,
    decide_eq_true_eq, LeanLh.Spec.roundToIncrement_eq increment]
  split <;> rfl

/-- The new effective balance, when the two sums of the hysteresis fit. -/
theorem updatedEffectiveBalance_eq (largest balance effective : Gwei)
    (low : balance.toNat + 250000000 < 2 ^ 64) (high : effective.toNat + 1250000000 < 2 ^ 64) :
    updatedEffectiveBalance Preset.mainnet largest balance effective =
      .ok (if balance + 250000000 < effective ∨ effective + 1250000000 < balance then
        min (balance - balance % Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT) largest else effective) :=
  updatedEffectiveBalance_eq' (step := 250000000)
    (by rw [divChecked, ite_eq_right (by decide)]; exact congrArg _ (by decide)) (by decide)
    (by rw [mulChecked, ite_eq_left (by decide)]; exact congrArg _ (by decide))
    (by rw [mulChecked, ite_eq_left (by decide)]; exact congrArg _ (by decide))
    (by rw [down_val]; exact low) (by rw [up_val]; exact high)

theorem newEffective_eq (fork : Fork) (v : Validator) (balance : Gwei) {down up : Gwei} (downEq : down = 250000000)
    (upEq : up = 1250000000) (low : balance.toNat + down.toNat < 2 ^ 64)
    (high : v.effectiveBalance.toNat + up.toNat < 2 ^ 64) :
    newEffective Preset.mainnet fork v balance =
      if balance + down < v.effectiveBalance ∨ v.effectiveBalance + up < balance then
        min (balance - balance % Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT)
          (maxEffectiveBalanceAtFork Preset.mainnet fork v) else v.effectiveBalance := by
  subst downEq upEq
  rw [down_val] at low
  rw [up_val] at high
  rw [newEffective, updatedEffectiveBalance_eq _ _ _ low high]

theorem rounded_toNat_le (balance step : Gwei) : (balance - balance % step).toNat ≤ balance.toNat := by
  rw [UInt64.toNat_sub_of_le _ _ (by rw [UInt64.le_iff_toNat_le, UInt64.toNat_mod]; exact Nat.mod_le _ _)]; omega

/-- The new effective balance is at most the balance, or it stays. -/
theorem newEffective_le (fork : Fork) (v : Validator) (balance : Gwei)
    (low : balance.toNat + 250000000 < 2 ^ 64) (high : v.effectiveBalance.toNat + 1250000000 < 2 ^ 64) :
    (newEffective Preset.mainnet fork v balance).toNat ≤ max balance.toNat v.effectiveBalance.toNat := by
  rw [newEffective_eq fork v balance rfl rfl (by rw [down_val]; exact low) (by rw [up_val]; exact high)]
  split
  · rw [Registry.toNat_min']; have := rounded_toNat_le balance Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT; omega
  · omega

/-! ## The cache for the next epoch -/

/-- One entry of the cache: a new one at the end, or another value for one that is there. -/
theorem update_next_ok (setting : Setting spec config) {validators : List Validator} {epoch : Epoch} {cache : PreEpochCache}
    (held : NextCacheOk validators epoch cache) (i : Usize) (w : Validator) (b : U64) (value : u64 b = w.effectiveBalance)
    (room : validators.length < 2 ^ 63)
    (place : i.val = validators.length ∨
      ∃ old, validators[i.val]? = some old ∧ isActiveValidator old epoch = isActiveValidator w epoch)
    (fits : activeSum validators epoch + b.val < 2 ^ 64) :
    ∃ cache', PreEpochCache.update_effective_balance cache i b (isActiveValidator w epoch) = ok (.Ok (), cache') ∧
      cache'.epoch_key = cache.epoch_key ∧
      NextCacheOk (if i.val = validators.length then validators ++ [w] else validators.set i.val w) epoch cache' := by
  have size : cache.effective_balances.val.length = validators.length := by
    simpa using congrArg List.length held.balances
  have bound : b.val = w.effectiveBalance.toNat := by rw [← value]; rfl
  have total := held.total
  have max : Usize.max = 2 ^ 64 - 1 := by simp only [Usize.max, Usize.numBits, UScalarTy.numBits, setting.h64]
  have add : addChecked (u64 cache.total_active_balance) (u64 b) = .ok (u64 cache.total_active_balance + u64 b) := by
    rw [addChecked, ite_eq_left]; rw [u64_toNat, u64_toNat, total]; exact fits
  have sum : (u64 cache.total_active_balance + u64 b).toNat = activeSum validators epoch + b.val := by
    rw [UInt64.toNat_add, u64_toNat, u64_toNat, total]; exact Nat.mod_eq_of_lt fits
  unfold PreEpochCache.update_effective_balance
  by_cases last : i.val = validators.length
  · have here : i = alloc.vec.Vec.len cache.effective_balances := usize_ext (by simp [last, size])
    obtain ⟨balances, push, content⟩ := vec_push_ok cache.effective_balances b (by rw [size, max]; omega)
    have shape : balances.val.map u64 = (validators ++ [w]).map (·.effectiveBalance) := by
      rw [content, List.map_append, held.balances]; simp [value]
    rw [ite_eq_left last]
    cases active : isActiveValidator w epoch with
    | false =>
      simp only [ite_eq_left here, push, lh, Bool.false_eq_true, ↓reduceIte]
      exact ⟨_, rfl, rfl, shape, by rw [activeSum_append, total]; simp [activeWeight, active]⟩
    | true =>
      simp only [ite_eq_left here, push, lh, ↓reduceIte, add]
      exact ⟨_, rfl, rfl, shape, by
        rw [activeSum_append, toU64_val, sum]; simp [activeWeight, active, bound]⟩
  · obtain ⟨old, there, same⟩ := place.resolve_left last
    have here : ¬ i = alloc.vec.Vec.len cache.effective_balances := fun h => last (by
      have := congrArg (·.val) h; simpa [size] using this)
    have inside : i.val < validators.length := (List.getElem?_eq_some_iff.mp there).1
    have inside' : i.val < cache.effective_balances.val.length := by omega
    rw [ite_eq_right last]
    have size' : i.val < (cache.effective_balances.val).length := inside'
    have before : (cache.effective_balances.val[i.val]).val = old.effectiveBalance.toNat := by
      have := congrArg (·[i.val]?) held.balances
      simp only [List.getElem?_map, there, List.getElem?_eq_getElem size', Option.map_some, Option.some.injEq] at this
      rw [← this]; rfl
    have shape : ∀ v : alloc.vec.Vec U64, v.val = cache.effective_balances.val.set i.val b →
        v.val.map u64 = (validators.set i.val w).map (·.effectiveBalance) := fun v h => by
      rw [h, List.map_set, held.balances, value, List.map_set]
    have change := activeSum_set there epoch w
    have weight : activeWeight epoch old = if isActiveValidator w epoch then old.effectiveBalance.toNat else 0 := by
      rw [activeWeight, same]
    have le : activeWeight epoch old ≤ activeSum validators epoch := by
      rw [activeSum_eq]; exact le_sum (i := i.val) (by simp [there])
    simp only [ite_eq_right here, lh, List.getElem?_eq_getElem size']
    cases active : isActiveValidator w epoch with
    | false =>
      simp only [Bool.false_eq_true, ↓reduceIte]
      refine ⟨_, rfl, rfl, shape _ (vec_write_back _ _ _), ?_⟩
      simp only [active, Bool.false_eq_true, ↓reduceIte] at weight
      rw [total]
      simp only [activeWeight, active, Bool.false_eq_true, ↓reduceIte] at change weight
      omega
    | true =>
      simp only [active, ↓reduceIte] at weight
      rw [weight] at change le
      simp only [activeWeight, active, ↓reduceIte] at change
      have sub : subChecked (u64 cache.total_active_balance + u64 b) (u64 (cache.effective_balances.val[i.val])) =
          .ok (u64 cache.total_active_balance + u64 b - u64 (cache.effective_balances.val[i.val])) := by
        rw [subChecked, ite_eq_left]; rw [UInt64.le_iff_toNat_le, sum, u64_toNat, before]; omega
      simp only [↓reduceIte, add, lh, u64_toU64, sub]
      refine ⟨_, rfl, rfl, shape _ (vec_write_back _ _ _), ?_⟩
      rw [toU64_val, UInt64.toNat_sub_of_le _ _ (by rw [UInt64.le_iff_toNat_le, sum, u64_toNat, before]; omega), sum,
        u64_toNat, before]
      omega

/-! ## The update -/

theorem EffectiveBalancesContext.new_ok (setting : Setting spec config) :
    ∃ ctxt, EffectiveBalancesContext.new spec = ok (.Ok ctxt) ∧ BandOk ctxt := by
  have step : divChecked (u64 spec.effective_balance_increment) (u64 spec.hysteresis_quotient) = .ok 250000000 := by
    rw [setting.fits.effective_balance_increment, setting.fits.hysteresis_quotient, divChecked, ite_eq_right (by decide)]
    exact congrArg _ (by decide)
  have down : mulChecked 250000000 (u64 spec.hysteresis_downward_multiplier) = .ok 250000000 := by
    rw [setting.fits.hysteresis_downward_multiplier, mulChecked, ite_eq_left (by decide)]; exact congrArg _ (by decide)
  have up : mulChecked 250000000 (u64 spec.hysteresis_upward_multiplier) = .ok 1250000000 := by
    rw [setting.fits.hysteresis_upward_multiplier, mulChecked, ite_eq_left (by decide)]; exact congrArg _ (by decide)
  generalize e : (250000000 : UInt64) = a at step down up
  generalize g : (1250000000 : UInt64) = b at up
  refine ⟨⟨toU64 a, toU64 b⟩, ?_, ⟨by rw [toU64_val, ← e, down_val], by rw [toU64_val, ← g, up_val]⟩⟩
  unfold EffectiveBalancesContext.new
  simp only [step, down, up, lh, u64_toU64]

end LeanLh.Refines
