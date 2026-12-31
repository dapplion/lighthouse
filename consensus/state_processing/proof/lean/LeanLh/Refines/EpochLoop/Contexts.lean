module

public import LeanLh.Refines.EpochLoop.Passes
public import LeanLh.Refines.EpochRest.Forks
public import LeanLh.Refines.EpochRest.Progressive
public import LeanLh.Refines.Registry.Churn
import all Aeneas.Std.Scalar.EqOrd

/-!
# What the code computes before the loop

The leak, the old churn limits, `SlashingsContext::new` and `RewardsAndPenaltiesContext::new`.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs View EpochRest
open types.state.beacon_state types.state.progressive_balances_cache
open lean_entry.state_processing.per_epoch_processing.single_pass

attribute [-simp] safe_add_eq safe_sub_eq safe_mul_eq safe_div_eq

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The leak -/

theorem finalized_low (v : View f) (finalized : FinalizedSettled v.abs) :
    u64 v.finalized_checkpoint.epoch ≤ getPreviousEpoch v.abs := by
  have := finalized
  rw [FinalizedSettled, abs_finalized_checkpoint] at this
  exact this

theorem epoch_gt_u64_eq (e : types.core.slot_epoch.Epoch) (n : U64) :
    core.cmp.PartialOrd.gt.trait_default types.core.slot_epoch.Epoch.Insts.CoreCmpPartialOrdU64 e n =
      ok (decide (u64 n < u64 e)) := by
  have run : core.cmp.impls.PartialOrdU64.partial_cmp e n = some (compare e.val n.val) := by
    simp [core.cmp.impls.PartialOrdU64.partial_cmp]
  simp only [core.cmp.PartialOrd.gt.trait_default, core.cmp.PartialOrd.gt.default, core.cmp.PartialOrd.gt_body,
    types.core.slot_epoch.Epoch.Insts.CoreCmpPartialOrdU64, types.core.slot_epoch.Epoch.Insts.CoreCmpPartialOrdU64.partial_cmp,
    types.core.slot_epoch.Epoch.as_u64, run, bind_ok, bind_tc_ok, Option.some.injEq,
    compare_gt_iff_gt, u64_lt_iff, gt_iff_lt]

theorem is_in_inactivity_leak_ok (setting : Setting spec config) (v : View f) {previous : types.core.slot_epoch.Epoch}
    (same : u64 previous = getPreviousEpoch v.abs) (finalized : FinalizedSettled v.abs) :
    ∃ leak, BeaconState.is_in_inactivity_leak v.state previous spec = ok (.Ok leak) ∧
      isInInactivityLeak v.abs = .ok leak := by
  have low : u64 v.finalized_checkpoint.epoch ≤ u64 previous := by rw [same]; exact finalized_low v finalized
  refine ⟨_, ?_, isInInactivityLeak_eq_ok finalized⟩
  have delay : getPreviousEpoch v.abs - v.abs.finalizedCheckpoint.epoch = u64 previous - u64 v.finalized_checkpoint.epoch := by
    rw [same, abs_finalized_checkpoint]; rfl
  rw [delay, ← setting.fits.min_epochs_to_inactivity_penalty]
  have fits : subChecked (u64 previous) (u64 v.finalized_checkpoint.epoch) = .ok (u64 previous - u64 v.finalized_checkpoint.epoch) := by
    simp only [subChecked, low, ↓reduceIte]
  simp only [BeaconState.is_in_inactivity_leak, finalized_checkpoint_state, lh, fits, epoch_gt_u64_eq, u64_toU64]
  rfl

/-! ## The slashings -/

/-- `safe_sum` over the values of a list, when the sum fits. -/
theorem safe_sum_ok {U : Type} (xs : List U64) : ∀ (acc : U64), acc.val + (xs.map (·.val)).sum < 2 ^ 64 →
    ∃ sum it, core.iter.traits.iterator.Iterator.try_fold
        (core.iter.adapters.copied.Copied.Insts.CoreIterTraitsIteratorIterator
          (milhouse.interface_iter.InterfaceIter.Insts.CoreIterTraitsIteratorIterator Std.U64 U) core.marker.CopyU64)
        (safe_arith.iter.SafeArithIter.safe_sum.closure.Insts.CoreOpsFunctionFnMutPairResultTArithError
          (core.iter.adapters.copied.Copied.Insts.CoreIterTraitsIteratorIterator
            (milhouse.interface_iter.InterfaceIter.Insts.CoreIterTraitsIteratorIterator Std.U64 U) core.marker.CopyU64)
          U64.Insts.Safe_arithSafeArithU64)
        (core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE U64 safe_arith.ArithError) ⟨⟨xs⟩⟩ acc () =
      ok (.Ok sum, it) ∧ sum.val = acc.val + (xs.map (·.val)).sum := by
  induction xs with
  | nil =>
    intro acc _
    refine ⟨acc, ⟨⟨[]⟩⟩, ?_, by simp⟩
    rw [core.iter.traits.iterator.Iterator.try_fold]
    simp only [core.iter.adapters.copied.Copied.Insts.CoreIterTraitsIteratorIterator.next,
      milhouse.interface_iter.InterfaceIter.Insts.CoreIterTraitsIteratorIterator.next, Model.Iter.next, bind_ok,
      uncurry_apply_pair]
    rw [show core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.from_output safe_arith.ArithError acc =
      ok (.Ok acc) from rfl, bind_ok]
  | cons x xs ih =>
    intro acc fits
    simp only [List.map_cons, List.sum_cons] at fits
    obtain ⟨next, add, value⟩ := safe_add_ok (a := acc) (b := x) (by omega)
    obtain ⟨sum, it, run, total⟩ := ih next (by rw [value]; omega)
    refine ⟨sum, it, ?_, by rw [total, value]; simp only [List.map_cons, List.sum_cons]; omega⟩
    rw [core.iter.traits.iterator.Iterator.try_fold]
    simp only [core.iter.adapters.copied.Copied.Insts.CoreIterTraitsIteratorIterator.next,
      milhouse.interface_iter.InterfaceIter.Insts.CoreIterTraitsIteratorIterator.next, Model.Iter.next, bind_ok,
      safe_arith.iter.SafeArithIter.safe_sum.closure.Insts.CoreOpsFunctionFnMutPairResultTArithError.call_mut, add,
      branch_ok, uncurry_apply_pair, bind_tc_ok]
    exact run

theorem slashedBalanceSum_abs (v : View f) : slashedBalanceSum v.abs = (v.slashings.vals.map (·.val)).sum := by
  have list : v.abs.slashings.elements.toList = v.slashings.vals.map u64 := by cases f <;> rfl
  rw [slashedBalanceSum, list, List.map_map]
  rfl

/-- The slashings of the epoch: the epoch at which a slashed validator pays, and the rate. -/
structure SlashingsReady (f : Live) (current : Epoch) (sum total : Gwei) (ctx : SlashingsContext) : Prop where
  target : ctx.target_withdrawable_epoch.val = current.toNat + 4096
  rate : ctx.penalty_per_effective_balance_increment.val = slashingRate f.fork sum total

theorem multiplier_ok (setting : Setting spec config) (v : View f) :
    ∃ m, BeaconState.get_proportional_slashing_multiplier v.state spec = ok m ∧
      m.val = (parameters Preset.mainnet f.fork).PROPORTIONAL_SLASHING_MULTIPLIER.toNat := by
  refine ⟨spec.proportional_slashing_multiplier_bellatrix, ?_, ?_⟩
  · simp only [BeaconState.get_proportional_slashing_multiplier, fork_name_unchecked_eq, bind_ok]
    cases f <;>
      simp [core.cmp.PartialOrd.ge.trait_default, core.cmp.PartialOrd.ge.default, core.cmp.PartialOrd.ge_body,
        types.fork.fork_name.ForkName.Insts.CoreCmpPartialOrdForkName.partial_cmp,
        types.fork.fork_name.ForkName.Insts.CoreCmpOrd.cmp, types.fork.fork_name.ForkName.read_discriminant] <;>
      exact fun h => absurd rfl h
  · have := congrArg UInt64.toNat setting.fits.proportional_slashing_multiplier_bellatrix
    rw [u64_toNat] at this
    rw [this]
    cases f <;> rfl

theorem SlashingsContext.new_ok (setting : Setting spec config) (v : View f) {ctx : StateContext}
    (current : u64 ctx.current_epoch = getCurrentEpoch v.abs) (early : (getCurrentEpoch v.abs).toNat + 2 ^ 20 < 2 ^ 64)
    {sum : Gwei} (summed : sum.toNat = slashedBalanceSum v.abs)
    (fits : sum.toNat * (parameters Preset.mainnet f.fork).PROPORTIONAL_SLASHING_MULTIPLIER.toNat < 2 ^ 64)
    (positive : 10 ^ 9 ≤ ctx.total_active_balance.val) :
    ∃ s, SlashingsContext.new v.state ctx spec = ok (.Ok s) ∧
      SlashingsReady f (getCurrentEpoch v.abs) sum (u64 ctx.total_active_balance) s := by
  have increment := congrArg UInt64.toNat setting.fits.effective_balance_increment
  rw [u64_toNat, show Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat = 10 ^ 9 from rfl] at increment
  have now : ctx.current_epoch.val = (getCurrentEpoch v.abs).toNat := by rw [← current]; rfl
  rw [slashedBalanceSum_abs] at summed
  obtain ⟨total, it, run, value⟩ := safe_sum_ok (U := milhouse.update_map.MaxMap (vec_map.VecMap U64)) v.slashings.vals 0#u64
    (by have := sum.toNat_lt; simpa [← summed] using this)
  have value : total.val = sum.toNat := by rw [value, summed]; simp
  obtain ⟨m, multiplier, factor⟩ := multiplier_ok setting v
  obtain ⟨product, multiply, productVal⟩ := safe_mul_ok (a := total) (b := m) (by rw [value, factor]; exact fits)
  obtain ⟨half, halve, halfVal⟩ := safe_div_ok (a := 8192#u64) (b := 2#u64) (by simp)
  have halfVal : half.val = 4096 := by rw [halfVal]; rfl
  obtain ⟨units, divide, unitsVal⟩ := safe_div_ok (a := ctx.total_active_balance) (b := spec.effective_balance_increment)
    (by rw [increment]; decide)
  have unitsPos : units.val ≠ 0 := by
    rw [unitsVal, increment]
    exact Nat.ne_of_gt (Nat.div_pos positive (by decide))
  obtain ⟨rate, divide', rateVal⟩ := safe_div_ok (a := core.cmp.impls.OrdU64.min product ctx.total_active_balance) (b := units) unitsPos
  have target : ∃ e : types.core.slot_epoch.Epoch,
      types.core.slot_epoch.Epoch.Insts.Safe_arithSafeArithU64.safe_add ctx.current_epoch half = ok (.Ok e) ∧
        e.val = ctx.current_epoch.val + 4096 := by
    have h := addChecked_fits (a := u64 ctx.current_epoch) (b := u64 half) (by rw [u64_toNat, u64_toNat, now, halfVal]; omega)
    refine ⟨toU64 (u64 ctx.current_epoch + u64 half), by rw [epoch_safe_add_eq, h]; rfl, ?_⟩
    rw [← u64_toNat, u64_toU64, UInt64.toNat_add, u64_toNat, u64_toNat, halfVal, Nat.mod_eq_of_lt (by omega)]
  obtain ⟨e, add, eVal⟩ := target
  have length : typenum.uint.Unsigned.to_u64.U4096_U0 = ok 8192#u64 := rfl
  refine ⟨⟨core.cmp.impls.OrdU64.min product ctx.total_active_balance, e, rate⟩, ?_, by rw [eVal, now], ?_⟩
  · simp only [SlashingsContext.new, BeaconState.get_all_slashings, slashings_state, bind_ok, milhouse.vector.Vector.iter.U8192,
      core.iter.traits.iterator.Iterator.copied, safe_arith.iter.SafeArithIter.Blanket.safe_sum, run, branch_ok, multiplier,
      multiply, core.cmp.min, liftFun2, length,
      uncurry_apply_pair]
    simp only [U64.Insts.Safe_arithSafeArithU64.ZERO, bind_ok, run, uncurry_apply_pair, branch_ok, multiply, halve, add,
      divide, divide']
  · rw [rateVal, unitsVal, increment, slashingRate]
    simp only [core.cmp.impls.OrdU64.min_val, productVal, value, factor, u64_toNat]

/-! ## The churn limits before Electra -/

/-- The code still computes both limits, and nothing uses them from Electra. -/
theorem old_churn_limits_ok (setting : Setting spec config) (constants : config.DivisorsPositive) (v : View f)
    (caches : CachesOk v) (built : CommitteesBuilt v .Current) :
    (∃ a, BeaconState.get_validator_churn_limit v.state spec = ok (.Ok a)) ∧
      ∃ b, BeaconState.get_activation_churn_limit v.state spec = ok (.Ok b) := by
  obtain ⟨cache, run, good⟩ := Registry.current_cache_ok v caches built
  have positive : spec.churn_limit_quotient.val ≠ 0 := by
    have := constants.churn
    rw [← setting.fits.churn_limit_quotient] at this
    exact fun zero => this (UInt64.toNat_inj.mp (by rw [u64_toNat, zero]; rfl))
  have first : ∃ a, BeaconState.get_validator_churn_limit v.state spec = ok (.Ok a) := by
    obtain ⟨q, divide, -⟩ := safe_div_ok
      (a := UScalar.cast .U64 (alloc.vec.Vec.len cache.value.shuffling)) (b := spec.churn_limit_quotient) positive
    simp only [BeaconState.get_validator_churn_limit, run, branch_ok, bind_ok, alloc.rcs.arc.Arc.Insts.CoreOpsDerefDeref.deref,
      types.state.committee_cache.CommitteeCache.active_validator_count, lift, divide, core.cmp.max, liftFun2]
    exact ⟨_, rfl⟩
  obtain ⟨a, first⟩ := first
  refine ⟨⟨a, first⟩, ?_⟩
  unfold BeaconState.get_activation_churn_limit
  cases f <;> simp only [state] at first ⊢ <;>
    simp only [first, branch_ok, bind_ok, core.cmp.min, liftFun2] <;> exact ⟨_, rfl⟩

/-! ## The rewards -/

/-- The totals of the epoch that the rewards read. -/
structure RewardsReady (v : View f) (total : Gwei) (ctx : RewardsAndPenaltiesContext) : Prop where
  voted : ∀ k < 3, (ctx.unslashed_participating_increments_array.val.getD k 0#u64).val =
    votedBalance v.abs (late_altair f) k / 10 ^ 9
  active : ctx.active_increments.val = total.toNat / 10 ^ 9

theorem rewards_turn {progressive : ProgressiveBalancesCache} (setting : Setting spec config) {votes : Nat} {i i' stop : Usize}
    (next : core.iter.range.IteratorRange.next core.iter.range.StepUsize ⟨i, stop⟩ = ok (some i, ⟨i', stop⟩))
    (small : i.val < 3) (xs : Array U64 3#usize)
    (read : ∃ x, ProgressiveBalancesCache.previous_epoch_flag_attesting_balance progressive i = ok (.Ok x) ∧ x.val = votes) :
    ∃ (x : U64) (ys : Array U64 3#usize),
      RewardsAndPenaltiesContext.new_loop.body progressive spec ⟨i, stop⟩ xs = ok (.cont (⟨i', stop⟩, ys)) ∧
      ys.val = xs.val.set i.val x ∧ x.val = votes / 10 ^ 9 := by
  obtain ⟨x, run, value⟩ := read
  have increment := congrArg UInt64.toNat setting.fits.effective_balance_increment
  rw [u64_toNat, show Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat = 10 ^ 9 from rfl] at increment
  obtain ⟨q, divide, quotient⟩ := safe_div_ok (a := x) (b := spec.effective_balance_increment) (by rw [increment]; decide)
  have inside : i.val < xs.val.length := by simpa using small
  refine ⟨q, Array.from_slice xs ((Array.to_slice xs).set_opt i (some q)), ?_, array_write_back _ _ _,
    by rw [quotient, value, increment]⟩
  simp only [RewardsAndPenaltiesContext.new_loop.body, next, run, branch_ok, bind_ok, divide, lift, Array.to_slice_mut,
    array_get_mut, List.getElem?_eq_getElem inside, core.option.Option.ok_or.ok_or_at_mut, uncurry_apply_pair]

theorem RewardsAndPenaltiesContext.new_ok (setting : Setting spec config) (v : View f) {inner} {ctx : StateContext}
    (totals : FlagTotalsOk v.abs.validators.data.toList (v.abs.previousEpochParticipation (late_altair f)).data.toList
      (getPreviousEpoch v.abs) inner.previous_epoch_cache) :
    ∃ r, RewardsAndPenaltiesContext.new ⟨some inner⟩ ctx spec = ok (.Ok r) ∧
      RewardsReady v (u64 ctx.total_active_balance) r := by
  have increment := congrArg UInt64.toNat setting.fits.effective_balance_increment
  rw [u64_toNat, show Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat = 10 ^ 9 from rfl] at increment
  have read : ∀ i : Usize, i.val < 3 → ∃ x, ProgressiveBalancesCache.previous_epoch_flag_attesting_balance ⟨some inner⟩ i =
      ok (.Ok x) ∧ x.val = votedBalance v.abs (late_altair f) i.val := fun i small => by
    obtain ⟨x, run, value⟩ := previous_epoch_flag_attesting_balance_ok totals small
    exact ⟨x, run, value⟩
  have three : types.core.consts.altair.NUM_FLAG_INDICES.val = 3 := by simp [types.core.consts.altair.NUM_FLAG_INDICES]
  obtain ⟨i1, one, next0⟩ := next_lt (a := 0#usize) (b := types.core.consts.altair.NUM_FLAG_INDICES) (by simp [three])
  have one : i1.val = 1 := by simpa using one
  obtain ⟨i2, two, next1⟩ := next_lt (a := i1) (b := types.core.consts.altair.NUM_FLAG_INDICES) (by omega)
  obtain ⟨i3, end3, next2⟩ := next_lt (a := i2) (b := types.core.consts.altair.NUM_FLAG_INDICES) (by omega)
  have next3 := next_ge (a := i3) (b := types.core.consts.altair.NUM_FLAG_INDICES) (by omega)
  have two : i2.val = 2 := by omega
  obtain ⟨x0, a0, turn0, val0, x0v⟩ := rewards_turn setting next0 (by simp) (Array.repeat 3#usize 0#u64) (read _ (by simp))
  obtain ⟨x1, a1, turn1, val1, x1v⟩ := rewards_turn setting next1 (by omega) a0 (read _ (by omega))
  obtain ⟨x2, a2, turn2, val2, x2v⟩ := rewards_turn setting next2 (by omega) a1 (read _ (by omega))
  obtain ⟨active, divide, activeVal⟩ := safe_div_ok (a := ctx.total_active_balance) (b := spec.effective_balance_increment)
    (by rw [increment]; decide)
  have list : a2.val = [x0, x1, x2] := by
    rw [val2, val1, val0, one, two]
    simp [Array.repeat, List.replicate]
  refine ⟨⟨a2, active⟩, ?_, ?_, by rw [activeVal, increment, u64_toNat]⟩
  · simp only [RewardsAndPenaltiesContext.new, RewardsAndPenaltiesContext.new_loop]
    rw [loop_cont (y := (⟨i1, types.core.consts.altair.NUM_FLAG_INDICES⟩, a0)) turn0,
      loop_cont (y := (⟨i2, types.core.consts.altair.NUM_FLAG_INDICES⟩, a1)) turn1,
      loop_cont (y := (⟨i3, types.core.consts.altair.NUM_FLAG_INDICES⟩, a2)) turn2,
      loop_done (b := (spec, a2, none)) (by simp only [RewardsAndPenaltiesContext.new_loop.body, next3, bind_ok, uncurry_apply_pair])]
    simp only [bind_ok, uncurry_apply_pair, divide, branch_ok]
  · intro k small
    simp only [list]
    rcases (by omega : k = 0 ∨ k = 1 ∨ k = 2) with rfl | rfl | rfl
    · simpa using x0v
    · simpa [one] using x1v
    · simpa [two] using x2v

end LeanLh.Refines.SinglePass
