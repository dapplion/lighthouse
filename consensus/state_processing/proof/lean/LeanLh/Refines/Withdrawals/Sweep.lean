module

public import LeanLh.Refines.Withdrawals.Bodies
public import LeanLh.Refines.Withdrawals.BuildersSweep

/-!
# Withdrawals: the sweep of the validators

`get_validators_sweep_withdrawals` visits the validators from the next one of the state, and wraps around the registry.
-/

@[expose] public section

namespace LeanLh.Refines.Withdrawals

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The theorem of the last part, which every fork has. `bound` limits the count. -/
abbrev SweepCorr {ε : Type} (prior : Array Withdrawal) (limit bound : Nat)
    (run : Result (core.result.Result U64 state_processing.per_block_processing.errors.BlockProcessingError × U64 ×
      alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal))
    (spec : Except ε (Array Withdrawal × WithdrawalIndex × Nat)) : Prop :=
  Corr run spec (fun r s => ∃ count, r.1 = .Ok count ∧ count.val ≤ bound ∧ Part prior limit r.2.1 r.2.2 count s)
    (fun r => ∃ e, r.1 = .Err e)

/-- One step of the loop. -/
theorem sweep_step (state) (spec) (epoch) (forkName) (limit) (iter) (index) (all) (validator) (count) :
    sweepLoop state spec epoch forkName limit iter index all validator count = (do
      let r ← sweepBody state spec epoch forkName limit iter index all validator count
      match r with
      | .cont (iter, index, all, validator, count) => sweepLoop state spec epoch forkName limit iter index all validator count
      | .done r => ok r) := by
  unfold sweepLoop
  refine (loop.eq_1 _ _).trans (congrArg (Std.bind _) (funext fun r => ?_))
  cases r <;> rfl

theorem sweep_loop_corr (setting : Setting spec config) (v : View f) (epoch : types.core.slot_epoch.Epoch)
    (limit : Usize) (small : limit.val ≤ 16) (prior : Array Withdrawal) (stop : Nat) (same : stop = limit.val)
    (some : 0 < v.validators.vals.length) (visits : Nat) (iter : core.ops.range.Range U64)
    (left : iter.end.val - iter.start.val = visits)
    (index : U64) (all : alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal) (at_ : U64) (count : U64) (bound : Nat)
    (s : Array Withdrawal × WithdrawalIndex × Nat) (part : Part prior limit.val index all count s)
    (few : count.val + visits ≤ bound) (fits : bound < 2 ^ 64) :
    SweepCorr prior limit.val bound
      (sweepLoop v.state spec epoch f.forkName limit iter index all at_ count)
      (getValidatorsSweepWithdrawals.loop v.abs prior (u64 epoch) v.validators.vals.length stop visits
        s.1 s.2.1 (u64 at_) s.2.2) := by
  induction visits generalizing iter index all count at_ s with
  | zero =>
    rw [sweep_step]
    simp only [sweepBody, next_ge_u64 iter (by omega), getValidatorsSweepWithdrawals.loop, lh]
    exact .both ⟨count, rfl, by omega, part⟩
  | succ visits ih =>
    obtain ⟨iter', start, stays, stepped⟩ := next_lt_u64 iter (by omega)
    rw [sweep_step]
    simp only [sweepBody, stepped, getValidatorsSweepWithdrawals.loop, lh]
    have length := part.length
    have most := part.size
    by_cases full : limit.val ≤ all.val.length
    · have full' : alloc.vec.Vec.len all ≥ limit := by scalar_tac
      have full'' : stop ≤ prior.size + s.1.size := by omega
      simp only [full', full'', ↓reduceIte, lh]
      exact .both ⟨count, rfl, by omega, part⟩
    have full' : ¬ alloc.vec.Vec.len all ≥ limit := by scalar_tac
    have full'' : ¬ stop ≤ prior.size + s.1.size := by omega
    obtain ⟨count', counted, more⟩ := bump count (by omega)
    have wrap := wrap_eq setting.h64 (Model.BoundedList.len v.validators) (by simpa using some)
    rw [len_val] at wrap
    simp only [full', full'', ↓reduceIte, lh, get_validator_eq, cast_usize_val setting.h64, getValidator_u64 setting.h64]
    cases entry : v.validators.vals[at_.val]? with
    | none =>
      simp only [lh]
      exact .stop ⟨_, rfl⟩
    | some x =>
    have left := get_balance_after_withdrawals_corr setting v at_ (alloc.vec.Vec.deref all)
    rw [deref_val, part.items] at left
    rcases left with ⟨_, _, run, run', b, rfl, rfl⟩ | ⟨_, _, run, run', e, rfl⟩
    swap
    · simp only [lh, run, run']
      exact .stop ⟨_, rfl⟩
    simp only [lh, run, run', is_fully_withdrawable_eq setting, is_partially_withdrawable_eq setting]
    by_cases whole : isFullyWithdrawableValidator f.fork (validator x) (u64 b) (u64 epoch) = true
    · have address : hasExecutionWithdrawalCredential (validator x) = true := by
        simp only [isFullyWithdrawableValidator, hasWithdrawalAddress, pectra_le, ↓reduceIte, Bool.and_eq_true] at whole
        exact whole.1.1
      obtain ⟨all', pushed, items⟩ := push_vec all ⟨index, at_, addressOf x, b⟩ (by omega)
      have paid : withdrawal ⟨index, at_, addressOf x, b⟩ =
          ⟨u64 index, u64 at_, credentialAddress (validator x).withdrawalCredentials, u64 b⟩ := by
        simp only [withdrawal, addressOf_bytes]
      simp only [whole, ↓reduceIte, lh, get_address_eq setting, address, pushed, appendWithdrawal, ← part.index]
      cases addChecked (u64 index) 1 with
      | error e =>
        obtain ⟨e', failed⟩ := checked_error e
        simp only [failed, lh]
        exact .stop ⟨_, rfl⟩
      | ok next =>
        simp only [lh]
        cases addChecked (u64 at_) 1 with
        | error e =>
          obtain ⟨e', failed⟩ := checked_error e
          simp only [failed, lh]
          exact .stop ⟨_, rfl⟩
        | ok after =>
          have rest := ih iter' (by rw [stays]; omega) (toU64 next) all' (toU64 (after.toNat % v.validators.vals.length).toUInt64)
            count' _ (part.push items (by omega) more next) (by omega)
          rw [paid] at rest
          simp only [counted, lh, u64_toU64, wrap]
          exact rest
    by_cases excess : isPartiallyWithdrawableValidator Preset.mainnet f.fork (validator x) (u64 b) = true
    · have address : hasExecutionWithdrawalCredential (validator x) = true ∧ u64 (maxBalance spec x) < u64 b := by
        simp only [isPartiallyWithdrawableValidator, hasWithdrawalAddress, pectra_le, ↓reduceIte, Bool.and_eq_true,
          decide_eq_true_eq, ← u64_maxBalance (f := f) setting] at excess
        exact ⟨excess.1.1, excess.2⟩
      have above : u64 (maxBalance spec x) ≤ u64 b := UInt64.le_of_lt address.2
      have over : subChecked (u64 b) (u64 (maxBalance spec x)) = .ok (u64 b - u64 (maxBalance spec x)) := by
        simp only [subChecked, above, ↓reduceIte]
      obtain ⟨all', pushed, items⟩ := push_vec all ⟨index, at_, addressOf x, toU64 (u64 b - u64 (maxBalance spec x))⟩ (by omega)
      have paid : withdrawal ⟨index, at_, addressOf x, toU64 (u64 b - u64 (maxBalance spec x))⟩ =
          ⟨u64 index, u64 at_, credentialAddress (validator x).withdrawalCredentials,
            u64 b - withdrawalMaxEffectiveBalance Preset.mainnet f.fork (validator x)⟩ := by
        simp only [withdrawal, addressOf_bytes, u64_toU64, u64_maxBalance (f := f) setting]
      simp only [whole, excess, Bool.false_eq_true, ↓reduceIte, lh, get_address_eq setting, address.1,
        get_max_effective_balance_eq setting, over, pushed, appendWithdrawal, ← part.index]
      cases addChecked (u64 index) 1 with
      | error e =>
        obtain ⟨e', failed⟩ := checked_error e
        simp only [failed, lh]
        exact .stop ⟨_, rfl⟩
      | ok next =>
        simp only [lh]
        cases addChecked (u64 at_) 1 with
        | error e =>
          obtain ⟨e', failed⟩ := checked_error e
          simp only [failed, lh]
          exact .stop ⟨_, rfl⟩
        | ok after =>
          have rest := ih iter' (by rw [stays]; omega) (toU64 next) all' (toU64 (after.toNat % v.validators.vals.length).toUInt64)
            count' _ (part.push items (by omega) more next) (by omega)
          rw [paid] at rest
          simp only [counted, lh, u64_toU64, wrap]
          exact rest
    simp only [whole, excess, Bool.false_eq_true, ↓reduceIte, lh]
    cases addChecked (u64 at_) 1 with
    | error e =>
      obtain ⟨e', failed⟩ := checked_error e
      simp only [failed, lh]
      exact .stop ⟨_, rfl⟩
    | ok after =>
      simp only [counted, lh, u64_toU64, wrap]
      exact ih iter' (by rw [stays]; omega) index all (toU64 (after.toNat % v.validators.vals.length).toUInt64)
        count' _ (part.skip more) (by omega)

theorem get_validators_sweep_withdrawals_corr (setting : Setting spec config) (v : View f) (index : U64)
    (all : alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal) (small : all.val.length < 16) :
    SweepCorr (absList all.val) 16 v.validators.vals.length
      (state_processing.per_block_processing.withdrawals.get_validators_sweep_withdrawals v.state index all spec)
      (getValidatorsSweepWithdrawals v.abs (Nat.le_trans (by decide) (pectra_le f)) (u64 index) (absList all.val)) := by
  have length : (alloc.vec.Vec.len all).val = all.val.length := by scalar_tac
  have size : (absList all.val).size = all.val.length := by simp
  have inside : (alloc.vec.Vec.len all).val < (16#usize).val := by rw [length]; exact small
  have inside' : (absList all.val).size < 16 := by omega
  have registry : v.abs.validators.data.size = v.validators.vals.length := by simp
  have most : v.validators.vals.length < 2 ^ 64 := Nat.lt_of_le_of_lt v.validators.len_le_max (usize_max setting.h64)
  have wide : (UScalar.cast .U64 (Model.BoundedList.len v.validators) : U64).val = v.validators.vals.length := by
    rw [UScalar.cast_val_eq, len_val]; exact Nat.mod_eq_of_lt most
  obtain ⟨visits, least, visitsIs⟩ := min_u64_ok (UScalar.cast .U64 (Model.BoundedList.len v.validators))
    spec.max_validators_per_withdrawals_sweep
  have swept : spec.max_validators_per_withdrawals_sweep.val =
      Preset.mainnet.MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP.toNat := by
    rw [← setting.fits.max_validators_per_withdrawals_sweep]; rfl
  rw [wide, swept] at visitsIs
  simp only [state_processing.per_block_processing.withdrawals.get_validators_sweep_withdrawals,
    getValidatorsSweepWithdrawals, lh, least, registry, UScalar.lt_equiv, inside,
    show Preset.mainnet.MAX_WITHDRAWALS_PER_PAYLOAD.toNat = 16 from rfl, inside', ensure, ↓reduceIte, sweep_loop_eq,
    View.abs_next_withdrawal_validator_index]
  rw [← visitsIs]
  by_cases empty : v.validators.vals.length = 0
  · have none : visits.val = 0 := by omega
    rw [none, sweep_step]
    simp only [sweepBody, next_ge_u64 ⟨0#u64, visits⟩ (by simp [none]), getValidatorsSweepWithdrawals.loop, lh]
    exact .both ⟨0#u64, rfl, by simp, by simp, rfl, rfl, Nat.le_of_lt small⟩
  · exact sweep_loop_corr setting v v.currentEpoch 16#usize (by simp) (absList all.val) 16 rfl (by omega)
      visits.val ⟨0#u64, visits⟩ (by simp) index all v.next_withdrawal_validator_index 0#u64
      v.validators.vals.length (#[], u64 index, 0) ⟨by simp, rfl, rfl, Nat.le_of_lt small⟩ (by simp; omega) most

end LeanLh.Refines.Withdrawals
