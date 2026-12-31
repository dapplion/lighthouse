module

public import LeanLh.Refines.Operations.Switches
public import LeanLh.Refines.Registry.Compounding
public import LeanLh.Refines.Signatures.Sets

/-!
# Voluntary exits

The code checks an exit in `verify_exit`, and then starts it. The spec does both in one function.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry Operations

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The queued partial withdrawals of each validator have a sum.

`verify_exit` skips the check of the queue if this sum overflows, and the spec rejects the exit. A request adds at most
the excess balance of the validator to its queue, so no state of a chain has such a sum. `LeanLh.Spec.PendingFits` is
that invariant, and it gives this. -/
def PartialsSum (t : BeaconState Preset.mainnet f.fork) : Prop :=
  ∀ index, ∃ owed, getPendingBalanceToWithdraw t f.electra index = .ok owed

theorem PartialsSum.congr {s t : BeaconState Preset.mainnet f.fork} (sums : PartialsSum s)
    (queue : t.pendingPartialWithdrawals = s.pendingPartialWithdrawals) : PartialsSum t := by
  intro index
  unfold getPendingBalanceToWithdraw
  rw [queue]
  exact sums index

namespace Operations

/-- A check of the code against a function of the spec. If the check passes, the spec goes on with `next`. Else both
reject. -/
def Gate {E ε β : Type} (run : Result (core.result.Result Unit E)) (y next : Except ε β) : Prop :=
  (run = ok (.Ok ()) ∧ y = next) ∨ ∃ e err, run = ok (.Err e) ∧ y = .error err

theorem Gate.pass {E ε β : Type} {next : Except ε β} : Gate (ok (.Ok ()) : Result (core.result.Result Unit E)) next next :=
  .inl ⟨rfl, rfl⟩

theorem Gate.fail {E ε β : Type} {next : Except ε β} {e : E} {err : ε} : Gate (ok (.Err e)) (.error err) next :=
  .inr ⟨e, err, rfl, rfl⟩

theorem ensure_yes {ε β : Type} {p : Prop} [Decidable p] {e : ε} {k : Unit → Except ε β} (h : p) :
    (ensure p e >>= k) = k () := by
  simp only [ensure, h, ↓reduceIte]; rfl

theorem ensure_no {ε β : Type} {p : Prop} [Decidable p] {e : ε} {k : Unit → Except ε β} (h : ¬ p) :
    (ensure p e >>= k) = .error e := by
  simp only [ensure, h, ↓reduceIte]; rfl

/-- The checks of an exit. If they pass, the spec only starts the exit. Else both reject. -/
theorem verify_exit_ok (setting : Setting spec config) (v : View f) (sums : PartialsSum v.abs)
    (signed : types.exit.signed_voluntary_exit.SignedVoluntaryExit) :
    Gate (state_processing.per_block_processing.verify_exit.verify_exit v.state (some v.currentEpoch) signed .True spec)
      (processVoluntaryExit config .bls v.abs (signedVoluntaryExit signed))
      (liftAccessor (initiateValidatorExit config v.abs (u64 signed.message.validator_index))) := by
  have h64 := setting.h64
  obtain ⟨now, is_now, value⟩ : ∃ now, v.currentEpoch = now ∧ getCurrentEpoch v.abs = u64 now :=
    ⟨_, rfl, (u64_currentEpoch v).symm⟩
  have place := index_cast_usize h64 signed.message.validator_index
  have read := getValidator_abs h64 v (UScalar.cast .Usize signed.message.validator_index)
  rw [place] at read
  have electra := f.electra
  simp only [state_processing.per_block_processing.verify_exit.verify_exit, current_epoch_eq, is_now,
    core.option.Option.unwrap_or, core.option.Option.ok_or_else, processVoluntaryExit, value,
    show (signedVoluntaryExit signed).message = voluntaryExit signed.message from rfl,
    show (voluntaryExit signed.message).validatorIndex = u64 signed.message.validator_index from rfl,
    show (voluntaryExit signed.message).epoch = u64 signed.message.epoch from rfl, checkNoPendingWithdrawal,
    pendingBalanceToWithdraw, electra, ↓reduceDIte]
  simp only [lh, read]
  cases found : v.validators.vals[(UScalar.cast .Usize signed.message.validator_index : Usize).val]? with
  | none =>
    simp only [lh, state_processing.per_block_processing.verify_exit.verify_exit.closure.Insts.CoreOpsFunctionFnOnceTupleBlockOperationErrorExitInvalid.call_once,
      state_processing.per_block_processing.verify_exit.error, state_processing.per_block_processing.errors.BlockOperationError.invalid]
    exact .fail
  | some x =>
    rw [found] at read
    simp only [lh, state_processing.per_block_processing.errors.BlockOperationError.invalid]
    by_cases active : isActiveValidator (validator x) (u64 now) = true
    swap
    · rw [ite_eq_right active, ensure_no active]
      exact .fail
    rw [ite_eq_left active, ensure_yes active, setting.fits.far_future_epoch,
      show (validator x).exitEpoch = u64 x.exit_epoch from rfl]
    by_cases far : u64 x.exit_epoch = FAR_FUTURE_EPOCH
    swap
    · rw [ite_eq_right far, ensure_no far]
      exact .fail
    rw [ite_eq_left far, ensure_yes far]
    by_cases reached : u64 signed.message.epoch ≤ u64 now
    swap
    · rw [ite_eq_right (show ¬ u64 now ≥ _ from reached), ensure_no reached]
      exact .fail
    rw [ite_eq_left (show u64 now ≥ _ from reached), ensure_yes reached, setting.fits.shard_committee_period,
      show (validator x).activationEpoch = u64 x.activation_epoch from rfl]
    cases served : addChecked (u64 x.activation_epoch) config.SHARD_COMMITTEE_PERIOD with
    | error e =>
      obtain ⟨e', failed⟩ := checked_error e
      simp only [failed, lh]
      exact .fail
    | ok sum =>
      obtain ⟨eligible, rfl⟩ : ∃ e : U64, u64 e = sum := ⟨toU64 sum, u64_toU64 sum⟩
      have served' : checked (.ok (u64 eligible)) = .Ok eligible := congrArg _ (toU64_u64 eligible)
      simp only [served', lh]
      by_cases old : u64 eligible ≤ u64 now
      swap
      · rw [ite_eq_right (show ¬ u64 now ≥ _ from old), ensure_no old]
        exact .fail
      rw [ite_eq_left (show u64 now ≥ _ from old), ensure_yes old]
      have owing := get_pending_balance_to_withdraw_corr setting v (UScalar.cast .Usize signed.message.validator_index)
      rw [place] at owing
      rcases owing with ⟨_, _, owed, owed', p, rfl, rfl⟩ | ⟨_, err, owed, owed', e, rfl⟩
      swap
      · obtain ⟨p, sum⟩ := sums (u64 signed.message.validator_index)
        rw [sum] at owed'
        cases owed'
      simp only [owed, owed', lh, state_processing.per_block_processing.VerifySignatures.is_true,
        state_processing.per_block_processing.VerifySignatures.Insts.CoreCmpPartialEqVerifySignatures.eq]
      by_cases none_waits : u64 p = 0
      swap
      · rw [ite_eq_right (by rw [← u64_eq_iff]; exact none_waits), ensure_no none_waits]
        exact .fail
      rw [ite_eq_left (by rw [← u64_eq_iff, none_waits]; rfl), ensure_yes none_waits]
      obtain ⟨domain, r, of_epoch, signs, set⟩ := Signatures.exit_signature_set_corr setting v signed read
      simp only [of_epoch, signs, lh]
      rcases set.cases with ⟨set, built, good, yes⟩ | ⟨set, built, bad, no⟩ | ⟨e, built, no⟩
      · simp only [built, good, lh, ↓reduceIte]
        rw [ensure_yes yes]
        exact .pass
      · simp only [built, bad, lh, ↓reduceIte, Bool.false_eq_true]
        rw [ensure_no (by simp [no])]
        exact .fail
      · simp only [built, lh, ↓reduceIte,
          BlockOperationError.From_state_processing_per_block_processing_signature_sets_Error.BlockOperationError.From_state_processing_per_block_processing_signature_sets_Error.from]
        rw [ensure_no (by simp [no])]
        exact .fail

theorem of_ensure {ε : Type} {p : Prop} [Decidable p] {e : ε} {u : Unit} (h : ensure p e = .ok u) : p := by
  by_contra no
  simp only [ensure, no, ↓reduceIte] at h
  cases h

/-- The spec rejects an exit for a later epoch. -/
theorem early_exit_fails {t : BeaconState Preset.mainnet f.fork} {signed : SignedVoluntaryExit}
    (early : getCurrentEpoch t < signed.message.epoch) : ∃ err, processVoluntaryExit config .bls t signed = .error err := by
  cases h : processVoluntaryExit config .bls t signed with
  | error err => exact ⟨err, rfl⟩
  | ok t' =>
    simp only [processVoluntaryExit, bind_ok_iff] at h
    obtain ⟨_, _, _, _, _, _, _, reached, _⟩ := h
    exact absurd early (UInt64.not_lt.mpr (of_ensure reached))

theorem exit_error (i : Usize)
    (e : state_processing.per_block_processing.errors.BlockOperationError state_processing.per_block_processing.errors.ExitInvalid) :
    ∃ e', state_processing.per_block_processing.process_operations.process_exits.closure.Insts.CoreOpsFunctionFnOnceTupleBlockOperationErrorExitInvalidBlockProcessingError.call_once i e = ok e' := by
  cases e <;> exact ⟨_, rfl⟩

/-- What the exits of a block change. -/
def ExitKeep (v w : View f) : Prop :=
  (∃ validators exit_cache left epoch, w = { v with
    validators := validators, exit_cache := exit_cache, exit_balance_to_consume := left, earliest_exit_epoch := epoch }) ∧
  RegistryReady w

theorem ExitKeep.trans {u v w : View f} (a : ExitKeep u v) (b : ExitKeep v w) : ExitKeep u w := by
  obtain ⟨⟨_, _, _, _, rfl⟩, -⟩ := a
  obtain ⟨⟨_, _, _, _, rfl⟩, ready⟩ := b
  exact ⟨⟨_, _, _, _, rfl⟩, ready⟩

theorem ExitKeep.sums {v w : View f} (keep : ExitKeep v w) (sums : PartialsSum v.abs) : PartialsSum w.abs := by
  obtain ⟨⟨_, _, _, _, rfl⟩, -⟩ := keep
  exact sums.congr (by cases f <;> rfl)

theorem exit_round (setting : Setting spec config) (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0)
    (v : View f) (ready : RegistryReady v) (sums : PartialsSum v.abs)
    (it it' : core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter types.exit.signed_voluntary_exit.SignedVoluntaryExit))
    (i : Usize) (signed : types.exit.signed_voluntary_exit.SignedVoluntaryExit)
    (next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator
      types.exit.signed_voluntary_exit.SignedVoluntaryExit) it = ok (some (i, signed), it')) :
    RoundCorr it' (state_processing.per_block_processing.process_operations.process_exits_loop.body .True spec it v.state)
      (processVoluntaryExit config .bls v.abs (signedVoluntaryExit signed)) (ExitKeep v) := by
  have h64 := setting.h64
  have place := index_cast_usize h64 signed.message.validator_index
  have gate := verify_exit_ok setting v sums signed
  have exits := initiate_validator_exit_corr setting delay v ready (UScalar.cast .Usize signed.message.validator_index)
  rw [place] at exits
  obtain ⟨now, is_now, value⟩ : ∃ now, v.currentEpoch = now ∧ getCurrentEpoch v.abs = u64 now :=
    ⟨_, rfl, (u64_currentEpoch v).symm⟩
  rw [is_now] at gate
  simp only [state_processing.per_block_processing.process_operations.process_exits_loop.body, next, current_epoch_eq,
    is_now]
  simp only [lh]
  by_cases early : u64 now < u64 signed.message.epoch
  · rw [ite_eq_left early]
    obtain ⟨err, fails⟩ := early_exit_fails (config := config) (t := v.abs) (signed := signedVoluntaryExit signed)
      (by rw [value]; exact early)
    simp only [fails, lh, state_processing.per_block_processing.errors.BlockOperationError.invalid,
      state_processing.per_block_processing.errors.BlockOperationErrorExitInvalid.Insts.State_processingPer_block_processingErrorsIntoWithIndexBlockProcessingError.into_with_index]
    exact .err
  · rw [ite_eq_right early]
    rcases gate with ⟨run, go⟩ | ⟨e, err, run, stop⟩
    · simp only [run, go, lh, core.result.Result.map_err]
      rcases exits with ⟨_, _, exit, exit', _, w, rfl, rfl, keep⟩ | ⟨⟨_, s⟩, _, exit, exit', e, rfl⟩
      · simp only [exit, exit', lh]
        exact .ok keep
      · simp only [exit, exit', lh]
        exact .err
    · obtain ⟨e', mapped⟩ := exit_error i e
      simp only [run, stop, mapped, lh, core.result.Result.map_err]
      exact .err

end Operations

open Operations

theorem process_exits_corr (setting : Setting spec config) (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0)
    (v : View f) (ready : RegistryReady v) (sums : PartialsSum v.abs)
    (exits : Slice types.exit.signed_voluntary_exit.SignedVoluntaryExit) :
    StepCorr (state_processing.per_block_processing.process_operations.process_exits v.state exits .True spec)
      ((exits.val.map signedVoluntaryExit).toArray.foldlM (processVoluntaryExit config .bls) v.abs)
      (fun _ w => (∃ validators exit_cache left epoch, w = { v with
          validators := validators, exit_cache := exit_cache, exit_balance_to_consume := left,
          earliest_exit_epoch := epoch }) ∧ RegistryReady w) := by
  have run : state_processing.per_block_processing.process_operations.process_exits v.state exits .True spec =
      loop (fun (it, s) =>
        state_processing.per_block_processing.process_operations.process_exits_loop.body .True spec it s)
        (⟨⟨exits, 0⟩, 0#usize⟩, v.state) := by
    simp only [state_processing.per_block_processing.process_operations.process_exits,
      state_processing.per_block_processing.process_operations.process_exits_loop, core.slice.Slice.iter,
      core.iter.traits.iterator.Iterator.enumerate.trait_default, core.iter.traits.iterator.Iterator.enumerate.default, lh]
  rw [run]
  refine (enumerated_rounds_corr signedVoluntaryExit (fun _ w => ExitKeep v w) ?_ ?_ exits v
    ⟨⟨_, _, _, _, rfl⟩, ready⟩)
  · intro it s stop
    simp only [state_processing.per_block_processing.process_operations.process_exits_loop.body, stop, lh]
  · intro it it' i x xs w next keep
    refine (exit_round setting delay w keep.2 (keep.sums sums) it it' i x next).mono ?_ fun _ h => h
    rintro _ _ ⟨u, rfl, rfl, keep'⟩
    exact ⟨u, rfl, rfl, keep.trans keep'⟩

end LeanLh.Refines
