module

public import LeanLh.Refines.Withdrawals.Predicates

/-!
# Withdrawals: what is left of a balance after the withdrawals so far

`get_balance_after_withdrawals` and `get_builder_balance_after_withdrawals` sum the amounts of one account with
`safe_sum` over a filter and a map of the list.
-/

@[expose] public section

namespace LeanLh.Refines.Withdrawals

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The items of an iterator -/

/-- The items that an iterator returns, in their order, before its first `None`. -/
def Yields {I T : Type} (inst : core.iter.traits.iterator.Iterator I T) : List T → I → Prop
  | [], it => ∃ it', inst.next it = ok (none, it')
  | x :: xs, it => ∃ it', inst.next it = ok (some x, it') ∧ Yields inst xs it'

theorem slice_yields_from {T : Type} (s : Slice T) (n : Nat) :
    Yields (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator T) (s.val.drop n) ⟨s, n⟩ := by
  induction gap : s.val.length - n generalizing n with
  | zero =>
    rw [List.drop_eq_nil_of_le (by omega)]
    refine ⟨⟨s, n⟩, ?_⟩
    have done : ¬ n < s.val.length := by omega
    simp [core.slice.iter.IteratorSliceIter.next, done]
  | succ k ih =>
    have more : n < s.val.length := by omega
    rw [List.drop_eq_getElem_cons more]
    refine ⟨⟨s, n + 1⟩, ?_, ih (n + 1) (by omega)⟩
    simp [core.slice.iter.IteratorSliceIter.next, more]
    rfl

theorem filter_yields {I P T : Type} (inst : core.iter.traits.iterator.Iterator I T) (pred : core.ops.function.FnMut P T Bool)
    (p : P) (q : T → Bool) (run : ∀ x, pred.call_mut p x = ok (q x, p)) (xs : List T) (it : I)
    (h : Yields inst xs it) :
    Yields (core.iter.adapters.filter.Filter.Insts.CoreIterTraitsIteratorIterator inst pred) (xs.filter q) ⟨it, p⟩ := by
  induction xs generalizing it with
  | nil =>
    obtain ⟨it', next⟩ := h
    refine ⟨⟨it', p⟩, ?_⟩
    show core.iter.adapters.filter.Filter.Insts.CoreIterTraitsIteratorIterator.next inst pred _ = _
    rw [core.iter.adapters.filter.Filter.Insts.CoreIterTraitsIteratorIterator.next]
    simp [next]
  | cons x xs ih =>
    obtain ⟨it', next, rest⟩ := h
    have rest := ih it' rest
    cases keep : q x with
    | true =>
      rw [List.filter_cons_of_pos keep]
      refine ⟨⟨it', p⟩, ?_, rest⟩
      show core.iter.adapters.filter.Filter.Insts.CoreIterTraitsIteratorIterator.next inst pred _ = _
      rw [core.iter.adapters.filter.Filter.Insts.CoreIterTraitsIteratorIterator.next]
      simp [next, run, keep]
    | false =>
      rw [List.filter_cons_of_neg (by simp [keep])]
      have step : ∀ r, (core.iter.adapters.filter.Filter.Insts.CoreIterTraitsIteratorIterator inst pred).next ⟨it', p⟩ = r →
          (core.iter.adapters.filter.Filter.Insts.CoreIterTraitsIteratorIterator inst pred).next ⟨it, p⟩ = r := by
        intro r found
        change core.iter.adapters.filter.Filter.Insts.CoreIterTraitsIteratorIterator.next inst pred _ = _ at found ⊢
        rw [core.iter.adapters.filter.Filter.Insts.CoreIterTraitsIteratorIterator.next]
        simp [next, run, keep, found]
      cases more : xs.filter q with
      | nil => rw [more] at rest; exact rest.imp fun _ found => step _ found
      | cons y ys => rw [more] at rest; exact rest.imp fun _ found => ⟨step _ found.1, found.2⟩

theorem map_yields {I F T B : Type} (inst : core.iter.traits.iterator.Iterator I T) (fn : core.ops.function.FnMut F T B)
    (g : F) (q : T → B) (run : ∀ x, fn.call_mut g x = ok (q x, g)) (xs : List T) (it : I)
    (h : Yields inst xs it) :
    Yields (core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator inst fn) (xs.map q) ⟨it, g⟩ := by
  induction xs generalizing it with
  | nil =>
    obtain ⟨it', next⟩ := h
    exact ⟨⟨it', g⟩, by simp [core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator.next, next]⟩
  | cons x xs ih =>
    obtain ⟨it', next, rest⟩ := h
    exact ⟨⟨it', g⟩, by simp [core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator.next, next, run], ih it' rest⟩

/-- `safe_sum` is the checked sum of the items. -/
theorem safe_sum_eq {I : Type} (inst : core.iter.traits.iterator.Iterator I U64) (xs : List U64) (it : I)
    (h : Yields inst xs it) :
    safe_arith.iter.SafeArithIter.Blanket.safe_sum inst U64.Insts.Safe_arithSafeArithU64 it =
      ok (checked (xs.foldlM (fun sum x => addChecked sum (u64 x)) 0)) := by
  have fold : ∀ (xs : List U64) (it : I) (acc : U64), Yields inst xs it → ∃ it',
      core.iter.traits.iterator.Iterator.try_fold inst
        (safe_arith.iter.SafeArithIter.safe_sum.closure.Insts.CoreOpsFunctionFnMutPairResultTArithError inst
          U64.Insts.Safe_arithSafeArithU64)
        (core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE U64 safe_arith.ArithError) it acc () =
      ok (checked (xs.foldlM (fun sum x => addChecked sum (u64 x)) (u64 acc)), it') := by
    intro xs
    induction xs with
    | nil =>
      rintro it acc ⟨it', next⟩
      refine ⟨it', ?_⟩
      rw [core.iter.traits.iterator.Iterator.try_fold]
      simp [next, core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.from_output, lh]
    | cons x xs ih =>
      rintro it acc ⟨it', next, rest⟩
      rw [core.iter.traits.iterator.Iterator.try_fold, List.foldlM_cons]
      simp only [next, lh, safe_arith.iter.SafeArithIter.safe_sum.closure.Insts.CoreOpsFunctionFnMutPairResultTArithError.call_mut]
      cases addChecked (u64 acc) (u64 x) with
      | ok total =>
        simp only [lh]
        exact ih it' (toU64 total) rest
      | error e =>
        refine ⟨it', ?_⟩
        cases e <;> simp only [checked, lh]
  obtain ⟨it', run⟩ := fold xs it 0#u64 h
  have zero : U64.Insts.Safe_arithSafeArithU64.ZERO = 0#u64 := by simp [U64.Insts.Safe_arithSafeArithU64.ZERO]
  simp only [safe_arith.iter.SafeArithIter.Blanket.safe_sum]
  rw [bind_ok]
  show (do
    let (r, _) ← core.iter.traits.iterator.Iterator.try_fold inst
        (safe_arith.iter.SafeArithIter.safe_sum.closure.Insts.CoreOpsFunctionFnMutPairResultTArithError inst
          U64.Insts.Safe_arithSafeArithU64)
        (core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE U64 safe_arith.ArithError) it
        U64.Insts.Safe_arithSafeArithU64.ZERO ()
    ok r) = _
  rw [zero, run, bind_tc_ok]
  rfl

/-- The sum over the items that a filter keeps is a sum that skips the others. -/
theorem sum_filter (xs : List types.withdrawal.withdrawal.Withdrawal) (i : U64) (acc : UInt64) :
    ((xs.filter fun w => decide (w.validator_index = i)).map (·.amount)).foldlM (fun sum x => addChecked sum (u64 x)) acc =
      (xs.map withdrawal).foldlM (fun sum w => if w.validatorIndex = u64 i then addChecked sum w.amount else .ok sum) acc := by
  induction xs generalizing acc with
  | nil => rfl
  | cons x xs ih =>
    by_cases same : x.validator_index = i
    · rw [List.filter_cons_of_pos (by simpa using same), List.map_cons, List.foldlM_cons, List.map_cons, List.foldlM_cons]
      have same' : (withdrawal x).validatorIndex = u64 i := congrArg u64 same
      simp only [same', ↓reduceIte]
      show addChecked acc (u64 x.amount) >>= _ = addChecked acc (u64 x.amount) >>= _
      cases addChecked acc (u64 x.amount) with
      | ok next => exact ih next
      | error e => rfl
    · rw [List.filter_cons_of_neg (by simpa using same), List.map_cons, List.foldlM_cons]
      have other : ¬ (withdrawal x).validatorIndex = u64 i := fun h => same (u64_injective h)
      simp only [other, ↓reduceIte]
      exact ih acc

/-- What the withdrawals take from the account `i`, in the arithmetic of the spec. -/
def withdrawn (xs : List Withdrawal) (i : UInt64) : Except ArithError UInt64 :=
  xs.foldlM (fun sum w => if w.validatorIndex = i then addChecked sum w.amount else .ok sum) 0

theorem withdrawn_spec (xs : Array Withdrawal) (i : UInt64) :
    (xs.foldlM (init := 0) fun sum w =>
      if w.validatorIndex = i then liftArith (addChecked sum w.amount) else pure sum) =
      liftArith (withdrawn xs.toList i) := by
  rw [← Array.foldlM_toList, withdrawn]
  generalize (0 : UInt64) = acc
  induction xs.toList generalizing acc with
  | nil => rfl
  | cons x xs ih =>
    rw [List.foldlM_cons, List.foldlM_cons]
    split
    · cases addChecked acc x.amount with
      | ok next => exact ih next
      | error e => rfl
    · exact ih acc

/-! ## The reads of one account -/

theorem cast_usize_val (h64 : System.Platform.numBits = 64) (i : U64) : (UScalar.cast .Usize i).val = i.val := by
  have := i.hBounds
  simp only [UScalar.cast_val_eq, UScalarTy.numBits, h64] at this ⊢
  exact Nat.mod_eq_of_lt this

theorem index_cast (h64 : System.Platform.numBits = 64) (i : U64) : index (UScalar.cast .Usize i) = u64 i :=
  UInt64.toNat_inj.mp (by rw [index_toNat h64, cast_usize_val h64]; rfl)

theorem get_balance_eq (v : View f) (i : Usize) :
    types.state.beacon_state.BeaconState.get_balance v.state i =
      ok (match v.balances.vals[i.val]? with
        | some balance => .Ok balance
        | none => .Err (.BalancesOutOfBounds i)) := by
  simp only [types.state.beacon_state.BeaconState.get_balance, lh]
  cases v.balances.vals[i.val]? <;> simp only [lh, core.result.ResultShared0TE.copied]

theorem get_balance_corr (setting : Setting spec config) (v : View f) (i : U64) :
    ReadCorr (types.state.beacon_state.BeaconState.get_balance v.state (UScalar.cast .Usize i))
      (getBalance v.abs (u64 i)) (fun b x => u64 b = x) := by
  rw [get_balance_eq, ← index_cast setting.h64, getBalance_abs setting.h64]
  cases v.balances.vals[(UScalar.cast .Usize i).val]? with
  | none => exact .stop ⟨_, rfl⟩
  | some b => exact .both ⟨_, rfl, rfl⟩

theorem get_validator_eq (v : View f) (i : Usize) :
    types.state.beacon_state.BeaconState.get_validator v.state i =
      ok (match v.validators.vals[i.val]? with
        | some x => .Ok x
        | none => .Err (.UnknownValidator i)) := by
  simp only [types.state.beacon_state.BeaconState.get_validator, lh]
  cases v.validators.vals[i.val]? <;> rfl

theorem getValidator_abs (h64 : System.Platform.numBits = 64) (v : View f) (i : Usize) :
    getValidator v.abs (index i) = match v.validators.vals[i.val]? with
      | some x => .ok (validator x)
      | none => .error (.indexOutOfRange (index i)) := by
  simp only [getValidator, index_toNat h64, View.abs_validators_data, List.getElem?_toArray, List.getElem?_map]
  cases v.validators.vals[i.val]? <;> rfl

theorem get_validator_corr (setting : Setting spec config) (v : View f) (i : U64) :
    ReadCorr (types.state.beacon_state.BeaconState.get_validator v.state (UScalar.cast .Usize i))
      (getValidator v.abs (u64 i)) (fun x y => validator x = y) := by
  rw [get_validator_eq, ← index_cast setting.h64, getValidator_abs setting.h64]
  cases v.validators.vals[(UScalar.cast .Usize i).val]? with
  | none => exact .stop ⟨_, rfl⟩
  | some b => exact .both ⟨_, rfl, rfl⟩

theorem get_builder_eq (h64 : System.Platform.numBits = 64) (v : View .gloas) (i : U64) :
    types.state.beacon_state.BeaconState.get_builder v.state i =
      ok (match v.extra.builders.vals[i.val]? with
        | some x => .Ok x
        | none => .Err (.UnknownBuilder i)) := by
  simp only [types.state.beacon_state.BeaconState.get_builder, lh, milhouse.progressive_list.ProgressiveList.get,
    cast_usize_val h64]
  cases v.extra.builders.vals[i.val]? <;> rfl

theorem getBuilder_abs (v : View .gloas) (i : U64) :
    getBuilder v.abs (by decide) (u64 i) = match v.extra.builders.vals[i.val]? with
      | some x => .ok (builder x)
      | none => .error (.builderIndexOutOfRange (u64 i)) := by
  simp only [getBuilder, u64_toNat, View.abs_builders, List.getElem?_toArray, List.getElem?_map]
  cases v.extra.builders.vals[i.val]? <;> rfl

theorem get_builder_corr (setting : Setting spec config) (v : View .gloas) (i : U64) :
    ReadCorr (types.state.beacon_state.BeaconState.get_builder v.state i)
      (getBuilder v.abs (by decide) (u64 i)) (fun x y => builder x = y) := by
  rw [get_builder_eq setting.h64, getBuilder_abs]
  cases v.extra.builders.vals[i.val]? with
  | none => exact .stop ⟨_, rfl⟩
  | some b => exact .both ⟨_, rfl, rfl⟩

/-! ## The two functions -/

/-- A list of withdrawals of Lighthouse as one of the spec. -/
abbrev absList (xs : List types.withdrawal.withdrawal.Withdrawal) : Array Withdrawal := (xs.map withdrawal).toArray

theorem get_balance_after_withdrawals_corr (setting : Setting spec config) (v : View f) (i : U64)
    (withdrawals : Slice types.withdrawal.withdrawal.Withdrawal) :
    ReadCorr (state_processing.per_block_processing.withdrawals.get_balance_after_withdrawals v.state i withdrawals)
      (getBalanceAfterWithdrawals v.abs (u64 i) (absList withdrawals.val)) (fun b x => u64 b = x) := by
  have items := map_yields _
    state_processing.per_block_processing.withdrawals.get_balance_after_withdrawals.closure_1.Insts.CoreOpsFunctionFnMutTupleWithdrawalU64
    () (·.amount) (fun _ => rfl) _ _
    (filter_yields _
      state_processing.per_block_processing.withdrawals.get_balance_after_withdrawals.closure.Insts.CoreOpsFunctionFnMutTupleWithdrawalBool
      i (fun w => decide (w.validator_index = i)) (fun _ => rfl) _ _ (slice_yields_from withdrawals 0))
  have sum := safe_sum_eq _ _ _ items
  rw [List.drop_zero, sum_filter] at sum
  change _ = ok (checked (withdrawn _ _)) at sum
  simp only [state_processing.per_block_processing.withdrawals.get_balance_after_withdrawals,
    core.slice.Slice.iter, core.iter.traits.iterator.Iterator.filter, core.iter.traits.iterator.Iterator.map, bind_ok,
    getBalanceAfterWithdrawals, withdrawn_spec]
  rw [sum, bind_ok]
  cases withdrawn (withdrawals.val.map withdrawal) (u64 i) with
  | error e =>
    obtain ⟨e', failed⟩ := checked_error e
    simp only [failed, lh]
    cases getBalance v.abs (u64 i) <;> exact .stop ⟨_, rfl⟩
  | ok total =>
    simp only [lh]
    refine Corr.read (get_balance_corr setting v i) (fun b x same => ?_) fun e => ⟨_, by simp only [lh]; rfl, _, rfl⟩
    subst same
    simp only [lh, u64_toU64]
    cases subChecked (u64 b) total with
    | ok rest => exact .both ⟨_, rfl, rfl⟩
    | error e =>
      obtain ⟨e', failed⟩ := checked_error e
      simp only [failed, lh, core.convert.into.as_FnOnce.call_once]
      exact .stop ⟨_, rfl⟩

theorem get_builder_balance_after_withdrawals_corr (setting : Setting spec config) (v : View .gloas) (i : U64)
    (withdrawals : Slice types.withdrawal.withdrawal.Withdrawal) :
    ReadCorr (state_processing.per_block_processing.withdrawals.get_builder_balance_after_withdrawals v.state i withdrawals)
      (getBuilderBalanceAfterWithdrawals v.abs (by decide) (u64 i) (absList withdrawals.val)) (fun b x => u64 b = x) := by
  have items := map_yields _
    state_processing.per_block_processing.withdrawals.get_builder_balance_after_withdrawals.closure_1.Insts.CoreOpsFunctionFnMutTupleWithdrawalU64
    () (·.amount) (fun _ => rfl) _ _
    (filter_yields _
      state_processing.per_block_processing.withdrawals.get_builder_balance_after_withdrawals.closure.Insts.CoreOpsFunctionFnMutTupleWithdrawalBool
      (namedIndex i) (fun w => decide (w.validator_index = namedIndex i)) (fun _ => rfl) _ _
      (slice_yields_from withdrawals 0))
  have sum := safe_sum_eq _ _ _ items
  rw [List.drop_zero, sum_filter] at sum
  change _ = ok (checked (withdrawn _ _)) at sum
  simp only [state_processing.per_block_processing.withdrawals.get_builder_balance_after_withdrawals,
    core.slice.Slice.iter, core.iter.traits.iterator.Iterator.filter, core.iter.traits.iterator.Iterator.map, bind_ok,
    getBuilderBalanceAfterWithdrawals, withdrawn_spec, convert_builder_index_eq]
  rw [sum, bind_ok]
  change Corr _ (liftArith (withdrawn (withdrawals.val.map withdrawal) (u64 (namedIndex i))) >>= _) _ _
  cases withdrawn (withdrawals.val.map withdrawal) (u64 (namedIndex i)) with
  | error e =>
    obtain ⟨e', failed⟩ := checked_error e
    simp only [failed, lh]
    exact .stop ⟨_, rfl⟩
  | ok total =>
    simp only [lh]
    refine Corr.read (get_builder_corr setting v i) (fun b x same => ?_) fun e => ⟨_, by simp only [lh]; rfl, _, rfl⟩
    subst same
    simp only [lh]
    exact .both ⟨_, rfl, by simp [builder]⟩

end LeanLh.Refines.Withdrawals
