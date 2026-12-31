module

public import LeanLh.Refines.Withdrawals.Ranges
public import LeanLh.Refines.Withdrawals.BuildersSweep

/-!
# Withdrawals: the balances go down

`apply_withdrawals` lowers the balance of the validator, or at Gloas of the builder, that each withdrawal names.
-/

@[expose] public section

namespace LeanLh.Refines.Withdrawals

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- Only balances differ: of the validators, and at Gloas of the builders. -/
def Paid : {f : Live} → View f → View f → Prop
  | .fulu, v, w => ∃ balances, w = { v with balances := balances }
  | .gloas, v, w => ∃ balances builders, w = { v with balances := balances, extra := { v.extra with builders := builders } }

theorem Paid.refl (v : View f) : Paid v v := by
  cases f
  · exact ⟨_, rfl⟩
  · exact ⟨_, _, rfl⟩

theorem Paid.balances {v w : View f} (paid : Paid v w) (balances) : Paid v { w with balances := balances } := by
  cases f
  · obtain ⟨_, rfl⟩ := paid; exact ⟨_, rfl⟩
  · obtain ⟨_, _, rfl⟩ := paid; exact ⟨_, _, rfl⟩

theorem Paid.builders {v w : View .gloas} (paid : Paid v w) (builders) :
    Paid v { w with extra := { w.extra with builders := builders } } := by
  obtain ⟨_, _, rfl⟩ := paid; exact ⟨_, _, rfl⟩

theorem setBuilder_abs (v : View .gloas) (i : U64) (x : types.builder.builder.Builder)
    (inside : i.val < v.extra.builders.vals.length) :
    v.abs.setBuilder (by decide) (u64 i) (builder x) =
      .ok ({ v with extra := { v.extra with builders := setAt v.extra.builders i.val x } } : View .gloas).abs := by
  have inside' : (u64 i).toNat < (v.abs.builders (by decide)).data.size := by
    rw [View.abs_builders]; simpa using inside
  simp only [BeaconState.setBuilder, inside', ↓reduceDIte, BeaconState.putBuilder, View.abs_with_builders]
  refine congrArg Except.ok ?_
  congr 1
  funext _
  congr 1
  apply Array.toList_inj.mp
  simp [View.abs_builders]

/-- One withdrawal. -/
theorem apply_one (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (iter iter' : core.slice.iter.Iter types.withdrawal.withdrawal.Withdrawal) (x : types.withdrawal.withdrawal.Withdrawal)
    (next : core.slice.iter.IteratorSliceIter.next iter = ok (some x, iter')) :
    Corr (state_processing.per_block_processing.withdrawals.apply_withdrawals_loop.body iter v.state)
      (applyWithdrawal v.abs (withdrawal x))
      (fun c t => ∃ w : View f, c = .cont (iter', w.state) ∧ w.abs = t ∧ CachesOk w ∧ ∀ old, Paid old v → Paid old w)
      (fun c => ∃ e s, c = .done (.Err e, s)) := by
  have named : (withdrawal x).validatorIndex = u64 x.validator_index := rfl
  have amount : (withdrawal x).amount = u64 x.amount := rfl
  have lowered := decrease_balance_corr setting v caches (UScalar.cast .Usize x.validator_index) x.amount
  rw [index_cast setting.h64] at lowered
  simp only [state_processing.per_block_processing.withdrawals.apply_withdrawals_loop.body, next, lh, applyWithdrawal,
    named, amount]
  cases f with
  | fulu =>
    have before : ¬ (Fork.glamsterdam ≤ Live.fulu.fork ∧ isBuilderIndex (u64 x.validator_index) = true) :=
      fun h => absurd h.1 (by decide)
    rw [gloas_enabled_fulu]
    simp only [before, ↓reduceDIte, lh, Bool.false_eq_true, ↓reduceIte]
    rcases lowered with ⟨_, _, run, run', _, w, rfl, rfl, ⟨_, rfl⟩, held⟩ | ⟨⟨_, _⟩, _, run, run', e, rfl⟩
    · simp only [run, run', lh]
      exact .both ⟨_, rfl, rfl, held, fun _ paid => paid.balances _⟩
    · simp only [run, run', lh]
      exact .stop ⟨_, _, rfl⟩
  | gloas =>
    rw [gloas_enabled_gloas]
    simp only [lh, ↓reduceIte, is_builder_index_eq]
    by_cases owned : isBuilderIndex (u64 x.validator_index) = true
    swap
    · have other : ¬ (Fork.glamsterdam ≤ Live.gloas.fork ∧ isBuilderIndex (u64 x.validator_index) = true) :=
        fun h => owned h.2
      simp only [other, ↓reduceDIte]
      simp only [owned, Bool.false_eq_true, ↓reduceIte, lh]
      rcases lowered with ⟨_, _, run, run', _, w, rfl, rfl, ⟨_, rfl⟩, held⟩ | ⟨⟨_, _⟩, _, run, run', e, rfl⟩
      · simp only [run, run', lh]
        exact .both ⟨_, rfl, rfl, held, fun _ paid => paid.balances _⟩
      · simp only [run, run', lh]
        exact .stop ⟨_, _, rfl⟩
    have gloas : Fork.glamsterdam ≤ Live.gloas.fork ∧ isBuilderIndex (u64 x.validator_index) = true := ⟨by decide, owned⟩
    have index : convertValidatorIndexToBuilderIndex (u64 x.validator_index) = u64 (builderIndex x.validator_index) := rfl
    simp only [gloas, owned, ↓reduceDIte, ↓reduceIte, lh, index, getBuilder_abs,
      milhouse.progressive_list.ProgressiveList.get_mut, cast_usize_val setting.h64]
    cases entry : v.extra.builders.vals[(builderIndex x.validator_index).val]? with
    | none =>
      simp only [lh]
      exact .stop ⟨_, _, rfl⟩
    | some b =>
      have inside : (builderIndex x.validator_index).val < v.extra.builders.vals.length :=
        (List.getElem?_eq_some_iff.mp entry).1
      have set := setBuilder_abs v (builderIndex x.validator_index)
        { b with balance := core.num.U64.saturating_sub b.balance x.amount } inside
      simp only [builder, u64_saturating_sub] at set
      simp only [lh, builder, set, okOr, setVals_writeBack_some]
      exact .both ⟨{ v with extra := { v.extra with
          builders := setAt v.extra.builders (builderIndex x.validator_index).val
            { b with balance := core.num.U64.saturating_sub b.balance x.amount } } },
        rfl, rfl, caches.with_extra _, fun _ paid => paid.builders _⟩

/-- One step of the loop. -/
theorem apply_step (iter : core.slice.iter.Iter types.withdrawal.withdrawal.Withdrawal) (state) :
    state_processing.per_block_processing.withdrawals.apply_withdrawals_loop iter state = (do
      let r ← state_processing.per_block_processing.withdrawals.apply_withdrawals_loop.body iter state
      match r with
      | .cont (iter, state) => state_processing.per_block_processing.withdrawals.apply_withdrawals_loop iter state
      | .done r => ok r) := by
  unfold state_processing.per_block_processing.withdrawals.apply_withdrawals_loop
  refine (loop.eq_1 _ _).trans (congrArg (Std.bind _) (funext fun r => ?_))
  cases r <;> rfl

theorem apply_loop (setting : Setting spec config) (start : View f)
    (xs : List types.withdrawal.withdrawal.Withdrawal) (iter : core.slice.iter.Iter types.withdrawal.withdrawal.Withdrawal)
    (yields : Yields (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator _) xs iter)
    (v : View f) (caches : CachesOk v) (paid : Paid start v) :
    StepCorr (state_processing.per_block_processing.withdrawals.apply_withdrawals_loop iter v.state)
      ((xs.map withdrawal).foldlM applyWithdrawal v.abs) (fun _ w => Paid start w ∧ CachesOk w) := by
  induction xs generalizing iter v with
  | nil =>
    obtain ⟨iter', next⟩ := yields
    replace next : core.slice.iter.IteratorSliceIter.next iter = ok (none, iter') := next
    rw [apply_step]
    simp only [state_processing.per_block_processing.withdrawals.apply_withdrawals_loop.body, next, lh, List.map_nil,
      List.foldlM_nil]
    exact .both ⟨(), v, rfl, rfl, paid, caches⟩
  | cons x xs ih =>
    obtain ⟨iter', next, rest⟩ := yields
    rw [apply_step, List.map_cons, List.foldlM_cons]
    rcases apply_one setting v caches iter iter' x next with
      ⟨_, _, run, run', w, rfl, rfl, held, keeps⟩ | ⟨_, _, run, run', e, s, rfl⟩
    · simp only [run, run', lh]
      exact ih iter' rest w held (keeps _ paid)
    · simp only [run, run', lh]
      exact .stop ⟨_, rfl⟩

theorem apply_withdrawals_corr (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (list : ssz_types.variable_list.VariableList.U16 types.withdrawal.withdrawal.Withdrawal) :
    StepCorr (state_processing.per_block_processing.withdrawals.apply_withdrawals v.state list)
      (applyWithdrawals v.abs (absList list.vec.val)) (fun _ w => Paid v w ∧ CachesOk w) := by
  have yields := slice_yields_from (alloc.vec.Vec.deref list.vec) 0
  rw [List.drop_zero, deref_val] at yields
  simp only [state_processing.per_block_processing.withdrawals.apply_withdrawals,
    ssz_types.variable_list.IntoIterator.into_iter.U16, core.slice.Slice.iter, lh, applyWithdrawals,
    List.foldlM_toArray]
  exact apply_loop setting v _ _ yields v caches (.refl v)

end LeanLh.Refines.Withdrawals
