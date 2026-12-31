module

public import LeanLh.Refines.Withdrawals.Apply
public import EthLib.Consensus.Proofs.Transition.Withdrawals

/-!
# Withdrawals: the indices and the queues move on

After the balances, each function here writes one field of the state.
-/

@[expose] public section

namespace LeanLh.Refines.Withdrawals

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- A list of withdrawals of a payload. -/
abbrev List16 := ssz_types.variable_list.VariableList.U16 types.withdrawal.withdrawal.Withdrawal

theorem last_val (list : List16) :
    core.slice.Slice.last (alloc.vec.Vec.deref list.vec) = ok list.vec.val.getLast? := by
  simp [core.slice.Slice.last, deref_val]

theorem absList_back (xs : List types.withdrawal.withdrawal.Withdrawal) :
    (absList xs).back? = xs.getLast?.map withdrawal := by
  simp [absList]

theorem update_next_withdrawal_index_corr (v : View f) (caches : CachesOk v) (list : List16) :
    StepCorr (state_processing.per_block_processing.withdrawals.update_next_withdrawal_index v.state list)
      (updateNextWithdrawalIndex v.abs (absList list.vec.val))
      (fun _ w => (∃ x, w = { v with next_withdrawal_index := x }) ∧ CachesOk w) := by
  simp only [state_processing.per_block_processing.withdrawals.update_next_withdrawal_index, updateNextWithdrawalIndex,
    ssz_types.variable_list.Deref.deref.U16, lh, last_val, absList_back]
  cases list.vec.val.getLast? with
  | none =>
    simp only [lh, Option.map_none]
    exact .both ⟨(), v, rfl, rfl, ⟨_, rfl⟩, caches⟩
  | some x =>
    simp only [lh, Option.map_some, show (withdrawal x).index = u64 x.index from rfl]
    cases addChecked (u64 x.index) 1 with
    | error e =>
      obtain ⟨e', failed⟩ := checked_error e
      simp only [failed, lh, liftArith]
      exact .stop ⟨_, rfl⟩
    | ok next =>
      simp only [lh, liftArith]
      exact .both ⟨(), { v with next_withdrawal_index := toU64 next }, rfl,
        by rw [View.abs_with_next_withdrawal_index, u64_toU64], ⟨_, rfl⟩, caches.with_next_withdrawal_index _⟩

theorem wrap_none (len : Usize) (empty : len.val = 0) (next : UInt64) :
    ∃ e, remChecked next (u64 (UScalar.cast .U64 len)) = .error e := by
  have none : u64 (UScalar.cast .U64 len) = 0 := by
    refine UInt64.toNat_inj.mp ?_
    rw [u64_toNat, UScalar.cast_val_eq, empty]; rfl
  exact ⟨_, by simp only [remChecked, none, ↓reduceIte]; rfl⟩

/-- `nextSweepStart` with the test for the full payload first, as the code has it. -/
theorem nextSweepStart_eq (v : View f) (capella) (xs : List types.withdrawal.withdrawal.Withdrawal) :
    nextSweepStart v.abs capella (absList xs) =
      if xs.length = 16 then
        match xs.getLast? with
        | some last => liftArith (addChecked (u64 last.validator_index) 1)
        | none => .error (.arith .overflow)
      else liftArith (addChecked (u64 v.next_withdrawal_validator_index)
        Preset.mainnet.MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP) := by
  simp only [nextSweepStart, absList_back, View.abs_next_withdrawal_validator_index, List.size_toArray, List.length_map,
    show Preset.mainnet.MAX_WITHDRAWALS_PER_PAYLOAD.toNat = 16 from rfl]
  cases xs with
  | nil => rfl
  | cons x xs => simp only [List.getLast?_cons, Option.map_some]; rfl

theorem update_next_withdrawal_validator_index_corr (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (list : List16) :
    StepCorr (state_processing.per_block_processing.withdrawals.update_next_withdrawal_validator_index v.state list spec)
      (updateNextWithdrawalValidatorIndex v.abs (Nat.le_trans (by decide) (pectra_le f)) (absList list.vec.val))
      (fun _ w => (∃ x, w = { v with next_withdrawal_validator_index := x }) ∧ CachesOk w) := by
  have count : v.abs.validators.data.size = v.validators.vals.length := by simp
  have wraps : ∀ next : UInt64, (v.validators.vals.length = 0 ∧
        ∃ e, remChecked next (u64 (UScalar.cast .U64 (Model.BoundedList.len v.validators))) = .error e) ∨
      (v.validators.vals.length ≠ 0 ∧ remChecked next (u64 (UScalar.cast .U64 (Model.BoundedList.len v.validators))) =
        .ok (next.toNat % v.validators.vals.length).toUInt64) := by
    intro next
    by_cases empty : v.validators.vals.length = 0
    · exact .inl ⟨empty, wrap_none _ (by rw [len_val]; exact empty) next⟩
    · have wrap := wrap_eq setting.h64 (Model.BoundedList.len v.validators) (by rw [len_val]; omega) next
      rw [len_val] at wrap
      exact .inr ⟨empty, wrap⟩
  have length : (ssz_types.variable_list.VariableList.len.U16 list) = ok (alloc.vec.Vec.len list.vec) := rfl
  simp only [state_processing.per_block_processing.withdrawals.update_next_withdrawal_validator_index,
    updateNextWithdrawalValidatorIndex, nextSweepStart_eq, lh, length, count, last_val,
    ssz_types.variable_list.Deref.deref.U16, setting.fits.max_validators_per_withdrawals_sweep]
  by_cases full : list.vec.val.length = 16
  · have full' : alloc.vec.Vec.len list.vec = 16#usize := by scalar_tac
    simp only [full, full', ↓reduceIte, lh]
    cases last : list.vec.val.getLast? with
    | none => rw [List.getLast?_eq_none_iff.mp last] at full; exact absurd full (by decide)
    | some x =>
      simp only [lh]
      cases addChecked (u64 x.validator_index) 1 with
      | error e =>
        obtain ⟨e', failed⟩ := checked_error e
        simp only [failed, lh, liftArith]
        exact .stop ⟨_, rfl⟩
      | ok next =>
        simp only [lh, liftArith, u64_toU64]
        obtain ⟨empty, e, failed⟩ | ⟨some, wrap⟩ := wraps next
        · obtain ⟨e', failed'⟩ := checked_error e
          simp only [failed, failed', empty, lh, ↓reduceIte]
          exact .stop ⟨_, rfl⟩
        · simp only [wrap, some, lh, ↓reduceIte]
          exact .both ⟨(), { v with next_withdrawal_validator_index := _ }, rfl,
            by rw [View.abs_with_next_withdrawal_validator_index, u64_toU64], ⟨_, rfl⟩,
            caches.with_next_withdrawal_validator_index _⟩
  · have full' : ¬ alloc.vec.Vec.len list.vec = 16#usize := by scalar_tac
    simp only [full, full', ↓reduceIte, lh]
    cases addChecked (u64 v.next_withdrawal_validator_index) Preset.mainnet.MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP with
    | error e =>
      obtain ⟨e', failed⟩ := checked_error e
      simp only [failed, lh, liftArith]
      exact .stop ⟨_, rfl⟩
    | ok next =>
      simp only [lh, liftArith, u64_toU64]
      obtain ⟨empty, e, failed⟩ | ⟨some, wrap⟩ := wraps next
      · obtain ⟨e', failed'⟩ := checked_error e
        simp only [failed, failed', empty, lh, ↓reduceIte]
        exact .stop ⟨_, rfl⟩
      · simp only [wrap, some, lh, ↓reduceIte]
        exact .both ⟨(), { v with next_withdrawal_validator_index := _ }, rfl,
          by rw [View.abs_with_next_withdrawal_validator_index, u64_toU64], ⟨_, rfl⟩,
          caches.with_next_withdrawal_validator_index _⟩

theorem update_pending_partial_withdrawals_eq (setting : Setting spec config) (v : View f) (count : U64)
    (few : count.val ≤ v.pending_partial_withdrawals.vals.length) :
    ∃ rest, state_processing.per_block_processing.withdrawals.update_pending_partial_withdrawals v.state count =
        ok (.Ok (), ({ v with pending_partial_withdrawals := rest } : View f).state) ∧
      ({ v with pending_partial_withdrawals := rest } : View f).abs =
        updatePendingPartialWithdrawals v.abs (pectra_le f) (u64 count) := by
  have few' : (UScalar.cast .Usize count).val ≤ v.pending_partial_withdrawals.vals.length := by
    rw [cast_usize_val setting.h64]; exact few
  obtain ⟨rest, popped, dropped⟩ := popFront_ok few'
  rw [cast_usize_val setting.h64] at dropped
  refine ⟨rest, ?_, ?_⟩
  · simp only [state_processing.per_block_processing.withdrawals.update_pending_partial_withdrawals, lh, popped, okOr,
      View.ofMut134217728_mutOf]
  · refine (View.with_pending_partial_withdrawals_eq v fun h => ?_).symm
    apply Array.toList_inj.mp
    simp [dropped, List.map_drop, List.take_of_length_le]

theorem update_payload_expected_withdrawals_eq (v : View .gloas) (list : List16) :
    ∃ x, state_processing.per_block_processing.withdrawals.update_payload_expected_withdrawals v.state list =
        ok (.Ok (), ({ v with extra := { v.extra with payload_expected_withdrawals := x } } : View .gloas).state) ∧
      updatePayloadExpectedWithdrawals v.abs (absList list.vec.val) =
        .ok ({ v with extra := { v.extra with payload_expected_withdrawals := x } } : View .gloas).abs ∧
      x.vals.length ≤ 16 := by
  have small : list.vec.val.length ≤ Usize.max := list.vec.slice.property
  have copied : alloc.slice.Slice.to_vec types.withdrawal.withdrawal.Withdrawal.Insts.CoreCloneClone
      (alloc.vec.Vec.deref list.vec) = ok list.vec := by
    have spec := alloc.slice.Slice.to_vec_spec types.withdrawal.withdrawal.Withdrawal.Insts.CoreCloneClone
      (alloc.vec.Vec.deref list.vec) (fun x _ => by
        simp only [types.withdrawal.withdrawal.Withdrawal.Insts.CoreCloneClone.clone,
          alloy_primitives.bits.address.Address.Insts.CoreCloneClone.clone, core.clone.impls.CloneU64.clone, lh])
    cases run : alloc.slice.Slice.to_vec types.withdrawal.withdrawal.Withdrawal.Insts.CoreCloneClone
        (alloc.vec.Vec.deref list.vec) with
    | ret ys =>
      rw [run, Std.WP.spec_ok] at spec
      refine congrArg ok ((alloc.vec.Vec.eq_iff _ _).mpr ?_)
      rw [← deref_val list.vec, spec]
      rfl
    | vis e k => rw [run, Std.WP.spec_vis] at spec; exact spec.elim
    | div => rw [run, Std.WP.spec_div] at spec; exact spec.elim
  have built : Model.BoundedList.ofList? (T := types.withdrawal.withdrawal.Withdrawal) Usize.max list.vec.val =
      some ⟨list.vec.val, small, small⟩ := by
    simp only [Model.BoundedList.ofList?, small, and_self, ↓reduceDIte]
  refine ⟨⟨list.vec.val, small, small⟩, ?_, ?_, list.len_le⟩
  swap
  · have within : ((list.vec.val.map withdrawal).toArray).size ≤ Preset.mainnet.MAX_WITHDRAWALS_PER_PAYLOAD.toNat :=
      Nat.le_trans (by simpa using list.len_le) (by decide)
    refine (updatePayloadExpectedWithdrawals_of_le within).trans (congrArg Except.ok ?_)
    rw [View.abs_with_payload_expected_withdrawals]
    refine congrArg (fun q => { v.abs with payloadExpectedWithdrawals := q }) (funext fun _ => ?_)
    refine View.forkList_ext ?_
    show (list.vec.val.map withdrawal).toArray = ((list.vec.val.take 16).map withdrawal).toArray
    rw [List.take_of_length_le list.len_le]
  simp only [state_processing.per_block_processing.withdrawals.update_payload_expected_withdrawals, lh, okOr, copied,
    ssz_types.variable_list.Deref.deref.U16, milhouse.progressive_list.ProgressiveList.new, built]

theorem update_builder_pending_withdrawals_eq (setting : Setting spec config) (v : View .gloas) (count : U64)
    (few : count.val ≤ v.extra.builder_pending_withdrawals.vals.length) :
    ∃ rest, state_processing.per_block_processing.withdrawals.update_builder_pending_withdrawals v.state count =
        ok (.Ok (), ({ v with extra := { v.extra with builder_pending_withdrawals := rest } } : View .gloas).state) ∧
      ({ v with extra := { v.extra with builder_pending_withdrawals := rest } } : View .gloas).abs =
        updateBuilderPendingWithdrawals v.abs (by decide) (u64 count) := by
  have few' : (UScalar.cast .Usize count).val ≤ v.extra.builder_pending_withdrawals.vals.length := by
    rw [cast_usize_val setting.h64]; exact few
  obtain ⟨rest, popped, dropped⟩ := popFront_ok few'
  rw [cast_usize_val setting.h64] at dropped
  refine ⟨rest, ?_, ?_⟩
  · simp only [state_processing.per_block_processing.withdrawals.update_builder_pending_withdrawals, lh, okOr,
      milhouse.progressive_list.ProgressiveList.pop_front, popped]
  · rw [View.abs_with_builder_pending_withdrawals]
    simp only [updateBuilderPendingWithdrawals, View.abs_builder_pending_withdrawals]
    congr 1
    funext _
    congr 1
    apply Array.toList_inj.mp
    simp [dropped, List.map_drop, List.take_of_length_le]

theorem update_next_withdrawal_builder_index_corr (setting : Setting spec config) (v : View .gloas)
    (caches : CachesOk v) (count : U64) :
    StepCorr (state_processing.per_block_processing.withdrawals.update_next_withdrawal_builder_index v.state count)
      (updateNextWithdrawalBuilderIndex v.abs (by decide) (u64 count))
      (fun _ w => (∃ x, w = { v with extra := { v.extra with next_withdrawal_builder_index := x } }) ∧ CachesOk w) := by
  have size : (v.abs.builders (by decide)).data.size = v.extra.builders.vals.length := by
    rw [View.abs_builders]; simp
  simp only [state_processing.per_block_processing.withdrawals.update_next_withdrawal_builder_index,
    updateNextWithdrawalBuilderIndex, lh, size, View.abs_next_withdrawal_builder_index,
    milhouse.progressive_list.ProgressiveList.is_empty, milhouse.progressive_list.ProgressiveList.len]
  by_cases empty : v.extra.builders.vals.length = 0
  · have empty' : v.extra.builders.vals = [] := List.length_eq_zero_iff.mp empty
    simp only [empty', List.isEmpty_nil, List.length_nil, lh, ↓reduceIte]
    exact .both ⟨(), v, rfl, rfl, ⟨_, rfl⟩, caches⟩
  · have some' : v.extra.builders.vals.isEmpty = false := by
      rw [← Bool.not_eq_true, List.isEmpty_iff_length_eq_zero]; exact empty
    simp only [some', empty, Bool.false_eq_true, lh, ↓reduceIte]
    cases addChecked (u64 v.extra.next_withdrawal_builder_index) (u64 count) with
    | error e =>
      obtain ⟨e', failed⟩ := checked_error e
      simp only [failed, lh, liftArith]
      exact .stop ⟨_, rfl⟩
    | ok next =>
      have wrap := wrap_eq setting.h64 (Model.BoundedList.len v.extra.builders) (by rw [len_val]; omega) next
      rw [len_val] at wrap
      simp only [lh, liftArith, u64_toU64, wrap]
      exact .both ⟨(), { v with extra := { v.extra with next_withdrawal_builder_index := _ } }, rfl,
        by rw [View.abs_with_next_withdrawal_builder_index, u64_toU64], ⟨_, rfl⟩, caches.with_extra _⟩

end LeanLh.Refines.Withdrawals
