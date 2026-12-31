module

public import LeanLh.Refines.Withdrawals.Ranges

/-!
# Withdrawals: the sweep of the builders

`get_builders_sweep_withdrawals` visits the builders from the next one of the state, and wraps around the registry.
-/

@[expose] public section

namespace LeanLh.Refines.Withdrawals

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The next index of a sweep: one more, modulo the length of the registry. -/
theorem wrap_eq (h64 : System.Platform.numBits = 64) (len : Usize) (pos : 0 < len.val) (next : UInt64) :
    remChecked next (u64 (UScalar.cast .U64 len)) = .ok (next.toNat % len.val).toUInt64 := by
  have bits := len.hBounds
  simp only [UScalarTy.numBits, h64] at bits
  have size : (u64 (UScalar.cast .U64 len)).toNat = len.val := by
    rw [u64_toNat, UScalar.cast_val_eq]
    exact Nat.mod_eq_of_lt bits
  have some : u64 (UScalar.cast .U64 len) ≠ 0 := fun h => by
    rw [h] at size; simp at size; omega
  simp only [remChecked, some, ↓reduceIte]
  refine congrArg Except.ok (UInt64.toNat_inj.mp ?_)
  have small : next.toNat % len.val < 2 ^ 64 := Nat.lt_trans (Nat.mod_lt _ pos) bits
  rw [UInt64.toNat_mod, size]
  exact (Nat.mod_eq_of_lt small).symm

/-- One step of the loop. -/
theorem builders_step (iter) (state) (index) (all) (builders) (epoch) (limit) (count) (builder) :
    state_processing.per_block_processing.withdrawals.get_builders_sweep_withdrawals_loop iter state index all builders
        epoch limit count builder = (do
      let r ← state_processing.per_block_processing.withdrawals.get_builders_sweep_withdrawals_loop.body state builders
        epoch limit iter index all count builder
      match r with
      | .cont (iter, index, all, count, builder) =>
        state_processing.per_block_processing.withdrawals.get_builders_sweep_withdrawals_loop iter state index all builders
          epoch limit count builder
      | .done r => ok r) := by
  unfold state_processing.per_block_processing.withdrawals.get_builders_sweep_withdrawals_loop
  refine (loop.eq_1 _ _).trans (congrArg (Std.bind _) (funext fun r => ?_))
  cases r <;> rfl

theorem builders_loop_corr (setting : Setting spec config) (v : View .gloas) (epoch : types.core.slot_epoch.Epoch)
    (limit : Usize) (small : limit.val < 16) (prior : Array Withdrawal) (stop : UInt64) (same : stop.toNat = limit.val)
    (some : 0 < v.extra.builders.vals.length) (visits : Nat) (iter : core.ops.range.Range Usize)
    (left : iter.end.val - iter.start.val = visits)
    (index : U64) (all : alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal) (count : U64) (at_ : U64) (bound : Nat)
    (s : WithdrawalsPart) (part : Part prior limit.val index all count s)
    (few : count.val + visits ≤ bound) (fits : bound < 2 ^ 64) :
    PartCorr prior limit.val bound
      (state_processing.per_block_processing.withdrawals.get_builders_sweep_withdrawals_loop iter v.state index all
        v.extra.builders epoch limit count at_)
      (getBuildersSweepWithdrawals.loop v.abs (by decide) prior (u64 epoch) v.extra.builders.vals.length stop visits
        s.withdrawals s.withdrawalIndex (u64 at_) s.processedCount) := by
  induction visits generalizing iter index all count at_ s with
  | zero =>
    rw [builders_step]
    simp only [state_processing.per_block_processing.withdrawals.get_builders_sweep_withdrawals_loop.body,
      Hashing.next_ge_usize iter (by omega), getBuildersSweepWithdrawals.loop, lh]
    exact .both ⟨count, rfl, by omega, part⟩
  | succ visits ih =>
    obtain ⟨iter', start, stays, stepped⟩ := Hashing.next_lt_usize iter (by omega)
    rw [builders_step]
    simp only [state_processing.per_block_processing.withdrawals.get_builders_sweep_withdrawals_loop.body, stepped,
      getBuildersSweepWithdrawals.loop, lh]
    have length := part.length
    have most := part.size
    by_cases full : limit.val ≤ all.val.length
    · have full' : alloc.vec.Vec.len all ≥ limit := by scalar_tac
      have full'' : stop.toNat ≤ prior.size + s.withdrawals.size := by omega
      simp only [full', full'', ↓reduceIte, lh]
      exact .both ⟨count, rfl, by omega, part⟩
    have full' : ¬ alloc.vec.Vec.len all ≥ limit := by scalar_tac
    have full'' : ¬ stop.toNat ≤ prior.size + s.withdrawals.size := by omega
    obtain ⟨count', counted, more⟩ := bump count (by omega)
    have wrap := wrap_eq setting.h64 (Model.BoundedList.len v.extra.builders) (by simpa using some)
    rw [len_val] at wrap
    simp only [full', full'', ↓reduceIte, lh, milhouse.progressive_list.ProgressiveList.get,
      milhouse.progressive_list.ProgressiveList.len, cast_usize_val setting.h64, getBuilder_abs]
    cases entry : v.extra.builders.vals[at_.val]? with
    | none =>
      simp only [lh]
      exact .stop ⟨_, rfl⟩
    | some x =>
    have left := get_builder_balance_after_withdrawals_corr setting v at_ (alloc.vec.Vec.deref all)
    rw [deref_val, part.items] at left
    rcases left with ⟨_, _, run, run', b, rfl, rfl⟩ | ⟨_, _, run, run', e, rfl⟩
    swap
    · simp only [lh, run, run']
      exact .stop ⟨_, rfl⟩
    have opens : (builder x).withdrawableEpoch = u64 x.withdrawable_epoch := rfl
    simp only [lh, run, run', opens]
    by_cases paid : u64 x.withdrawable_epoch ≤ u64 epoch ∧ 0 < u64 b
    · have positive : b > 0#u64 := paid.2
      obtain ⟨all', pushed, items⟩ := push_vec all ⟨index, namedIndex at_, x.execution_address, b⟩ (by omega)
      simp only [paid, positive, and_self, decide_true, ↓reduceIte, lh, pushed, appendWithdrawal, ← part.index]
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
          simp only [counted, lh, u64_toU64, wrap]
          exact ih iter' (by rw [stays]; omega) (toU64 next) all' count' (toU64 (after.toNat % _).toUInt64) _
            (part.push items (by omega) more next) (by omega)
    · have skipped : ¬ (u64 x.withdrawable_epoch ≤ u64 epoch ∧ b > 0#u64) := paid
      cases addChecked (u64 at_) 1 with
      | error e =>
        obtain ⟨e', failed⟩ := checked_error e
        by_cases opened : u64 x.withdrawable_epoch ≤ u64 epoch
        · have zero : ¬ b > 0#u64 := fun h => skipped ⟨opened, h⟩
          have zero' : ¬ 0 < u64 b := zero
          simp only [opened, zero, zero', and_false, ↓reduceIte, lh, failed]
          exact .stop ⟨_, rfl⟩
        · simp only [opened, false_and, ↓reduceIte, lh, failed]
          exact .stop ⟨_, rfl⟩
      | ok after =>
        have rest := ih iter' (by rw [stays]; omega) index all count' (toU64 (after.toNat % v.extra.builders.vals.length).toUInt64) _
          (part.skip more) (by omega)
        by_cases opened : u64 x.withdrawable_epoch ≤ u64 epoch
        · have zero : ¬ b > 0#u64 := fun h => skipped ⟨opened, h⟩
          have zero' : ¬ 0 < u64 b := zero
          simp only [opened, zero, zero', and_false, ↓reduceIte, lh, counted, u64_toU64, wrap]
          exact rest
        · simp only [opened, false_and, ↓reduceIte, lh, counted, u64_toU64, wrap]
          exact rest

theorem get_builders_sweep_withdrawals_corr (setting : Setting spec config) (v : View .gloas) (index : U64)
    (all : alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal) (small : all.val.length < 16) :
    PartCorr (absList all.val) 15 v.extra.builders.vals.length
      (state_processing.per_block_processing.withdrawals.get_builders_sweep_withdrawals v.state index all)
      (getBuildersSweepWithdrawals v.abs (by decide) (u64 index) (absList all.val)) := by
  have fifteen : subChecked Preset.mainnet.MAX_WITHDRAWALS_PER_PAYLOAD 1 = .ok 15 := rfl
  have room : (usizeOf 15).val = 15 := usizeOf_val (by rw [setting.h64]; decide)
  have length : (alloc.vec.Vec.len all).val = all.val.length := by scalar_tac
  have size : (absList all.val).size = all.val.length := by simp
  have inside : (alloc.vec.Vec.len all).val ≤ (usizeOf 15).val := by omega
  have inside' : (absList all.val).size ≤ 15 := by omega
  have registry : (v.abs.builders (by decide)).data.size = v.extra.builders.vals.length := by
    rw [View.abs_builders]; simp
  have most : v.extra.builders.vals.length < 2 ^ 64 :=
    Nat.lt_of_le_of_lt v.extra.builders.len_le_max (usize_max setting.h64)
  obtain ⟨visits, least, visitsIs⟩ := min_usize_ok (Model.BoundedList.len v.extra.builders) 16384#usize
  rw [len_val] at visitsIs
  simp only [state_processing.per_block_processing.withdrawals.get_builders_sweep_withdrawals, getBuildersSweepWithdrawals,
    lh, fifteen, milhouse.progressive_list.ProgressiveList.is_empty, milhouse.progressive_list.ProgressiveList.len,
    registry, show (15 : UInt64).toNat = 15 from rfl, inside', ensure, ↓reduceIte]
  by_cases empty : v.extra.builders.vals = []
  · simp only [empty, List.isEmpty_nil, ↓reduceIte, List.length_nil, Nat.zero_min, getBuildersSweepWithdrawals.loop, lh]
    exact .both ⟨0#u64, rfl, by simp, by simp, rfl, rfl, Nat.le_of_lt_succ small⟩
  · have some : 0 < v.extra.builders.vals.length := List.length_pos_iff.mpr empty
    have filled : v.extra.builders.vals.isEmpty = false := by simpa using empty
    simp only [filled, lh, least, show (1#usize).val ≤ (16#usize).val by decide,
      show (16#usize).val - (1#usize).val = 15 by decide, UScalar.le_equiv, inside, ↓reduceIte]
    have run := builders_loop_corr setting v v.currentEpoch (usizeOf 15) (by omega) (absList all.val) 15 room.symm some
      visits.val ⟨0#usize, visits⟩ (by simp) index all 0#u64 v.extra.next_withdrawal_builder_index
      v.extra.builders.vals.length ⟨#[], u64 index, 0⟩ ⟨by simp, rfl, rfl, by omega⟩ (by simp; omega) most
    rw [room, visitsIs] at run
    exact run

end LeanLh.Refines.Withdrawals
