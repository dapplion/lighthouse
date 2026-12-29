module

public import LeanLh.Refines.Withdrawals.Partials
public import LeanLh.Refines.Withdrawals.Sweep

/-!
# The expected withdrawals

`get_expected_withdrawals` runs the parts in the order of the spec: the queued builder withdrawals, the queued partial
withdrawals, the sweep of the builders, and the sweep of the validators. Fulu has only the second and the last.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry
open Withdrawals

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Withdrawals

theorem try_from_ok (all : alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal) (small : all.val.length ≤ 16) :
    ssz_types.variable_list.VariableList.U16.Insts.CoreConvertTryFromVecError.try_from all = ok (.Ok ⟨all, small⟩) := by
  simp [ssz_types.variable_list.VariableList.U16.Insts.CoreConvertTryFromVecError.try_from, small]

theorem count_ok {count : U64} {n : Nat} (h : count.val = n) : ofNatChecked n = .ok (u64 count) := by
  have small : n < 2 ^ 64 := by have := count.hBounds; simp at this; omega
  simp only [ofNatChecked, ofNat?, small, ↓reduceDIte]
  exact congrArg Except.ok (UInt64.toNat_inj.mp (by rw [UInt64.toNat_ofNatLT, u64_toNat, h]))

/-- At Fulu there are no builders, and the part returns `None`. -/
theorem get_builder_withdrawals_fulu (v : View .fulu) (index : U64)
    (all : alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal) :
    state_processing.per_block_processing.withdrawals.get_builder_withdrawals v.state index all =
      ok (.Ok none, index, all) := by
  simp only [state_processing.per_block_processing.withdrawals.get_builder_withdrawals, lh]

theorem get_builders_sweep_withdrawals_fulu (v : View .fulu) (index : U64)
    (all : alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal) :
    state_processing.per_block_processing.withdrawals.get_builders_sweep_withdrawals v.state index all =
      ok (.Ok none, index, all) := by
  simp only [state_processing.per_block_processing.withdrawals.get_builders_sweep_withdrawals, lh]

end Withdrawals

/-- The expected withdrawals at Fulu, in the code and in the spec. -/
structure ExpectedFulu (v : View .fulu) (r : types.withdrawal.expected_withdrawals.ExpectedWithdrawals)
    (list : ssz_types.variable_list.VariableList.U16 types.withdrawal.withdrawal.Withdrawal) (partialsRead swept : U64)
    (e : ExpectedWithdrawals) : Prop where
  variant : r = .Electra ⟨list, partialsRead, swept⟩
  withdrawals : absList list.vec.val = e.withdrawals
  partials : u64 partialsRead = e.processedPartialWithdrawalsCount
  sweep : u64 swept = e.processedSweepWithdrawalsCount
  queued : partialsRead.val ≤ v.pending_partial_withdrawals.vals.length

/-- The expected withdrawals at Gloas, in the code and in the spec. -/
structure ExpectedGloas (v : View .gloas) (r : types.withdrawal.expected_withdrawals.ExpectedWithdrawals)
    (list : ssz_types.variable_list.VariableList.U16 types.withdrawal.withdrawal.Withdrawal)
    (paymentsRead partialsRead buildersSwept swept : U64) (e : ExpectedWithdrawals) : Prop where
  variant : r = .Gloas ⟨list, paymentsRead, partialsRead, buildersSwept, swept⟩
  withdrawals : absList list.vec.val = e.withdrawals
  payments : u64 paymentsRead = e.processedBuilderWithdrawalsCount
  partials : u64 partialsRead = e.processedPartialWithdrawalsCount
  builders : u64 buildersSwept = e.processedBuildersSweepCount
  sweep : u64 swept = e.processedSweepWithdrawalsCount
  paid : paymentsRead.val ≤ v.extra.builder_pending_withdrawals.vals.length
  queued : partialsRead.val ≤ v.pending_partial_withdrawals.vals.length

/-- The empty list that the code starts with. -/
abbrev noWithdrawals : alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal := alloc.vec.Vec.with_capacity _ 16#usize

theorem get_expected_withdrawals_fulu_corr (setting : Setting spec config) (v : View .fulu)
    (address : PartialsHaveAddress v.abs) :
    ReadCorr (state_processing.per_block_processing.withdrawals.get_expected_withdrawals v.state spec)
      (getExpectedWithdrawals v.abs (by decide))
      (fun r e => ∃ list partialsRead swept, ExpectedFulu v r list partialsRead swept e) := by
  have electra : Fork.pectra ≤ Live.fulu.fork := by decide
  have before : ¬ Fork.glamsterdam ≤ Live.fulu.fork := by decide
  have start : v.abs.nextWithdrawalIndex (by decide) = u64 v.next_withdrawal_index := by
    rw [View.abs_next_withdrawal_index]
  have nothing : absList noWithdrawals.val = #[] := rfl
  have small : noWithdrawals.val.length < 16 := by decide
  simp only [state_processing.per_block_processing.withdrawals.get_expected_withdrawals, getExpectedWithdrawals, lh, start,
    electra, before, ↓reduceDIte, get_builder_withdrawals_fulu, get_builders_sweep_withdrawals_fulu]
  have one := get_pending_partial_withdrawals_corr setting v address v.next_withdrawal_index noWithdrawals small
  rw [nothing] at one
  rcases one with ⟨⟨_, index1, all1⟩, ⟨new1, i1, n1⟩, run1, spec1, count1, rfl, few1, part1⟩ | ⟨⟨_, _⟩, _, run1, spec1, e, rfl⟩
  swap
  · simp only [run1, spec1, lh]
    exact .stop ⟨_, rfl⟩
  have prior1 : #[] ++ new1 ++ #[] = absList all1.val := by rw [part1.items, Array.append_empty]
  have two := get_validators_sweep_withdrawals_corr setting v index1 all1 (Nat.lt_succ_of_le part1.size)
  rw [part1.index] at two
  simp only [run1, spec1, lh, prior1]
  rcases two with ⟨⟨_, index2, all2⟩, ⟨new2, i2, n2⟩, run2, spec2, count2, rfl, few2, part2⟩ | ⟨⟨_, _⟩, _, run2, spec2, e, rfl⟩
  swap
  · simp only [run2, spec2, lh]
    exact .stop ⟨_, rfl⟩
  simp only [run2, spec2, lh, try_from_ok all2 part2.size, count_ok part1.count, count_ok part2.count, count_ok (show (0#u64).val = 0 from rfl)]
  rw [gloas_enabled_fulu]
  simp only [lh, Bool.false_eq_true, ↓reduceIte]
  rw [electra_enabled_eq]
  simp only [lh, ↓reduceIte]
  exact .both ⟨_, rfl, ⟨all2, part2.size⟩, count1, count2, rfl, part2.items, rfl, rfl, few1⟩

theorem get_expected_withdrawals_gloas_corr (setting : Setting spec config) (v : View .gloas)
    (address : PartialsHaveAddress v.abs) :
    ReadCorr (state_processing.per_block_processing.withdrawals.get_expected_withdrawals v.state spec)
      (getExpectedWithdrawals v.abs (by decide))
      (fun r e => ∃ list paymentsRead partialsRead buildersSwept swept,
        ExpectedGloas v r list paymentsRead partialsRead buildersSwept swept e) := by
  have electra : Fork.pectra ≤ Live.gloas.fork := by decide
  have gloas : Fork.glamsterdam ≤ Live.gloas.fork := by decide
  have start : v.abs.nextWithdrawalIndex (by decide) = u64 v.next_withdrawal_index := by
    rw [View.abs_next_withdrawal_index]
  have nothing : absList noWithdrawals.val = #[] := rfl
  have small : noWithdrawals.val.length < 16 := by decide
  simp only [state_processing.per_block_processing.withdrawals.get_expected_withdrawals, getExpectedWithdrawals, lh, start,
    electra, gloas, ↓reduceDIte]
  -- The queued builder withdrawals.
  have one := get_builder_withdrawals_corr setting v v.next_withdrawal_index noWithdrawals small
  rw [nothing] at one
  rcases one with ⟨⟨_, index1, all1⟩, ⟨new1, i1, n1⟩, run1, spec1, count1, rfl, few1, part1⟩ | ⟨⟨_, _⟩, _, run1, spec1, e, rfl⟩
  swap
  · simp only [run1, spec1, lh]
    exact .stop ⟨_, rfl⟩
  have prior1 : new1 = absList all1.val := by rw [part1.items, Array.empty_append]
  -- The queued partial withdrawals.
  have two := get_pending_partial_withdrawals_corr setting v address index1 all1 (Nat.lt_succ_of_le part1.size)
  rw [part1.index] at two
  simp only [run1, spec1, lh, prior1]
  rcases two with ⟨⟨_, index2, all2⟩, ⟨new2, i2, n2⟩, run2, spec2, count2, rfl, few2, part2⟩ | ⟨⟨_, _⟩, _, run2, spec2, e, rfl⟩
  swap
  · simp only [run2, spec2, lh]
    exact .stop ⟨_, rfl⟩
  have prior2 : absList all1.val ++ new2 = absList all2.val := part2.items.symm
  -- The sweep of the builders.
  have three := get_builders_sweep_withdrawals_corr setting v index2 all2 (Nat.lt_succ_of_le part2.size)
  rw [part2.index] at three
  simp only [run2, spec2, lh, prior2]
  rcases three with ⟨⟨_, index3, all3⟩, ⟨new3, i3, n3⟩, run3, spec3, count3, rfl, few3, part3⟩ | ⟨⟨_, _⟩, _, run3, spec3, e, rfl⟩
  swap
  · simp only [run3, spec3, lh]
    exact .stop ⟨_, rfl⟩
  have prior3 : absList all2.val ++ new3 = absList all3.val := part3.items.symm
  -- The sweep of the validators.
  have four := get_validators_sweep_withdrawals_corr setting v index3 all3 (Nat.lt_succ_of_le part3.size)
  rw [part3.index] at four
  simp only [run3, spec3, lh, prior3]
  rcases four with ⟨⟨_, index4, all4⟩, ⟨new4, i4, n4⟩, run4, spec4, count4, rfl, few4, part4⟩ | ⟨⟨_, _⟩, _, run4, spec4, e, rfl⟩
  swap
  · simp only [run4, spec4, lh]
    exact .stop ⟨_, rfl⟩
  simp only [run4, spec4, lh, try_from_ok all4 part4.size, count_ok part1.count, count_ok part2.count, count_ok part3.count, count_ok part4.count]
  rw [gloas_enabled_gloas]
  simp only [lh, ↓reduceIte]
  exact .both ⟨_, rfl, ⟨all4, part4.size⟩, count1, count2, count3, count4, rfl, part4.items, rfl, rfl, rfl, rfl, few1, few2⟩

end LeanLh.Refines
