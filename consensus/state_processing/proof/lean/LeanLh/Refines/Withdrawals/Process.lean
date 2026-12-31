module

public import LeanLh.Refines.Withdrawals.Expected
public import LeanLh.Refines.Withdrawals.Updates
public import EthLib.Consensus.Proofs.Containers.Execution
import all Aeneas.Std.Core.Cmp

/-!
# `process_withdrawals`

Both forks compute the expected withdrawals, lower the balances, and move the indices and the queues on. At Fulu the
payload must carry the expected withdrawals. At Gloas a block whose parent has no payload changes nothing.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry
open Withdrawals

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Withdrawals

/-- The root of a list of withdrawals never fails, and it is the root of the spec. -/
theorem withdrawals_root_ok (xs : List16) :
    ∃ r, ssz_types.variable_list.TreeHash.tree_hash_root.U16 xs = ok r ∧
      SszType.hashTreeRoot (StateAbs.withdrawals xs) = .ok (root r) := by
  obtain ⟨r, run⟩ := SszType.hashTreeRoot_total (SszType.sized_of_countsBounded (by decide) (StateAbs.withdrawals xs))
  exact ⟨toRoot r, by simp only [ssz_types.variable_list.TreeHash.tree_hash_root.U16, ↓reduceDIte, cast_eq, treeRoot, run],
    by rw [Hashing.root_toRoot, run]⟩

theorem withdrawals_data (xs : List16) : (StateAbs.withdrawals xs).data = absList xs.vec.val := rfl

theorem fixed_ne {N : Usize} (a b : alloy_primitives.bits.fixed.FixedBytes N) :
    core.cmp.PartialEq.ne.trait_default (alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCmpPartialEqFixedBytes N) a b =
      ok (decide (a ≠ b)) := by
  have same : a.val = b.val ↔ a = b := ⟨fun h => Aeneas.Std.Array.ext _ _ h, fun h => by rw [h]⟩
  simp [core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default,
    alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCmpPartialEqFixedBytes,
    alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCmpPartialEqFixedBytes.eq, same]

theorem block_hash_ne (a b : types.core.execution_block_hash.ExecutionBlockHash) :
    core.cmp.PartialEq.ne.trait_default
        types.core.execution_block_hash.ExecutionBlockHash.Insts.CoreCmpPartialEqExecutionBlockHash a b =
      ok (decide (a ≠ b)) := fixed_ne a b

theorem root_beq (a b : B256) : (root a == root b) = decide (a = b) := by
  by_cases same : a = b
  · simp [same]
  · have other : root a ≠ root b := fun h => same (Hashing.root_injective h)
    simp [same, other]

end Withdrawals

theorem capella_electra_process_withdrawals_corr (setting : Setting spec config) (v : View .fulu) (caches : CachesOk v)
    (payload : types.execution.payload.FullPayloadFulu) (partials : PartialsHaveAddress v.abs)
    (bound : WithdrawalsBound v.abs (StateAbs.withdrawals payload.execution_payload.withdrawals)) :
    StepCorr (state_processing.per_block_processing.withdrawals.capella_electra.process_withdrawals v.state
        (.Fulu payload) spec)
      (processWithdrawals v.abs (by decide) fun _ => StateAbs.payload payload.execution_payload)
      (fun _ w => WithdrawalsKeep v w) := by
  have before : ¬ Fork.glamsterdam ≤ Live.fulu.fork := by decide
  have electra : Fork.pectra ≤ Live.fulu.fork := by decide
  obtain ⟨carried, carriedRun, carriedRoot⟩ := withdrawals_root_ok payload.execution_payload.withdrawals
  have body : (StateAbs.payload payload.execution_payload).withdrawals (by decide) =
      StateAbs.withdrawals payload.execution_payload.withdrawals := rfl
  simp only [state_processing.per_block_processing.withdrawals.capella_electra.process_withdrawals, processWithdrawals,
    before, ↓reduceDIte, body, withdrawals_data, types.execution.payload.ExecPayload.withdrawals_root, carriedRun]
  rcases get_expected_withdrawals_fulu_corr setting v partials with
    ⟨_, expected, run, run', _, rfl, list, partialsRead, swept, rfl, listed, readEq, _, few⟩ | ⟨_, _, run, run', e, rfl⟩
  swap
  · simp only [run, run', lh]
    exact .stop ⟨_, rfl⟩
  obtain ⟨wanted, wantedRun, wantedRoot⟩ := withdrawals_root_ok list
  simp only [run, run', lh, types.withdrawal.expected_withdrawals.ExpectedWithdrawals.withdrawals, wantedRun, fixed_ne,
    types.withdrawal.expected_withdrawals.ExpectedWithdrawals.processed_partial_withdrawals_count, ← listed, ← readEq]
  -- The roots are equal when the lists are.
  have same : wanted = carried ↔ absList payload.execution_payload.withdrawals.vec.val = absList list.vec.val := by
    constructor
    · intro h
      have roots := bound expected run' (StateAbs.withdrawals list) (by rw [withdrawals_data, listed])
        (by rw [carriedRoot, wantedRoot, h])
      rwa [withdrawals_data, withdrawals_data] at roots
    · intro h
      have lists : StateAbs.withdrawals payload.execution_payload.withdrawals = StateAbs.withdrawals list :=
        View.forkList_ext (by rw [withdrawals_data, withdrawals_data, h])
      rw [lists, wantedRoot] at carriedRoot
      exact Hashing.root_injective (Except.ok.inj carriedRoot)
  by_cases eq : wanted = carried
  swap
  · simp only [eq, same.not.mp eq, ne_eq, not_false_eq_true, decide_true, ↓reduceIte, ensure, lh]
    exact .stop ⟨_, rfl⟩
  simp only [eq, same.mp eq, ne_eq, not_true_eq_false, decide_false, Bool.false_eq_true, ↓reduceIte, ensure, lh]
  simp only [applyExpectedWithdrawals, before, electra, ↓reduceDIte, ← listed, ← readEq]
  -- The balances.
  rcases apply_withdrawals_corr setting v caches list with
    ⟨_, _, run1, spec1, _, w1, rfl, rfl, paid, held1⟩ | ⟨⟨_, _⟩, _, run1, spec1, e, rfl⟩
  swap
  · simp only [run1, spec1, lh, liftAccessor]
    exact .stop ⟨_, rfl⟩
  -- The next index.
  rcases update_next_withdrawal_index_corr w1 held1 list with
    ⟨_, _, run2, spec2, _, w2, rfl, rfl, ⟨index, moved⟩, held2⟩ | ⟨⟨_, _⟩, _, run2, spec2, e, rfl⟩
  swap
  · simp only [run1, spec1, run2, spec2, lh, liftAccessor]
    exact .stop ⟨_, rfl⟩
  -- The queue of partial withdrawals.
  obtain ⟨_, rfl⟩ := paid
  have few2 : partialsRead.val ≤ w2.pending_partial_withdrawals.vals.length := by rw [moved]; exact few
  obtain ⟨rest, run3, spec3⟩ := update_pending_partial_withdrawals_eq setting w2 partialsRead few2
  -- The next validator.
  rcases update_next_withdrawal_validator_index_corr setting _ (held2.with_pending_partial_withdrawals rest) list with
    ⟨_, _, run4, spec4, _, w4, rfl, rfl, ⟨next, last⟩, held4⟩ | ⟨⟨_, _⟩, _, run4, spec4, e, rfl⟩
  swap
  · rw [spec3] at spec4
    simp only [run1, spec1, run2, spec2, run3, run4, spec4, lh, liftAccessor]
    exact .stop ⟨_, rfl⟩
  rw [spec3] at spec4
  simp only [run1, spec1, run2, spec2, run3, run4, spec4, lh, liftAccessor]
  refine .both ⟨(), w4, rfl, rfl, ?_, ?_, held4⟩
  · rw [last, moved]; exact ⟨_, _, _, _, _, rfl⟩
  · rw [last, moved]; exact rfl

theorem gloas_process_withdrawals_corr (setting : Setting spec config) (v : View .gloas) (caches : CachesOk v)
    (partials : PartialsHaveAddress v.abs)
    (payload : Until .glamsterdam .glamsterdam (ExecutionPayload Preset.mainnet .glamsterdam)) :
    StepCorr (state_processing.per_block_processing.withdrawals.gloas.process_withdrawals v.state spec)
      (processWithdrawals v.abs (by decide) payload)
      (fun _ w => WithdrawalsKeep v w) := by
  have gloas : Fork.glamsterdam ≤ Live.gloas.fork := by decide
  have electra : Fork.pectra ≤ Live.gloas.fork := by decide
  have full : isParentBlockFull v.abs gloas =
      decide (v.extra.latest_block_hash = v.extra.latest_execution_payload_bid.block_hash) := by
    simp only [isParentBlockFull, View.abs_latest_block_hash, View.abs_latest_execution_payload_bid]
    exact root_beq _ _
  simp only [state_processing.per_block_processing.withdrawals.gloas.process_withdrawals, processWithdrawals,
    gloas, ↓reduceDIte, lh, full, decide_eq_true_eq, block_hash_ne]
  by_cases eq : v.extra.latest_block_hash = v.extra.latest_execution_payload_bid.block_hash
  swap
  · simp only [eq, ne_eq, not_false_eq_true, ↓reduceIte]
    exact .both ⟨(), v, rfl, rfl, ⟨_, _, _, _, _, rfl⟩, ⟨_, _, _, _, rfl, id⟩, caches⟩
  simp only [eq, ne_eq, not_true_eq_false, ↓reduceIte]
  rcases get_expected_withdrawals_gloas_corr setting v partials with
    ⟨_, expected, run, run', _, rfl, list, paymentsRead, partialsRead, buildersSwept, swept, rfl, listed, paidEq, readEq,
      sweptEq, _, fewPaid, few⟩ | ⟨_, _, run, run', e, rfl⟩
  swap
  · simp only [run, run', lh]
    exact .stop ⟨_, rfl⟩
  simp only [run, run', lh, applyExpectedWithdrawals, gloas, electra, ↓reduceDIte, ← listed, ← paidEq, ← readEq, ← sweptEq]
  -- The balances.
  rcases apply_withdrawals_corr setting v caches list with
    ⟨_, _, run1, spec1, _, w1, rfl, rfl, paid, held1⟩ | ⟨⟨_, _⟩, _, run1, spec1, e, rfl⟩
  swap
  · simp only [run1, spec1, lh, liftAccessor]
    exact .stop ⟨_, rfl⟩
  -- The next index.
  rcases update_next_withdrawal_index_corr w1 held1 list with
    ⟨_, _, run2, spec2, _, w2, rfl, rfl, ⟨index, moved⟩, held2⟩ | ⟨⟨_, _⟩, _, run2, spec2, e, rfl⟩
  swap
  · simp only [run1, spec1, run2, spec2, lh, liftAccessor]
    exact .stop ⟨_, rfl⟩
  obtain ⟨_, _, rfl⟩ := paid
  -- The withdrawals that the next payload must carry.
  obtain ⟨carried, run3, spec3, short⟩ := update_payload_expected_withdrawals_eq w2 list
  obtain ⟨w3, is3⟩ : ∃ w3 : View .gloas,
    w3 = { w2 with extra := { w2.extra with payload_expected_withdrawals := carried } } := ⟨_, rfl⟩
  have held3 : CachesOk w3 := by rw [is3]; exact held2.with_extra _
  rw [← is3] at run3 spec3
  -- The queue of builder withdrawals.
  have few3 : paymentsRead.val ≤ w3.extra.builder_pending_withdrawals.vals.length := by rw [is3, moved]; exact fewPaid
  obtain ⟨queue, run4, spec4⟩ := update_builder_pending_withdrawals_eq setting w3 paymentsRead few3
  obtain ⟨w4, is4⟩ : ∃ w4 : View .gloas,
    w4 = { w3 with extra := { w3.extra with builder_pending_withdrawals := queue } } := ⟨_, rfl⟩
  have held4 : CachesOk w4 := by rw [is4]; exact held3.with_extra _
  rw [← is4] at run4 spec4
  -- The queue of partial withdrawals.
  have few4 : partialsRead.val ≤ w4.pending_partial_withdrawals.vals.length := by rw [is4, is3, moved]; exact few
  obtain ⟨rest, run5, spec5⟩ := update_pending_partial_withdrawals_eq setting w4 partialsRead few4
  obtain ⟨w5, is5⟩ : ∃ w5 : View .gloas, w5 = { w4 with pending_partial_withdrawals := rest } := ⟨_, rfl⟩
  have held5 : CachesOk w5 := by rw [is5]; exact held4.with_pending_partial_withdrawals _
  rw [← is5] at run5 spec5
  simp only [run1, spec1, run2, spec2, run3, run4, run5, spec3, ← spec4, ← spec5, lh, liftAccessor]
  -- The next builder.
  rcases update_next_withdrawal_builder_index_corr setting w5 held5 buildersSwept with
    ⟨_, _, run6, spec6, _, w6, rfl, rfl, ⟨builder, is6⟩, held6⟩ | ⟨⟨_, _⟩, _, run6, spec6, e, rfl⟩
  swap
  · simp only [run6, spec6, lh]
    exact .stop ⟨_, rfl⟩
  -- The next validator.
  rcases update_next_withdrawal_validator_index_corr setting w6 held6 list with
    ⟨_, _, run7, spec7, _, w7, rfl, rfl, ⟨next, last⟩, held7⟩ | ⟨⟨_, _⟩, _, run7, spec7, e, rfl⟩
  swap
  · simp only [run6, spec6, run7, spec7, lh]
    exact .stop ⟨_, rfl⟩
  simp only [run6, spec6, run7, spec7, lh]
  refine .both ⟨(), w7, rfl, rfl, ?_, ?_, held7⟩
  · rw [last, is6, is5, is4, is3, moved]; exact ⟨_, _, _, _, _, rfl⟩
  · rw [last, is6, is5, is4, is3, moved]; exact ⟨_, _, _, _, rfl, fun _ => short⟩

end LeanLh.Refines
