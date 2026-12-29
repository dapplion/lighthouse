module

public import LeanLh.Refines.Payload.ExecutionPayload

/-!
# `verify_execution_request_list_lengths`

The limits on the lists of requests in the payload of the parent. Lighthouse checks four lists, and two more from Heze.
The spec has the same four, in the same order. The deposits have no limit on either side.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs lean_entry
open state_processing.per_block_processing

attribute [lh] types.execution.execution_requests.ExecutionRequestsRef.deposits_gloas
  types.execution.execution_requests.ExecutionRequestsRef.withdrawals_gloas
  types.execution.execution_requests.ExecutionRequestsRef.consolidations_gloas
  types.execution.execution_requests.ExecutionRequestsRef.builder_deposits
  types.execution.execution_requests.ExecutionRequestsRef.builder_exits

/-- The four checks for a block of Gloas. -/
theorem lengths_eq (requests : types.execution.execution_requests.ExecutionRequestsGloas) :
    verify_execution_request_list_lengths (.Gloas requests) =
      if requests.withdrawals.vec.len ≤ 16#usize then
        if requests.consolidations.vec.len ≤ 2#usize then
          if requests.builder_deposits.vec.len ≤ 64#usize then
            if requests.builder_exits.vec.len ≤ 16#usize then ok (.Ok ())
            else ok (.Err (.OperationListTooLong (toStr "builder_exit_requests") requests.builder_exits.vec.len 16#usize))
          else ok (.Err (.OperationListTooLong (toStr "builder_deposit_requests") requests.builder_deposits.vec.len 64#usize))
        else ok (.Err (.OperationListTooLong (toStr "consolidation_requests") requests.consolidations.vec.len 2#usize))
      else ok (.Err (.OperationListTooLong (toStr "withdrawal_requests") requests.withdrawals.vec.len 16#usize)) := by
  simp only [verify_execution_request_list_lengths, verify_request_list_length, lh,
    ssz_types.progressive_variable_list.ProgressiveVariableList.len.U16,
    ssz_types.progressive_variable_list.ProgressiveVariableList.len.U2,
    ssz_types.progressive_variable_list.ProgressiveVariableList.len.U64,
    typenum.uint.Unsigned.to_usize.U8_U0, typenum.uint.Unsigned.to_usize.U1_U0, typenum.uint.Unsigned.to_usize.U32_U0]
  split_ifs <;> simp_all only [lh]

theorem length_le_iff {T : Type} (xs : alloc.vec.Vec T) (max : Usize) (n : Nat) (size : n = xs.val.length)
    (limit : UInt64) (same : max.val = limit.toNat) : xs.len ≤ max ↔ n ≤ limit.toNat := by
  rw [UScalar.le_equiv, size, ← same]; simp

theorem verify_execution_request_list_lengths_corr
    (requests : types.execution.execution_requests.ExecutionRequestsGloas) :
    ReadCorr (verify_execution_request_list_lengths (.Gloas requests))
      (checkRequestCounts (requestsGloas requests) (by decide)) (fun _ _ => True) := by
  have sizes : (requestsGloas requests).withdrawals.data.size = requests.withdrawals.vec.val.length ∧
      (requestsGloas requests).consolidations.data.size = requests.consolidations.vec.val.length ∧
      ((requestsGloas requests).builderDeposits (by decide)).data.size = requests.builder_deposits.vec.val.length ∧
      ((requestsGloas requests).builderExits (by decide)).data.size = requests.builder_exits.vec.val.length := by
    refine ⟨?_, ?_, ?_, ?_⟩ <;> simp [requestsGloas, progressive]
  have limits : Preset.mainnet.MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD.toNat = 16 ∧
      Preset.mainnet.MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD.toNat = 2 ∧
      Preset.mainnet.MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD.toNat = 64 ∧
      Preset.mainnet.MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD.toNat = 16 := by decide
  rw [lengths_eq]
  simp only [checkRequestCounts, checkCount]
  refine Corr.check (length_le_iff _ _ _ sizes.1 _ ?_) (fun _ => ?_) fun _ => ⟨_, rfl, _, rfl⟩
  · simp [limits]
  refine Corr.check (length_le_iff _ _ _ sizes.2.1 _ ?_) (fun _ => ?_) fun _ => ⟨_, rfl, _, rfl⟩
  · simp [limits]
  refine Corr.check (length_le_iff _ _ _ sizes.2.2.1 _ ?_) (fun _ => ?_) fun _ => ⟨_, rfl, _, rfl⟩
  · simp [limits]
  refine Corr.check_last (length_le_iff _ _ _ sizes.2.2.2 _ ?_) ⟨_, rfl, trivial⟩ ⟨_, rfl, _, rfl⟩
  simp [limits]

end LeanLh.Refines
