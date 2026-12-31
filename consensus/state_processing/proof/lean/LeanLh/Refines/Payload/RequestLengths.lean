module

public import LeanLh.Refines.Payload.ExecutionPayload

/-!
# `verify_execution_request_list_lengths`

The limits on the lists of requests in the payload of the parent. Lighthouse checks four lists. Their types have the same
limits, in Lighthouse and in the spec, so the check accepts. The deposits have no limit on either side.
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

/-- Each list is within its limit, so the code accepts the lengths. -/
theorem verify_execution_request_list_lengths_ok (requests : types.execution.execution_requests.ExecutionRequestsGloas) :
    verify_execution_request_list_lengths (.Gloas requests) = ok (.Ok ()) := by
  have fits {T : Type} (xs : alloc.vec.Vec T) (max : Usize) (limit : xs.val.length ≤ max.val) : xs.len ≤ max := by scalar_tac
  rw [lengths_eq, ite_eq_left (fits _ _ requests.withdrawals.len_le), ite_eq_left (fits _ _ requests.consolidations.len_le),
    ite_eq_left (fits _ _ requests.builder_deposits.len_le), ite_eq_left (fits _ _ requests.builder_exits.len_le)]

end LeanLh.Refines
