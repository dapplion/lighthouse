module

public import LeanLh.Refines.Payload.Defs
public import LeanLh.Refines.Hashing
public import EthLib.Consensus.Proofs.Containers.Execution

/-!
# The header of a payload

Lighthouse copies the fields of the payload and hashes its transactions and withdrawals, as the spec does.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs LeanLh.Refines.Hashing lean_entry

/-- A value whose lists are bounded always has a root, so the model of `tree_hash_root` does not panic. -/
theorem treeRoot_total {α : Type} [SszType α] [LawfulSszType α] {a : α} (sized : SszType.Sized a) :
    ∃ r, treeRoot a = ok r ∧ SszType.hashTreeRoot a = .ok (root r) := by
  obtain ⟨r, run⟩ := SszType.hashTreeRoot_total sized
  exact ⟨toRoot r, by simp only [treeRoot, run], by rw [root_toRoot, run]⟩

theorem transactions_root_ok (xs : ssz_types.variable_list.VariableList.U1048576
    (ssz_types.variable_list.VariableList.U1073741824 U8)) :
    ∃ r, ssz_types.variable_list.TreeHash.tree_hash_root.U1048576 xs = ok r ∧
      SszType.hashTreeRoot (transactions xs) = .ok (root r) := by
  obtain ⟨r, run, hash⟩ := treeRoot_total (SszType.sized_of_countsBounded (by decide) (transactions xs))
  exact ⟨r, by simp only [ssz_types.variable_list.TreeHash.tree_hash_root.U1048576, ↓reduceDIte, cast_eq, run], hash⟩

theorem withdrawals_root_ok (xs : ssz_types.variable_list.VariableList.U16 types.withdrawal.withdrawal.Withdrawal) :
    ∃ r, ssz_types.variable_list.TreeHash.tree_hash_root.U16 xs = ok r ∧
      SszType.hashTreeRoot (StateAbs.withdrawals xs) = .ok (root r) := by
  obtain ⟨r, run, hash⟩ := treeRoot_total (SszType.sized_of_countsBounded (by decide) (StateAbs.withdrawals xs))
  exact ⟨r, by simp only [ssz_types.variable_list.TreeHash.tree_hash_root.U16, ↓reduceDIte, cast_eq, run], hash⟩

theorem to_execution_payload_header_ok (payload : types.execution.payload.FullPayloadFulu) :
    ∃ header, types.execution.payload.ExecPayload.to_execution_payload_header.FullPayloadRef (.Fulu payload) =
        ok (.Fulu header) ∧
      (StateAbs.payload payload.execution_payload).header = .ok (payloadHeader header) := by
  obtain ⟨tx, txRun, txHash⟩ := transactions_root_ok payload.execution_payload.transactions
  obtain ⟨wd, wdRun, wdHash⟩ := withdrawals_root_ok payload.execution_payload.withdrawals
  refine ⟨{
    parent_hash := payload.execution_payload.parent_hash
    fee_recipient := payload.execution_payload.fee_recipient
    state_root := payload.execution_payload.state_root
    receipts_root := payload.execution_payload.receipts_root
    logs_bloom := payload.execution_payload.logs_bloom
    prev_randao := payload.execution_payload.prev_randao
    block_number := payload.execution_payload.block_number
    gas_limit := payload.execution_payload.gas_limit
    gas_used := payload.execution_payload.gas_used
    timestamp := payload.execution_payload.timestamp
    extra_data := payload.execution_payload.extra_data
    base_fee_per_gas := payload.execution_payload.base_fee_per_gas
    block_hash := payload.execution_payload.block_hash
    transactions_root := tx
    withdrawals_root := wd
    blob_gas_used := payload.execution_payload.blob_gas_used
    excess_blob_gas := payload.execution_payload.excess_blob_gas }, ?_, ?_⟩
  rotate_left
  · have there : Fork.shapella ≤ Fork.fusaka := by decide
    simp only [ExecutionPayload.header, StateAbs.payload, txHash, wdHash, there, ↓reduceDIte]
    rfl
  · simp only [types.execution.payload.ExecPayload.to_execution_payload_header.FullPayloadRef,
      types.execution.payload.ExecPayload.to_execution_payload_header.FullPayloadFulu,
      types.execution.execution_payload_header.From.from.ExecutionPayloadHeaderFulu_ExecutionPayloadFulu,
      ssz_types.fixed_vector.Clone.clone.U256, ssz_types.variable_list.Clone.clone.U32, bind_ok, txRun, wdRun]

end LeanLh.Refines
