module

public import LeanLh.Refines.Operations.Keys
public import LeanLh.Refines.Slots.BlockDefs
public import EthLib.Consensus.Transition.Operations

/-!
# `verify_operation_list_lengths`

At Gloas Lighthouse checks the lengths of the lists of a block before any operation. The types of these lists have the same
limits, in Lighthouse and in the spec, so the check accepts. The limit on the deposits is 0.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs lean_entry

variable {f : Live}

namespace BodyOf

/-- The deposits of the eth1 chain in a block. -/
def deposits : {f : Live} → BodyOf f → Slice types.deposit.deposit.Deposit
  | .fulu, b => (types.block.beacon_block_body.BeaconBlockBodyFulu.deposits b).vec.deref
  | .gloas, b => (types.block.beacon_block_body.BeaconBlockBodyGloas.deposits b).vec.deref

/-- The voluntary exits of a block. -/
def exits : {f : Live} → BodyOf f → Slice types.exit.signed_voluntary_exit.SignedVoluntaryExit
  | .fulu, b => (types.block.beacon_block_body.BeaconBlockBodyFulu.voluntary_exits b).vec.deref
  | .gloas, b => (types.block.beacon_block_body.BeaconBlockBodyGloas.voluntary_exits b).vec.deref

/-- The changes of BLS credentials of a block. -/
def changes : {f : Live} → BodyOf f → Slice types.execution.signed_bls_to_execution_change.SignedBlsToExecutionChange
  | .fulu, b => (types.block.beacon_block_body.BeaconBlockBodyFulu.bls_to_execution_changes b).vec.deref
  | .gloas, b => (types.block.beacon_block_body.BeaconBlockBodyGloas.bls_to_execution_changes b).vec.deref

end BodyOf

/-- The code reads the deposits as `&deposits[..]`. -/
theorem deposits_slice (body : BodyOf f) :
    types.block.beacon_block_body.BeaconBlockBodyRef.deposits body.ref = ok body.deposits := by
  cases f <;> exact dif_pos ⟨rfl, rfl⟩

/-! The lists of the spec's body. -/

theorem BodyOf.abs_deposits (body : BodyOf f) :
    body.abs.deposits.data = (body.deposits.val.map deposit).toArray := by
  cases f <;> simp [BodyOf.abs, BodyOf.deposits, bodyFulu, bodyGloas, boundedForkVec, boundedVec, beforeVec, progressiveVec,
    Serialization.Ssz.ForkList.ofSszList, alloc.vec.Vec.deref]

theorem BodyOf.abs_exits (body : BodyOf f) :
    body.abs.voluntaryExits.data = (body.exits.val.map signedVoluntaryExit).toArray := by
  cases f <;> simp [BodyOf.abs, BodyOf.exits, bodyFulu, bodyGloas, boundedForkVec, boundedVec, beforeVec, progressiveVec,
    Serialization.Ssz.ForkList.ofSszList, alloc.vec.Vec.deref]

theorem BodyOf.abs_changes (body : BodyOf f) (capella) :
    (body.abs.blsToExecutionChanges capella).data = (body.changes.val.map signedBlsChange).toArray := by
  cases f <;> simp [BodyOf.abs, BodyOf.changes, bodyFulu, bodyGloas, boundedForkVec, boundedVec, beforeVec, progressiveVec,
    Serialization.Ssz.ForkList.ofSszList, alloc.vec.Vec.deref]

namespace Operations

/-- The limits on the lists of a block at Gloas. -/
structure WithinLimits (body : BodyOf .gloas) : Prop where
  proposerSlashings : body.proposerSlashings.val.length ≤ 16
  attesterSlashings : body.attesterSlashings.length ≤ 1
  attestations : body.attestations.length ≤ 8
  deposits : body.deposits.val = []
  exits : body.exits.val.length ≤ 16
  changes : body.changes.val.length ≤ 16
  payloadVotes : body.payloadVotes.length ≤ 4

theorem deref_len {T : Type} {N : Nat} (xs : Model.BoundedVec N T) : xs.vec.deref.val.length ≤ N := by
  simpa [alloc.vec.Vec.deref] using xs.len_le

/-- A block of Gloas has no deposit. -/
theorem no_deposits (body : BodyOf .gloas) : body.deposits.val = [] :=
  List.eq_nil_of_length_eq_zero (Nat.le_zero.mp (deref_len (types.block.beacon_block_body.BeaconBlockBodyGloas.deposits body)))

/-- The types of the lists give the limits. -/
theorem withinLimits (body : BodyOf .gloas) : WithinLimits body where
  proposerSlashings := deref_len (types.block.beacon_block_body.BeaconBlockBodyGloas.proposer_slashings body)
  attesterSlashings := (types.block.beacon_block_body.BeaconBlockBodyGloas.attester_slashings body).len_le
  attestations := (types.block.beacon_block_body.BeaconBlockBodyGloas.attestations body).len_le
  deposits := no_deposits body
  exits := deref_len (types.block.beacon_block_body.BeaconBlockBodyGloas.voluntary_exits body)
  changes := deref_len (types.block.beacon_block_body.BeaconBlockBodyGloas.bls_to_execution_changes body)
  payloadVotes := (types.block.beacon_block_body.BeaconBlockBodyGloas.payload_attestations body).len_le

/-- The loop over the checks: each length must be within its limit. -/
theorem lengths_loop (checks : List (Str × Usize × Usize)) :
    if ∀ c ∈ checks, c.2.1 ≤ c.2.2 then
      state_processing.per_block_processing.process_operations.verify_operation_list_lengths_loop ⟨checks⟩ = ok (.Ok ())
    else ∃ e, state_processing.per_block_processing.process_operations.verify_operation_list_lengths_loop ⟨checks⟩ =
      ok (.Err e) := by
  induction checks with
  | nil =>
    simp only [List.not_mem_nil, false_implies, implies_true, ↓reduceIte,
      state_processing.per_block_processing.process_operations.verify_operation_list_lengths_loop]
    rw [loop.eq_1]
    simp only [state_processing.per_block_processing.process_operations.verify_operation_list_lengths_loop.body,
      core.array.iter.IntoIter.Insts.CoreIterTraitsIteratorIterator.next, lh]
  | cons c cs ih =>
    obtain ⟨kind, length, max⟩ := c
    simp only [state_processing.per_block_processing.process_operations.verify_operation_list_lengths_loop] at ih ⊢
    rw [loop.eq_1]
    simp only [state_processing.per_block_processing.process_operations.verify_operation_list_lengths_loop.body,
      core.array.iter.IntoIter.Insts.CoreIterTraitsIteratorIterator.next, lh, List.forall_mem_cons]
    by_cases fits : length ≤ max
    · simp only [fits, true_and, ↓reduceIte, lh]
      exact ih
    · simp only [fits, false_and, ↓reduceIte, lh]
      exact ⟨_, rfl⟩

/-- The checks that the code makes: a name, a length and the limit. -/
def lengthChecks (body : BodyOf .gloas) : List (Str × Usize × Usize) :=
  [(toStr "proposer_slashings", Slice.len body.proposerSlashings, Usize.ofNat (2 * 8 + 0)),
    (toStr "attester_slashings", (types.block.beacon_block_body.BeaconBlockBodyGloas.attester_slashings body).vec.len,
      Usize.ofNat (2 * 0 + 1)),
    (toStr "attestations", (types.block.beacon_block_body.BeaconBlockBodyGloas.attestations body).vec.len,
      Usize.ofNat (2 * 4 + 0)),
    (toStr "deposits", Slice.len body.deposits, 0#usize),
    (toStr "voluntary_exits", Slice.len body.exits, Usize.ofNat (2 * 8 + 0)),
    (toStr "bls_to_execution_changes", Slice.len body.changes, Usize.ofNat (2 * 8 + 0)),
    (toStr "payload_attestations", (types.block.beacon_block_body.BeaconBlockBodyGloas.payload_attestations body).vec.len,
      Usize.ofNat (2 * 2 + 0))]

theorem lengthChecks_iff (body : BodyOf .gloas) : (∀ c ∈ lengthChecks body, c.2.1 ≤ c.2.2) ↔ WithinLimits body := by
  have none : body.deposits.val = [] ↔ body.deposits.val.length ≤ 0 := by
    rw [Nat.le_zero, List.length_eq_zero_iff]
  simp only [lengthChecks, List.forall_mem_cons, List.not_mem_nil, false_implies, implies_true, and_true]
  have vec {T : Type} (v : alloc.vec.Vec T) (n : Usize) : v.len ≤ n ↔ v.val.length ≤ n.val := by
    constructor <;> intro <;> scalar_tac
  have slice {T : Type} (v : Slice T) (n : Usize) : v.len ≤ n ↔ v.val.length ≤ n.val := by
    constructor <;> intro <;> scalar_tac
  rw [slice, slice, slice, slice, vec, vec, vec]
  have few : (Usize.ofNat (2 * 8 + 0)).val = 16 ∧ (Usize.ofNat (2 * 0 + 1)).val = 1 ∧ (Usize.ofNat (2 * 4 + 0)).val = 8 ∧
      (Usize.ofNat (2 * 2 + 0)).val = 4 ∧ (0#usize : Usize).val = 0 := by
    refine ⟨?_, ?_, ?_, ?_, ?_⟩ <;> scalar_tac
  rw [few.1, few.2.1, few.2.2.1, few.2.2.2.1, few.2.2.2.2]
  exact ⟨fun ⟨a, b, c, d, e, g, h⟩ => ⟨a, b, c, none.mpr d, e, g, h⟩,
    fun ⟨a, b, c, d, e, g, h⟩ => ⟨a, b, c, none.mp d, e, g, h⟩⟩

/-- The code accepts the lengths. -/
theorem verify_operation_list_lengths_ok (body : BodyOf .gloas) :
    state_processing.per_block_processing.process_operations.verify_operation_list_lengths body.ref = ok (.Ok ()) := by
  have read := deposits_slice body
  simp only [BodyOf.ref] at read
  have built : state_processing.per_block_processing.process_operations.verify_operation_list_lengths body.ref =
      state_processing.per_block_processing.process_operations.verify_operation_list_lengths_loop ⟨lengthChecks body⟩ := by
    simp only [state_processing.per_block_processing.process_operations.verify_operation_list_lengths, BodyOf.ref, read,
      types.block.beacon_block_body.BeaconBlockBodyRef.proposer_slashings, types.core.list_ref.ListRef.len.U16,
      types.core.list_ref.ListRef.as_slice.U16, types.core.list_ref.From.from.U16.ListRef_U16_ProgressiveVariableList_U16,
      ssz_types.progressive_variable_list.Deref.deref.U16, ssz_types.progressive_variable_list.ProgressiveVariableList.len.U1,
      ssz_types.progressive_variable_list.ProgressiveVariableList.len.U8,
      ssz_types.progressive_variable_list.ProgressiveVariableList.len.U4,
      state_processing.per_block_processing.process_operations.verify_operation_list_lengths.closure.Insts.CoreOpsFunctionFnOnceTupleU16SignedBlsToExecutionChangeUsize.call_once,
      state_processing.per_block_processing.process_operations.verify_operation_list_lengths.closure_1.Insts.CoreOpsFunctionFnOnceTupleU4PayloadAttestationUsize.call_once,
      typenum.uint.Unsigned.to_usize.U8_U0, typenum.uint.Unsigned.to_usize.U0_U1, typenum.uint.Unsigned.to_usize.U4_U0,
      typenum.uint.Unsigned.to_usize.U2_U0, Array.Insts.CoreIterTraitsCollectIntoIteratorTIntoIter.into_iter,
      types.block.beacon_block_body.BeaconBlockBodyRef.attester_slashings_len,
      types.block.beacon_block_body.BeaconBlockBodyRef.attestations_len,
      types.block.beacon_block_body.BeaconBlockBodyRef.voluntary_exits,
      types.block.beacon_block_body.BeaconBlockBodyRef.bls_to_execution_changes,
      types.block.beacon_block_body.BeaconBlockBodyRef.payload_attestations, core.result.Result.unwrap_or, lh]
    rfl
  have run := lengths_loop (lengthChecks body)
  rw [ite_eq_left ((lengthChecks_iff body).mpr (withinLimits body))] at run
  exact built.trans run

end Operations

end LeanLh.Refines
