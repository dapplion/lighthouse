module

public import LeanLh.Refines.Bulk.UncheckedAttestations
public import LeanLh.Refines.Bulk.UncheckedExits
public import LeanLh.Refines.Bulk.UncheckedPayloadVotes
public import LeanLh.Refines.Operations.Process

/-!
# The code of `process_operations` as steps, for each `VerifySignatures`

`Operations/ProcessSteps.lean` has the same steps for `.True` alone (`sharedCode`, `payloadVotesCode`, `lastCode`).
-/

@[expose] public noncomputable section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Operations
open state_processing.per_block_processing

variable {f : Live}

/-- The steps of both forks, then `next`. -/
def sharedWith (verify : VerifySignatures) (spec : types.core.chain_spec.ChainSpec) (parent_slot : Option types.core.slot_epoch.Slot)
    (body : BodyOf f) (state : types.state.beacon_state.BeaconState)
    (ctxt : state_processing.consensus_context.ConsensusContext)
    (next : types.state.beacon_state.BeaconState → state_processing.consensus_context.ConsensusContext → Result Outcome) :
    Result Outcome :=
  state_processing.per_block_processing.process_operations.process_proposer_slashings state body.proposerSlashings verify
    ctxt spec >>= fun (r, state, ctxt) => match r with
  | .Err e => ok (.Err e, state, ctxt)
  | .Ok _ =>
  types.block.beacon_block_body.BeaconBlockBodyRef.attester_slashings body.ref >>= fun slashings =>
  state_processing.per_block_processing.process_operations.process_attester_slashings alloc.alloc.Global
    (core.iter.traits.iterator.IteratorVecIntoIter types.slashing.attester_slashing.AttesterSlashingRef) state slashings
    verify ctxt spec >>= fun (r, state, ctxt) => match r with
  | .Err e => ok (.Err e, state, ctxt)
  | .Ok _ =>
  state_processing.per_block_processing.process_operations.process_attestations state body.ref verify parent_slot ctxt
    spec >>= fun (r, state, ctxt) => match r with
  | .Err e => ok (.Err e, state, ctxt)
  | .Ok _ =>
  depositsCode spec body state >>=
    fun (r, state) => match r with
  | .Err e => ok (.Err e, state, ctxt)
  | .Ok _ =>
  state_processing.per_block_processing.process_operations.process_exits state body.exits verify spec >>=
    fun (r, state) => match r with
  | .Err e => ok (.Err e, state, ctxt)
  | .Ok _ =>
  state_processing.per_block_processing.process_operations.process_bls_to_execution_changes state body.changes verify
    spec >>= fun (r, state) => match r with
  | .Err e => ok (.Err e, state, ctxt)
  | .Ok _ => next state ctxt

/-- The payload attestations, the last step at Gloas. -/
def votesWith (verify : VerifySignatures) (spec : types.core.chain_spec.ChainSpec)
    (votes : ssz_types.progressive_variable_list.ProgressiveVariableList.U4 types.attestation.payload_attestation.PayloadAttestation)
    (state : types.state.beacon_state.BeaconState) (ctxt : state_processing.consensus_context.ConsensusContext) :
    Result Outcome :=
  state_processing.per_block_processing.process_operations.process_payload_attestations
    (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator types.attestation.payload_attestation.PayloadAttestation)
    state ⟨votes.vec.deref, 0⟩ verify ctxt spec >>= fun (r, state, ctxt) => match r with
  | .Err e => ok (.Err e, state, ctxt)
  | .Ok _ => ok (.Ok (), state, ctxt)

/-- The last step, for the fork that the state has. The arms for another fork than the one of the block do not run. -/
def lastWith (verify : VerifySignatures) (spec : types.core.chain_spec.ChainSpec) : {f : Live} → BodyOf f → types.state.beacon_state.BeaconState →
    state_processing.consensus_context.ConsensusContext → Result Outcome
  | .fulu, body, state, ctxt =>
    types.state.beacon_state.BeaconState.fork_name_unchecked state >>= fun fork =>
    types.fork.fork_name.ForkName.gloas_enabled fork >>= fun gloas =>
    if gloas then ok (.Err (.BeaconStateError .IncorrectStateVariant), state, ctxt)
    else types.fork.fork_name.ForkName.electra_enabled fork >>= fun electra =>
      if electra then
        requestsCode spec (types.block.beacon_block_body.BeaconBlockBodyFulu.execution_requests body) state ctxt
      else ok (.Ok (), state, ctxt)
  | .gloas, body, state, ctxt =>
    types.state.beacon_state.BeaconState.fork_name_unchecked state >>= fun fork =>
    types.fork.fork_name.ForkName.gloas_enabled fork >>= fun gloas =>
    if gloas then
      votesWith verify spec (types.block.beacon_block_body.BeaconBlockBodyGloas.payload_attestations body) state ctxt
    else types.fork.fork_name.ForkName.electra_enabled fork >>= fun electra =>
      if electra then
        types.state.beacon_state.BeaconState.update_pubkey_cache state >>= fun (r, state) => match r with
        | .Err e => ok (.Err (.BeaconStateError e), state, ctxt)
        | .Ok _ => ok (.Err (.BeaconStateError .IncorrectStateVariant), state, ctxt)
      else ok (.Ok (), state, ctxt)

theorem process_operations_with_fulu (verify : VerifySignatures) (spec : types.core.chain_spec.ChainSpec) (parent_slot : Option types.core.slot_epoch.Slot)
    (body : types.block.beacon_block_body.BeaconBlockBodyFulu) (v : View .fulu) (ctxt : state_processing.consensus_context.ConsensusContext) :
    state_processing.per_block_processing.process_operations.process_operations v.state (.Fulu body) verify parent_slot
      ctxt spec = sharedWith (f := .fulu) verify spec parent_slot body v.state ctxt (lastWith (f := .fulu) verify spec body) := by
  have fulu : types.fork.fork_name.ForkName.gloas_enabled .Fulu = ok false :=
    Attestations.gloas_enabled_eq (f := .fulu)
  have read : types.block.beacon_block_body.BeaconBlockBodyRef.deposits (.Fulu body) = ok body.deposits.vec.deref :=
    deposits_slice (f := .fulu) body
  simp only [state_processing.per_block_processing.process_operations.process_operations, sharedWith, depositsCode, lastWith, requestsCode,
    bind_eq, branch_bind, Attestations.fork_name_eq, fulu, Bool.false_eq_true, ↓reduceIte,
    read, BodyOf.ref, BodyOf.deposits, BodyOf.proposerSlashings, BodyOf.exits, BodyOf.changes, types.block.beacon_block_body.BeaconBlockBodyRef.proposer_slashings,
    types.block.beacon_block_body.BeaconBlockBodyRef.voluntary_exits,
    types.block.beacon_block_body.BeaconBlockBodyRef.bls_to_execution_changes,
    types.block.beacon_block_body.BeaconBlockBodyRef.payload_attestations,
    types.block.beacon_block_body.BeaconBlockBodyRef.execution_requests, types.core.list_ref.ListRef.to_cow_slice.U16,
    types.core.list_ref.ListRef.as_slice.U16, types.core.list_ref.From.from.U16.ListRef_U16_VariableList_U16,
    ssz_types.variable_list.Deref.deref.U16, ssz_types.variable_list.Deref.deref.U8192, ssz_types.variable_list.Deref.deref.U2,
    alloc.borrow.Cow.Insts.CoreOpsDerefDeref.deref, lh]
  refine bind_same fun x => ?_
  obtain ⟨_ | e, s, c⟩ := x <;> simp only [uncurry_apply_pair]
  refine bind_same fun x => ?_
  refine bind_same fun x => ?_
  obtain ⟨_ | e, s, c⟩ := x <;> simp only [uncurry_apply_pair]
  refine bind_same fun x => ?_
  obtain ⟨_ | e, s, c⟩ := x <;> simp only [Std.bind_assoc, lh]
  refine bind_same fun fork => ?_
  refine bind_same fun heze => ?_
  cases heze <;> simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_assoc, lh]
  refine bind_same fun x => ?_
  obtain ⟨_ | e, s⟩ := x <;> simp only [Std.bind_assoc, lh]
  all_goals
    refine bind_same fun x => ?_
    obtain ⟨_ | e, s⟩ := x <;> simp only [Std.bind_assoc, lh]
    refine bind_same fun x => ?_
    obtain ⟨_ | e, s⟩ := x <;> simp only [Std.bind_assoc, lh]
    refine bind_same fun fork => ?_
    refine bind_same fun gloas => ?_
    cases gloas <;> simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_assoc, lh]
    refine bind_same fun electra => ?_
    cases electra <;> simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_assoc, lh]
    refine bind_same fun x => ?_
    obtain ⟨_ | e, s⟩ := x <;> simp only [Std.bind_assoc, lh]
    refine bind_same fun x => ?_
    obtain ⟨_ | e, s⟩ := x <;> simp only [Std.bind_assoc, lh]
    refine bind_same fun x => ?_
    obtain ⟨_ | e, s⟩ := x <;> simp only [Std.bind_assoc, lh]
    refine bind_same fun x => ?_
    obtain ⟨_ | e, s⟩ := x <;> simp only [Std.bind_assoc, lh]

theorem process_operations_with_gloas (verify : VerifySignatures) (spec : types.core.chain_spec.ChainSpec) (parent_slot : Option types.core.slot_epoch.Slot)
    (body : types.block.beacon_block_body.BeaconBlockBodyGloas) (v : View .gloas) (ctxt : state_processing.consensus_context.ConsensusContext)
    (checked : state_processing.per_block_processing.process_operations.verify_operation_list_lengths (.Gloas body) =
      ok (.Ok ())) :
    state_processing.per_block_processing.process_operations.process_operations v.state (.Gloas body) verify parent_slot
      ctxt spec = sharedWith (f := .gloas) verify spec parent_slot body v.state ctxt (lastWith (f := .gloas) verify spec body) := by
  have gloas : types.fork.fork_name.ForkName.gloas_enabled .Gloas = ok true :=
    Attestations.gloas_enabled_eq (f := .gloas)
  have read : types.block.beacon_block_body.BeaconBlockBodyRef.deposits (.Gloas body) = ok body.deposits.vec.deref :=
    deposits_slice (f := .gloas) body
  simp only [state_processing.per_block_processing.process_operations.process_operations, sharedWith, depositsCode, lastWith,
    bind_eq, branch_bind, Attestations.fork_name_eq, gloas, checked, ↓reduceIte,
    read, BodyOf.ref, BodyOf.deposits, BodyOf.proposerSlashings, BodyOf.exits, BodyOf.changes, types.block.beacon_block_body.BeaconBlockBodyRef.proposer_slashings,
    types.block.beacon_block_body.BeaconBlockBodyRef.voluntary_exits,
    types.block.beacon_block_body.BeaconBlockBodyRef.bls_to_execution_changes,
    types.block.beacon_block_body.BeaconBlockBodyRef.payload_attestations,
    types.block.beacon_block_body.BeaconBlockBodyRef.execution_requests, types.core.list_ref.ListRef.to_cow_slice.U16,
    types.core.list_ref.ListRef.as_slice.U16, types.core.list_ref.From.from.U16.ListRef_U16_ProgressiveVariableList_U16,
    ssz_types.progressive_variable_list.Deref.deref.U16, ssz_types.progressive_variable_list.Deref.deref.U4, votesWith, core.slice.Slice.iter,
    alloc.borrow.Cow.Insts.CoreOpsDerefDeref.deref, lh]
  refine bind_same fun x => ?_
  obtain ⟨_ | e, s, c⟩ := x <;> simp only [uncurry_apply_pair]
  refine bind_same fun x => ?_
  refine bind_same fun x => ?_
  obtain ⟨_ | e, s, c⟩ := x <;> simp only [uncurry_apply_pair]
  refine bind_same fun x => ?_
  obtain ⟨_ | e, s, c⟩ := x <;> simp only [Std.bind_assoc, lh]
  refine bind_same fun fork => ?_
  refine bind_same fun heze => ?_
  cases heze <;> simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_assoc, lh]
  refine bind_same fun x => ?_
  obtain ⟨_ | e, s⟩ := x <;> simp only [Std.bind_assoc, lh]
  all_goals
    refine bind_same fun x => ?_
    obtain ⟨_ | e, s⟩ := x <;> simp only [Std.bind_assoc, lh]
    refine bind_same fun x => ?_
    obtain ⟨_ | e, s⟩ := x <;> simp only [Std.bind_assoc, lh]
    refine bind_same fun fork => ?_
    refine bind_same fun gloas => ?_
    cases gloas <;> simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_assoc, lh]
    · refine bind_same fun electra => ?_
      cases electra <;> simp only [Bool.false_eq_true, ↓reduceIte, Std.bind_assoc, lh]
      refine bind_same fun x => ?_
      obtain ⟨_ | e, s⟩ := x <;> simp only [Std.bind_assoc, lh]
    · refine bind_same fun x => ?_
      obtain ⟨_ | e, s, c⟩ := x <;> simp only [Std.bind_assoc, lh]

theorem process_operations_with_long (verify : VerifySignatures) (spec : types.core.chain_spec.ChainSpec) (parent_slot : Option types.core.slot_epoch.Slot)
    (body : types.block.beacon_block_body.BeaconBlockBodyGloas) (v : View .gloas)
    (ctxt : state_processing.consensus_context.ConsensusContext) (e)
    (checked : state_processing.per_block_processing.process_operations.verify_operation_list_lengths (.Gloas body) =
      ok (.Err e)) :
    state_processing.per_block_processing.process_operations.process_operations v.state (.Gloas body) verify parent_slot
      ctxt spec = ok (.Err e, v.state, ctxt) := by
  have gloas : types.fork.fork_name.ForkName.gloas_enabled .Gloas = ok true :=
    Attestations.gloas_enabled_eq (f := .gloas)
  simp only [state_processing.per_block_processing.process_operations.process_operations, Attestations.fork_name_eq, gloas,
    checked, ↓reduceIte, lh]

theorem lastWith_fulu (verify : VerifySignatures) (spec : types.core.chain_spec.ChainSpec) (body : types.block.beacon_block_body.BeaconBlockBodyFulu)
    (v : View .fulu) (ctxt : state_processing.consensus_context.ConsensusContext) :
    lastWith (f := .fulu) verify spec body v.state ctxt = requestsCode spec body.execution_requests v.state ctxt := by
  have fulu : types.fork.fork_name.ForkName.gloas_enabled .Fulu = ok false :=
    Attestations.gloas_enabled_eq (f := .fulu)
  simp only [lastWith, Attestations.fork_name_eq, fulu, electra_enabled_fulu, lh, Bool.false_eq_true, ↓reduceIte]

theorem lastWith_gloas (verify : VerifySignatures) (spec : types.core.chain_spec.ChainSpec) (body : types.block.beacon_block_body.BeaconBlockBodyGloas)
    (v : View .gloas) (ctxt : state_processing.consensus_context.ConsensusContext) :
    lastWith (f := .gloas) verify spec body v.state ctxt = votesWith verify spec body.payload_attestations v.state ctxt := by
  have gloas : types.fork.fork_name.ForkName.gloas_enabled .Gloas = ok true :=
    Attestations.gloas_enabled_eq (f := .gloas)
  simp only [lastWith, Attestations.fork_name_eq, gloas, lh, ↓reduceIte]

end LeanLh.Refines.Bulk
