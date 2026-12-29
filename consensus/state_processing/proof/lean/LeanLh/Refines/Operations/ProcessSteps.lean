module

public import LeanLh.Refines.Operations.ListLengths
public import LeanLh.Refines.Attestations.Basics

/-!
# The code of `process_operations` as steps

`process_operations_eq` writes the function as the check of the lengths, the six steps that both forks have
(`sharedCode`), and the last step of each fork (`lastCode`).
-/

@[expose] public noncomputable section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs lean_entry

variable {f : Live}

namespace Operations

/-- What `process_operations` returns: the result, the state and the context. -/
abbrev Outcome := core.result.Result Unit state_processing.per_block_processing.errors.BlockProcessingError ×
  types.state.beacon_state.BeaconState × state_processing.consensus_context.ConsensusContext

/-- The translation calls `bind` itself. -/
theorem bind_eq {α β : Type} (run : Result α) (k : α → Result β) : (run >>= k) = Aeneas.Std.bind run k := rfl

theorem bind_same {α β : Type} {run : Result α} {k k' : α → Result β} (h : ∀ x, k x = k' x) :
    Aeneas.Std.bind run k = Aeneas.Std.bind run k' := by
  rw [show k = k' from funext h]

/-- `?` on a result: go on with the value, or return the error. -/
theorem branch_bind {T E β : Type} (r : core.result.Result T E)
    (k : core.ops.control_flow.ControlFlow (core.result.Result Never E) T → Result β) :
    Aeneas.Std.bind (core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r) k =
      match r with
      | .Ok x => k (.Continue x)
      | .Err e => k (.Break (.Err e)) := by
  cases r <;> simp only [lh]

/-- The deposits. A block of Heze has none. -/
def depositsCode (spec : types.core.chain_spec.ChainSpec) (body : BodyOf f) (state : types.state.beacon_state.BeaconState) :
    Result (core.result.Result Unit state_processing.per_block_processing.errors.BlockProcessingError ×
      types.state.beacon_state.BeaconState) :=
  types.state.beacon_state.BeaconState.fork_name_unchecked state >>= fun fork =>
  types.fork.fork_name.ForkName.heze_enabled fork >>= fun heze =>
  if heze then ok (.Ok (), state)
  else state_processing.per_block_processing.process_operations.process_deposits state body.deposits spec

theorem depositsCode_eq (spec : types.core.chain_spec.ChainSpec) (body : BodyOf f) (v : View f) :
    depositsCode spec body v.state =
      state_processing.per_block_processing.process_operations.process_deposits v.state body.deposits spec := by
  simp only [depositsCode, Attestations.fork_name_eq, Registry.heze_enabled_eq, lh, Bool.false_eq_true, ↓reduceIte]

/-- The steps of both forks, then `next`. -/
def sharedCode (spec : types.core.chain_spec.ChainSpec) (parent_slot : Option types.core.slot_epoch.Slot)
    (body : BodyOf f) (state : types.state.beacon_state.BeaconState)
    (ctxt : state_processing.consensus_context.ConsensusContext)
    (next : types.state.beacon_state.BeaconState → state_processing.consensus_context.ConsensusContext → Result Outcome) :
    Result Outcome :=
  state_processing.per_block_processing.process_operations.process_proposer_slashings state body.proposerSlashings .True
    ctxt spec >>= fun (r, state, ctxt) => match r with
  | .Err e => ok (.Err e, state, ctxt)
  | .Ok _ =>
  types.block.beacon_block_body.BeaconBlockBodyRef.attester_slashings body.ref >>= fun slashings =>
  state_processing.per_block_processing.process_operations.process_attester_slashings alloc.alloc.Global
    (core.iter.traits.iterator.IteratorVecIntoIter types.slashing.attester_slashing.AttesterSlashingRef) state slashings
    .True ctxt spec >>= fun (r, state, ctxt) => match r with
  | .Err e => ok (.Err e, state, ctxt)
  | .Ok _ =>
  state_processing.per_block_processing.process_operations.process_attestations state body.ref .True parent_slot ctxt
    spec >>= fun (r, state, ctxt) => match r with
  | .Err e => ok (.Err e, state, ctxt)
  | .Ok _ =>
  depositsCode spec body state >>=
    fun (r, state) => match r with
  | .Err e => ok (.Err e, state, ctxt)
  | .Ok _ =>
  state_processing.per_block_processing.process_operations.process_exits state body.exits .True spec >>=
    fun (r, state) => match r with
  | .Err e => ok (.Err e, state, ctxt)
  | .Ok _ =>
  state_processing.per_block_processing.process_operations.process_bls_to_execution_changes state body.changes .True
    spec >>= fun (r, state) => match r with
  | .Err e => ok (.Err e, state, ctxt)
  | .Ok _ => next state ctxt

/-- The payload attestations, the last step at Gloas. -/
def payloadVotesCode (spec : types.core.chain_spec.ChainSpec)
    (votes : ssz_types.progressive_variable_list.ProgressiveVariableList.U4 types.attestation.payload_attestation.PayloadAttestation)
    (state : types.state.beacon_state.BeaconState) (ctxt : state_processing.consensus_context.ConsensusContext) :
    Result Outcome :=
  state_processing.per_block_processing.process_operations.process_payload_attestations
    (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator types.attestation.payload_attestation.PayloadAttestation)
    state ⟨votes.vec.deref, 0⟩ .True ctxt spec >>= fun (r, state, ctxt) => match r with
  | .Err e => ok (.Err e, state, ctxt)
  | .Ok _ => ok (.Ok (), state, ctxt)

/-- The requests of the execution layer, the last step at Fulu. -/
def requestsCode (spec : types.core.chain_spec.ChainSpec)
    (requests : types.execution.execution_requests.ExecutionRequestsElectra) (state : types.state.beacon_state.BeaconState)
    (ctxt : state_processing.consensus_context.ConsensusContext) : Result Outcome :=
  types.state.beacon_state.BeaconState.update_pubkey_cache state >>= fun (r, state) => match r with
  | .Err e => ok (.Err (.BeaconStateError e), state, ctxt)
  | .Ok _ =>
  state_processing.per_block_processing.process_operations.process_deposit_requests state requests.deposits.vec.deref
    spec >>= fun (r, state) => match r with
  | .Err e => ok (.Err e, state, ctxt)
  | .Ok _ =>
  state_processing.per_block_processing.process_operations.process_withdrawal_requests state
    requests.withdrawals.vec.deref spec >>= fun (r, state) => match r with
  | .Err e => ok (.Err e, state, ctxt)
  | .Ok _ =>
  state_processing.per_block_processing.process_operations.process_consolidation_requests state
    requests.consolidations.vec.deref spec >>= fun (r, state) => match r with
  | .Err e => ok (.Err e, state, ctxt)
  | .Ok _ => ok (.Ok (), state, ctxt)

/-- The last step, for the fork that the state has. The arms for another fork than the one of the block do not run. -/
def lastCode (spec : types.core.chain_spec.ChainSpec) : {f : Live} → BodyOf f → types.state.beacon_state.BeaconState →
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
      payloadVotesCode spec (types.block.beacon_block_body.BeaconBlockBodyGloas.payload_attestations body) state ctxt
    else types.fork.fork_name.ForkName.electra_enabled fork >>= fun electra =>
      if electra then
        types.state.beacon_state.BeaconState.update_pubkey_cache state >>= fun (r, state) => match r with
        | .Err e => ok (.Err (.BeaconStateError e), state, ctxt)
        | .Ok _ => ok (.Err (.BeaconStateError .IncorrectStateVariant), state, ctxt)
      else ok (.Ok (), state, ctxt)

theorem process_operations_fulu (spec : types.core.chain_spec.ChainSpec) (parent_slot : Option types.core.slot_epoch.Slot)
    (body : types.block.beacon_block_body.BeaconBlockBodyFulu) (v : View .fulu) (ctxt : state_processing.consensus_context.ConsensusContext) :
    state_processing.per_block_processing.process_operations.process_operations v.state (.Fulu body) .True parent_slot
      ctxt spec = sharedCode (f := .fulu) spec parent_slot body v.state ctxt (lastCode (f := .fulu) spec body) := by
  have fulu : types.fork.fork_name.ForkName.gloas_enabled .Fulu = ok false :=
    Attestations.gloas_enabled_eq (f := .fulu)
  have read : types.block.beacon_block_body.BeaconBlockBodyRef.deposits (.Fulu body) = ok body.deposits.vec.deref :=
    deposits_slice (f := .fulu) body
  simp only [state_processing.per_block_processing.process_operations.process_operations, sharedCode, depositsCode, lastCode, requestsCode,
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

theorem process_operations_gloas (spec : types.core.chain_spec.ChainSpec) (parent_slot : Option types.core.slot_epoch.Slot)
    (body : types.block.beacon_block_body.BeaconBlockBodyGloas) (v : View .gloas) (ctxt : state_processing.consensus_context.ConsensusContext)
    (checked : state_processing.per_block_processing.process_operations.verify_operation_list_lengths (.Gloas body) =
      ok (.Ok ())) :
    state_processing.per_block_processing.process_operations.process_operations v.state (.Gloas body) .True parent_slot
      ctxt spec = sharedCode (f := .gloas) spec parent_slot body v.state ctxt (lastCode (f := .gloas) spec body) := by
  have gloas : types.fork.fork_name.ForkName.gloas_enabled .Gloas = ok true :=
    Attestations.gloas_enabled_eq (f := .gloas)
  have read : types.block.beacon_block_body.BeaconBlockBodyRef.deposits (.Gloas body) = ok body.deposits.vec.deref :=
    deposits_slice (f := .gloas) body
  simp only [state_processing.per_block_processing.process_operations.process_operations, sharedCode, depositsCode, lastCode,
    bind_eq, branch_bind, Attestations.fork_name_eq, gloas, checked, ↓reduceIte,
    read, BodyOf.ref, BodyOf.deposits, BodyOf.proposerSlashings, BodyOf.exits, BodyOf.changes, types.block.beacon_block_body.BeaconBlockBodyRef.proposer_slashings,
    types.block.beacon_block_body.BeaconBlockBodyRef.voluntary_exits,
    types.block.beacon_block_body.BeaconBlockBodyRef.bls_to_execution_changes,
    types.block.beacon_block_body.BeaconBlockBodyRef.payload_attestations,
    types.block.beacon_block_body.BeaconBlockBodyRef.execution_requests, types.core.list_ref.ListRef.to_cow_slice.U16,
    types.core.list_ref.ListRef.as_slice.U16, types.core.list_ref.From.from.U16.ListRef_U16_ProgressiveVariableList_U16,
    ssz_types.progressive_variable_list.Deref.deref.U16, ssz_types.progressive_variable_list.Deref.deref.U4, payloadVotesCode, core.slice.Slice.iter,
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

theorem process_operations_long (spec : types.core.chain_spec.ChainSpec) (parent_slot : Option types.core.slot_epoch.Slot)
    (body : types.block.beacon_block_body.BeaconBlockBodyGloas) (v : View .gloas)
    (ctxt : state_processing.consensus_context.ConsensusContext) (e)
    (checked : state_processing.per_block_processing.process_operations.verify_operation_list_lengths (.Gloas body) =
      ok (.Err e)) :
    state_processing.per_block_processing.process_operations.process_operations v.state (.Gloas body) .True parent_slot
      ctxt spec = ok (.Err e, v.state, ctxt) := by
  have gloas : types.fork.fork_name.ForkName.gloas_enabled .Gloas = ok true :=
    Attestations.gloas_enabled_eq (f := .gloas)
  simp only [state_processing.per_block_processing.process_operations.process_operations, Attestations.fork_name_eq, gloas,
    checked, ↓reduceIte, lh]

theorem electra_enabled_fulu : types.fork.fork_name.ForkName.electra_enabled .Fulu = ok true := by
  simp only [types.fork.fork_name.ForkName.electra_enabled, core.cmp.PartialOrd.ge.trait_default,
    core.cmp.PartialOrd.ge.default, core.cmp.PartialOrd.ge_body, types.fork.fork_name.ForkName.Insts.CoreCmpPartialOrdForkName,
    types.fork.fork_name.ForkName.Insts.CoreCmpPartialOrdForkName.partial_cmp,
    types.fork.fork_name.ForkName.Insts.CoreCmpOrd.cmp, core.cmp.impls.OrdIsize.cmp, bind_ok, bind_tc_ok]
  simp [compare_gt_iff_gt, compare_eq_iff_eq, types.fork.fork_name.ForkName.read_discriminant]

theorem lastCode_fulu (spec : types.core.chain_spec.ChainSpec) (body : types.block.beacon_block_body.BeaconBlockBodyFulu)
    (v : View .fulu) (ctxt : state_processing.consensus_context.ConsensusContext) :
    lastCode (f := .fulu) spec body v.state ctxt = requestsCode spec body.execution_requests v.state ctxt := by
  have fulu : types.fork.fork_name.ForkName.gloas_enabled .Fulu = ok false :=
    Attestations.gloas_enabled_eq (f := .fulu)
  simp only [lastCode, Attestations.fork_name_eq, fulu, electra_enabled_fulu, lh, Bool.false_eq_true, ↓reduceIte]

theorem lastCode_gloas (spec : types.core.chain_spec.ChainSpec) (body : types.block.beacon_block_body.BeaconBlockBodyGloas)
    (v : View .gloas) (ctxt : state_processing.consensus_context.ConsensusContext) :
    lastCode (f := .gloas) spec body v.state ctxt = payloadVotesCode spec body.payload_attestations v.state ctxt := by
  have gloas : types.fork.fork_name.ForkName.gloas_enabled .Gloas = ok true :=
    Attestations.gloas_enabled_eq (f := .gloas)
  simp only [lastCode, Attestations.fork_name_eq, gloas, lh, ↓reduceIte]

end Operations

end LeanLh.Refines
