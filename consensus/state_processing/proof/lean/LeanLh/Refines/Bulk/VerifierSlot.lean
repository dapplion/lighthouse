module

public import LeanLh.Refines.Bulk.Verifier
public import LeanLh.Refines.Bulk.VerifierReads

/-!
# The bulk check at another slot of the same epoch

`verify_entire_block_at_slot` and `verify_body_at_slot`. There is no condition on the state or on the block: the two runs do the
same steps. The verifier keeps the state in a field, so the two verifiers are not equal. But the last step reads only the sets.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Signatures
open state_processing.per_block_processing state_processing.per_block_processing.signature_sets state_processing.consensus_context
open state_processing.per_block_processing.block_signature_verifier types.state.beacon_state types.block.beacon_block_body

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config} {v w : View f}

/-! ## Two runs with the same sets -/

theorem then_same {α β : Type} {run : Result α} {k k' : α → Result β} (h : ∀ x, k x = k' x) : (run >>= k) = (run >>= k') :=
  congrArg _ (funext h)

theorem apart {α β γ : Type} {run run' : Result α} {g g' : α → Result β} {k k' : β → Result γ}
    (h : (run >>= fun x => g x >>= k) = (run' >>= fun x => g' x >>= k')) : ((run >>= g) >>= k) = ((run' >>= g') >>= k') := by
  have one : ((run >>= g) >>= k) = (run >>= fun x => g x >>= k) := Std.bind_assoc run g k
  have two : ((run' >>= g') >>= k') = (run' >>= fun x => g' x >>= k') := Std.bind_assoc run' g' k'
  rw [one, two, h]

/-- The same for a part of the code that is followed by more code. -/
theorem after_same {α β γ : Type} {run : Result α} {g g' : α → Result β} {k k' : β → Result γ} (h : ∀ x, (g x >>= k) = (g' x >>= k')) :
    ((run >>= g) >>= k) = ((run >>= g') >>= k') := apart (then_same h)

/-- The same for a part inside two others. -/
theorem after_two {α β γ δ : Type} {run : Result α} {g g' : α → Result β} {m m' : β → Result γ} {k k' : γ → Result δ}
    (h : ∀ x, ((g x >>= m) >>= k) = ((g' x >>= m') >>= k')) : (((run >>= g) >>= m) >>= k) = (((run >>= g') >>= m') >>= k') := by
  have one : ((run >>= g) >>= m) = (run >>= fun x => g x >>= m) := Std.bind_assoc run g m
  have two : ((run >>= g') >>= m') = (run >>= fun x => g' x >>= m') := Std.bind_assoc run g' m'
  rw [one, two]
  exact after_same h

theorem ok_same {β γ : Type} {x x' : β} {k k' : β → Result γ} (h : k x = k' x') : (ok x >>= k) = (ok x' >>= k') := by
  have one : (ok x >>= k) = k x := bind_tc_ok ..
  have two : (ok x' >>= k') = k' x' := bind_tc_ok ..
  rw [one, two, h]

/-- The two runs give the same result and the same sets, or they both fail in the same way. One keeps the state `v`, and the
other keeps `w`. The rest of the code can then not tell them apart. -/
def Alike {α : Type} (v w : View f) (spec : types.core.chain_spec.ChainSpec) (run run' : Result (α × BlockSignatureVerifier)) : Prop :=
  ∀ {β : Type} (k k' : α × BlockSignatureVerifier → Result β),
    (∀ r sets, k (r, verifier v spec sets) = k' (r, verifier w spec sets)) → (run >>= k) = (run' >>= k')

/-- The same with a context. -/
def AlikeIn {α : Type} (v w : View f) (spec : types.core.chain_spec.ChainSpec)
    (run run' : Result (α × BlockSignatureVerifier × ConsensusContext)) : Prop :=
  ∀ {β : Type} (k k' : α × BlockSignatureVerifier × ConsensusContext → Result β),
    (∀ r sets ctxt, k (r, verifier v spec sets, ctxt) = k' (r, verifier w spec sets, ctxt)) → (run >>= k) = (run' >>= k')

theorem alike_then {α β γ : Type} {run run' : Result (α × BlockSignatureVerifier)} (alike : Alike v w spec run run')
    {g g' : α × BlockSignatureVerifier → Result β} {k k' : β → Result γ}
    (h : ∀ r sets, (g (r, verifier v spec sets) >>= k) = (g' (r, verifier w spec sets) >>= k')) :
    ((run >>= g) >>= k) = ((run' >>= g') >>= k') := apart (alike _ _ h)

theorem alikeIn_then {α β γ : Type} {run run' : Result (α × BlockSignatureVerifier × ConsensusContext)}
    (alike : AlikeIn v w spec run run') {g g' : α × BlockSignatureVerifier × ConsensusContext → Result β} {k k' : β → Result γ}
    (h : ∀ r sets ctxt, (g (r, verifier v spec sets, ctxt) >>= k) = (g' (r, verifier w spec sets, ctxt) >>= k')) :
    ((run >>= g) >>= k) = ((run' >>= g') >>= k') := apart (alike _ _ h)

/-! ## The parts with one set at most -/

theorem alike_proposal (h : SameReads v.state w.state) (block : BlockOf f) (r : Option B256) (i : Option U64)
    (sets : alloc.vec.Vec SignatureSet) :
    Alike v w spec (BlockSignatureVerifier.include_block_proposal Keys Copies Decodes (verifier v spec sets) block.signed r i)
      (BlockSignatureVerifier.include_block_proposal Keys Copies Decodes (verifier w spec sets) block.signed r i) := by
  intro β k k' same
  simp only [BlockSignatureVerifier.include_block_proposal, lh, verifier, h.proposal]
  refine after_same fun r => ?_
  cases r with
  | Ok set =>
    simp only [lh]
    exact after_same fun pss => ok_same (same _ pss.sets)
  | Err e =>
    obtain ⟨e', made⟩ := set_error e
    simp only [lh, made]
    exact same _ sets

theorem alike_randao (h : SameReads v.state w.state) (block : BlockOf f) (i : Option U64) (sets : alloc.vec.Vec SignatureSet) :
    Alike v w spec (BlockSignatureVerifier.include_randao_reveal Keys Copies Decodes (verifier v spec sets) block.signed i)
      (BlockSignatureVerifier.include_randao_reveal Keys Copies Decodes (verifier w spec sets) block.signed i) := by
  intro β k k' same
  simp only [BlockSignatureVerifier.include_randao_reveal, lh, verifier, h.randao]
  refine after_same fun r => ?_
  cases r with
  | Ok set =>
    simp only [lh]
    exact after_same fun pss => ok_same (same _ pss.sets)
  | Err e =>
    obtain ⟨e', made⟩ := set_error e
    simp only [lh, made]
    exact same _ sets

theorem alike_sync (h : SameReads v.state w.state) (block : BlockOf f) (sets : alloc.vec.Vec SignatureSet) :
    Alike v w spec (BlockSignatureVerifier.include_sync_aggregate Keys Copies Decodes (verifier v spec sets) block.signed)
      (BlockSignatureVerifier.include_sync_aggregate Keys Copies Decodes (verifier w spec sets) block.signed) := by
  intro β k k' same
  have read : BeaconBlockBodyRef.sync_aggregate block.message.body.ref = ok (.Ok block.message.body.sync) := by cases f <;> rfl
  obtain ⟨b, parent⟩ : ∃ b, types.block.beacon_block.BeaconBlockRef.parent_root block.message.ref = ok b := by cases f <;> exact ⟨_, rfl⟩
  simp only [BlockSignatureVerifier.include_sync_aggregate, lh, verifier, read, parent, h.sync,
    types.block.signed_beacon_block.SignedBeaconBlock.slot, types.block.signed_beacon_block.SignedBeaconBlock.parent_root]
  refine after_same fun r => ?_
  rcases r with (_ | set) | e
  · simp only [lh]
    exact same _ sets
  · simp only [lh]
    exact after_same fun pss => ok_same (same _ pss.sets)
  · obtain ⟨e', made⟩ := set_error e
    simp only [lh, made]
    exact same _ sets

theorem alike_bid (h : SameReads v.state w.state) (block : BlockOf f) (sets : alloc.vec.Vec SignatureSet) :
    Alike v w spec (BlockSignatureVerifier.include_execution_payload_bid Keys Copies Decodes (verifier v spec sets) block.signed)
      (BlockSignatureVerifier.include_execution_payload_bid Keys Copies Decodes (verifier w spec sets) block.signed) := by
  intro β k k' same
  obtain ⟨r, read⟩ : ∃ r, BeaconBlockBodyRef.signed_execution_payload_bid block.message.body.ref = ok r := by cases f <;> exact ⟨_, rfl⟩
  cases r with
  | Err e =>
    simp only [BlockSignatureVerifier.include_execution_payload_bid, lh, read]
    exact same _ sets
  | Ok signed =>
    simp only [BlockSignatureVerifier.include_execution_payload_bid, lh, verifier, read, h.bid]
    refine after_same fun r => ?_
    rcases r with (_ | set) | e
    · simp only [lh]
      exact same _ sets
    · simp only [lh]
      exact after_same fun pss => ok_same (same _ pss.sets)
    · obtain ⟨e', made⟩ := set_error e
      simp only [lh, made]
      exact same _ sets

/-! ## The lists -/

theorem alike_headers (h : SameReads v.state w.state) (block : BlockOf f) (sets : alloc.vec.Vec SignatureSet) :
    Alike v w spec (BlockSignatureVerifier.include_proposer_slashings Keys Copies Decodes (verifier v spec sets) block.signed)
      (BlockSignatureVerifier.include_proposer_slashings Keys Copies Decodes (verifier w spec sets) block.signed) := by
  intro β k k' same
  obtain ⟨list, n, read, len, -, iter, -⟩ := headers_read block.message.body
  simp only [BlockSignatureVerifier.include_proposer_slashings, lh, read, len, iter, verifier,
    BlockSignatureVerifier.include_proposer_slashings_loop, BlockSignatureVerifier.include_proposer_slashings_loop.body, h.headers]
  refine after_same fun _ => after_same fun x => ?_
  obtain ⟨r, pss⟩ := x
  exact ok_same (same r pss.sets)

theorem alike_slashings (h : SameReads v.state w.state) (block : BlockOf f) (sets : alloc.vec.Vec SignatureSet) :
    Alike v w spec (BlockSignatureVerifier.include_attester_slashings Keys Copies Decodes (verifier v spec sets) block.signed)
      (BlockSignatureVerifier.include_attester_slashings Keys Copies Decodes (verifier w spec sets) block.signed) := by
  intro β k k' same
  obtain ⟨n, len, -⟩ := votes_len block.message.body
  obtain ⟨iter, read, -⟩ := Attestations.attester_slashings_ok block.message.body
  simp only [BlockSignatureVerifier.include_attester_slashings, lh, read, len, verifier,
    BlockSignatureVerifier.include_attester_slashings_loop, BlockSignatureVerifier.include_attester_slashings_loop.body, h.slashing]
  refine after_same fun _ => after_same fun x => ?_
  obtain ⟨r, pss⟩ := x
  exact ok_same (same r pss.sets)

theorem alike_exits (h : SameReads v.state w.state) (block : BlockOf f) (sets : alloc.vec.Vec SignatureSet) :
    Alike v w spec (BlockSignatureVerifier.include_exits Keys Copies Decodes (verifier v spec sets) block.signed)
      (BlockSignatureVerifier.include_exits Keys Copies Decodes (verifier w spec sets) block.signed) := by
  intro β k k' same
  obtain ⟨list, n, read, len, iter⟩ := exits_read block.message.body
  simp only [BlockSignatureVerifier.include_exits, lh, read, len, iter, verifier, BlockSignatureVerifier.include_exits_loop,
    BlockSignatureVerifier.include_exits_loop.body, h.exit]
  refine after_same fun x => ?_
  obtain ⟨r, pss⟩ := x
  exact ok_same (same r pss.sets)

/-- Only this loop keeps the whole verifier. So this is an induction on the changes that are left. -/
theorem alike_changes_loop (h : SameReads v.state w.state) (xs : List types.execution.signed_bls_to_execution_change.SignedBlsToExecutionChange)
    (it : core.slice.iter.Iter types.execution.signed_bls_to_execution_change.SignedBlsToExecutionChange) (at_ : SliceAt xs it)
    (sets : alloc.vec.Vec SignatureSet) {β : Type}
    (k k' : BlockSignatureVerifier × Option (core.result.Result Unit block_signature_verifier.Error) → Result β)
    (same : ∀ r sets, k (verifier v spec sets, r) = k' (verifier w spec sets, r)) :
    (loop (fun s => BlockSignatureVerifier.include_bls_to_execution_changes_loop.body s.1 s.2) (it, verifier v spec sets) >>= k) =
      (loop (fun s => BlockSignatureVerifier.include_bls_to_execution_changes_loop.body s.1 s.2) (it, verifier w spec sets) >>= k') := by
  induction xs generalizing it sets with
  | nil =>
    rw [loop.eq_1, loop.eq_1]
    simp only [BlockSignatureVerifier.include_bls_to_execution_changes_loop.body, at_.done, lh]
    exact same none sets
  | cons x rest ih =>
    obtain ⟨it', next, at'⟩ := at_.next
    rw [loop.eq_1, loop.eq_1]
    simp only [BlockSignatureVerifier.include_bls_to_execution_changes_loop.body, next, lh, verifier, h.change]
    refine after_two fun r => ?_
    cases r with
    | Ok set =>
      simp only [lh]
      refine after_two fun pss => ?_
      simp only [lh]
      exact ih it' at' pss.sets
    | Err e =>
      obtain ⟨e', made⟩ := set_error e
      simp only [lh, made]
      exact same (some (.Err e')) sets

theorem alike_changes (h : SameReads v.state w.state) (block : BlockOf f) (sets : alloc.vec.Vec SignatureSet) :
    Alike v w spec (BlockSignatureVerifier.include_bls_to_execution_changes Keys Copies Decodes (verifier v spec sets) block.signed)
      (BlockSignatureVerifier.include_bls_to_execution_changes Keys Copies Decodes (verifier w spec sets) block.signed) := by
  intro β k k' same
  obtain ⟨list, read, iter⟩ := changes_read block.message.body
  simp only [BlockSignatureVerifier.include_bls_to_execution_changes, lh, read, iter,
    BlockSignatureVerifier.include_bls_to_execution_changes_loop]
  refine apart (alike_changes_loop h _ _ (SliceAt.start _) sets _ _ fun r sets => ?_)
  cases r with
  | none =>
    simp only [lh]
    exact same _ sets
  | some r =>
    simp only [lh]
    exact same _ sets

theorem alike_attestations (h : SameReads v.state w.state) (block : BlockOf f) (ctxt : ConsensusContext) (sets : alloc.vec.Vec SignatureSet) :
    AlikeIn v w spec (BlockSignatureVerifier.include_attestations Keys Copies Decodes (verifier v spec sets) block.signed ctxt)
      (BlockSignatureVerifier.include_attestations Keys Copies Decodes (verifier w spec sets) block.signed ctxt) := by
  intro β k k' same
  obtain ⟨⟨n, len⟩, -⟩ := attestations_read block.message.body
  obtain ⟨iter, read, -⟩ := LeanLh.Refines.Attestations.attestations_ok block.message.body
  simp only [BlockSignatureVerifier.include_attestations, lh, read, len, verifier, BlockSignatureVerifier.include_attestations_loop,
    BlockSignatureVerifier.include_attestations_loop.body, h.attestation, h.votes]
  refine after_same fun x => ?_
  obtain ⟨r, pss, ctxt'⟩ := x
  exact ok_same (same r pss.sets ctxt')

theorem alike_payload_attestations (h : SameReads v.state w.state) (block : BlockOf f) (ctxt : ConsensusContext)
    (sets : alloc.vec.Vec SignatureSet) :
    AlikeIn v w spec (BlockSignatureVerifier.include_payload_attestations Keys Copies Decodes (verifier v spec sets) block.signed ctxt)
      (BlockSignatureVerifier.include_payload_attestations Keys Copies Decodes (verifier w spec sets) block.signed ctxt) := by
  intro β k k' same
  obtain ⟨r, read⟩ : ∃ r, BeaconBlockBodyRef.payload_attestations block.message.body.ref = ok r := by cases f <;> exact ⟨_, rfl⟩
  cases r with
  | Err e =>
    simp only [BlockSignatureVerifier.include_payload_attestations, lh, read]
    exact same _ sets ctxt
  | Ok list =>
    simp only [BlockSignatureVerifier.include_payload_attestations, lh, read, ssz_types.progressive_variable_list.ProgressiveVariableList.len.U4,
      ssz_types.progressive_variable_list.Deref.deref.U4, core.slice.Slice.iter, verifier,
      BlockSignatureVerifier.include_payload_attestations_loop, BlockSignatureVerifier.include_payload_attestations_loop.body,
      h.payload_attestation, h.payload]
    refine after_same fun x => ?_
    obtain ⟨r, pss, ctxt'⟩ := x
    exact ok_same (same r pss.sets ctxt')

/-! ## All the parts -/

theorem alike_body (h : SameReads v.state w.state) (block : BlockOf f) (ctxt : ConsensusContext) (sets : alloc.vec.Vec SignatureSet) :
    AlikeIn v w spec
      (BlockSignatureVerifier.include_all_signatures_except_proposal Keys Copies Decodes (verifier v spec sets) block.signed ctxt)
      (BlockSignatureVerifier.include_all_signatures_except_proposal Keys Copies Decodes (verifier w spec sets) block.signed ctxt) := by
  intro β k k' same
  have state (v : View f) : (verifier v spec sets).state = v.state := rfl
  have config_ (v : View f) : (verifier v spec sets).spec = spec := rfl
  simp only [BlockSignatureVerifier.include_all_signatures_except_proposal, state, config_, h.proposer_index]
  refine after_same fun x => ?_
  obtain ⟨i | e, ctxt⟩ := x
  swap
  · simp only [lh, Error.Insts.CoreConvertFromContextError.from]
    exact same _ sets ctxt
  simp only [lh]
  refine alike_then (alike_randao h block (some i) sets) fun r sets => ?_
  rcases r with - | e
  swap
  · simp only [lh]
    exact same _ sets ctxt
  simp only [lh]
  refine alike_then (alike_headers h block sets) fun r sets => ?_
  rcases r with - | e
  swap
  · simp only [lh]
    exact same _ sets ctxt
  simp only [lh]
  refine alike_then (alike_slashings h block sets) fun r sets => ?_
  rcases r with - | e
  swap
  · simp only [lh]
    exact same _ sets ctxt
  simp only [lh]
  refine alikeIn_then (alike_attestations h block ctxt sets) fun r sets ctxt => ?_
  rcases r with - | e
  swap
  · simp only [lh]
    exact same _ sets ctxt
  simp only [lh]
  refine alike_then (alike_exits h block sets) fun r sets => ?_
  rcases r with - | e
  swap
  · simp only [lh]
    exact same _ sets ctxt
  simp only [lh]
  refine alike_then (alike_sync h block sets) fun r sets => ?_
  rcases r with - | e
  swap
  · simp only [lh]
    exact same _ sets ctxt
  simp only [lh]
  refine alike_then (alike_changes h block sets) fun r sets => ?_
  rcases r with - | e
  swap
  · simp only [lh]
    exact same _ sets ctxt
  simp only [lh]
  refine alike_then (alike_bid h block sets) fun r sets => ?_
  rcases r with - | e
  swap
  · simp only [lh]
    exact same _ sets ctxt
  simp only [lh]
  refine alikeIn_then (alike_payload_attestations h block ctxt sets) fun r sets ctxt => ?_
  rcases r with - | e <;>
  · simp only [lh]
    exact same _ sets ctxt

theorem alike_all (h : SameReads v.state w.state) (block : BlockOf f) (ctxt : ConsensusContext) (sets : alloc.vec.Vec SignatureSet) :
    AlikeIn v w spec (BlockSignatureVerifier.include_all_signatures Keys Copies Decodes (verifier v spec sets) block.signed ctxt)
      (BlockSignatureVerifier.include_all_signatures Keys Copies Decodes (verifier w spec sets) block.signed ctxt) := by
  intro β k k' same
  have state (v : View f) : (verifier v spec sets).state = v.state := rfl
  have config_ (v : View f) : (verifier v spec sets).spec = spec := rfl
  simp only [BlockSignatureVerifier.include_all_signatures, state, config_, h.proposer_index]
  refine after_same fun x => ?_
  obtain ⟨r | e, ctxt⟩ := x
  swap
  · simp only [lh, Error.Insts.CoreConvertFromContextError.from]
    exact same _ sets ctxt
  simp only [lh]
  refine after_same fun x => ?_
  obtain ⟨i | e, ctxt⟩ := x
  swap
  · simp only [lh, Error.Insts.CoreConvertFromContextError.from]
    exact same _ sets ctxt
  simp only [lh]
  refine alike_then (alike_proposal h block (some r) (some i) sets) fun r sets => ?_
  rcases r with - | e
  swap
  · simp only [lh]
    exact same _ sets ctxt
  simp only [lh]
  refine alikeIn_then (alike_body h block ctxt sets) fun r sets ctxt => ?_
  rcases r with - | e <;>
  · simp only [lh]
    exact same _ sets ctxt

/-! ## The theorems -/

/-- The import runs the bulk check on a state of the same epoch, which can be at an earlier slot. The check does not read the
slot of the state, only its epoch. -/
theorem verify_entire_block_at_slot (v : View f) (block : BlockOf f) (slot : U64)
    (epoch : computeEpochAtSlot Preset.mainnet (u64 slot) = getCurrentEpoch v.abs)
    (ctxt : state_processing.consensus_context.ConsensusContext) :
    verifyAll v block ctxt spec = verifyAll { v with slot := slot } block ctxt spec := by
  have fresh := new_eq (spec := spec) v
  have fresh' := new_eq (spec := spec) ({ v with slot := slot } : View f)
  simp only [verifyAll, BlockSignatureVerifier.verify_entire_block, fresh, fresh', bind_ok, bind_tc_ok]
  refine alike_all (sameReads_slot v slot epoch) block ctxt (.new _) _ _ fun r sets ctxt => ?_
  rcases r with - | e <;> simp only [lh, verify_eq]

theorem verify_body_at_slot (v : View f) (block : BlockOf f) (slot : U64)
    (epoch : computeEpochAtSlot Preset.mainnet (u64 slot) = getCurrentEpoch v.abs)
    (ctxt : state_processing.consensus_context.ConsensusContext) :
    verifyBody v block ctxt spec = verifyBody { v with slot := slot } block ctxt spec := by
  have fresh := new_eq (spec := spec) v
  have fresh' := new_eq (spec := spec) ({ v with slot := slot } : View f)
  simp only [verifyBody, fresh, fresh', bind_ok, bind_tc_ok]
  refine alike_body (sameReads_slot v slot epoch) block ctxt (.new _) _ _ fun r sets ctxt => ?_
  rcases r with - | e <;> simp only [lh, verify_eq]

end LeanLh.Refines.Bulk
