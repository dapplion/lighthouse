module

public import LeanLh.Refines.Bulk.UncheckedRest

/-!
# The start of a block, for the strategies without individual checks

`per_block_processing_of_start` runs the fork checks and the payload of the parent for any strategy, and leaves `codeStart`.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry
open state_processing.per_block_processing

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The state after the payload of the parent, and what it keeps of the state before the block. -/
structure Started (config : Config) (v w : View f) (block : BlockOf f) : Prop where
  parent : parentPart config v.abs block.abs.message.body = .ok w.abs
  state : BlockState config w.abs
  ready : RegistryReady w
  bits : BitsShaped w
  progressive : ProgressiveCurrent w
  needs : ExecutionNeeds config w block.message.body v.abs.latestBlockHeader.slot
  slot : w.slot = v.slot
  lookahead : w.proposer_lookahead = v.proposer_lookahead
  committees : w.committee_caches = v.committee_caches

/-- A context that knows nothing. -/
def emptied (ctxt : state_processing.consensus_context.ConsensusContext) : state_processing.consensus_context.ConsensusContext :=
  { ctxt with
    proposer_index := none, current_block_root := none
    indexed_attestations := { ctxt.indexed_attestations with entries := [] }
    indexed_payload_attestations := { ctxt.indexed_payload_attestations with entries := [] } }

theorem emptied_fresh {v : View f} {ctxt : state_processing.consensus_context.ConsensusContext} (h : ContextOk v ctxt) :
    FreshContext v (emptied ctxt) :=
  ⟨⟨h.slot, h.current, h.previous, nofun⟩, rfl, rfl, rfl, rfl⟩

/-- The fork checks and the payload of the parent, for any strategy. -/
theorem per_block_processing_of_start (setting : Setting spec config) (v : View f) (start : BlockReadyStart v)
    (block : BlockOf f) (needs : BlockNeeds config v block) (strategy : BlockSignatureStrategy)
    (ctxt : state_processing.consensus_context.ConsensusContext) (context : ContextOk v ctxt)
    (rest : ∀ w : View f, Started config v w block →
      BlockStepCorr (BlockCode.codeStart w.state block.signed block.message.ref strategy .True ctxt spec)
        (do
          let headed ← processBlockHeader w.abs block.abs.message
          checkBlockSignature true config .bls headed block.abs
          afterHeader config headed block.abs.message.body v.abs.latestBlockHeader.slot)
        (fun _ w _ => BlockKeep w)) :
    BlockStepCorr (per_block_processing v.state block.signed strategy .True ctxt spec) (blockOnState config v.abs block)
      (fun _ w _ => BlockKeep w) := by
  have fresh := emptied_fresh context
  rw [BlockCode.per_block_processing_eq]
  refine Corr.of_iff (blockOnState_iff config v.abs block) ?_
  unfold BlockCode.codeBlock
  obtain ⟨r, named, checked⟩ := block_fork_checked setting block
  rcases checked with rfl | ⟨⟨e, rfl⟩, other⟩
  swap
  · have stopped : ∃ err, orderedBlock config v.abs block = .error err := by
      rcases accepted : orderedBlock config v.abs block with err | after
      · exact ⟨err, rfl⟩
      · exact absurd (by rw [orderedBlock_slot accepted]; exact needs.votes.schedule) other
    obtain ⟨err, stopped⟩ := stopped
    simp only [signed_message_ref, named, errors.BlockProcessingError.InconsistentBlockFork.constructor, lh]
    exact .inr ⟨_, err, rfl, stopped, _, rfl⟩
  have own := fork_name_ok setting v needs.votes.schedule
  cases f
  · have early : types.fork.fork_name.ForkName.gloas_enabled (Live.forkName .fulu) = ok false :=
      Selection.gloas_enabled_fulu
    simp only [signed_message_ref, named, own, early, lh, Bool.false_eq_true, ↓reduceIte]
    have after := afterParent_fulu start needs fresh
    exact rest v ⟨rfl, after.state, after.ready, after.bits, after.progressive, after.needs, rfl, rfl, rfl⟩
  · have enabled : types.fork.fork_name.ForkName.gloas_enabled (Live.forkName .gloas) = ok true :=
      Selection.gloas_enabled_gloas
    have parentSpec : orderedBlock config v.abs block = (do
        let u ← processParentExecutionPayload config .bls v.abs (by decide) block.abs.message.body
        let headed ← processBlockHeader u block.abs.message
        checkBlockSignature true config .bls headed block.abs
        afterHeader config headed block.abs.message.body v.abs.latestBlockHeader.slot) := rfl
    have body : block.message.abs.body = block.abs.message.body := by rw [Signatures.signed_abs_message]
    rw [parentSpec]
    have needs' := needs.fork
    rcases process_parent_execution_payload_corr setting v ⟨⟨start.caches, start.total, needs.shaped⟩, start.cached rfl,
        needs.queues⟩ start.bits.availability block.message needs'.requests needs'.parent needs'.room with
      ⟨_, t, run, value, x, w, rfl, rfl, keep⟩ | ⟨⟨r, s⟩, err, run, value, e, failed⟩
    · rw [body] at value
      simp only [signed_message_ref, named, own, enabled, run, lh, ↓reduceIte]
      rw [value]
      have after := afterParent_gloas start needs fresh keep value
      have fields : w.slot = v.slot ∧ w.proposer_lookahead = v.proposer_lookahead ∧ w.committee_caches = v.committee_caches := by
        obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, same⟩ := keep.same
        rw [same]
        exact ⟨rfl, rfl, rfl⟩
      exact rest w ⟨value, after.state, after.ready, after.bits, after.progressive, after.needs, fields.1, fields.2.1, fields.2.2⟩
    · subst failed
      rw [body] at value
      simp only [signed_message_ref, named, own, enabled, run, lh, ↓reduceIte]
      exact .inr ⟨_, err, rfl, by rw [value]; rfl, _, rfl⟩

end LeanLh.Refines.Bulk
