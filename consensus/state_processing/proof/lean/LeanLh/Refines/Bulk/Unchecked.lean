module

public import LeanLh.Refines.Bulk.UncheckedStart
public import LeanLh.Refines.Bulk.Verifier
public import LeanLh.Refines.Bulk.SignedAccept

/-!
# `per_block_processing` without a check of each signature

- `per_block_processing_unchecked_corr`: `NoVerification`, when all the signatures are good on the state before the block.
- `per_block_processing_bulk_corr`: `VerifyBulk`, which runs the bulk check itself, after the payload of the parent.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry
open state_processing.per_block_processing

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The payload of the parent keeps what the context knows. -/
theorem Started.known (setting : Setting spec config) {v w : View f} {block : BlockOf f} (h : Started config v w block)
    (shaped : BodyShaped block.message.body) {ctxt : state_processing.consensus_context.ConsensusContext}
    (known : KnownVotes spec v block ctxt) : KnownVotes spec w block ctxt :=
  known.step setting shaped.payloadVotes h.slot (.of_eq h.committees)
    (parentStep_part h.parent).toSignerFields.payloadIndexed rfl rfl

theorem _root_.LeanLh.Refines.CachesOnly.fields {v w : View f} (h : CachesOnly v w) :
    w.slot = v.slot ∧ w.proposer_lookahead = v.proposer_lookahead ∧ w.committee_caches = v.committee_caches := by
  obtain ⟨_, _, _, _, rfl⟩ := h
  exact ⟨rfl, rfl, rfl⟩

/-- The route of the import: with only good signatures on the state before the block, the block with no check is the spec's
block. The context can know what the bulk check stored in it. -/
theorem per_block_processing_unchecked_corr (setting : Setting spec config) (v : View f) (start : BlockReadyStart v)
    (block : BlockOf f) (needs : BlockNeeds config v block) (_slot : block.message.abs.slot = v.abs.slot) (rooted : ParentRooted v.abs)
    (finalized : v.abs.finalizedCheckpoint.epoch ≤ getCurrentEpoch v.abs)
    (ctxt : state_processing.consensus_context.ConsensusContext) (known : KnownContext spec v block ctxt)
    (signed : BlockSigned config v.abs block.abs) :
    BlockStepCorr
      (state_processing.per_block_processing.per_block_processing v.state block.signed .NoVerification .True ctxt spec)
      (blockOnState config v.abs block) (fun _ w _ => BlockKeep w) := by
  refine per_block_processing_of_start setting v start block needs .NoVerification ctxt known.context fun w h => ?_
  obtain ⟨w1, w2, w3, run1, run2, run3, onlyCaches, prepared⟩ := start_ok setting w h.state h.ready h.bits h.progressive
  have same := onlyCaches.abs
  obtain ⟨slot3, look3, committees3⟩ := onlyCaches.fields
  have votes := h.known setting needs.body ⟨known.attestations, known.payloadAttestations⟩
  have votes3 : KnownVotes spec w3 block ctxt := votes.step setting (config := config) needs.body.payloadVotes slot3
    (.of_eq committees3) (fun _ _ => by rw [same]) rfl rfl
  have signedW : RestSigned config w.abs block.abs :=
    ⟨by rw [((parentStep_part h.parent).toSignerFields.facts (config := config)).block]; exact signed.block,
      fun active => ((blockSigned_parent finalized h.parent active).mp signed).toBodySigned⟩
  unfold BlockCode.codeStart
  simp only [run1, run2, run3, lh]
  rw [← same]
  exact codeRest_unchecked_corr setting needs.delay w3 prepared block needs.body needs.roots needs.payloadRoots _ (h.needs.of_abs same)
    (by rw [same]; exact rooted.parent h.parent) (by rw [same]; exact signedW) .NoVerification trivial ctxt
    ((known.context.moved h.slot h.lookahead).moved slot3 look3) votes3

/-- The strategy `VerifyBulk`: the bulk check inside of the function, after the parent payload. The caller builds the committees
of the previous and the current epoch before: the function builds them only after the bulk check. -/
theorem per_block_processing_bulk_corr (setting : Setting spec config) (v : View f) (start : BlockReadyStart v)
    (previous : CommitteesBuilt v .Previous) (current : CommitteesBuilt v .Current)
    (block : BlockOf f) (needs : BlockNeeds config v block) (slot : block.message.abs.slot = v.abs.slot) (rooted : ParentRooted v.abs)
    (ctxt : state_processing.consensus_context.ConsensusContext) (fresh : FreshContext v ctxt) :
    BlockStepCorr
      (state_processing.per_block_processing.per_block_processing v.state block.signed .VerifyBulk .True ctxt spec)
      (blockOnState config v.abs block) (fun _ w _ => BlockKeep w) := by
  refine per_block_processing_of_start setting v start block needs .VerifyBulk ctxt fresh.context fun w h => ?_
  obtain ⟨w1, w2, w3, run1, run2, run3, onlyCaches, prepared⟩ := start_ok setting w h.state h.ready h.bits h.progressive
  have same := onlyCaches.abs
  obtain ⟨slot3, look3, committees3⟩ := onlyCaches.fields
  have built : ∀ {relative}, CommitteesBuilt v relative → CommitteesBuilt w3 relative := fun built =>
    (KeepsCommittees.of_eq committees3).built slot3 ((KeepsCommittees.of_eq h.committees).built h.slot built)
  have known3 : KnownContext spec w3 block ctxt :=
    ⟨(fresh.context.moved h.slot h.lookahead).moved slot3 look3, fun r known => (by rw [fresh.root] at known; cases known),
      .empty fresh.attestations _, ⟨fun key i entry => (by rw [fresh.payloadAttestations] at entry; cases entry)⟩⟩
  have rooted3 : ParentRooted w3.abs := by rw [same]; exact rooted.parent h.parent
  unfold BlockCode.codeStart
  simp only [run1, run2, run3, lh]
  rw [← same]
  rcases verify_entire_block_corr setting w3 ⟨prepared.ready.caches, built previous, built current⟩ block
      (prepared.state.sign needs.body needs.roots needs.payloadRoots)
      (by rw [slot, View.abs_slot, View.abs_slot, slot3, h.slot]) ctxt known3 with
    ⟨ctxt', run, signed, known⟩ | ⟨e, ctxt', run, bad⟩
  · simp only [verifyAll] at run
    simp only [run, core.result.Result.is_ok, lh, ↓reduceIte]
    exact codeRest_unchecked_corr setting needs.delay w3 prepared block needs.body needs.roots needs.payloadRoots _
      (h.needs.of_abs same) rooted3 (.of_signed signed) .VerifyBulk trivial ctxt' known.context
      ⟨known.attestations, known.payloadAttestations⟩
  · simp only [verifyAll] at run
    simp only [run, core.result.Result.is_ok, lh, Bool.false_eq_true, ↓reduceIte]
    rcases accepted : (do
        let headed ← processBlockHeader w3.abs block.abs.message
        checkBlockSignature true config .bls headed block.abs
        afterHeader config headed block.abs.message.body v.abs.latestBlockHeader.slot) with err | after
    · exact .inr ⟨_, err, rfl, accepted, _, rfl⟩
    · exact absurd (signed_of_rest block rooted3 prepared.state.versions accepted) bad

end LeanLh.Refines.Bulk
