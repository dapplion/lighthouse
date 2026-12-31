module

public import LeanLh.Refines.Bulk.Unchecked
public import LeanLh.Refines.Segment.InsideEpoch

/-!
# The signatures of a block on the early state of the epoch

**The core of range sync.** Range sync checks the signatures of a block on a state from before the blocks of the same epoch.
Let `s` be that state at the slot of the block, and `u` the state on which the spec reads the signatures: after the blocks
before, and after the payload of the parent. `blockSigned_between`: the two agree for each block with an active builder.

The builder is the only signer that can differ. A deposit can put a new builder at an index in this epoch, and then `s` has the
key of the old builder there. But the new builder is active only when its deposit epoch is finalized, and that epoch is the
current one. So the spec rejects the bid. The import rejects it too, with no signature check: `RestSigned` asks for a good
signature of the bid only if its builder is active.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.Spec lean_entry

variable {f : Live} {config : Config} {s u : BeaconState Preset.mainnet f.fork}

/-- A builder that is active now was in the registry before, with the same key. -/
theorem activeBuilder_early {gloas : .glamsterdam ≤ f.fork} (kept : BuilderKeysKept gloas s u)
    (finalized : u.finalizedCheckpoint.epoch ≤ getCurrentEpoch s) {i : BuilderIndex} (active : isActiveBuilder u gloas i = .ok true) :
    ∃ before after, getBuilder s gloas i = .ok before ∧ getBuilder u gloas i = .ok after ∧ before.pubkey = after.pubkey := by
  simp only [isActiveBuilder, bind_ok_iff, pure, Except.pure, Except.ok.injEq, Bool.and_eq_true, decide_eq_true_eq] at active
  obtain ⟨b, found, old, -⟩ := active
  obtain ⟨b0, found0, same, -⟩ := kept.2 i.toNat b (getBuilder_eq_ok_iff.mp found) (UInt64.lt_of_lt_of_le old finalized)
  exact ⟨b0, b, getBuilder_eq_ok_iff.mpr found0, found, same⟩

/-- The signatures of a block are good on both states or on none, if its builder is active. -/
theorem blockSigned_between {block : SignedBeaconBlock Preset.mainnet f.fork} (fields : SignerFields s u)
    (builders : ∀ gloas, BuilderKeysKept gloas s u) (finalized : u.finalizedCheckpoint.epoch ≤ getCurrentEpoch s)
    (active : BidActive u block) : BlockSigned config s block ↔ BlockSigned config u block := by
  have onto : SignerFacts config s u := fields.facts
  have back : SignerFacts config u s := fields.symm.facts
  constructor
  · intro signed
    refine ⟨onto.body (fun gloas other => onto.bid (fun b found => ?_) (signed.bid gloas other)) signed.toBodySigned,
      by rw [onto.proposer]; exact signed.proposer, by rw [onto.block]; exact signed.block⟩
    obtain ⟨b0, b', found0, found', same⟩ := activeBuilder_early (builders gloas) finalized (active gloas other)
    cases found.symm.trans found0
    exact ⟨b', found', same.symm⟩
  · intro signed
    refine ⟨back.body (fun gloas other => back.bid (fun b found => ?_) (signed.bid gloas other)) signed.toBodySigned,
      by rw [back.proposer]; exact signed.proposer, by rw [back.block]; exact signed.block⟩
    obtain ⟨b0, b', found0, found', same⟩ := activeBuilder_early (builders gloas) finalized (active gloas other)
    cases found.symm.trans found'
    exact ⟨b0, found0, same⟩

/-! ## From the early state of the epoch -/

variable {t1 t : BeaconState Preset.mainnet f.fork}

/-- The payload of the parent, after the blocks before. -/
theorem InsideEpoch.parent (inside : InsideEpoch t1 t) (finalized : t.finalizedCheckpoint.epoch ≤ getCurrentEpoch t)
    {body : BeaconBlockBody Preset.mainnet f.fork} (parent : parentPart config t body = .ok u) :
    SignerFields { t1 with slot := t.slot } u ∧ (∀ gloas, BuilderKeysKept gloas { t1 with slot := t.slot } u) ∧
      u.finalizedCheckpoint.epoch ≤ getCurrentEpoch { t1 with slot := t.slot } := by
  refine ⟨inside.signers.trans (parentStep_part parent).toSignerFields, fun gloas => ?_, ?_⟩
  · simp only [parentPart, gloas, ↓reduceDIte] at parent
    exact (inside.builders gloas).trans (builderKeysKept_parentPayload parent)
  · have same : u.finalizedCheckpoint = t.finalizedCheckpoint := by
      unfold parentPart at parent
      split at parent
      · exact (frame_processParentExecutionPayload parent).finalized
      · cases parent; rfl
    rw [same]
    exact finalized

/-- **Good on the early state is enough for the import with no checks.** -/
theorem InsideEpoch.rest_signed (inside : InsideEpoch t1 t) (finalized : t.finalizedCheckpoint.epoch ≤ getCurrentEpoch t)
    {block : SignedBeaconBlock Preset.mainnet f.fork} (signed : BlockSigned config { t1 with slot := t.slot } block)
    (parent : parentPart config t block.message.body = .ok u) : RestSigned config u block := by
  obtain ⟨fields, builders, old⟩ := inside.parent finalized parent
  exact ⟨by rw [(fields.facts (config := config)).block]; exact signed.block,
    fun active => ((blockSigned_between fields builders old active).mp signed).toBodySigned⟩

/-- **A block that the spec accepts after the blocks before has good signatures on the early state too.** -/
theorem InsideEpoch.signed_of_accept (inside : InsideEpoch t1 t) (finalized : t.finalizedCheckpoint.epoch ≤ getCurrentEpoch t)
    (block : BlockOf f) (rooted : ParentRooted t) (versionsOk : Signatures.VersionsOk config t)
    {after : BeaconState Preset.mainnet f.fork} (accepts : blockOnState config t block = .ok after) :
    BlockSigned config { t1 with slot := t.slot } block.abs ∧
      ∀ a ∈ block.abs.message.body.attestations.data.toList, Countable { t1 with slot := t.slot } a := by
  obtain ⟨u, parent, rest⟩ := bind_ok_iff.mp ((blockOnState_iff config t block after).mp accepts)
  obtain ⟨fields, builders, old⟩ := inside.parent finalized parent
  obtain ⟨signed, counted⟩ := signed_of_rest block (rooted.parent parent)
    (((parentStep_part parent).toSignerFields.facts (config := config)).versionsOk versionsOk) rest
  exact ⟨(blockSigned_between fields builders old (rest_active rest)).mpr signed,
    fun a listed => fields.symm.countable a (counted a listed)⟩

/-! ## The block with no checks -/

open Aeneas Aeneas.Std Result
open LeanLh.StateAbs

variable {spec : types.core.chain_spec.ChainSpec}

/-- `per_block_processing_unchecked_corr`, when the signatures are known on another state. It asks for good signatures on the
state after the payload of the parent, and for the one of the bid only if its builder is active. -/
theorem per_block_processing_known_corr (setting : Setting spec config) (v : View f) (start : BlockReadyStart v)
    (block : BlockOf f) (needs : BlockNeeds config v block) (rooted : ParentRooted v.abs)
    (ctxt : state_processing.consensus_context.ConsensusContext) (known : KnownContext spec v block ctxt)
    (signed : ∀ u, parentPart config v.abs block.abs.message.body = .ok u → RestSigned config u block.abs) :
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
  have signedW : RestSigned config w.abs block.abs := signed _ h.parent
  unfold BlockCode.codeStart
  simp only [run1, run2, run3, lh]
  rw [← same]
  exact codeRest_unchecked_corr setting needs.delay w3 prepared block needs.body needs.roots needs.payloadRoots _ (h.needs.of_abs same)
    (by rw [same]; exact rooted.parent h.parent) (by rw [same]; exact signedW) .NoVerification trivial ctxt
    ((known.context.moved h.slot h.lookahead).moved slot3 look3) votes3

end LeanLh.Refines.Bulk
