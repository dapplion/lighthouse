module

public import LeanLh.Refines.Bulk.UncheckedTail
public import LeanLh.Spec.BlockHeader

/-!
# A block without checks, from its header on

`codeRest_unchecked_corr`: the header, the committees, the payload or the bid, and the rest, with `.False`.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry
open state_processing.per_block_processing

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- What is known of the signatures of the block on the state `t`, before the bid. The bid of a builder that is not active can
have a bad signature: the block is then not valid. -/
structure RestSigned (config : Config) (t : BeaconState Preset.mainnet f.fork) (block : SignedBeaconBlock Preset.mainnet f.fork) :
    Prop where
  header : checkBlockSignature true config .bls t block = .ok ()
  body : BidActive t block → BodySigned config t block

theorem RestSigned.of_signed {t : BeaconState Preset.mainnet f.fork} {block : SignedBeaconBlock Preset.mainnet f.fork}
    (signed : BlockSigned config t block) : RestSigned config t block := ⟨signed.block, fun _ => signed.toBodySigned⟩

/-- A block with a good header names the root that the state has for the slot before. -/
theorem parentRead_of_header {t after : BeaconState Preset.mainnet f.fork} {block : BeaconBlock Preset.mainnet f.fork}
    (rooted : ParentRooted t) (ok : processBlockHeader t block = .ok after) : ParentRead t block := by
  obtain ⟨slot, later, -, root, -⟩ := processBlockHeader_ok_inv ok
  exact rooted _ root (slot ▸ later)

/-- The strategies that run the block without checks. The bulk check of `VerifyBulk` is before this part. -/
def Unverified : BlockSignatureStrategy → Prop
  | .NoVerification => True
  | .VerifyBulk => True
  | .VerifyIndividual => False
  | .VerifyRandao => False

theorem codeRest_unchecked_corr (setting : Setting spec config) (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0)
    (v : View f) (h : Prepared config v) (block : BlockOf f) (shaped : BodyShaped block.message.body)
    (roots : RootsDiffer (block.message.body.attestations.map AttestationOf.abs))
    (payloadRoots : RootsDiffer (block.message.body.payloadVotes.map payloadAttestation))
    (parentSlot : Slot) (needs : ExecutionNeeds config v block.message.body parentSlot)
    (rooted : ParentRooted v.abs) (signed : RestSigned config v.abs block.abs)
    (strategy : BlockSignatureStrategy) (unverified : Unverified strategy)
    (ctxt : state_processing.consensus_context.ConsensusContext) (context : ContextOk v ctxt) (known : KnownVotes spec v block ctxt) :
    BlockStepCorr
      (BlockCode.codeRest v.state block.signed block.message.ref .True .False strategy ctxt spec)
      (do
        let headed ← processBlockHeader v.abs block.abs.message
        checkBlockSignature true config .bls headed block.abs
        afterHeader config headed block.abs.message.body parentSlot)
      (fun _ w _ => BlockKeep w) := by
  have code : BlockCode.codeRest v.state block.signed block.message.ref .True .False strategy ctxt spec =
      BlockCode.codeRest v.state block.signed block.message.ref .True .False .NoVerification ctxt spec := by
    cases strategy <;> first | exact absurd unverified id | rfl
  rw [code]
  unfold BlockCode.codeRest
  have message : block.abs.message = block.message.abs := Signatures.signed_abs_message block
  have parentRead := fun after (ok : processBlockHeader v.abs block.abs.message = .ok after) => parentRead_of_header rooted ok
  rw [message] at parentRead ⊢
  obtain ⟨header, made, headed⟩ := process_block_header_corr setting v h.ready.caches h.ready.ready.slashings block.message
    shaped.attestations ctxt context
  rcases headed with ⟨_, t, run, value, p, w, ctxt1, rfl, rfl, named, proposes, slot, changed, caches, moved, context1⟩ |
    ⟨⟨r, s, c⟩, err, run, value, e, failed⟩
  swap
  · subst failed
    cases e <;> simp only [made, run, lh] <;> exact .inr ⟨_, err, rfl, by rw [value]; rfl, _, rfl⟩
  have parentRead := parentRead _ value
  have same : SameSigners config v.abs w.abs := sameSigners_processBlockHeader value
  have kept := activityKept_processBlockHeader value
  have headerGood : checkBlockSignature true config .bls w.abs block.abs = .ok () := by rw [same.facts.block]; exact signed.header
  have signed1 : BidActive w.abs block.abs → BodySigned config w.abs block.abs := fun active =>
    (signed.body (kept.bid active)).congr same
  have known1 : KnownVotes spec w block ctxt1 := known.step setting shaped.payloadVotes (by rw [changed])
    (.of_eq (by rw [changed])) same.payloadIndexed (by rw [moved]) (by rw [moved])
  have headKnown := header_known value named
  have headSlot : w.slot = v.slot := by rw [changed]
  have lookahead : w.proposer_lookahead = v.proposer_lookahead := by rw [changed]
  have h1 : Prepared config w := by subst changed; exact h.header caches
  have needs1 : ExecutionNeeds config w block.message.body parentSlot := by
    subst changed
    exact needs.header header { v.slashings_cache with latest_block_slot := some header.slot }
  have validators : p.val < w.validators.vals.length := by rw [changed]; exact headKnown
  have now : w.abs.slot = v.abs.slot := by rw [View.abs_slot, View.abs_slot, headSlot]
  have proposes1 : getBeaconProposerIndex w.abs = .ok (u64 p) := by
    rw [← proposes]
    exact getBeaconProposerIndex_congr_fulu (by cases f <;> decide) now (abs_lookahead lookahead)
  clear changed moved
  obtain ⟨w1, w2, run3, run4, sameAbs, ⟨committees, total, changed⟩, h2⟩ := committees_ok setting w h1 proposes1 validators
  obtain ⟨keeps1, slot1, total1, abs1⟩ := build_committee_cache_keeps setting w h1.state.registry h1.ready.ready.total _ run3
  obtain ⟨keeps2, -, -, -⟩ := build_committee_cache_keeps setting w1 (by rw [abs1]; exact h1.state.registry) total1 _ run4
  have context2 : ContextOk w2 ctxt1 := context1.moved (by rw [changed]) (by rw [changed])
  have same2 : SameSigners config w.abs w2.abs := by rw [sameAbs]; exact .refl config _
  have known2 := known1.step setting shaped.payloadVotes (by rw [changed]) (keeps1.trans keeps2 slot1) same2.payloadIndexed rfl rfl
  have parentRead2 := ((parentRead : ParentRead v.abs block.message.abs).congr same).congr same2
  have signed2 : BidActive w2.abs block.abs → BodySigned config w2.abs block.abs := by rw [sameAbs]; exact signed1
  have needs2 := needs1.of_abs sameAbs
  have body : types.block.beacon_block.BeaconBlockRef.body block.message.ref = ok block.message.body.ref := by
    cases f <;> rfl
  have bodyAbs : block.message.abs.body = block.message.body.abs := by cases f <;> rfl
  have spec_eq : (do
      let headed ← processBlockHeader v.abs block.message.abs
      checkBlockSignature true config .bls headed block.abs
      afterHeader config headed block.message.abs.body parentSlot) =
      afterHeader config w2.abs block.message.body.abs parentSlot := by
    rw [value, sameAbs, bodyAbs]
    simp only [Bind.bind, Except.bind, headerGood]
  rw [spec_eq]
  simp only [made, run, run3, run4, body, is_execution_enabled_eq, verify_false, lh, Bool.false_eq_true, ↓reduceIte]
  unfold afterHeader
  rcases codeExecution_unchecked_corr setting w2 p h2 block signed2 parentSlot needs2 with
    ⟨_, t, run5, value5, ⟨w3, parent, rfl, rfl, h3, writes, isParent⟩, good⟩ | ⟨_, err, run5, value5, s, q, e, rfl⟩
  swap
  · simp only [run5, lh]
    exact .inr ⟨_, err, rfl, by rw [value5]; rfl, e, rfl⟩
  have fields : w3.slot = w2.slot ∧ w3.proposer_lookahead = w2.proposer_lookahead ∧ w3.committee_caches = w2.committee_caches := by
    obtain ⟨_, _, _, _, _, _, _, _, rfl⟩ := writes
    exact ⟨rfl, rfl, rfl⟩
  have same3 : SameSigners config w2.abs w3.abs := sameSigners_processBlockExecution value5
  simp only [run5, lh]
  rw [value5]
  exact codeTail_unchecked_corr setting delay w3 p h3 block shaped (good.congr same3)
    (by rw [message]; exact parentRead2.congr same3) roots payloadRoots parent parentSlot isParent ctxt1
    (context2.moved fields.1 fields.2.1)
    (known2.step setting shaped.payloadVotes fields.1 (.of_eq fields.2.2) same3.payloadIndexed rfl rfl)

end LeanLh.Refines.Bulk
