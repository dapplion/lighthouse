module

public import LeanLh.Refines.Bulk.SignedCongr
public import LeanLh.Spec.BuilderKeysKept

/-!
# The payload of the parent changes no signer of the block

At Gloas a block starts with the requests of the payload of its parent. They can add a builder, or put a new one in the place
of one that left. A bid counts only for an active builder: its deposit is older than the finalized epoch, so the builder was
there before the block, with the same key.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls EthLib.Serialization.Ssz
open LeanLh.Spec lean_entry

variable {f : Live} {config : Config} {checks : SignatureChecks}

/-- What the payload of the parent keeps: who signs, except for the builders, and what `ParentRooted` reads. -/
structure ParentStep {fork : Base.Fork} (s t : BeaconState Preset.mainnet fork) : Prop extends SignerFields s t where
  roots : t.blockRoots = s.blockRoots
  header : t.latestBlockHeader = s.latestBlockHeader

section Any

variable {fork : Base.Fork} {s t u : BeaconState Preset.mainnet fork}

theorem ParentStep.refl (s : BeaconState Preset.mainnet fork) : ParentStep s s := ⟨.refl s, rfl, rfl⟩

theorem ParentStep.trans (one : ParentStep s t) (two : ParentStep t u) : ParentStep s u :=
  ⟨one.toSignerFields.trans two.toSignerFields, two.roots.trans one.roots, two.header.trans one.header⟩

theorem ParentStep.of_step (step : SignerStep s t) (header : t.latestBlockHeader = s.latestBlockHeader) : ParentStep s t :=
  ⟨step.toSignerFields, step.roots, header⟩

/-- A step that writes only the builders and fields that no signature reads. -/
theorem ParentStep.of_builders {builders : _} (step : ParentStep s { t with builders := builders }) : ParentStep s t :=
  ⟨⟨step.slot, step.genesis, step.versions, step.keys, step.lookahead, step.committee, step.window, step.active, step.mixes⟩,
    step.roots, step.header⟩

theorem parentStep_payload {gloas : .glamsterdam ≤ fork} {body : BeaconBlockBody Preset.mainnet fork}
    (ran : processParentExecutionPayload config checks s gloas body = .ok t) : ParentStep s t := by
  rcases processParentExecutionPayload_ok ran with ⟨-, -, rfl⟩ |
    ⟨-, settled, _, _, _, _, _, _, settledOk, depositsOk, withdrawalsOk, consolidationsOk, buildersOk, exitsOk, -, rfl⟩
  · exact .refl _
  have folds {α : Type} {step : BeaconState Preset.mainnet fork → α → Except TransitionError _}
      (each : ∀ s x t, step s x = .ok t → ParentStep s t) {items : List α} {s t : BeaconState Preset.mainnet fork}
      (ok : items.foldlM step s = .ok t) : ParentStep s t := foldlM_ok_rel ParentStep .refl .trans each ok
  have paid : ParentStep s settled := by
    rw [settleParentPayment_eq settledOk]
    exact .of_step .of_fields rfl
  have deposits := folds (fun _ _ _ ok => .of_step (signerStep_processDepositRequest ok) (by
    obtain ⟨-, -, -, _, _, rfl⟩ := processDepositRequest_ok ok; rfl)) depositsOk
  have withdrawals := folds (fun _ _ _ ok => .of_step (signerStep_processWithdrawalRequest ok) (by
    obtain ⟨_, rfl⟩ := writesRegistry_processWithdrawalRequest ok; rfl)) withdrawalsOk
  have consolidations := folds (fun _ _ _ ok => .of_step (signerStep_processConsolidationRequest ok) (by
    obtain ⟨_, rfl⟩ := writesRegistry_processConsolidationRequest ok; rfl)) consolidationsOk
  have builders := folds (fun s _ _ ok => by
    obtain ⟨_, rfl⟩ := processBuilderDepositRequest_builders ok
    exact .of_builders (builders := s.builders) (.refl s)) buildersOk
  have exits := folds (fun s _ _ ok => by
    obtain ⟨_, rfl⟩ := processBuilderExitRequest_builders ok
    exact .of_builders (builders := s.builders) (.refl s)) exitsOk
  exact ((paid.trans deposits).trans withdrawals).trans (consolidations.trans ((builders.trans exits).trans
    (.of_step .of_fields rfl)))

end Any

variable {s u : BeaconState Preset.mainnet f.fork}

theorem parentStep_part {body : BeaconBlockBody Preset.mainnet f.fork} (parent : parentPart config s body = .ok u) :
    ParentStep s u := by
  unfold parentPart at parent
  split at parent
  · exact parentStep_payload parent
  · cases parent
    exact .refl s

theorem ParentRooted.parent {body : BeaconBlockBody Preset.mainnet f.fork} (parent : parentPart config s body = .ok u)
    (rooted : ParentRooted s) : ParentRooted u := by
  have step := parentStep_part parent
  intro r root later
  rw [step.header] at root later
  rw [step.slot] at later ⊢
  have read := rooted r root later
  simpa only [getBlockRootAtSlot, step.slot, step.roots] using read

/-- An active builder after the payload of the parent was there before it, with the same key. -/
theorem activeBuilder_before {gloas : .glamsterdam ≤ f.fork} {body : BeaconBlockBody Preset.mainnet f.fork}
    (finalized : s.finalizedCheckpoint.epoch ≤ getCurrentEpoch s) (parent : parentPart config s body = .ok u)
    {i : BuilderIndex} (active : isActiveBuilder u gloas i = .ok true) :
    ∃ before after, getBuilder s gloas i = .ok before ∧ getBuilder u gloas i = .ok after ∧ before.pubkey = after.pubkey := by
  simp only [parentPart, gloas, ↓reduceDIte] at parent
  simp only [isActiveBuilder, bind_ok_iff, pure, Except.pure, Except.ok.injEq, Bool.and_eq_true, decide_eq_true_eq] at active
  obtain ⟨b, found, old, -⟩ := active
  rw [(frame_processParentExecutionPayload parent).finalized] at old
  obtain ⟨b0, found0, same, -⟩ := (builderKeysKept_parentPayload parent).2 i.toNat b (getBuilder_eq_ok_iff.mp found)
    (UInt64.lt_of_lt_of_le old finalized)
  exact ⟨b0, b, getBuilder_eq_ok_iff.mpr found0, found, same⟩

/-- `signed_after_parent` for any state. -/
theorem blockSigned_parent {block : SignedBeaconBlock Preset.mainnet f.fork}
    (finalized : s.finalizedCheckpoint.epoch ≤ getCurrentEpoch s) (parent : parentPart config s block.message.body = .ok u)
    (active : ∀ gloas, (block.message.body.signedExecutionPayloadBid gloas).message.builderIndex ≠ BUILDER_INDEX_SELF_BUILD →
      isActiveBuilder u gloas (block.message.body.signedExecutionPayloadBid gloas).message.builderIndex = .ok true) :
    BlockSigned config s block ↔ BlockSigned config u block := by
  have step := (parentStep_part parent).toSignerFields
  have onto : SignerFacts config s u := step.facts
  have back : SignerFacts config u s := step.symm.facts
  constructor
  · intro signed
    refine ⟨onto.body (fun gloas other => onto.bid (fun b found => ?_) (signed.bid gloas other)) signed.toBodySigned,
      by rw [onto.proposer]; exact signed.proposer, by rw [onto.block]; exact signed.block⟩
    obtain ⟨b0, b', found0, found', same⟩ := activeBuilder_before finalized parent (active gloas other)
    cases found.symm.trans found0
    exact ⟨b', found', same.symm⟩
  · intro signed
    refine ⟨back.body (fun gloas other => back.bid (fun b found => ?_) (signed.bid gloas other)) signed.toBodySigned,
      by rw [back.proposer]; exact signed.proposer, by rw [back.block]; exact signed.block⟩
    obtain ⟨b0, b', found0, found', same⟩ := activeBuilder_before finalized parent (active gloas other)
    cases found.symm.trans found'
    exact ⟨b0, found0, same⟩

/-- The requests of the parent payload change no signer. At Gloas they can add a builder or put a new one in a free place, but
a builder that signs a bid in this block must be active, so it was there before. -/
theorem signed_after_parent (v : View f) (_start : BlockReadyStart v) (block : BlockOf f) (_needs : BlockNeeds config v block)
    (finalized : v.abs.finalizedCheckpoint.epoch ≤ getCurrentEpoch v.abs)
    {u : BeaconState Preset.mainnet f.fork} (parent : parentPart config v.abs block.abs.message.body = .ok u)
    (active : ∀ gloas, (block.abs.message.body.signedExecutionPayloadBid gloas).message.builderIndex ≠ BUILDER_INDEX_SELF_BUILD →
      isActiveBuilder u gloas (block.abs.message.body.signedExecutionPayloadBid gloas).message.builderIndex = .ok true) :
    BlockSigned config v.abs block.abs ↔ BlockSigned config u block.abs :=
  blockSigned_parent finalized parent active

end LeanLh.Refines.Bulk
