module

public import LeanLh.Refines.Bulk.UncheckedEnds

/-!
# The payload or the bid without checks

At Fulu this step has no signature. At Gloas the bid has one, from the builder, if the builder is not the proposer. The bulk
check reads the key of the builder before the payload of the parent, and that payload can put a new builder in the place of an
old one. So the signature is known to be good only for an active builder: `BidActive`. The step rejects the others.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls
open LeanLh.StateAbs LeanLh.Spec lean_entry
open state_processing.per_block_processing

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## Active builders -/

/-- The builder of the bid is active, or the proposer builds its own payload. -/
def BidActive (t : BeaconState Preset.mainnet f.fork) (block : SignedBeaconBlock Preset.mainnet f.fork) : Prop :=
  ∀ gloas, (block.message.body.signedExecutionPayloadBid gloas).message.builderIndex ≠ BUILDER_INDEX_SELF_BUILD →
    isActiveBuilder t gloas (block.message.body.signedExecutionPayloadBid gloas).message.builderIndex = .ok true

/-- The step does not change which builders are active. -/
structure ActivityKept {fork : Base.Fork} (s t : BeaconState Preset.mainnet fork) : Prop where
  finalized : t.finalizedCheckpoint = s.finalizedCheckpoint
  builders : ∀ gloas, (t.builders gloas).data.map (fun b => (b.depositEpoch, b.withdrawableEpoch)) =
    (s.builders gloas).data.map fun b => (b.depositEpoch, b.withdrawableEpoch)

section Kept

variable {fork : Base.Fork} {s t u : BeaconState Preset.mainnet fork}

theorem ActivityKept.refl (s : BeaconState Preset.mainnet fork) : ActivityKept s s := ⟨rfl, fun _ => rfl⟩

theorem ActivityKept.trans (one : ActivityKept s t) (two : ActivityKept t u) : ActivityKept s u :=
  ⟨two.finalized.trans one.finalized, fun gloas => (two.builders gloas).trans (one.builders gloas)⟩

theorem ActivityKept.of_fields (finalized : t.finalizedCheckpoint = s.finalizedCheckpoint := by rfl)
    (builders : t.builders = s.builders := by rfl) : ActivityKept s t :=
  ⟨finalized, fun _ => by rw [builders]⟩

/-- An active builder was active before the step. -/
theorem ActivityKept.active (h : ActivityKept s t) {gloas : .glamsterdam ≤ fork} {i : BuilderIndex}
    (active : isActiveBuilder t gloas i = .ok true) : isActiveBuilder s gloas i = .ok true := by
  simp only [isActiveBuilder, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at active ⊢
  obtain ⟨b, found, yes⟩ := active
  have at_ := congrArg (·[i.toNat]?) (h.builders gloas)
  simp only [Array.getElem?_map, getBuilder_eq_ok_iff.mp found, Option.map_some] at at_
  obtain ⟨b0, there, same⟩ := Option.map_eq_some_iff.mp at_.symm
  simp only [Prod.mk.injEq] at same
  exact ⟨b0, getBuilder_eq_ok_iff.mpr there, by rw [same.1, same.2, ← h.finalized]; exact yes⟩

theorem activityKept_applyWithdrawal {withdrawal : Withdrawal} (ran : applyWithdrawal s withdrawal = .ok t) : ActivityKept s t := by
  obtain ⟨run, ⟨named, inside, rfl⟩ | ⟨-, lowered⟩⟩ := applyWithdrawal_cases ran
  · have read := getBuilder_eq_ok_iff.mp (run.builderOk named)
    refine ⟨rfl, fun gloas => ?_⟩
    apply Array.ext_getElem?
    intro i
    by_cases same : i = (convertValidatorIndexToBuilderIndex withdrawal.validatorIndex).toNat
    · subst same
      simp [BeaconState.putBuilder, read]
    · simp [BeaconState.putBuilder, Ne.symm same]
  · obtain ⟨_, rfl⟩ := decreaseBalance_eq_ok_iff.mp lowered
    exact .of_fields

theorem activityKept_processWithdrawals {capella : .shapella ≤ fork}
    {payload : Until .glamsterdam fork (ExecutionPayload Preset.mainnet fork)}
    (ran : processWithdrawals s capella payload = .ok t) : ActivityKept s t :=
  processWithdrawals_of ActivityKept (.refl s) (fun _ applied =>
    applyExpectedWithdrawals_of_updates ActivityKept ActivityKept.refl (fun one two => one.trans two)
      activityKept_applyWithdrawal (fun _ _ => .of_fields) (fun _ _ _ => .of_fields) (fun _ _ _ _ => .of_fields)
      (fun _ _ => .of_fields) (fun _ _ => .of_fields) (fun _ _ _ => .of_fields) applied) ran

theorem activityKept_processBlockHeader {block : BeaconBlock Preset.mainnet fork} (ran : processBlockHeader s block = .ok t) :
    ActivityKept s t := by
  obtain ⟨_, _, rfl⟩ := processBlockHeader_eq ran
  exact .of_fields

end Kept

theorem ActivityKept.bid {s t : BeaconState Preset.mainnet f.fork} (h : ActivityKept s t)
    {block : SignedBeaconBlock Preset.mainnet f.fork} (active : BidActive t block) : BidActive s block :=
  fun gloas other => h.active (active gloas other)

/-! ## The bid -/

/-- A bid that passes with any signature is for the slot of the state, from an active builder. -/
theorem bid_accepted {t after : BeaconState Preset.mainnet .glamsterdam} {signed : SignedExecutionPayloadBid Preset.mainnet .glamsterdam}
    {checks : SignatureChecks} (ok : processExecutionPayloadBid config checks t (by decide) signed = .ok after) :
    signed.message.slot = t.slot ∧
      (signed.message.builderIndex ≠ BUILDER_INDEX_SELF_BUILD → isActiveBuilder t (by decide) signed.message.builderIndex = .ok true) := by
  obtain ⟨checked, -⟩ := processExecutionPayloadBid_ok ok
  rw [checkExecutionPayloadBid_eq] at checked
  obtain ⟨_, builder, tail⟩ := bind_ok_iff.mp checked
  constructor
  · simp only [bidTailChecks, bind_ok_iff, ensure_eq_ok] at tail
    obtain ⟨_, _, _, slot, -⟩ := tail
    exact slot
  · intro other
    rw [checkBidBuilder_of_checks _ _ _ _ _ other] at builder
    obtain ⟨_, passed, -⟩ := bind_ok_iff.mp builder
    simp only [bidBuilderChecks, bind_ok_iff, ensure_eq_ok, liftAccessor, mapError_eq_ok] at passed
    obtain ⟨active, read, _, yes, -⟩ := passed
    rw [read, yes]

/-- With a good signature of an active builder, the bid passes if it passes with any signature. -/
theorem bid_skipped_iff {t after : BeaconState Preset.mainnet Live.gloas.fork} (versionsOk : Signatures.VersionsOk config t)
    {block : SignedBeaconBlock Preset.mainnet Live.gloas.fork} (signed : BidActive t block → BodySigned config t block)
    (count : (block.message.body.signedExecutionPayloadBid (by decide)).message.blobKzgCommitments.data.size < 2 ^ 256) :
    processExecutionPayloadBid config .bls t (by decide) (block.message.body.signedExecutionPayloadBid (by decide)) = .ok after ↔
      processExecutionPayloadBid config .acceptAll t (by decide) (block.message.body.signedExecutionPayloadBid (by decide)) =
        .ok after := by
  refine (processExecutionPayloadBid_iff _ count).trans ⟨fun h => h.1, fun ok => ⟨ok, ?_⟩⟩
  by_cases self : (block.message.body.signedExecutionPayloadBid (by decide)).message.builderIndex = BUILDER_INDEX_SELF_BUILD
  · exact .inl self
  · obtain ⟨slot, active⟩ := bid_accepted ok
    have good := (signed fun _ other => active other).bid (by decide) self
    exact .inr ((bidSignature_iff (f := .gloas) versionsOk slot).mpr good)

/-- `codeExecution` with `.False` at Gloas. After it all the signatures of the block are known to be good. -/
theorem codeExecution_unchecked_gloas (setting : Setting spec config) (v : View .gloas) (p : U64) (h : Midway config v p)
    (block : BlockOf .gloas) (signed : BidActive v.abs block.abs → BodySigned config v.abs block.abs) (parentSlot : Slot)
    (parent : (v.abs.latestExecutionPayloadBid (by decide)).slot = parentSlot) :
    Corr (BlockCode.codeExecution true v.state block.message.body.ref .False spec)
      (processBlockExecution config .bls (.constant true) v.abs block.message.body.abs (Live.bellatrix .gloas))
      (fun r t => ExecutionDone config p v parentSlot r t ∧ BodySigned config v.abs block.abs) ExecutionStop := by
  have enabled : types.fork.fork_name.ForkName.gloas_enabled (Live.forkName .gloas) = ok true := Selection.gloas_enabled_gloas
  unfold BlockCode.codeExecution
  have execution : processBlockExecution config .bls (.constant true) v.abs block.message.body.abs (Live.bellatrix .gloas) =
      processWithdrawals v.abs (by decide) (fun before => absurd before (by decide)) >>=
        fun t => processExecutionPayloadBid config .bls t (by decide)
          (block.abs.message.body.signedExecutionPayloadBid (by decide)) := rfl
  have theBid : types.block.beacon_block_body.BeaconBlockBodyRef.signed_execution_payload_bid block.message.body.ref =
      ok (.Ok block.message.body.signed_execution_payload_bid) := rfl
  rw [execution]
  rcases gloas_process_withdrawals_corr setting v h.ready.caches h.state.partials (fun before => absurd before (by decide)) with
    ⟨_, t, run, value, x, w, rfl, rfl, keep⟩ | ⟨⟨r, s⟩, err, run, value, e, failed⟩
  · have h1 := h.withdrawals keep value
    have writes : MidwayWrites v w := by
      obtain ⟨_, _, _, _, _, rfl⟩ := keep.same
      exact ⟨_, _, _, _, _, _, _, _, rfl⟩
    have latest : u64 w.extra.latest_execution_payload_bid.slot = parentSlot := by
      obtain ⟨_, _, _, _, same, -⟩ := keep.extra
      rw [same]
      exact parent
    have kept := activityKept_processWithdrawals value
    have signed1 : BidActive w.abs block.abs → BodySigned config w.abs block.abs := fun active =>
      (signed (kept.bid active)).congr (sameSigners_processWithdrawals value)
    have count : (block.abs.message.body.signedExecutionPayloadBid (by decide)).message.blobKzgCommitments.data.size < 2 ^ 256 := by
      have held := block.message.body.signed_execution_payload_bid.message.blob_kzg_commitments.vec.property
      have small := usize_max_lt setting.h64
      show ((block.message.body.signed_execution_payload_bid.message.blob_kzg_commitments.vec.val.map _).toArray).size < _
      rw [List.size_toArray, List.length_map]
      omega
    have step := Corr.of_iff (fun after => bid_skipped_iff (after := after) h1.state.versions signed1 count)
      (process_execution_payload_bid_corr setting w block.message.body.signed_execution_payload_bid .False h1.state.blobs h1.state.current)
    rw [value]
    simp only [run, theBid, View.latest_execution_payload_bid_state, enabled, lh, ↓reduceIte]
    rcases step with
      ⟨_, t, run2, value2, x2, w2, rfl, rfl, ⟨payments, changed⟩, -⟩ | ⟨⟨r, s⟩, err, run2, value2, e, failed⟩
    · simp only [run2, lh]
      have good := signed (kept.bid fun _ other => (bid_accepted value2).2 other)
      refine .inl ⟨_, _, rfl, value2, ⟨w2, _, rfl, rfl, h1.extra_step ⟨_, changed⟩ (fun shaped => by rw [changed]; exact shaped),
        writes.extra ⟨_, changed⟩, fun _ => by simp only [Option.map_some, latest]⟩, good⟩
    · subst failed
      simp only [run2, lh]
      exact .inr ⟨_, _, rfl, value2, _, _, _, rfl⟩
  · subst failed
    simp only [run, enabled, lh, ↓reduceIte]
    exact .inr ⟨_, _, rfl, by rw [value]; rfl, _, _, _, rfl⟩

/-- At Fulu this step has no signature. -/
theorem codeExecution_same_fulu (v : View .fulu) (body : BodyOf .fulu) :
    BlockCode.codeExecution true v.state body.ref .False spec = BlockCode.codeExecution true v.state body.ref .True spec := by
  have early : types.fork.fork_name.ForkName.gloas_enabled (Live.forkName .fulu) = ok false := Selection.gloas_enabled_fulu
  unfold BlockCode.codeExecution
  simp only [early, lh, ↓reduceIte, Bool.false_eq_true]

theorem codeExecution_unchecked_corr (setting : Setting spec config) (v : View f) (p : U64) (h : Midway config v p)
    (block : BlockOf f) (signed : BidActive v.abs block.abs → BodySigned config v.abs block.abs) (parentSlot : Slot)
    (needs : ExecutionNeeds config v block.message.body parentSlot) :
    Corr (BlockCode.codeExecution true v.state block.message.body.ref .False spec)
      (processBlockExecution config .bls (.constant true) v.abs block.message.body.abs f.bellatrix)
      (fun r t => ExecutionDone config p v parentSlot r t ∧ BodySigned config v.abs block.abs) ExecutionStop := by
  cases f
  · rw [codeExecution_same_fulu]
    have good := signed fun gloas => absurd gloas (by decide)
    rcases codeExecution_fulu setting v p h block.message.body needs.time needs.withdrawals parentSlot with
      ⟨r, t, run, value, done⟩ | stopped
    · exact .inl ⟨r, t, run, value, done, good⟩
    · exact .inr stopped
  · exact codeExecution_unchecked_gloas setting v p h block signed parentSlot needs

end LeanLh.Refines.Bulk
