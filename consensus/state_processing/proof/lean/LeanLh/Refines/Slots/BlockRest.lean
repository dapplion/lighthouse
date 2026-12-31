module

public import LeanLh.Refines.Slots.BlockExecution
public import LeanLh.Refines.Withdrawals.Header
public import LeanLh.Refines.Signatures.Proposal
public import LeanLh.Refines.Committees.AllCaches

/-!
# A block from its header on
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The state that the header runs on: the caches of the current epoch and of the slashings are built. -/
structure Prepared (config : Config) (v : View f) : Prop where
  state : BlockState config v.abs
  ready : BlockReady v
  bits : BitsShaped v
  epoch : ∃ inner, v.epoch_cache.inner = some inner ∧ inner.value.key.epoch = v.currentEpoch

theorem epoch_of_slot {v w : View f} {epoch : types.core.slot_epoch.Epoch} (now : epoch = v.currentEpoch)
    (slot : w.slot = v.slot) : epoch = w.currentEpoch := by rw [now, View.currentEpoch_congr slot]

/-- The header keeps what the rest of the block needs. -/
theorem Prepared.header {v : View f} (h : Prepared config v) {header : types.block.beacon_block_header.BeaconBlockHeader}
    (caches : CachesOk { v with
      latest_block_header := header,
      slashings_cache := { v.slashings_cache with latest_block_slot := some header.slot } }) :
    Prepared config { v with
      latest_block_header := header,
      slashings_cache := { v.slashings_cache with latest_block_slot := some header.slot } } := by
  have shaped : RegistryShaped (View.abs { v with
      latest_block_header := header,
      slashings_cache := { v.slashings_cache with latest_block_slot := some header.slot } }) f.altair := by
    refine h.state.shaped.congr ?_ ?_ ?_ ?_ ?_ ?_ <;> cases f <;> rfl
  refine ⟨h.state.step (.of_validators ?_ ?_) ?_ ?_ shaped ?_ ?_ ?_ ?_, ⟨caches, ⟨?_, ?_, rfl⟩, shaped⟩,
    ⟨h.bits.justification, ?_⟩, ?_⟩
  · cases f <;> rfl
  · cases f <;> rfl
  · cases f <;> rfl
  · cases f <;> rfl
  · have := h.state.queues
    cases f <;> exact this
  · have := h.state.partials
    cases f <;> exact this
  · have := h.state.pending
    cases f <;> exact this
  · have := h.state.deposits
    cases f <;> exact this
  · exact Registry.total_congr h.ready.ready.total rfl rfl
  · obtain ⟨inner, built, now⟩ := h.ready.ready.progressive
    exact ⟨inner, built, epoch_of_slot now (by rfl)⟩
  · have := h.bits.availability
    cases f <;> exact this
  · obtain ⟨inner, built, now⟩ := h.epoch
    exact ⟨inner, built, epoch_of_slot now (by rfl)⟩

/-- The proposer of a block with a good header is in the registry. -/
theorem header_known {v : View f} {block : BeaconBlock Preset.mainnet f.fork} {after : BeaconState Preset.mainnet f.fork}
    (ok : processBlockHeader v.abs block = .ok after) {p : U64} (named : u64 p = block.proposerIndex) :
    p.val < v.validators.vals.length := by
  obtain ⟨-, -, -, -, _, found, -⟩ := processBlockHeader_checks ok
  have := (Array.getElem?_eq_some_iff.mp (getValidator_eq_ok_iff.mp found)).1
  rw [← named, u64_toNat] at this
  simpa using this

/-- The committees of the previous and the current epoch, then the state before the withdrawals. -/
theorem committees_ok (setting : Setting spec config) (v : View f) (h : Prepared config v) {p : U64}
    (proposes : getBeaconProposerIndex v.abs = .ok (u64 p)) (known : p.val < v.validators.vals.length) :
    ∃ w1 w2 : View f, types.state.beacon_state.BeaconState.build_committee_cache v.state .Previous spec =
        ok (.Ok (), w1.state) ∧
      types.state.beacon_state.BeaconState.build_committee_cache w1.state .Current spec = ok (.Ok (), w2.state) ∧
      w2.abs = v.abs ∧ (∃ caches total, w2 = { v with committee_caches := caches, total_active_balance := total }) ∧
      Midway config w2 p := by
  have built : ∀ {u w : View f}, TotalBuilt u → (u.total_active_balance = none ∨ w.total_active_balance = u.total_active_balance) →
      w.total_active_balance = u.total_active_balance := by
    rintro u w ⟨balance, some⟩ (none | same)
    · rw [some] at none; cases none
    · exact same
  obtain ⟨w1, run1, step1, previous, -, total1⟩ := build_committee_cache_ok setting v h.state.registry .Previous
  have total1 := built h.ready.ready.total total1
  have abs1 : w1.abs = v.abs := by
    obtain ⟨_, _, rfl⟩ := step1.same
    cases f <;> rfl
  have ready1 : TotalBuilt w1 := by
    refine Registry.total_congr h.ready.ready.total ?_ total1
    obtain ⟨_, _, rfl⟩ := step1.same
    rfl
  obtain ⟨w2, run2, step2, current, -, total2⟩ := build_committee_cache_ok setting w1 (by rw [abs1]; exact h.state.registry)
    .Current
  have total2 := built ready1 total2
  have abs2 : w2.abs = w1.abs := by
    obtain ⟨_, _, rfl⟩ := step2.same
    cases f <;> rfl
  have same : ∃ caches total, w2 = { v with committee_caches := caches, total_active_balance := total } := by
    obtain ⟨_, _, rfl⟩ := step1.same
    obtain ⟨_, _, rfl⟩ := step2.same
    exact ⟨_, _, rfl⟩
  have abs : w2.abs = v.abs := abs2.trans abs1
  have caches := step2.caches (step1.caches h.ready.caches)
  have previous := step2.built _ previous
  have total : w2.total_active_balance = v.total_active_balance := total2.trans total1
  refine ⟨w1, w2, run1, run2, abs, same, ?_⟩
  have state := h.state
  have shaped := h.ready.shaped
  rw [← abs] at state shaped proposes
  obtain ⟨_, _, rfl⟩ := same
  refine { state, proposes, known
           ready := ⟨caches, h.ready.ready.congr rfl total rfl rfl rfl, shaped⟩
           votes := ⟨?_, state.votes, previous, current, ?_⟩
           bits := ⟨h.bits.justification, ?_⟩ }
  · have := h.bits.availability.sized
    cases f <;> exact this
  · obtain ⟨inner, some, now⟩ := h.epoch
    exact ⟨inner, some, epoch_of_slot now (by rfl)⟩
  · have := h.bits.availability
    cases f <;> exact this

theorem ContextOk.moved {v w : View f} {ctxt : state_processing.consensus_context.ConsensusContext} (h : ContextOk v ctxt)
    (slot : w.slot = v.slot) (lookahead : w.proposer_lookahead = v.proposer_lookahead) : ContextOk w ctxt := by
  have now : w.abs.slot = v.abs.slot := by rw [View.abs_slot, View.abs_slot, slot]
  have epoch : getCurrentEpoch w.abs = getCurrentEpoch v.abs := by simp only [getCurrentEpoch, now]
  refine ⟨h.slot.trans slot.symm, by rw [epoch]; exact h.current, ?_, fun i known => ?_⟩
  · have before : getPreviousEpoch w.abs = getPreviousEpoch v.abs := by simp only [getPreviousEpoch, epoch]
    rw [before]
    exact h.previous
  · rw [← h.proposer i known]
    exact getBeaconProposerIndex_congr_fulu (by cases f <;> decide) now (abs_lookahead lookahead)

/-- What the withdrawals and the payload, or the bid, need. -/
def ExecutionNeeds (config : Config) : {f : Live} → View f → BodyOf f → Slot → Prop
  | .fulu, v, body, _ => FuluNeeds config v body
  | .gloas, v, _, parentSlot => (v.abs.latestExecutionPayloadBid (by decide)).slot = parentSlot

theorem codeExecution_corr (setting : Setting spec config) (v : View f) (p : U64) (h : Midway config v p)
    (body : BodyOf f) (parentSlot : Slot) (needs : ExecutionNeeds config v body parentSlot) :
    Corr (BlockCode.codeExecution true v.state body.ref .True spec)
      (processBlockExecution config .bls (.constant true) v.abs body.abs f.bellatrix)
      (ExecutionDone config p v parentSlot) ExecutionStop := by
  cases f
  · exact codeExecution_fulu setting v p h body needs.time needs.withdrawals parentSlot
  · exact codeExecution_gloas setting v p h body parentSlot needs

theorem ExecutionNeeds.header {v : View f} {body : BodyOf f} {parentSlot : Slot}
    (h : ExecutionNeeds config v body parentSlot) (header : types.block.beacon_block_header.BeaconBlockHeader)
    (cache : types.state.slashings_cache.SlashingsCache) :
    ExecutionNeeds config { v with latest_block_header := header, slashings_cache := cache } body parentSlot := by
  cases f
  · refine ⟨h.time, ?_⟩
    have bound := h.withdrawals
    unfold WithdrawalsBound at bound ⊢
    intro expected found
    refine bound expected ?_
    rw [← found]
    exact (getExpectedWithdrawals_latestBlockHeader (state := v.abs) (header := StateAbs.header header)).symm
  · exact h

theorem ExecutionNeeds.of_abs {v w : View f} {body : BodyOf f} {parentSlot : Slot}
    (h : ExecutionNeeds config v body parentSlot) (same : w.abs = v.abs) : ExecutionNeeds config w body parentSlot := by
  cases f
  · exact ⟨by rw [same]; exact h.time, by rw [same]; exact h.withdrawals⟩
  · show (w.abs.latestExecutionPayloadBid _).slot = parentSlot
    rw [same]
    exact h

theorem verify_is_true : state_processing.per_block_processing.VerifySignatures.is_true .True = ok true := by
  simp [state_processing.per_block_processing.VerifySignatures.is_true,
    state_processing.per_block_processing.VerifySignatures.Insts.CoreCmpPartialEqVerifySignatures.eq]

theorem checkBlockSignature_ok {s : BeaconState Preset.mainnet f.fork} {block : SignedBeaconBlock Preset.mainnet f.fork}
    (good : verifyBlockSignature config .bls s block = .ok true) : checkBlockSignature true config .bls s block = .ok () := by
  simp only [checkBlockSignature, ↓reduceIte, good, Bind.bind, Except.bind, ensure]

theorem checkBlockSignature_error {s : BeaconState Preset.mainnet f.fork}
    {block : SignedBeaconBlock Preset.mainnet f.fork}
    (bad : verifyBlockSignature config .bls s block ≠ .ok true) : ∃ e, checkBlockSignature true config .bls s block = .error e := by
  simp only [checkBlockSignature, ↓reduceIte]
  cases verified : verifyBlockSignature config .bls s block with
  | error e => exact ⟨e, rfl⟩
  | ok good =>
    cases good with
    | true => exact absurd verified bad
    | false => exact ⟨_, rfl⟩

theorem codeRest_corr (setting : Setting spec config) (operations : OperationsCorr spec config)
    (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0)
    (v : View f) (h : Prepared config v) (block : BlockOf f) (shaped : BodyShaped block.message.body)
    (roots : RootsDiffer (block.message.body.attestations.map AttestationOf.abs))
    (payloadRoots : RootsDiffer (block.message.body.payloadVotes.map payloadAttestation))
    (parentSlot : Slot) (needs : ExecutionNeeds config v block.message.body parentSlot)
    (ctxt : state_processing.consensus_context.ConsensusContext) (fresh : FreshContext v ctxt) :
    BlockStepCorr
      (BlockCode.codeRest v.state block.signed block.message.ref .True .True .VerifyIndividual ctxt spec)
      (do
        let headed ← processBlockHeader v.abs block.abs.message
        checkBlockSignature true config .bls headed block.abs
        afterHeader config headed block.abs.message.body parentSlot)
      (fun _ w _ => BlockKeep w) := by
  unfold BlockCode.codeRest
  have message : block.abs.message = block.message.abs := Signatures.signed_abs_message block
  rw [message]
  obtain ⟨header, made, headed⟩ := process_block_header_corr setting v h.ready.caches h.ready.ready.slashings block.message
    shaped.attestations ctxt fresh.context
  rcases headed with ⟨_, t, run, value, p, w, ctxt1, rfl, rfl, named, proposes, slot, changed, caches, moved, context1⟩ |
    ⟨⟨r, s, c⟩, err, run, value, e, failed⟩
  swap
  · subst failed
    cases e <;> simp only [made, run, lh] <;> exact .inr ⟨_, err, rfl, by rw [value]; rfl, _, rfl⟩
  have known := header_known value named
  have headSlot : w.slot = v.slot := by rw [changed]
  have lookahead : w.proposer_lookahead = v.proposer_lookahead := by rw [changed]
  have h1 : Prepared config w := by subst changed; exact h.header caches
  have needs1 : ExecutionNeeds config w block.message.body parentSlot := by
    subst changed
    exact needs.header header { v.slashings_cache with latest_block_slot := some header.slot }
  have known1 : p.val < w.validators.vals.length := by rw [changed]; exact known
  have now : w.abs.slot = v.abs.slot := by rw [View.abs_slot, View.abs_slot, headSlot]
  have proposes1 : getBeaconProposerIndex w.abs = .ok (u64 p) := by
    rw [← proposes]
    exact getBeaconProposerIndex_congr_fulu (by cases f <;> decide) now (abs_lookahead lookahead)
  have attestations : ctxt1.indexed_attestations.entries = [] := by rw [moved]; exact fresh.attestations
  have payloadAttestations : ctxt1.indexed_payload_attestations.entries = [] := by
    rw [moved]; exact fresh.payloadAttestations
  have root : ctxt1.current_block_root = none := by rw [moved]; exact fresh.root
  clear changed moved
  obtain ⟨r, ctxt2, run2, checked, context2, i, b, moved2⟩ := Signatures.verify_block_signature_corr setting w block ctxt1
    context1 (fun r known => by rw [root] at known; cases known) shaped.attestations (by rw [message, slot, now])
    (by rw [message, ← named]; exact proposes1) h1.state.votes.schedule
  have attestations2 : ctxt2.indexed_attestations.entries = [] := by rw [moved2]; exact attestations
  have payloadAttestations2 : ctxt2.indexed_payload_attestations.entries = [] := by rw [moved2]; exact payloadAttestations
  clear moved2
  rcases checked with ⟨rfl, good⟩ | ⟨e, rfl, bad⟩
  swap
  · obtain ⟨err, stopped⟩ := checkBlockSignature_error bad
    cases e <;> simp only [made, run, run2, verify_is_true, lh, ↓reduceIte] <;>
      exact .inr ⟨_, err, rfl, by rw [value]; simp only [Bind.bind, Except.bind, stopped], _, rfl⟩
  obtain ⟨w1, w2, run3, run4, same, ⟨committees, total, changed⟩, h2⟩ := committees_ok setting w h1 proposes1 known1
  have context3 : ContextOk w2 ctxt2 := context2.moved (by rw [changed]) (by rw [changed])
  have slot2 : block.message.abs.slot = w2.abs.slot := by rw [same, now]; exact slot
  have needs2 := needs1.of_abs same
  have body : types.block.beacon_block.BeaconBlockRef.body block.message.ref = ok block.message.body.ref := by
    cases f <;> rfl
  have bodyAbs : block.message.abs.body = block.message.body.abs := by cases f <;> rfl
  have spec_eq : (do
      let headed ← processBlockHeader v.abs block.message.abs
      checkBlockSignature true config .bls headed block.abs
      afterHeader config headed block.message.abs.body parentSlot) =
      afterHeader config w2.abs block.message.body.abs parentSlot := by
    rw [value, same, bodyAbs]
    simp only [Bind.bind, Except.bind, checkBlockSignature_ok good]
  rw [spec_eq]
  simp only [made, run, run2, run3, run4, body, is_execution_enabled_eq, verify_is_true, lh, ↓reduceIte]
  unfold afterHeader
  rcases codeExecution_corr setting w2 p h2 block.message.body parentSlot needs2 with
    ⟨_, t, run5, value5, w3, parent, rfl, rfl, h3, writes, isParent⟩ | ⟨_, err, run5, value5, s, q, e, rfl⟩
  swap
  · simp only [run5, lh]
    exact .inr ⟨_, err, rfl, by rw [value5]; rfl, e, rfl⟩
  have look : w3.slot = w2.slot ∧ w3.proposer_lookahead = w2.proposer_lookahead := by
    obtain ⟨_, _, _, _, _, _, _, _, rfl⟩ := writes
    exact ⟨rfl, rfl⟩
  simp only [run5, lh]
  rw [value5]
  exact codeTail_corr setting operations delay w3 p h3 block.message shaped (by rw [slot2, View.abs_slot, View.abs_slot, look.1])
    roots payloadRoots parent parentSlot isParent ctxt2 (context3.moved look.1 look.2) attestations2 payloadAttestations2

end LeanLh.Refines
