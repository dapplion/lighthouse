module

public import LeanLh.Refines.Segment.RunParts

/-!
# A run whose first block is not after its parent

The filter compares the slots inside of the segment only. So a first block that is not after its parent goes through the batch, on a
state that can be after it, and then the import rejects it. This is `early_steps` for a run. The batch does not panic: the run is in
an older epoch, and the import stops before it, or it is in the epoch of the state, and the batch reads only that epoch.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Bulk LeanLh.Refines.Signatures lean_entry

variable {config : Config} {spec : types.core.chain_spec.ChainSpec} {budget scoreBound : Nat} {f : Live}

/-- What the batch needs of a state of the chain in the epoch of the block. -/
theorem signNeeds_held (ready : ConfigReady config budget scoreBound) {v : View f} (held : ChainSpecState config ⟨f.fork, v.abs⟩)
    (schedule : config.consensusForkAtEpoch (getCurrentEpoch v.abs) = f.fork) (notHeze : getCurrentEpoch v.abs < config.HEZE_FORK_EPOCH)
    {block : BlockOf f} (shaped : BlockShaped block)
    (epoch : computeEpochAtSlot Preset.mainnet (u64 (blockSlot block.message)) = getCurrentEpoch v.abs) :
    SignNeeds config { v.abs with slot := u64 (blockSlot block.message) } block := by
  have now : getCurrentEpoch ({ v.abs with slot := u64 (blockSlot block.message) } : BeaconState Preset.mainnet f.fork) =
      getCurrentEpoch v.abs := epoch
  have last : getPreviousEpoch ({ v.abs with slot := u64 (blockSlot block.message) } : BeaconState Preset.mainnet f.fork) =
      getPreviousEpoch v.abs := by simp only [getPreviousEpoch, now]
  have consensus : f.fork = .fusaka ∨ f.fork = .glamsterdam := by cases f; exact .inl rfl; exact .inr rfl
  have versions : VersionsOk config v.abs := Signatures.versionsOk_of_kept consensus held.tracks held.facts.versions notHeze
    ready.electra ready.apart
  exact {
    body := shaped.body
    schedule := by rw [now]; exact schedule
    versionsOk := fun e from_ upTo => by
      rw [last] at from_
      rw [now] at upTo
      exact versions e from_ upTo
    syncKeys := (held.facts.committees f.altair).1
    roots := shaped.roots
    payloadRoots := shaped.payloadRoots }

/-- **The steps of a run before the comparison of slots do not panic.** `x` is the state right after the parent. -/
theorem early_run (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) (cache : Option BuildersCache)
    {x : AnyView} (held : ChainSpecState config x.forked) {first : LiveBlock f} {rest : List (LiveBlock f)}
    (run : LiveRun config first rest) (start : first.seen.dropped = false) {limit : Nat} (keep : SlotsKeep limit x.view)
    (needs : SegmentNeeds config budget scoreBound x.forked ((first :: rest).map (·.sync)))
    (before : first.block.abs.message.slot ≤ x.view.abs.slot) {last : B256 × BlockOf f} (lastIn : last ∈ leftPairs (first :: rest))
    (known : Option B256) :
    (∃ e after, signature_state_cached cache x.state known (blockSlot last.2.message) spec = ok (.Err e, after)) ∨
    ∃ w y r paid, signature_state_cached cache x.state known (blockSlot last.2.message) spec = ok (.Ok w, y) ∧
      checkBlocks w (codeBlocks (leftPairs (first :: rest))) spec = ok r ∧
      (∀ ctxts, r = .Ok ctxts → ∃ ctxt more, ctxts = ctxt :: more) ∧ earlyPayload y first.block.message.ref spec = ok paid := by
  simp only [signature_state_cached_eq]
  obtain ⟨live, z⟩ := x
  have at_slot := block_slot_abs first.block
  obtain ⟨b, inside, rfl⟩ := mem_leftPairs lastIn
  have sameEpoch : ∀ b ∈ first :: rest, computeEpochAtSlot Preset.mainnet (u64 (blockSlot b.block.message)) =
      computeEpochAtSlot Preset.mainnet first.block.abs.message.slot := fun b member => by
    rw [← block_slot_abs]; exact run.epoch b member
  have needs1 : SlotsNeeds config budget scoreBound ⟨live.fork, z.abs⟩ first.block.abs.message.slot := needs.here.block.slots
  by_cases epoch : computeEpochAtSlot Preset.mainnet first.block.abs.message.slot = getCurrentEpoch z.abs
  swap
  · -- An older epoch.
    refine .inl ⟨.BlockNotAfterState, z.state, ?_⟩
    have apart : ¬ getCurrentEpoch z.abs = computeEpochAtSlot Preset.mainnet (u64 (blockSlot b.block.message)) := fun same =>
      epoch ((sameEpoch b inside).symm.trans same.symm)
    have after : u64 (blockSlot b.block.message) < u64 z.slot := by
      have number := congrArg UInt64.toNat (sameEpoch b inside)
      have other : ¬ first.block.abs.message.slot.toNat / 32 = z.abs.slot.toNat / 32 := fun same =>
        epoch (UInt64.toNat_inj.mp (by rw [getCurrentEpoch, slot_div, slot_div]; exact same))
      have before : first.block.abs.message.slot.toNat ≤ z.abs.slot.toNat := UInt64.le_iff_toNat_le.mp before
      rw [slot_div, slot_div] at number
      rw [← View.abs_slot, UInt64.lt_iff_toNat_lt]
      omega
    show signature_state_mainnet z.state known (blockSlot b.block.message) spec = _
    simp [signature_state_mainnet, lh, apart, after]
  -- The epoch of the state: the blocks are of its fork.
  have started : config.FULU_FORK_EPOCH.toNat ≤ (getCurrentEpoch z.abs).toNat := held.started
  have notHeze : (getCurrentEpoch z.abs).toNat < config.HEZE_FORK_EPOCH.toNat := by
    have := needs1.heze
    rw [← epoch, slot_div]
    omega
  have schedule : config.consensusForkAtEpoch (getCurrentEpoch z.abs) = live.fork := forkAtEpoch_of_tracks held.tracks ⟨started, notHeze⟩
  have scheduled := run.scheduled
  rw [epoch] at scheduled
  obtain rfl : live = f := Live.fork_injective (schedule.symm.trans scheduled)
  obtain ⟨w₁, w₂, run₁, run₂, -, same, -, -, both⟩ := build_both_ok setting z (ChainSpecState.registryFits held needs1.few) keep
  have epochs : ∀ b ∈ first :: rest, computeEpochAtSlot Preset.mainnet (u64 (blockSlot b.block.message)) = getCurrentEpoch z.abs :=
    fun b member => (sameEpoch b member).trans epoch
  have batchNeeds : ∀ p ∈ leftPairs (first :: rest), EarlyNeeds config w₂ p := fun p member => by
    obtain ⟨b, inside, rfl⟩ := mem_leftPairs member
    refine ⟨by rw [block_slot_abs, same]; exact epochs b inside, ?_, needs.hashed b.sync (List.mem_map_of_mem inside)⟩
    rw [show (w₂.forBlock b.block).abs = { w₂.abs with slot := u64 (blockSlot b.block.message) } from with_slot_abs w₂ _, same]
    exact signNeeds_held ready held schedule (UInt64.lt_iff_toNat_lt.mpr notHeze) (needs.shaped b.sync (List.mem_map_of_mem inside))
      (epochs b inside)
  obtain ⟨r, checked, some_⟩ : ∃ r, checkBlocks w₂.state (codeBlocks (leftPairs (first :: rest))) spec = ok r ∧
      ∀ ctxts, r = .Ok ctxts → ∃ ctxt more, ctxts = ctxt :: more := by
    rcases checkBlocks_corr setting w₂ both (leftPairs (first :: rest)) (by rw [leftPairs_first start]; exact List.cons_ne_nil _ _)
        (Nat.le_trans (leftPairs_length _) run.few) batchNeeds with ⟨ctxts, checked, all, -⟩ | ⟨e, checked, -⟩
    · refine ⟨_, checked, fun ctxts' same => ?_⟩
      cases same
      rw [leftPairs_first start] at all
      cases all with
      | cons _ _ => exact ⟨_, _, rfl⟩
    · exact ⟨_, checked, fun _ same => nomatch same⟩
  obtain ⟨paid, payload⟩ := earlyPayload_inside setting ready w₂ first.block (by rw [same]; exact epoch) (by rw [same]; exact started)
    (by rw [same]; exact needs1.time)
  refine .inr ⟨w₂.state, w₂.state, r, paid, ?_, checked, some_, payload⟩
  have now := (epochs b inside).symm
  show signature_state_mainnet z.state known (blockSlot b.block.message) spec = _
  simp [signature_state_mainnet, types.state.beacon_state.Clone.clone, lh, now, run₁, run₂]

/-- **A run whose first block is not after its parent**: the code and the spec reject it. -/
theorem early_rejected (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) (cache : Option BuildersCache)
    {x : AnyView} (held : ChainSpecState config x.forked) {first : LiveBlock f} {rest : List (LiveBlock f)}
    (run : LiveRun config first rest) (start : first.seen.dropped = false) {limit : Nat} (keep : SlotsKeep limit x.view)
    (needs : SegmentNeeds config budget scoreBound x.forked ((first :: rest).map (·.sync)))
    (early : ¬ x.forked.state.slot < first.block.abs.message.slot) {parent : Parent} (parentIs : x.forked.state.slot = u64 parent.slot)
    (load : Loader) (n : Nat) :
    ∃ r err, importLoaded cache load spec n x.state parent (codes (first :: rest)) = ok r ∧
      specBlocks config (anys (first :: rest)) x.forked = .error err ∧ RejectsFrom config x.forked (anys (first :: rest)) n r := by
  have at_slot := block_slot_abs first.block
  have rejected : stateTransitionAcross config .bls (.constant true) x.forked first.block.abs true =
      .error (.slotNotAfter first.block.abs.message.slot x.forked.state.slot) := by
    simp only [stateTransitionAcross, processSlotsAcross, ensure, early, ↓reduceIte]
    rfl
  have stops := StopsAt.here (b := ⟨f, first.block⟩) (rest := anys rest) rejected
  have notAfter : (blockSlot first.block.message).val ≤ parent.slot.val := by
    have := UInt64.le_iff_toNat_le.mp (UInt64.not_lt.mp early)
    rwa [parentIs, at_slot, u64_toNat, u64_toNat] at this
  obtain ⟨last, lastIn, lastRun⟩ := last_block first.pair (leftPairs rest)
  rw [← leftPairs_first start] at lastIn
  -- The node cannot have the block already: the spec rejects it.
  have fresh : first.seen = .no := by
    have unknown : ∀ stored, first.seen.stored ≠ some stored := fun stored found => by
      obtain ⟨z, -, accepted, -⟩ := needs.here.stored stored found
      cases rejected.symm.trans accepted
    cases seen : first.seen with
    | no => rfl
    | atImport stored => exact absurd (by rw [seen]; rfl) (unknown stored)
    | forEnvelope stored => exact absurd (by rw [seen]; rfl) (unknown stored)
    | atFilter stored => exact absurd (by rw [seen]; rfl) (unknown stored)
  rcases early_run setting ready cache held run start keep needs (UInt64.not_lt.mp early) lastIn
      (knownRoot parent.slot x.view.slot parent.root) with
    ⟨e, after, signing⟩ | ⟨w, y, r, paid, signing, checked, some_, payload⟩
  · exact ⟨_, _, importLoaded_signature_state_error start lastRun signing, specBlocks_error (b := ⟨f, first.block⟩) rejected, _, rfl,
      trivial⟩
  cases r with
  | Err e =>
    exact ⟨_, _, importLoaded_signatures_error start lastRun signing checked, specBlocks_error (b := ⟨f, first.block⟩) rejected, _, rfl,
      trivial⟩
  | Ok ctxts =>
    obtain ⟨ctxt, more, rfl⟩ := some_ ctxts rfl
    have code := (importLoaded_checked (load := load) (n := n) start lastRun signing checked).trans
      (congrArg _ ((withContexts_fresh (rest := rest) (ctxts := more) fresh).2 ctxt))
    obtain ⟨e, imported⟩ : ∃ e, importVerified cache y parent.slot parent.root first.block.signed ctxt spec = ok (.Err e, y) := by
      cases paid with
      | Err e => exact ⟨_, importVerified_payload_error payload⟩
      | Ok _ => exact ⟨_, importVerified_early payload notAfter⟩
    exact ⟨(.Err (.block n e), y), _, code.trans (by simp only [importLater, blockSlotOf_eq, takeLoaded, imported, lh]),
      specBlocks_error (b := ⟨f, first.block⟩) rejected, _, rfl, 0, rfl, stops⟩

end LeanLh.Refines
