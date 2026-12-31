module

public import LeanLh.Refines.Slots.BlockStart
public import LeanLh.Refines.Slots.BlockSign
public import LeanLh.Refines.Slots.ForkName
public import LeanLh.Refines.Payload.ProcessParent

/-!
# `per_block_processing`, given the theorem of the operations

The block of the spec on a state at its slot, for blocks of the fork of the state, with a check of each signature.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem signed_message_ref (block : BlockOf f) :
    types.block.signed_beacon_block.SignedBeaconBlock.message block.signed = ok block.message.ref := by
  cases f <;> simp only [types.block.signed_beacon_block.SignedBeaconBlock.message, BlockOf.signed, BlockOf.message,
    MessageOf.ref, types.block.signed_beacon_block.SignedBeaconBlock.to_ref, bind_ok, bind_tc_ok]

theorem message_ref_slot (block : BlockOf f) :
    ∃ slot, types.block.beacon_block.BeaconBlockRef.slot block.message.ref = ok slot ∧ u64 slot = block.abs.message.slot := by
  cases f <;> exact ⟨_, rfl, rfl⟩

/-- The fork check of the block: its fork is the one of the schedule at its slot. -/
theorem block_fork_checked (setting : Setting spec config) (block : BlockOf f) :
    ∃ r, types.block.signed_beacon_block.SignedBeaconBlock.fork_name block.signed spec = ok r ∧
      ((r = .Ok f.forkName) ∨
        ((∃ e, r = .Err e) ∧ config.consensusForkAtEpoch (computeEpochAtSlot Preset.mainnet block.abs.message.slot) ≠ f.fork)) := by
  obtain ⟨slot, read, isSlot⟩ := message_ref_slot block
  have own : types.block.beacon_block.BeaconBlockRef.fork_name_unchecked block.message.ref = ok f.forkName := by
    cases f <;> rfl
  have epoch : u64 (toU64 (computeEpochAtSlot Preset.mainnet block.abs.message.slot)) =
      computeEpochAtSlot Preset.mainnet block.abs.message.slot := u64_toU64 _
  have known : (toU64 (computeEpochAtSlot Preset.mainnet block.abs.message.slot)).val < 2 ^ 64 - 1 := by
    have : (toU64 (computeEpochAtSlot Preset.mainnet block.abs.message.slot)).val = block.abs.message.slot.toNat / 32 := by
      rw [← u64_toNat, epoch, computeEpochAtSlot, UInt64.toNat_div]
      rfl
    have := UInt64.toNat_lt block.abs.message.slot
    omega
  have scheduled := fork_name_at_epoch_ok setting known
  rw [epoch] at scheduled
  simp only [types.block.signed_beacon_block.SignedBeaconBlock.fork_name, signed_message_ref,
    types.block.beacon_block.BeaconBlockRef.fork_name, types.core.chain_spec.ChainSpec.fork_name_at_slot, lh, read, own,
    isSlot, scheduled]
  by_cases now : config.consensusForkAtEpoch (computeEpochAtSlot Preset.mainnet block.abs.message.slot) = f.fork
  · simp only [now, nameOf_live, fork_name_eq_self, lh, ↓reduceIte]
    exact ⟨_, rfl, .inl rfl⟩
  · have other : types.fork.fork_name.ForkName.Insts.CoreCmpPartialEqForkName.eq
        (nameOf (config.consensusForkAtEpoch (computeEpochAtSlot Preset.mainnet block.abs.message.slot))) f.forkName = ok false := by
      revert now
      generalize config.consensusForkAtEpoch (computeEpochAtSlot Preset.mainnet block.abs.message.slot) = g
      cases f <;> cases g <;>
        simp [nameOf, Live.fork, Live.forkName, types.fork.fork_name.ForkName.Insts.CoreCmpPartialEqForkName.eq,
          types.fork.fork_name.ForkName.read_discriminant]
    simp only [other, lh, Bool.false_eq_true, ↓reduceIte]
    exact ⟨_, rfl, .inr ⟨⟨_, rfl⟩, now⟩⟩

/-- A block that the spec accepts has the slot of the state. -/
theorem orderedBlock_slot {t after : BeaconState Preset.mainnet f.fork} {block : BlockOf f}
    (ok : orderedBlock config t block = .ok after) : block.abs.message.slot = t.slot := by
  simp only [orderedBlock, bind_ok_iff] at ok
  obtain ⟨u, parent, headed, header, -⟩ := ok
  rw [(processBlockHeader_checks header).1]
  unfold parentPart at parent
  split at parent
  · exact (parentKept parent).request.slot
  · cases parent
    rfl

/-- What the rest of the block needs of the state after the payload of the parent. -/
structure AfterParent (config : Config) (v : View f) (body : BodyOf f) (parentSlot : Slot)
    (ctxt : state_processing.consensus_context.ConsensusContext) : Prop where
  state : BlockState config v.abs
  ready : RegistryReady v
  bits : BitsShaped v
  progressive : ProgressiveCurrent v
  needs : ExecutionNeeds config v body parentSlot
  fresh : FreshContext v ctxt

theorem afterParent_gloas {v w : View .gloas} (start : BlockReadyStart v) {block : BlockOf .gloas}
    (needs : BlockNeeds config v block) {ctxt : state_processing.consensus_context.ConsensusContext}
    (fresh : FreshContext v ctxt) (keep : ParentKeep v w)
    (ok : processParentExecutionPayload config .bls v.abs (by decide) block.abs.message.body = .ok w.abs) :
    AfterParent config w block.message.body v.abs.latestBlockHeader.slot ctxt := by
  have ready := keep.ready
  have bits := keep.bits
  have kept := parentKept ok
  have state := needs.state
  have parent : (v.abs.latestExecutionPayloadBid (by decide)).slot = v.abs.latestBlockHeader.slot := needs.fork.parent
  have partials := partials_parentPayload (f := .gloas) ok needs.partials
  have pending := pendingStep_parentPayload (Live.electra .gloas) ok needs.pending
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, rfl⟩ := keep.same
  exact {
    state := state.step kept rfl rfl ready.registry.shaped ready.queues partials pending state.deposits
    ready := ready.registry
    bits := ⟨start.bits.justification, bits⟩
    progressive := fun inner built => epoch_of_slot (start.progressive inner built) rfl
    needs := parent
    fresh := ⟨fresh.context.moved rfl rfl, fresh.proposer, fresh.root, fresh.attestations, fresh.payloadAttestations⟩ }

theorem afterParent_fulu {v : View .fulu} (start : BlockReadyStart v) {block : BlockOf .fulu}
    (needs : BlockNeeds config v block) {ctxt : state_processing.consensus_context.ConsensusContext}
    (fresh : FreshContext v ctxt) : AfterParent config v block.message.body v.abs.latestBlockHeader.slot ctxt where
  state := needs.state
  ready := ⟨start.caches, start.total, needs.shaped⟩
  bits := start.bits
  progressive := start.progressive
  needs := needs.fork
  fresh := fresh

/-- The part of `per_block_processing` after the payload of the parent. -/
theorem AfterParent.rest (setting : Setting spec config) (operations : OperationsCorr spec config) {v : View f} {block : BlockOf f} {parentSlot : Slot}
    {ctxt : state_processing.consensus_context.ConsensusContext}
    (h : AfterParent config v block.message.body parentSlot ctxt) (shaped : BodyShaped block.message.body)
    (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0)
    (roots : RootsDiffer (block.message.body.attestations.map AttestationOf.abs))
    (payloadRoots : RootsDiffer (block.message.body.payloadVotes.map payloadAttestation)) :
    BlockStepCorr
      (BlockCode.codeStart v.state block.signed block.message.ref .VerifyIndividual .True ctxt spec)
      (do
        let headed ← processBlockHeader v.abs block.abs.message
        checkBlockSignature true config .bls headed block.abs
        afterHeader config headed block.abs.message.body parentSlot)
      (fun _ w _ => BlockKeep w) :=
  codeStart_corr setting operations delay v h.state h.ready h.bits h.progressive block shaped roots payloadRoots parentSlot h.needs ctxt
    h.fresh

/-- `per_block_processing` with a check of each signature is the spec's block on a state at its slot, given the theorem of the
operations. -/
theorem per_block_processing_of_operations (setting : Setting spec config) (operations : OperationsCorr spec config)
    (v : View f) (start : BlockReadyStart v)
    (block : BlockOf f) (needs : BlockNeeds config v block)
    (ctxt : state_processing.consensus_context.ConsensusContext) (fresh : FreshContext v ctxt) :
    BlockStepCorr
      (state_processing.per_block_processing.per_block_processing v.state block.signed .VerifyIndividual .True ctxt spec)
      (blockOnState config v.abs block) (fun _ w _ => BlockKeep w) := by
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
    simp only [signed_message_ref, named,
      state_processing.per_block_processing.errors.BlockProcessingError.InconsistentBlockFork.constructor, lh]
    exact .inr ⟨_, err, rfl, stopped, _, rfl⟩
  have own := fork_name_ok setting v needs.votes.schedule
  have rest := fun (w : View f) (h : AfterParent config w block.message.body v.abs.latestBlockHeader.slot ctxt) =>
    h.rest setting operations needs.body needs.delay needs.roots needs.payloadRoots
  cases f
  · have early : types.fork.fork_name.ForkName.gloas_enabled (Live.forkName .fulu) = ok false :=
      Selection.gloas_enabled_fulu
    simp only [signed_message_ref, named, own, early, lh, Bool.false_eq_true, ↓reduceIte]
    exact rest v (afterParent_fulu start needs fresh)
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
      exact rest w (afterParent_gloas start needs fresh keep value)
    · subst failed
      rw [body] at value
      simp only [signed_message_ref, named, own, enabled, run, lh, ↓reduceIte]
      exact .inr ⟨_, err, rfl, by rw [value]; rfl, _, rfl⟩

end LeanLh.Refines
