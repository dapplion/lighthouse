module

public import LeanLh.Refines.Bulk.Verifier
public import LeanLh.Refines.Bulk.VerifierSlot
public import LeanLh.Refines.Bulk.Unchecked
public import LeanLh.Refines.Bulk.ImportKnown
public import LeanLh.Refines.Bulk.SignStateCheap
public import LeanLh.Refines.Bulk.SignedAccept
public import LeanLh.Refines.Slots.Moved
public import LeanLh.Refines.Slots.PerSlotEnd

/-!
# The bulk check on the cheap state, then the block with no check

The bulk check runs on `w`, a state of the epoch of the block. The block runs on `v`, the state after all the slots. Together
they accept what the spec's block accepts on `v`, and reach the same state.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem SameDuties.symm {s t : BeaconState Preset.mainnet f.fork} (same : SameDuties s t) : SameDuties t s :=
  ⟨same.slot.symm, same.validators.symm, same.mixes.symm, same.lookahead.symm, same.window.symm⟩

/-- A move inside of the epoch keeps what the bulk check needs. -/
theorem SignReady.with_slot {w : View f} (ready : SignReady w) {slot : types.core.slot_epoch.Slot}
    (epoch : computeEpochAtSlot Preset.mainnet (u64 slot) = getCurrentEpoch w.abs) : SignReady { w with slot := slot } := by
  have now : getCurrentEpoch ({ w with slot := slot } : View f).abs = getCurrentEpoch w.abs := by
    rw [with_slot_abs]; exact epoch
  have before : getPreviousEpoch ({ w with slot := slot } : View f).abs = getPreviousEpoch w.abs := by
    simp only [getPreviousEpoch, now]
  refine ⟨ready.caches.moved ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩ ?_, ?_, ?_⟩
  · have epochs : (u64 w.slot / 32).toNat ≤ (u64 slot / 32).toNat := by
      have := congrArg UInt64.toNat epoch
      simp only [getCurrentEpoch, View.abs_slot] at this
      exact Nat.le_of_eq this.symm
    cases f <;> exact ⟨rfl, rfl, rfl, rfl, rfl, epochs⟩
  · obtain ⟨cache, found, named⟩ := ready.previous
    exact ⟨cache, found, by rw [named]; simp only [epochOf, before]⟩
  · obtain ⟨cache, found, named⟩ := ready.current
    exact ⟨cache, found, by rw [named]; simp only [epochOf, now]⟩

/-- The context with which the import starts: new, but it can know the root of the block and its proposer. -/
structure StartContext (v : View f) (block : BlockOf f) (ctxt : state_processing.consensus_context.ConsensusContext) : Prop where
  context : ContextOk v ctxt
  root : ∀ r, ctxt.current_block_root = some r → treeRoot block.message.abs = ok r
  attestations : ctxt.indexed_attestations.entries = []
  payloadAttestations : ctxt.indexed_payload_attestations.entries = []

/-- What the context knows at the start, it knows on each state with the same duties. -/
theorem KnownContext.start {v w : View f} (same : SameDuties w.abs v.abs) {block : BlockOf f}
    {ctxt : state_processing.consensus_context.ConsensusContext} (start : StartContext v block ctxt) :
    KnownContext spec w block ctxt where
  context := {
    slot := by
      have : u64 w.slot = u64 v.slot := by rw [← View.abs_slot, ← View.abs_slot]; exact same.slot.symm
      rw [start.context.slot, u64_injective this]
    current := by rw [← same.epoch]; exact start.context.current
    previous := by
      have : getPreviousEpoch v.abs = getPreviousEpoch w.abs := by simp only [getPreviousEpoch, same.epoch]
      rw [← this]; exact start.context.previous
    proposer := fun i found => by rw [← same.proposer]; exact start.context.proposer i found }
  root := start.root
  attestations := ⟨fun key indexed entry => by rw [start.attestations] at entry; cases entry⟩
  payloadAttestations := ⟨fun key indexed entry => by rw [start.payloadAttestations] at entry; cases entry⟩

/-- A check of signatures and then the block with no check are together the spec's block on `v`. -/
def ChecksBlock (config : Config) (spec : types.core.chain_spec.ChainSpec) (v : View f) (block : BlockOf f)
    (check : Result (core.result.Result Unit state_processing.per_block_processing.block_signature_verifier.Error ×
      state_processing.consensus_context.ConsensusContext)) : Prop :=
  (∃ ctxt, check = ok (.Ok (), ctxt) ∧
    BlockStepCorr
      (state_processing.per_block_processing.per_block_processing v.state block.signed .NoVerification .True ctxt spec)
      (blockOnState config v.abs block) (fun _ u _ => BlockKeep u)) ∨
  (∃ e ctxt, check = ok (.Err e, ctxt) ∧ ∃ err, blockOnState config v.abs block = .error err)

/-- The full state `v` and the cheap state `w` of the import of a block at `slot`. -/
structure ImportStates (config : Config) (v w : View f) (slot : types.core.slot_epoch.Slot) (block : BlockOf f) : Prop where
  ready : SignReady w
  epoch : computeEpochAtSlot Preset.mainnet (u64 slot) = getCurrentEpoch w.abs
  start : BlockReadyStart v
  built : ∀ relative, CommitteesBuilt v relative
  needs : BlockNeeds config v block
  landed : v.abs.slot = u64 slot
  reached : block.message.abs.slot = u64 slot
  sources : SameSources w.abs v.abs
  signs : SignsLike config { w.abs with slot := u64 slot } v.abs
  rooted : ParentRooted v.abs
  finalized : v.abs.finalizedCheckpoint.epoch ≤ getCurrentEpoch v.abs

section Checks
variable {v w : View f} {slot : types.core.slot_epoch.Slot} {block : BlockOf f}
  {ctxt : state_processing.consensus_context.ConsensusContext}

theorem ImportStates.moved (_states : ImportStates config v w slot block) :
    ({ w with slot := slot } : View f).abs = { w.abs with slot := u64 slot } := with_slot_abs w slot

theorem ImportStates.same (states : ImportStates config v w slot block) :
    SameDuties ({ w with slot := slot } : View f).abs v.abs := by
  rw [states.moved]
  exact ⟨states.landed, states.sources.validators, states.sources.randaoMixes, states.sources.proposerLookahead,
    states.sources.ptcWindow⟩

/-- Good signatures: the block with no check is the spec's block. -/
theorem ImportStates.unchecked (setting : Setting spec config) (states : ImportStates config v w slot block)
    (known : KnownContext spec ({ w with slot := slot } : View f) block ctxt) (signed : BlockSigned config v.abs block.abs) :
    BlockStepCorr
      (state_processing.per_block_processing.per_block_processing v.state block.signed .NoVerification .True ctxt spec)
      (blockOnState config v.abs block) (fun _ u _ => BlockKeep u) :=
  per_block_processing_unchecked_corr setting v states.start block states.needs (by rw [states.landed]; exact states.reached)
    states.rooted states.finalized ctxt
    (known.moved setting (states.ready.with_slot states.epoch) states.start.caches states.built states.same) signed

/-- The spec accepts only a block whose signatures are good on the cheap state. -/
theorem ImportStates.signed (states : ImportStates config v w slot block) {after : BeaconState Preset.mainnet f.fork}
    (accepts : blockOnState config v.abs block = .ok after) :
    BlockSigned config ({ w with slot := slot } : View f).abs block.abs ∧
      ∀ a ∈ block.abs.message.body.attestations.data.toList, Countable ({ w with slot := slot } : View f).abs a := by
  rw [states.moved]
  obtain ⟨signed, counted⟩ := signed_of_accept v states.start block states.needs states.rooted states.finalized accepts
  exact ⟨(states.signs.block _).mpr signed, fun a listed => (states.signs.countable a).mpr (counted a listed)⟩

/-- **All the signatures at once, then the block.** -/
theorem bulk_then_block (setting : Setting spec config) (states : ImportStates config v w slot block)
    (start : StartContext v block ctxt) : ChecksBlock config spec v block (verifyAll w block ctxt spec) := by
  rw [verify_entire_block_at_slot w block slot states.epoch ctxt]
  rcases verify_entire_block_corr setting { w with slot := slot } (states.ready.with_slot states.epoch) block
      (by rw [states.moved]; exact (states.signs.needs block).mpr states.needs.sign) (by rw [states.moved]; exact states.reached)
      ctxt (.start states.same start) with
    ⟨ctxt', ran, signed, known⟩ | ⟨e, ctxt', ran, bad⟩
  · rw [states.moved] at signed
    exact .inl ⟨ctxt', ran, states.unchecked setting known ((states.signs.block _).mp signed)⟩
  · refine .inr ⟨e, ctxt', ran, ?_⟩
    cases result : blockOnState config v.abs block with
    | error err => exact ⟨err, rfl⟩
    | ok after => exact absurd (states.signed result) bad

/-- What gossip checks before the import: the proposer of the block, and its signature. -/
structure ProposalChecked (config : Config) (t : BeaconState Preset.mainnet f.fork) (block : BlockOf f) : Prop where
  proposer : getBeaconProposerIndex t = .ok block.abs.message.proposerIndex
  signature : checkBlockSignature true config .bls t block.abs = .ok ()

/-- **The same for a block from gossip**, whose own signature was checked before. -/
theorem body_then_block (setting : Setting spec config) (states : ImportStates config v w slot block)
    (start : StartContext v block ctxt) (proposal : ProposalChecked config v.abs block) :
    ChecksBlock config spec v block (verifyBody w block ctxt spec) := by
  rw [verify_body_at_slot w block slot states.epoch ctxt]
  rcases verify_body_corr setting { w with slot := slot } (states.ready.with_slot states.epoch) block
      (by rw [states.moved]; exact (states.signs.needs block).mpr states.needs.sign) (by rw [states.moved]; exact states.reached)
      ctxt (.start states.same start) with
    ⟨ctxt', ran, signed, known⟩ | ⟨e, ctxt', ran, bad⟩
  · rw [states.moved] at signed
    exact .inl ⟨ctxt', ran, states.unchecked setting known
      ⟨(states.signs.body _).mp signed, proposal.proposer, proposal.signature⟩⟩
  · refine .inr ⟨e, ctxt', ran, ?_⟩
    cases result : blockOnState config v.abs block with
    | error err => exact ⟨err, rfl⟩
    | ok after =>
      obtain ⟨signed, counted⟩ := states.signed result
      exact absurd ⟨signed.toBodySigned, counted⟩ bad

end Checks

end LeanLh.Refines.Bulk
