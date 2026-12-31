module

public import LeanLh.Refines.Withdrawals.Eth1
public import LeanLh.Refines.Withdrawals.Ranges
public import LeanLh.Refines.Selection.ProposerIndex
public import LeanLh.Refines.Signatures.BlockRoot

/-!
# The header of a block

`process_block_header` checks the slot, the proposer and the parent, and stores the header with an empty state root.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry
open Withdrawals

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Withdrawals

/-- The root of the body exists, and it is the root of the spec. -/
theorem body_root_ok (h64 : System.Platform.numBits = 64) (block : MessageOf f)
    (sized : ∀ a ∈ block.body.attestations, a.Sized) :
    ∃ r, types.block.beacon_block.BeaconBlockRef.body_root block.ref = ok r ∧
      SszType.hashTreeRoot block.abs.body = .ok (root r) := by
  cases f with
  | fulu =>
    obtain ⟨r, run⟩ := SszType.hashTreeRoot_total (a := (messageFulu block).body) (BeaconBlockBody.sized_of_lt (by decide) _)
    refine ⟨toRoot r, ?_, by rw [Hashing.root_toRoot]; exact run⟩
    show treeRoot (messageFulu block).body = _
    simp only [treeRoot, run]
  | gloas =>
    obtain ⟨r, run⟩ := SszType.hashTreeRoot_total (a := (messageGloas block).body)
      (Signatures.sized_bodyGloas h64 _ fun a member => Nat.le_trans (sized a member).bits (by scalar_tac))
    refine ⟨toRoot r, ?_, by rw [Hashing.root_toRoot]; exact run⟩
    show treeRoot (messageGloas block).body = _
    simp only [treeRoot, run]

theorem root_zero : root (Aeneas.Std.Array.repeat 32#usize 0#u8) = Vector.replicate 32 0 := by
  decide

/-- The header that `per_block_processing` gives to `process_block_header`. -/
theorem temporary_block_header_ok (h64 : System.Platform.numBits = 64) (block : MessageOf f)
    (sized : ∀ a ∈ block.body.attestations, a.Sized) :
    ∃ header, types.block.beacon_block.BeaconBlockRef.temporary_block_header block.ref = ok header ∧
      u64 header.slot = block.abs.slot ∧ u64 header.proposer_index = block.abs.proposerIndex ∧
      root header.parent_root = block.abs.parentRoot ∧ root header.state_root = Vector.replicate 32 0 ∧
      SszType.hashTreeRoot block.abs.body = .ok (root header.body_root) := by
  obtain ⟨r, run, made⟩ := body_root_ok h64 block sized
  cases f with
  | fulu =>
    have slot : types.block.beacon_block.BeaconBlockRef.slot (MessageOf.ref block) = ok (types.block.beacon_block.BeaconBlockFulu.slot block) := rfl
    have proposer : types.block.beacon_block.BeaconBlockRef.proposer_index (MessageOf.ref block) =
      ok (types.block.beacon_block.BeaconBlockFulu.proposer_index block) := rfl
    have parent : types.block.beacon_block.BeaconBlockRef.parent_root (MessageOf.ref block) =
      ok (types.block.beacon_block.BeaconBlockFulu.parent_root block) := rfl
    have state : types.block.beacon_block.BeaconBlockRef.state_root (MessageOf.ref block) =
      ok (types.block.beacon_block.BeaconBlockFulu.state_root block) := rfl
    refine ⟨⟨types.block.beacon_block.BeaconBlockFulu.slot block, types.block.beacon_block.BeaconBlockFulu.proposer_index block,
      types.block.beacon_block.BeaconBlockFulu.parent_root block, Aeneas.Std.Array.repeat 32#usize 0#u8, r⟩, ?_, rfl, rfl,
      rfl, root_zero, made⟩
    simp only [types.block.beacon_block.BeaconBlockRef.temporary_block_header,
      types.block.beacon_block.BeaconBlockRef.block_header, run, slot, proposer, parent, state,
      alloy_primitives.bits.fixed.FixedBytes.Insts.Fixed_bytesFixedBytesExtended.zero, lh]
  | gloas =>
    have slot : types.block.beacon_block.BeaconBlockRef.slot (MessageOf.ref block) = ok (types.block.beacon_block.BeaconBlockGloas.slot block) := rfl
    have proposer : types.block.beacon_block.BeaconBlockRef.proposer_index (MessageOf.ref block) =
      ok (types.block.beacon_block.BeaconBlockGloas.proposer_index block) := rfl
    have parent : types.block.beacon_block.BeaconBlockRef.parent_root (MessageOf.ref block) =
      ok (types.block.beacon_block.BeaconBlockGloas.parent_root block) := rfl
    have state : types.block.beacon_block.BeaconBlockRef.state_root (MessageOf.ref block) =
      ok (types.block.beacon_block.BeaconBlockGloas.state_root block) := rfl
    refine ⟨⟨types.block.beacon_block.BeaconBlockGloas.slot block, types.block.beacon_block.BeaconBlockGloas.proposer_index block,
      types.block.beacon_block.BeaconBlockGloas.parent_root block, Aeneas.Std.Array.repeat 32#usize 0#u8, r⟩, ?_, rfl, rfl,
      rfl, root_zero, made⟩
    simp only [types.block.beacon_block.BeaconBlockRef.temporary_block_header,
      types.block.beacon_block.BeaconBlockRef.block_header, run, slot, proposer, parent, state,
      alloy_primitives.bits.fixed.FixedBytes.Insts.Fixed_bytesFixedBytesExtended.zero, lh]

/-- A new header, and the cache of slashings marked for its slot. -/
theorem _root_.LeanLh.Refines.CachesOk.with_header {v : View f} (caches : CachesOk v)
    (built : v.slashings_cache.latest_block_slot = some v.latest_block_header.slot)
    (header : types.block.beacon_block_header.BeaconBlockHeader) :
    CachesOk { v with
      latest_block_header := header,
      slashings_cache := { v.slashings_cache with latest_block_slot := some header.slot } } := by
  have slashed := caches.slashed v.latest_block_header.slot built (by cases f <;> rfl)
  cases f <;> exact ⟨caches.total, caches.committees, caches.progressive, caches.pubkeys, caches.exits,
    fun _ _ _ => slashed, caches.epoch⟩

/-- The root of a header, which always exists. -/
theorem header_root_ok (h : types.block.beacon_block_header.BeaconBlockHeader) :
    ∃ r, types.block.beacon_block_header.BeaconBlockHeader.Insts.Tree_hashTreeHash.tree_hash_root h = ok r ∧
      SszType.hashTreeRoot (header h) = .ok (root r) := by
  obtain ⟨r, run⟩ := SszType.hashTreeRoot_total (SszType.AlwaysSized.sized (header h))
  exact ⟨toRoot r, by simp only [types.block.beacon_block_header.BeaconBlockHeader.Insts.Tree_hashTreeHash.tree_hash_root,
    treeRoot, run], by rw [Hashing.root_toRoot, run]⟩

end Withdrawals

/-- `built`: `per_block_processing` builds this cache before. Without it the code would mark an old cache as new.
`sized`: the bits of a decoded attestation have a length, which the model does not say. The root of the body needs it. -/
theorem process_block_header_corr (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (built : v.slashings_cache.latest_block_slot = some v.latest_block_header.slot) (block : MessageOf f)
    (sized : ∀ a ∈ block.body.attestations, a.Sized)
    (ctxt : state_processing.consensus_context.ConsensusContext) (context : ContextOk v ctxt) :
    ∃ header, types.block.beacon_block.BeaconBlockRef.temporary_block_header block.ref = ok header ∧
      BlockStepCorr (state_processing.per_block_processing.process_block_header v.state header .True ctxt spec)
        (processBlockHeader v.abs block.abs)
        (fun i w ctxt' => u64 i = block.abs.proposerIndex ∧ getBeaconProposerIndex v.abs = .ok (u64 i) ∧
          block.abs.slot = v.abs.slot ∧
          w = { v with
            latest_block_header := header,
            slashings_cache := { v.slashings_cache with latest_block_slot := some header.slot } } ∧
          CachesOk w ∧ ctxt' = { ctxt with proposer_index := some i } ∧ ContextOk w ctxt') := by
  obtain ⟨h, made, slotIs, proposerIs, parentIs, stateIs, bodyIs⟩ := temporary_block_header_ok setting.h64 block sized
  refine ⟨h, made, ?_⟩
  obtain ⟨i, read, spec_i, context'⟩ := get_proposer_index_ok setting v ctxt context
  obtain ⟨last, lastRun, lastSpec⟩ := header_root_ok v.latest_block_header
  have lastIs : v.abs.latestBlockHeader = StateAbs.header v.latest_block_header := by cases f <;> rfl
  have slotAbs : v.abs.slot = u64 v.slot := by cases f <;> rfl
  simp only [state_processing.per_block_processing.process_block_header, processBlockHeader, lh, read, spec_i, lastRun,
    lastIs, lastSpec, ← slotIs, ← proposerIs, ← parentIs, bodyIs, slotAbs]
  have verified : state_processing.per_block_processing.VerifyBlockRoot.Insts.CoreCmpPartialEqVerifyBlockRoot.eq .True .True =
    ok true := by
    simp [state_processing.per_block_processing.VerifyBlockRoot.Insts.CoreCmpPartialEqVerifyBlockRoot.eq]
  simp only [ensure, verified, lh, alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCmpPartialEqFixedBytes.eq,
    state_processing.per_block_processing.errors.BlockOperationError.invalid,
    types.state.slashings_cache.SlashingsCache.update_latest_block_slot, gt_iff_lt, decide_eq_true_eq]
  have headerSlot : (StateAbs.header v.latest_block_header).slot = u64 v.latest_block_header.slot := rfl
  by_cases atSlot : u64 h.slot = u64 v.slot
  swap
  · simp only [atSlot, ↓reduceIte, lh]
    exact .stop ⟨_, rfl⟩
  simp only [atSlot, headerSlot, ↓reduceIte, lh]
  by_cases newer : u64 v.latest_block_header.slot < u64 v.slot
  swap
  · simp only [newer, ↓reduceIte, lh]
    exact .stop ⟨_, rfl⟩
  simp only [newer, ↓reduceIte, lh, liftAccessor, liftSsz, Except.mapError, eq_iff_u64]
  by_cases proposes : u64 h.proposer_index = u64 i
  swap
  · simp only [proposes, ↓reduceIte, lh]
    exact .stop ⟨_, rfl⟩
  simp only [proposes, ↓reduceIte, lh]
  have parents : root h.parent_root = root last ↔ h.parent_root.val = last.val :=
    ⟨fun same => by rw [Hashing.root_injective same], fun same => by rw [Aeneas.Std.Array.ext _ _ same]⟩
  simp only [parents]
  by_cases parent : h.parent_root.val = last.val
  swap
  · simp only [parent, ↓reduceIte, lh]
    exact .stop ⟨_, rfl⟩
  simp only [parent, ↓reduceIte, lh, get_validator_eq, cast_usize_val setting.h64, ← proposes, getValidator_u64 setting.h64]
  cases entry : v.validators.vals[h.proposer_index.val]? with
  | none =>
    simp only [lh]
    exact .stop ⟨_, rfl⟩
  | some x =>
  have slashedIs : (validator x).slashed = x.slashed := rfl
  simp only [lh, slashedIs]
  by_cases slashed : x.slashed = true
  · simp only [slashed, ↓reduceIte, lh, Bool.true_eq_false]
    exact .stop ⟨_, rfl⟩
  simp only [slashed, ↓reduceIte, lh, Bool.false_eq_true]
  have proposer : h.proposer_index = i := (eq_iff_u64 _ _).mpr proposes
  refine .both ⟨h.proposer_index, { v with
      latest_block_header := h,
      slashings_cache := { v.slashings_cache with latest_block_slot := some h.slot } }, _, rfl, ?_, rfl, ?_, ?_, rfl,
    caches.with_header built h, ?_, ?_⟩
  · have same : StateAbs.header h =
        ⟨u64 v.slot, u64 h.proposer_index, root h.parent_root, Vector.replicate 32 0, root h.body_root⟩ := by
      rw [← atSlot, ← stateIs]; rfl
    rw [← same]
    cases f <;> rfl
  · rfl
  · trivial
  · rw [proposer]
  · cases f <;> exact ⟨context'.slot, context'.current, context'.previous, context'.proposer⟩

end LeanLh.Refines
