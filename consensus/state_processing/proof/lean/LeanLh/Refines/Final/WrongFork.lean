module

public import LeanLh.Refines.Epochs
public import LeanLh.Refines.Block
public import LeanLh.Refines.Signatures.ForkAt

/-!
# A block of the wrong fork

A block has the type of one fork. Lighthouse compares that fork with the one of the schedule at the slot of the block,
and the spec compares it with the fork of the state after the slots.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

@[lh] theorem signed_message_eq (block : BlockOf f) :
    types.block.signed_beacon_block.SignedBeaconBlock.message block.signed = ok block.message.ref := by
  cases f <;> simp only [types.block.signed_beacon_block.SignedBeaconBlock.message, BlockOf.signed, BlockOf.message,
    MessageOf.ref, types.block.signed_beacon_block.SignedBeaconBlock.to_ref, bind_ok, bind_tc_ok]

@[lh] theorem message_slot_eq (block : BlockOf f) :
    types.block.beacon_block.BeaconBlockRef.slot block.message.ref = ok (toU64 block.abs.message.slot) := by
  cases f <;> simp only [types.block.beacon_block.BeaconBlockRef.slot, BlockOf.message, MessageOf.ref] <;> congr 1

/-- `SignedBeaconBlock::fork_name` is `Ok` exactly when the schedule has the fork of the block at its slot. -/
theorem block_fork_name_ok (setting : Setting spec config) (block : BlockOf f)
    (near : computeEpochAtSlot Preset.mainnet block.abs.message.slot ≠ FAR_FUTURE_EPOCH) :
    ∃ r, types.block.signed_beacon_block.SignedBeaconBlock.fork_name block.signed spec = ok r ∧
      (config.consensusForkAtEpoch (computeEpochAtSlot Preset.mainnet block.abs.message.slot) = f.fork → r = .Ok f.forkName) ∧
      (config.consensusForkAtEpoch (computeEpochAtSlot Preset.mainnet block.abs.message.slot) ≠ f.fork → ∃ e, r = .Err e) := by
  obtain ⟨called, run, same, _⟩ := Signatures.fork_name_at_epoch_ok setting.fits
    (epoch := toU64 (computeEpochAtSlot Preset.mainnet block.abs.message.slot)) (by simpa using near)
  rw [u64_toU64] at same
  have own : types.block.beacon_block.BeaconBlockRef.fork_name_unchecked block.message.ref = ok f.forkName := by
    cases f <;> rfl
  simp only [types.block.signed_beacon_block.SignedBeaconBlock.fork_name, types.block.beacon_block.BeaconBlockRef.fork_name,
    types.core.chain_spec.ChainSpec.fork_name_at_slot, lh, run, own, u64_toU64,
    types.fork.fork_name.ForkName.Insts.CoreCmpPartialEqForkName.eq]
  rw [← same]
  cases f <;> cases called <;>
    simp [Signatures.forkOf, Live.fork, types.fork.fork_name.ForkName.read_discriminant]

/-- Block processing rejects a block of the wrong fork before it reads the state. -/
theorem per_block_processing_wrong_fork (setting : Setting spec config) (block : BlockOf f)
    (near : computeEpochAtSlot Preset.mainnet block.abs.message.slot ≠ FAR_FUTURE_EPOCH)
    (wrong : config.consensusForkAtEpoch (computeEpochAtSlot Preset.mainnet block.abs.message.slot) ≠ f.fork)
    (state : types.state.beacon_state.BeaconState)
    (strategy : state_processing.per_block_processing.BlockSignatureStrategy)
    (verify : state_processing.per_block_processing.VerifyBlockRoot)
    (ctxt : state_processing.consensus_context.ConsensusContext) :
    ∃ e, state_processing.per_block_processing.per_block_processing state block.signed strategy verify ctxt spec =
      ok (.Err e, state, ctxt) := by
  obtain ⟨r, run, _, rejects⟩ := block_fork_name_ok setting block near
  obtain ⟨e, rfl⟩ := rejects wrong
  refine ⟨.InconsistentBlockFork e, ?_⟩
  simp only [state_processing.per_block_processing.per_block_processing,
    state_processing.per_block_processing.errors.BlockProcessingError.InconsistentBlockFork.constructor, lh, run]

end LeanLh.Refines
