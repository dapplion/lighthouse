module

public import LeanLh.Refines.Slots.BlockJoin
public import LeanLh.Refines.Operations.Process

/-!
# `per_block_processing`

The block of the spec on a state at its slot, for blocks of the fork of the state, with a check of each signature.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- `per_block_processing` with a check of each signature is the spec's block on a state at its slot. The caller compares
the state root: see `applySignedBlock_eq`. -/
theorem per_block_processing_corr (setting : Setting spec config) (v : View f) (start : BlockReadyStart v)
    (block : BlockOf f) (needs : BlockNeeds config v block)
    (ctxt : state_processing.consensus_context.ConsensusContext) (fresh : FreshContext v ctxt) :
    BlockStepCorr
      (state_processing.per_block_processing.per_block_processing v.state block.signed .VerifyIndividual .True ctxt spec)
      (blockOnState config v.abs block) (fun _ w _ => BlockKeep w) :=
  per_block_processing_of_operations setting
    (fun v ready votes body fit parent_slot parentSlot parent ctxt context indexed empty =>
      process_operations_corr setting v ready votes body fit parent_slot parentSlot parent ctxt context indexed empty)
    v start block needs ctxt fresh

end LeanLh.Refines
