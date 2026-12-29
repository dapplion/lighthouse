module

public import LeanLh.Refines.Final.Steps
public import LeanLh.Refines.Slots.BuildCaches
public import LeanLh.Refines.Slots.Upgrade

/-!
# The theorems about the parts

`AreaSteps` from the theorems of each area.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {config : Config} {spec : types.core.chain_spec.ChainSpec} {budget scoreBound : Nat}

/-- What is left to prove: one epoch and one block. -/
theorem areaSteps_of (setting : Setting spec config)
    (epoch : ∀ {f : Live} (v : View f), CachesOk v → BitsShaped v → EpochReady config budget scoreBound v →
      StepCorr (state_processing.per_epoch_processing.process_epoch v.state spec) (processEpoch config .bls v.abs)
        (fun _ w => EpochKeep v w))
    (block : ∀ {f : Live} (v : View f), BlockReadyStart v → ∀ (block : BlockOf f), BlockNeeds config v block →
      ∀ ctxt : state_processing.consensus_context.ConsensusContext, FreshContext v ctxt →
      BlockStepCorr
        (state_processing.per_block_processing.per_block_processing v.state block.signed .VerifyIndividual .True ctxt spec)
        (blockOnState config v.abs block) (fun _ w _ => BlockKeep w)) :
    AreaSteps spec config budget scoreBound where
  epoch := epoch
  slots count v caches bits supplies := advanceStates_corr setting .FullVerification count v caches bits none (by intro r given; cases given) supplies
  caches v caches total fits keys := build_caches_ok setting v caches total fits keys
  block := block

end LeanLh.Refines
