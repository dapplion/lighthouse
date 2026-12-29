module

public import LeanLh.Refines.EpochRest.Join
public import LeanLh.Refines.EpochLoop.Main

/-!
# `process_epoch` against the spec's `processEpoch`

`process_epoch_of_pass` with the theorem of the single pass.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open lean_entry LeanLh.StateAbs

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config} {budget scoreBound : Nat}

/-- `process_epoch` is the spec's `processEpoch`, with all that the next step may need of the caches. -/
theorem process_epoch_keep_corr (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (bits : BitsShaped v) (ready : EpochReady config budget scoreBound v) :
    StepCorr (state_processing.per_epoch_processing.process_epoch v.state spec) (processEpoch config .bls v.abs)
      (fun _ w => EpochKeep v w) :=
  process_epoch_of_pass setting (fun v caches ready' draw =>
    SinglePass.process_epoch_single_pass_corr setting ready.constants v caches ready' draw) v caches bits ready

end LeanLh.Refines
