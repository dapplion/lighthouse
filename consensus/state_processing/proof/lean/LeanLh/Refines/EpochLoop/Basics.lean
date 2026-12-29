module

public import LeanLh.Refines.Committees.Basics
public import LeanLh.Refines.EpochQueues.After
public import EthLib.Consensus.Proofs.Transition.EpochDecomposition
public import EthLib.Consensus.Proofs.Transition.Totality.EpochElectra

/-!
# The single pass of the epoch transition: definitions

The spec runs one pass after the other over all validators. Lighthouse runs most of the passes in one loop,
and after the loop the parts that need several validators at once.

- `stages` lists the passes of the spec that `process_epoch_single_pass` does.
- `loopStages` are those before the pending deposits. The loop does them, and more: the credits of the plan of the
  deposits, and most of the new effective balances. `refreshed` of `EpochQueues/Defs.lean` is the state after it.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open lean_entry.state_processing.per_epoch_processing.single_pass

variable {fork : Base.Fork}

/-- `SinglePassConfig::enable_all`, as `process_epoch` calls the function. -/
def allOn : SinglePassConfig := ⟨true, true, true, true, true, true, true, true, true, true⟩

@[lh] theorem enable_all_eq : SinglePassConfig.enable_all = ok allOn := rfl

theorem late_altair (f : Live) : Fork.altair ≤ f.fork := by cases f <;> decide
theorem late_electra (f : Live) : Fork.pectra ≤ f.fork := by cases f <;> decide
theorem late_fulu (f : Live) : Fork.fusaka ≤ f.fork := by cases f <;> decide

/-- The passes before the pending deposits. -/
def loopStages : List EpochStage := [.inactivity, .rewards, .registry, .slashings]

/-- The passes that the area `EpochQueues` proves: `queuePasses`. -/
def queueStages : List EpochStage := [.pendingDeposits, .pendingConsolidations, .payments, .effectiveBalances]

/-- The passes that `process_epoch_single_pass` does, in the order of the spec.

The spec resets the votes on the deposit contract between the slashings and the deposits, and does the
resets of slashings and mixes, the history, the participation and the sync committees before the lookahead.
Lighthouse does these after the function. -/
def stages : List EpochStage := loopStages ++ queueStages ++ [.proposerLookahead, .ptcWindow]

/-- The stages of the spec, one after the other. -/
abbrev runStages (config : Config) (list : List EpochStage) (t : BeaconState Preset.mainnet fork) :
    Except TransitionError (BeaconState Preset.mainnet fork) :=
  EpochTrace.run (EpochStage.action config SignatureChecks.bls) list t

end LeanLh.Refines.SinglePass
