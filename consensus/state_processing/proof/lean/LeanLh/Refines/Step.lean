module

public import LeanLh.Refines.Corr
public import LeanLh.Refines.Caches
public import LeanLh.Refines.Lists
public import LeanLh.Refines.SpecFits
public import EthLib.Consensus.Transition.StateTransition

/-!
# The form of the theorem of each step

A function of the state transition takes the state of a view `v` and returns a new state. `StepCorr` says
that it does what the function of the spec does to `v.abs`. Either both accept, and the new state is the
state of a view `w` that maps to the new state of the spec, or both reject.

Nothing is said of the state after an error: Lighthouse drops it.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open lean_entry LeanLh.StateAbs

/-- What all theorems assume of the machine and of the constants. -/
structure Setting (spec : types.core.chain_spec.ChainSpec) (config : Config) : Prop where
  h64 : System.Platform.numBits = 64
  fits : SpecFits spec config

/-- A Lighthouse function that returns `Result<R, E>` and changes the state, against the spec.

`Keep x w` is what holds of the value and the view after the step. -/
abbrev StepCorr {R E ε : Type} {f : Live}
    (run : Result (core.result.Result R E × types.state.beacon_state.BeaconState))
    (spec : Except ε (BeaconState Preset.mainnet f.fork)) (Keep : R → View f → Prop) : Prop :=
  Corr run spec (fun r t => ∃ x w, r = (.Ok x, View.state w) ∧ w.abs = t ∧ Keep x w)
    (fun r => ∃ e, r.1 = .Err e)

/-- The same for a function that changes the context of the block too. -/
abbrev BlockStepCorr {R E ε : Type} {f : Live}
    (run : Result (core.result.Result R E × types.state.beacon_state.BeaconState ×
      state_processing.consensus_context.ConsensusContext))
    (spec : Except ε (BeaconState Preset.mainnet f.fork))
    (Keep : R → View f → state_processing.consensus_context.ConsensusContext → Prop) : Prop :=
  Corr run spec (fun r t => ∃ x w ctxt, r = (.Ok x, View.state w, ctxt) ∧ w.abs = t ∧ Keep x w ctxt)
    (fun r => ∃ e, r.1 = .Err e)

/-- A Lighthouse function that reads the state and returns `Result<R, E>`, against the spec. -/
abbrev ReadCorr {R E ε β : Type} (run : Result (core.result.Result R E)) (spec : Except ε β)
    (Rel : R → β → Prop) : Prop :=
  Corr run spec (fun r b => ∃ x, r = .Ok x ∧ Rel x b) (fun r => ∃ e, r = .Err e)

/-- The index of a validator. -/
def index (i : Usize) : ValidatorIndex := UInt64.ofNat i.val

/-- The context of a block holds values of the state, and at most caches the proposer.

The indexed attestations that it caches are a matter of the proof of the attestations. -/
structure ContextOk {f : Live} (v : View f) (ctxt : state_processing.consensus_context.ConsensusContext) : Prop where
  slot : ctxt.slot = v.slot
  current : u64 ctxt.current_epoch = getCurrentEpoch v.abs
  previous : u64 ctxt.previous_epoch = getPreviousEpoch v.abs
  proposer : ∀ i, ctxt.proposer_index = some i → getBeaconProposerIndex v.abs = .ok (u64 i)

namespace StepCorr

variable {f : Live} {T : Type} {E : Type} {ε : Type}
  {Keep : T → View f → Prop}

/-- Both sides succeed. -/
theorem ok {x : T} {w : View f} (keep : Keep x w) :
    StepCorr (Aeneas.Std.Result.ok (core.result.Result.Ok x, w.state) :
        Result (core.result.Result T E × types.state.beacon_state.BeaconState))
      (.ok w.abs : Except ε (BeaconState Preset.mainnet f.fork)) Keep :=
  .inl ⟨_, _, rfl, rfl, x, w, rfl, rfl, keep⟩

/-- Both sides reject. The state of the code does not matter then. -/
theorem err {e : E} {s : types.state.beacon_state.BeaconState} {err : ε} :
    StepCorr (Aeneas.Std.Result.ok (core.result.Result.Err e, s) :
        Result (core.result.Result T E × types.state.beacon_state.BeaconState))
      (.error err : Except ε (BeaconState Preset.mainnet f.fork)) Keep :=
  .inr ⟨_, _, rfl, rfl, e, rfl⟩

end StepCorr

/-- A validator with a participation flag is active in the epoch of the flag.

The totals of the attesting balances count active validators only, but Lighthouse subtracts the balance of a
slashed validator for each flag that it has. -/
structure FlagsActive {fork : Fork} (t : BeaconState Preset.mainnet fork) (altair : .altair ≤ fork) : Prop where
  current : ∀ (i : Nat) (v : Validator) (p : ParticipationFlags), t.validators.data[i]? = some v →
    (t.currentEpochParticipation altair).data[i]? = some p → p ≠ 0 → isActiveValidator v (getCurrentEpoch t) = true
  previous : ∀ (i : Nat) (v : Validator) (p : ParticipationFlags), t.validators.data[i]? = some v →
    (t.previousEpochParticipation altair).data[i]? = some p → p ≠ 0 → isActiveValidator v (getPreviousEpoch t) = true

end LeanLh.Refines
