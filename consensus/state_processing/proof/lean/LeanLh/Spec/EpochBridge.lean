module

public import LeanLh.Spec.EffectiveBalance
public import LeanLh.Spec.Lemmas
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Transition.EpochDecomposition
public import EthLib.Consensus.Proofs.Transition.EpochJustification
public import EthLib.Consensus.Proofs.Transition.EpochPending
public import EthLib.Consensus.Proofs.Transition.InactivityLeakVoter
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Transition.StateTransition

/-!
# The epoch as a list of stages

`Before config s stage P` says that `P` holds of each state that the spec reaches from `s` just before `stage`.

Source: `Refines/EpochBridge.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

variable {fork : Fork}

abbrev EpochAction (config : Config) :
    EpochStage → BeaconState Preset.mainnet fork → Except TransitionError (BeaconState Preset.mainnet fork) :=
  EpochStage.action config SignatureChecks.bls

/-- `P` holds of each state EthLib reaches from `s` just before `stage`. -/
def Before (config : Config) (s : BeaconState Preset.mainnet fork) (stage : EpochStage)
    (P : BeaconState Preset.mainnet fork → Prop) : Prop :=
  ∀ t, EpochTrace (EpochAction config) (EpochStage.stagesBefore stage) s t → P t

theorem Before.at {config : Config} {s t : BeaconState Preset.mainnet fork} {stage : EpochStage}
    {P : BeaconState Preset.mainnet fork → Prop} {ks : List EpochStage} (h : Before config s stage P)
    (trace : EpochTrace (EpochAction config) ks s t) (hks : ks = EpochStage.stagesBefore stage := by decide) :
    P t := by
  subst hks
  exact h t trace

theorem trace_slot {config : Config} {ks : List EpochStage} {s t : BeaconState Preset.mainnet fork}
    (trace : EpochTrace (EpochAction config) ks s t) : t.slot = s.slot :=
  trace.transport (fun (a b : BeaconState Preset.mainnet fork) => b.slot = a.slot) (fun _ => rfl)
    (fun one two => two.trans one)
    fun _ _ _ _ computed => (EpochStage.action_cases.mp computed).slot_eq

theorem trace_epoch {config : Config} {ks : List EpochStage} {s t : BeaconState Preset.mainnet fork}
    (trace : EpochTrace (EpochAction config) ks s t) : getCurrentEpoch t = getCurrentEpoch s := by
  simp only [getCurrentEpoch, trace_slot trace]

theorem run_cons {σ ε : Type} (action : EpochStage → σ → Except ε σ) (k : EpochStage) (ks : List EpochStage)
    (s : σ) : EpochTrace.run action (k :: ks) s = action k s >>= EpochTrace.run action ks := rfl

theorem run_nil {σ ε : Type} (action : EpochStage → σ → Except ε σ) (s : σ) :
    EpochTrace.run action [] s = .ok s := rfl

/-- EthLib's raw target weight: `targetWeight` read from the abstract registry and flags.
EthLib only reads it raised to one increment, through `getTotalBalance`. -/
def specTargetWeight (t : BeaconState Preset.mainnet fork) (altair : .altair ≤ fork) (ce : Nat) : Nat :=
  rangeSum t.validators.data.size fun i =>
    match t.validators.data[i]? with
    | some x =>
      if x.activationEpoch.toNat ≤ ce ∧ ce < x.exitEpoch.toNat ∧ x.slashed = false ∧
          hasFlag ((t.currentEpochParticipation altair).data.getD i 0) TIMELY_TARGET_FLAG_INDEX = true
      then x.effectiveBalance.toNat else 0
    | none => 0

end LeanLh.Spec
