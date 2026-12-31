module

public import LeanLh.Refines.Final.Main
public import LeanLh.Spec.FromGenesis
import EthLib.Consensus.Proofs.ForkSchedule

/-!
# A chain that starts at genesis

`ChainSpecState` is what the theorems assume of the spec state that a chain starts from. Here each of its facts that the rules
of the spec imply is proved for a run of the spec from genesis. `GenesisRunNeeds` is what stays.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {config : Config} {checks : SignatureChecks} {spec : types.core.chain_spec.ChainSpec} {budget scoreBound : Nat}
  {f : Live}

/-- After the first epoch of Fulu, some validator was active in the previous epoch: the lookahead of that epoch named one. -/
theorem previousActive_of_genesis_run (ordered : config.ForkEpochsOrdered) (altair : 0 < config.ALTAIR_FORK_EPOCH)
    {g x : ForkedBeaconState Preset.mainnet} (genesis : Genesis config checks g) (run : Run config checks g x)
    (later : config.FULU_FORK_EPOCH < getCurrentEpoch x.state) : PreviousActive x.state := by
  have fulu {y : ForkedBeaconState Preset.mainnet} (run : Run config checks g y)
      (started : config.FULU_FORK_EPOCH ≤ getCurrentEpoch y.state) : .fusaka ≤ y.fork := by
    have scheduled : y.fork = config.consensusForkAtEpoch (getCurrentEpoch y.state) := onSchedule_of_genesis_run ordered altair genesis run
    rw [scheduled]
    exact Config.le_forkAtEpoch rfl started
  induction run with
  | nil => exact absurd (fulu .nil (UInt64.le_of_lt later)) (not_since_of_genesis genesis (by decide))
  | @snoc middle last pre step held =>
    cases step with
    | slot ok =>
      obtain ⟨advanced, advancedOk, upgraded⟩ := bind_ok_iff.mp ok
      have next := advanceSlot_slot advancedOk
      have slot : last.state.slot = advanced.slot := processUpgrades_slot upgraded
      have now : (getCurrentEpoch middle.state).toNat = middle.state.slot.toNat / 32 := getCurrentEpoch_toNat middle.state
      have after : (getCurrentEpoch advanced).toNat = advanced.slot.toNat / 32 := getCurrentEpoch_toNat advanced
      have same : getCurrentEpoch last.state = getCurrentEpoch advanced := by simp only [getCurrentEpoch, slot]
      rw [same] at later
      have later := UInt64.lt_iff_toNat_lt.mp later
      have started : config.FULU_FORK_EPOCH ≤ getCurrentEpoch middle.state := UInt64.le_iff_toNat_le.mpr (by omega)
      have lookahead := Run.lookaheadActive (by decide) genesis pre
      refine previousActive_processUpgrades upgraded
        (previousActive_advanceSlot_of (fulu (y := middle) pre started) advancedOk lookahead fun inside => held ?_)
      exact UInt64.lt_iff_toNat_lt.mpr (Nat.lt_of_lt_of_eq later inside)
    | block engine signed _ ok =>
      obtain ⟨blockRun, rfl⟩ := applySignedBlock_steps ok
      have applied := blockRun.processedOk
      have slot := (frame_processBlock applied).slot
      exact previousActive_processBlock applied (held (by
        simpa only [getCurrentEpoch, slot] using later))

/-- What stays to check of a state that a run of the spec reaches from genesis. The rules of the spec imply none of it. -/
structure GenesisRunNeeds (config : Config) (x : ForkedBeaconState Preset.mainnet) : Prop where
  fork : x.fork = .fusaka ∨ x.fork = .glamsterdam
  /-- There are at most `2^40` validators and at most `2^40` builders. Before Gloas the types of the spec say so. -/
  registries : RegistriesFit x
  /-- Three times the sum of the effective balances fits in 64 bits. -/
  effective : EffectiveFits x.state
  /-- The deposits of the eth1 chain have ended. That depends on the deposits that people made. -/
  deposits : DepositsEnded x.state
  /-- In the first epoch of Fulu, some validator was active in the epoch before. After it, this is proved. -/
  previous : config.FULU_FORK_EPOCH < getCurrentEpoch x.state ∨ PreviousActive x.state

/-- A state that a run of the spec reaches from genesis has the facts that the theorems assume of a first state. -/
theorem chainSpecState_of_genesis_run (ready : ConfigReady config budget scoreBound) (altair : 0 < config.ALTAIR_FORK_EPOCH)
    {g x : ForkedBeaconState Preset.mainnet} (genesis : Genesis config .bls g) (run : Run config .bls g x)
    (needs : GenesisRunNeeds config x) : ChainSpecState config x := by
  have fulu : .fusaka ≤ x.fork := by rcases needs.fork with same | same <;> rw [same] <;> decide
  have notHeze : x.fork < .hegota := by rcases needs.fork with same | same <;> rw [same] <;> decide
  have tracks := forkTracks_of_genesis_run ready.ordered altair genesis run needs.fork
  exact
    { started := tracks.2
      previous := needs.previous.elim (previousActive_of_genesis_run ready.ordered altair genesis run) id
      carried := carried_of_genesis_run ready.ordered altair ready.apart ready.schedule ready.electraBlobs genesis run fulu
        notHeze needs.registries needs.effective
      tracks := tracks.1
      facts := carriedFacts_of_genesis_run ready.constants.delay genesis run fulu needs.registries.1
      deposits := needs.deposits }

/-- **One block of a chain from genesis.** As `lighthouse_transition`, for a state that a run of the spec reaches from genesis. -/
theorem lighthouse_transition_from_genesis (setting : Setting spec config) (ready : ConfigReady config budget scoreBound)
    (altair : 0 < config.ALTAIR_FORK_EPOCH) {g : ForkedBeaconState Preset.mainnet} {x : AnyView}
    (genesis : Genesis config .bls g) (run : Run config .bls g x.forked) (start : GenesisRunNeeds config x.forked)
    (keep : StateKeep x.view) (block : BlockOf f)
    (needs : SlotsNeeds config budget scoreBound x.forked block.abs.message.slot)
    (formed : ∀ t, processSlotsAcross config .bls x.forked block.abs.message.slot = .ok ⟨f.fork, t⟩ →
      BlockWellFormed config t block) :
    Corr (state_transition_mainnet x.state block.signed spec) (specTransition config x block) Accepts
      (fun r => ∃ e, r.1 = .Err e) :=
  lighthouse_transition setting ready ⟨keep, chainSpecState_of_genesis_run ready altair genesis run start⟩ block needs formed

end LeanLh.Refines
