module

public import LeanLh.Refines.Final.Areas
public import LeanLh.Refines.Final.Chain
public import LeanLh.Refines.Final.Engine
public import LeanLh.Refines.Final.MainnetSpec
public import LeanLh.Refines.EpochRest.ProcessEpoch
public import LeanLh.Refines.Slots.Block

/-!
# The state transition of Lighthouse refines EthLib

The results of the whole proof.

- `lighthouse_transition`: one block, for each configuration that Lighthouse and the spec share.
- `lighthouse_accepts_iff`: the same for any execution engine, as one equivalence.
- `lighthouse_chain`: a list of blocks.
- `lighthouse_mainnet`: one block, with the constants of `ChainSpec::mainnet()`.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {config : Config} {spec : types.core.chain_spec.ChainSpec} {budget scoreBound : Nat} {f : Live}

theorem areaSteps (setting : Setting spec config) : AreaSteps spec config budget scoreBound :=
  areaSteps_of setting (fun v caches bits ready => process_epoch_keep_corr setting v caches bits ready)
    fun v start block needs ctxt fresh => per_block_processing_corr setting v start block needs ctxt fresh

/-- **One block.** Lighthouse and the spec both accept it, and reach the same state, or both reject it. Lighthouse does not
panic. `Accepts` also says that the next block can start on the new state. -/
theorem lighthouse_transition (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) {x : AnyView}
    (state : ChainState config x) (block : BlockOf f)
    (needs : SlotsNeeds config budget scoreBound x.forked block.abs.message.slot)
    (formed : ∀ t, processSlotsAcross config .bls x.forked block.abs.message.slot = .ok ⟨f.fork, t⟩ →
      BlockWellFormed config t block) :
    Corr (state_transition_mainnet x.state block.signed spec) (specTransition config x block) Accepts
      (fun r => ∃ e, r.1 = .Err e) :=
  state_transition_mainnet_corr setting (areaSteps setting) ready state block needs formed

/-- **One block, with any execution engine.** The spec accepts the block with the new state `d` exactly when Lighthouse
returns a state that is `d`, and the engine accepts the payload. -/
theorem lighthouse_accepts_iff (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) {x : AnyView}
    (state : ChainState config x) (block : BlockOf f)
    (needs : SlotsNeeds config budget scoreBound x.forked block.abs.message.slot)
    (formed : ∀ t, processSlotsAcross config .bls x.forked block.abs.message.slot = .ok ⟨f.fork, t⟩ →
      BlockWellFormed config t block)
    (engine : ExecutionEngine Preset.mainnet f.fork) (d : BeaconState Preset.mainnet f.fork) :
    stateTransitionAcross config .bls engine x.forked block.abs true = .ok d ↔
      (∃ w : View f, state_transition_mainnet x.state block.signed spec = ok (.Ok (), w.state) ∧ w.abs = d) ∧
        EngineAnswersYes engine block.abs.message d := by
  rw [stateTransitionAcross_engine]
  refine and_congr_left fun _ => ?_
  rcases lighthouse_transition setting ready state block needs formed with
    ⟨r, t, ran, accepted, w, rfl, rfl, -⟩ | ⟨⟨r, after⟩, err, ran, rejected, e, stopped⟩
  · rw [ran, accepted]
    constructor
    · intro same
      exact ⟨w, rfl, Except.ok.inj same⟩
    · rintro ⟨u, same, rfl⟩
      simp only [Result.ok.injEq, Prod.mk.injEq, true_and] at same
      rw [View.state_injective same]
  · dsimp only at stopped
    subst stopped
    rw [ran, rejected]
    constructor
    · intro same
      cases same
    · rintro ⟨u, same, -⟩
      simp only [Result.ok.injEq, Prod.mk.injEq, reduceCtorEq, false_and] at same

/-- **A chain of blocks.** Lighthouse and the spec accept the same blocks and reach the same state. -/
theorem lighthouse_chain (setting : Setting spec config) (ready : ConfigReady config budget scoreBound)
    (blocks : List AnyBlock) (x : AnyView) (state : ChainState config x)
    (needs : ∀ before b rest s, blocks = before ++ b :: rest → specBlocks config before x.forked = .ok s →
      BlockStepNeeds config budget scoreBound s b) :
    Corr (runBlocks spec blocks x.state) (specBlocks config blocks x.forked)
      (fun r t => ∃ w : AnyView, r = (.Ok (), w.state) ∧ w.forked = t ∧ ChainState config w)
      (fun r => ∃ e, r.1 = .Err e) :=
  runBlocks_corr setting (areaSteps setting) ready blocks x state needs

/-- **One block, on mainnet.** The constants are those of `ChainSpec::mainnet()`: Fulu, then Gloas at epoch 505600. -/
theorem lighthouse_mainnet (h64 : System.Platform.numBits = 64) (rest : types.core.chain_spec.ChainSpec) {x : AnyView}
    (state : ChainState (mainnetWithGloas 505600) x) (block : BlockOf f)
    (needs : SlotsNeeds (mainnetWithGloas 505600) (2 ^ 57) (2 ^ 23) x.forked block.abs.message.slot)
    (formed : ∀ t, processSlotsAcross (mainnetWithGloas 505600) .bls x.forked block.abs.message.slot = .ok ⟨f.fork, t⟩ →
      BlockWellFormed (mainnetWithGloas 505600) t block) :
    Corr (state_transition_mainnet x.state block.signed (mainnetSpec rest))
      (specTransition (mainnetWithGloas 505600) x block) Accepts (fun r => ∃ e, r.1 = .Err e) :=
  lighthouse_transition ⟨h64, specFits_mainnet rest⟩ (configReady_mainnetWithGloas (by decide)) state block needs formed

end LeanLh.Refines
