module

public import LeanLh.Refines.Final.Top
public import LeanLh.Refines.Payload.ExecutionPayload

/-!
# The execution engine

`specTransition` has an engine that accepts each payload, because Lighthouse asks its engine outside of the state
transition. Here the engine is any one. At Fulu the spec accepts a block exactly when `specTransition` does and the engine
accepts the payload. At Gloas the block has no payload, and the engine is not asked.
-/

@[expose] public section

namespace LeanLh.Refines

open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec

variable {config : Config} {checks : SignatureChecks}

/-- What the engine is asked for a block: its payload, and the root of its parent. `after` is the state after the block. -/
def EngineAnswersYes {fork : Fork} (engine : ExecutionEngine Preset.mainnet fork)
    (block : BeaconBlock Preset.mainnet fork) (after : BeaconState Preset.mainnet fork) : Prop :=
  ∀ payload : .bellatrix ≤ fork ∧ fork < .glamsterdam, EngineAccepts engine after block.body payload

theorem processBlock_engine_fulu {engine : ExecutionEngine Preset.mainnet .fusaka}
    {t d : BeaconState Preset.mainnet .fusaka} {block : BeaconBlock Preset.mainnet .fusaka} :
    processBlock config checks engine t block = .ok d ↔
      processBlock config checks (.constant true) t block = .ok d ∧ EngineAnswersYes engine block d := by
  have parent : ∀ {e : ExecutionEngine Preset.mainnet .fusaka} {headed withdrawn : BeaconState Preset.mainnet .fusaka},
      processBlock config checks e t block = .ok d → processBlockHeader t block = .ok headed →
      processWithdrawals headed (by decide) (fun _ => block.body.executionPayload (by decide)) = .ok withdrawn →
      withdrawn.latestBlockHeader.parentRoot = d.latestBlockHeader.parentRoot := by
    intro e headed withdrawn whole headedOk withdrawnOk
    obtain ⟨_, _, last⟩ := latestBlockHeader_processBlock whole
    obtain ⟨_, _, rfl⟩ := processBlockHeader_eq headedOk
    rw [(payloadInputs_processWithdrawals withdrawnOk).latestBlockHeader, last]
  have steps : ∀ e : ExecutionEngine Preset.mainnet .fusaka, processBlock config checks e t block = .ok d ↔
      ∃ headed withdrawn paid, processBlockHeader t block = .ok headed ∧
        processWithdrawals headed (by decide) (fun _ => block.body.executionPayload (by decide)) = .ok withdrawn ∧
        processExecutionPayload (fork := .fusaka) config e withdrawn block.body (by decide) = .ok paid ∧
        ∃ mixed, processRandao config checks paid block.body = .ok mixed ∧
        ∃ voted, processEth1Data (by decide) mixed block.body = .ok voted ∧
        ∃ operated, processOperations config checks voted block.body t.latestBlockHeader.slot = .ok operated ∧
          processSyncAggregate config checks operated (by decide) (block.body.syncAggregate (by decide)) = .ok d := by
    intro e
    simp +decide only [processBlock, processBlockAltair, stateBeforeOperations, processBlockExecution, bind_ok_iff, pure,
      Except.pure, Except.ok.injEq, ↓reduceDIte]
    constructor
    · rintro ⟨voted, ⟨_, rfl, headed, headedOk, paid, ⟨withdrawn, withdrawnOk, paidOk⟩, mixed, mixedOk, votedOk⟩, operated,
        operatedOk, synced⟩
      exact ⟨headed, withdrawn, paid, headedOk, withdrawnOk, paidOk, mixed, mixedOk, voted, votedOk, operated, operatedOk, synced⟩
    · rintro ⟨headed, withdrawn, paid, headedOk, withdrawnOk, paidOk, mixed, mixedOk, voted, votedOk, operated, operatedOk, synced⟩
      exact ⟨voted, ⟨_, rfl, headed, headedOk, paid, ⟨withdrawn, withdrawnOk, paidOk⟩, mixed, mixedOk, votedOk⟩, operated,
        operatedOk, synced⟩
  have asked : ∀ {withdrawn : BeaconState Preset.mainnet .fusaka},
      withdrawn.latestBlockHeader.parentRoot = d.latestBlockHeader.parentRoot →
      (EngineAccepts engine withdrawn block.body (by decide) ↔ EngineAnswersYes engine block d) := fun same =>
    (engineAccepts_congr engine block.body (by decide) same).trans ⟨fun yes _ => yes, fun yes => yes _⟩
  constructor
  · intro whole
    obtain ⟨headed, withdrawn, paid, headedOk, withdrawnOk, paidOk, rest⟩ := (steps engine).mp whole
    obtain ⟨yes, paidOk⟩ := (processExecutionPayload_iff engine withdrawn paid block.body).mp paidOk
    exact ⟨(steps _).mpr ⟨headed, withdrawn, paid, headedOk, withdrawnOk, paidOk, rest⟩,
      (asked (parent whole headedOk withdrawnOk)).mp yes⟩
  · rintro ⟨whole, yes⟩
    obtain ⟨headed, withdrawn, paid, headedOk, withdrawnOk, paidOk, rest⟩ := (steps _).mp whole
    exact (steps engine).mpr ⟨headed, withdrawn, paid, headedOk, withdrawnOk,
      (processExecutionPayload_iff engine withdrawn paid block.body).mpr
        ⟨(asked (parent whole headedOk withdrawnOk)).mpr yes, paidOk⟩, rest⟩

theorem processBlock_engine_gloas {engine other : ExecutionEngine Preset.mainnet .glamsterdam}
    {t : BeaconState Preset.mainnet .glamsterdam} {block : BeaconBlock Preset.mainnet .glamsterdam} :
    processBlock config checks engine t block = processBlock config checks other t block := by
  simp +decide only [processBlock, processBlockAltair, stateBeforeOperations, processBlockExecution, ↓reduceDIte]

theorem processBlock_engine {f : Live} {engine : ExecutionEngine Preset.mainnet f.fork}
    {t d : BeaconState Preset.mainnet f.fork} {block : BeaconBlock Preset.mainnet f.fork} :
    processBlock config checks engine t block = .ok d ↔
      processBlock config checks (.constant true) t block = .ok d ∧ EngineAnswersYes engine block d := by
  cases f with
  | fulu => exact processBlock_engine_fulu
  | gloas =>
    rw [processBlock_engine_gloas (other := .constant true)]
    exact ⟨fun h => ⟨h, fun before => absurd before.2 (by decide)⟩, fun h => h.1⟩

/-- With any engine, the spec accepts the block exactly when `specTransition` does and the engine accepts the payload. -/
theorem stateTransitionAcross_engine {f : Live} {x : AnyView} {block : BlockOf f}
    {engine : ExecutionEngine Preset.mainnet f.fork} {d : BeaconState Preset.mainnet f.fork} :
    stateTransitionAcross config .bls engine x.forked block.abs true = .ok d ↔
      specTransition config x block = .ok d ∧ EngineAnswersYes engine block.abs.message d := by
  have steps : ∀ e : ExecutionEngine Preset.mainnet f.fork,
      stateTransitionAcross config .bls e x.forked block.abs true = .ok d ↔
        ∃ t, processSlotsAcross config .bls x.forked block.abs.message.slot = .ok ⟨f.fork, t⟩ ∧
          checkBlockSignature true config .bls t block.abs = .ok () ∧
          processBlock config .bls e t block.abs.message = .ok d ∧
          checkStateRoot true d block.abs.message = .ok () := by
    intro e
    have consensus : f.fork.consensus = f.fork := by cases f <;> rfl
    constructor
    · intro whole
      obtain ⟨t, slots, applied⟩ := stateTransitionAcross_ok whole
      simp only [applySignedBlock, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at applied
      obtain ⟨⟨⟩, signed, after, blockOk, ⟨⟩, rooted, rfl⟩ := applied
      exact ⟨t, slots, signed, blockOk, rooted⟩
    · rintro ⟨t, slots, signed, blockOk, rooted⟩
      rw [stateTransitionAcross_same consensus slots]
      simp only [applySignedBlock, bind_ok_iff, pure, Except.pure, Except.ok.injEq]
      exact ⟨(), signed, d, blockOk, (), rooted, rfl⟩
  unfold specTransition
  rw [steps engine, steps]
  constructor
  · rintro ⟨t, slots, signed, blockOk, rooted⟩
    obtain ⟨blockOk, yes⟩ := processBlock_engine.mp blockOk
    exact ⟨⟨t, slots, signed, blockOk, rooted⟩, yes⟩
  · rintro ⟨⟨t, slots, signed, blockOk, rooted⟩, yes⟩
    exact ⟨t, slots, signed, processBlock_engine.mpr ⟨blockOk, yes⟩, rooted⟩

end LeanLh.Refines
