module

public import LeanLh.Refines.Final.Top

/-!
# A chain of blocks

The state after a block is again a `ChainState`, so the theorem holds for each block of a chain.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {config : Config} {spec : types.core.chain_spec.ChainSpec} {budget scoreBound : Nat} {f : Live}

theorem Live.notHeze (f : Live) : f.fork < .hegota := by cases f <;> decide

/-- What the facts for the next block need of an accepted block. `t` is the state after the slots before it. -/
structure HandsOn {fork : Fork} (t : BeaconState Preset.mainnet fork) (block : BeaconBlock Preset.mainnet fork) : Prop where
  /-- There are at most `2^40` builders. -/
  builders : ∀ gloas : .glamsterdam ≤ fork, (t.builders gloas).data.size +
    ((block.body.parentExecutionRequests gloas).builderDeposits gloas).data.size ≤ 2 ^ 40

/-- From Fulu, a block that the spec accepts has no deposit. -/
theorem no_deposits_of_processBlock {fork : Fork} {config : Config} {checks : SignatureChecks}
    {engine : ExecutionEngine Preset.mainnet fork} {s d : BeaconState Preset.mainnet fork}
    {block : BeaconBlock Preset.mainnet fork} (fulu : .fusaka ≤ fork) (notHeze : fork < .hegota)
    (accepted : processBlock config checks engine s block = .ok d) : (block.body.deposits notHeze).data.size = 0 := by
  obtain ⟨_, _, _, _, _, _, operated, _⟩ :=
    processBlock_parts_of (fun _ _ => True) (fun _ _ => (block.body.deposits notHeze).data.size = 0) (fun _ _ => True)
      (fun _ => trivial) (fun ok => processOperations_no_deposit fulu ok notHeze) (fun _ => trivial) (fun _ => trivial) accepted
  exact operated

/-- An accepted block keeps the facts of the chain. -/
theorem ChainSpecState.after_transition {fork : Fork} {s : ForkedBeaconState Preset.mainnet}
    {engine : ExecutionEngine Preset.mainnet fork} {signed : SignedBeaconBlock Preset.mainnet fork}
    {d : BeaconState Preset.mainnet fork} (ready : ConfigReady config budget scoreBound) (held : ChainSpecState config s)
    (needs : SlotsNeeds config budget scoreBound s signed.message.slot) (notHeze : fork < .hegota)
    (accepted : stateTransitionAcross config .bls engine s signed true = .ok d)
    (hands : ∀ t, processSlotsAcross config .bls s signed.message.slot = .ok ⟨fork, t⟩ → HandsOn t signed.message) :
    ChainSpecState config ⟨fork, d⟩ := by
  obtain ⟨t, slots, applied⟩ := stateTransitionAcross_ok accepted
  obtain ⟨run, rfl⟩ := applySignedBlock_steps applied
  have processed := run.processedOk
  have after := held.after_slots needs notHeze slots
  have frame := frame_processBlock processed
  have fulu : .fusaka ≤ fork := after.fulu
  exact {
    started := started_of_later after.started (Nat.le_of_eq (congrArg UInt64.toNat frame.slot.symm))
    previous := previousActive_processBlock processed after.previous
    carried := Carried.after_transition held.carried slots processed held.fulu notHeze (no_deposits_of_processBlock fulu notHeze processed)
      (Nat.lt_of_le_of_lt needs.few (by decide)) (held.chains needs.supplies) (hands t slots).builders
      fun _ => ⟨ready.schedule, ready.electraBlobs⟩
    tracks := held.tracks.after_transition slots processed
    facts := held.facts.after_transition held.fulu held.carried.invariant
      (held.carried.within held.fulu (Nat.lt_of_le_of_lt needs.few (by decide)) slots) slots processed
    deposits := depositsEnded_processBlock fulu processed after.deposits }

/-- A signed block of either fork. -/
structure AnyBlock where
  live : Live
  block : BlockOf live

/-- Lighthouse on a list of blocks. It stops at the first error. -/
noncomputable def runBlocks (spec : types.core.chain_spec.ChainSpec) :
    List AnyBlock → types.state.beacon_state.BeaconState →
      Result (core.result.Result Unit StateTransitionError × types.state.beacon_state.BeaconState)
  | [], state => ok (.Ok (), state)
  | b :: rest, state => do
    let (r, state) ← state_transition_mainnet state b.block.signed spec
    match r with
    | .Ok _ => runBlocks spec rest state
    | .Err e => ok (.Err e, state)

/-- The spec on the same list. -/
def specBlocks (config : Config) :
    List AnyBlock → ForkedBeaconState Preset.mainnet → Except TransitionError (ForkedBeaconState Preset.mainnet)
  | [], s => .ok s
  | b :: rest, s => do
    let after ← stateTransitionAcross config .bls (.constant true) s b.block.abs true
    specBlocks config rest ⟨b.live.fork, after⟩

/-- What one block of a chain assumes of the spec state before it. -/
structure BlockStepNeeds (config : Config) (budget scoreBound : Nat) (s : ForkedBeaconState Preset.mainnet) (b : AnyBlock) :
    Prop where
  slots : SlotsNeeds config budget scoreBound s b.block.abs.message.slot
  formed : ∀ t, processSlotsAcross config .bls s b.block.abs.message.slot = .ok ⟨b.live.fork, t⟩ →
    BlockWellFormed config t b.block
  hands : ∀ t, processSlotsAcross config .bls s b.block.abs.message.slot = .ok ⟨b.live.fork, t⟩ →
    HandsOn t b.block.abs.message

/-- **On a chain of blocks, Lighthouse and the spec accept the same blocks and reach the same state.**

`needs` is about each spec state that the accepted blocks before a block reach. -/
theorem runBlocks_corr (setting : Setting spec config) (steps : AreaSteps spec config budget scoreBound)
    (ready : ConfigReady config budget scoreBound) :
    ∀ (blocks : List AnyBlock) (x : AnyView), ChainState config x →
      (∀ before b rest s, blocks = before ++ b :: rest → specBlocks config before x.forked = .ok s →
        BlockStepNeeds config budget scoreBound s b) →
      Corr (runBlocks spec blocks x.state) (specBlocks config blocks x.forked)
        (fun r t => ∃ w : AnyView, r = (.Ok (), w.state) ∧ w.forked = t ∧ ChainState config w)
        (fun r => ∃ e, r.1 = .Err e)
  | [], x, state, _ => .inl ⟨_, _, rfl, rfl, x, rfl, rfl, state⟩
  | b :: rest, x, state, needs => by
    have here := needs [] b rest x.forked rfl rfl
    rcases state_transition_mainnet_corr setting steps ready state b.block here.slots here.formed with
      ⟨r, t, ran, accepted, w, rfl, rfl, keep⟩ | ⟨⟨r, after⟩, err, ran, rejected, e, stopped⟩
    · have next : ChainState config ⟨b.live, w⟩ := ⟨keep.state, state.spec.after_transition ready here.slots
        b.live.notHeze accepted here.hands⟩
      have tail := runBlocks_corr setting steps ready rest ⟨b.live, w⟩ next fun before b' rest' s split reached =>
        needs (b :: before) b' rest' s (by rw [split]; rfl) (by
          rw [specBlocks]
          exact bind_ok_iff.mpr ⟨_, accepted, reached⟩)
      have run : runBlocks spec (b :: rest) x.state = runBlocks spec rest w.state := by
        rw [runBlocks, ran]; simp only [lh]
      have same : specBlocks config (b :: rest) x.forked = specBlocks config rest ⟨b.live.fork, w.abs⟩ := by
        rw [specBlocks]
        exact congrArg (· >>= _) accepted
      rw [run, same]
      exact tail
    · dsimp only at stopped
      subst stopped
      refine .inr ⟨(.Err e, after), err, by rw [runBlocks, ran]; simp only [lh], ?_, e, rfl⟩
      rw [specBlocks]
      exact congrArg (· >>= _) rejected

end LeanLh.Refines
