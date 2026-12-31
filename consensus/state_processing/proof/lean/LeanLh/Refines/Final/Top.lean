module

public import LeanLh.Refines.Final.Steps
public import LeanLh.Refines.Final.GenesisTime

/-!
# The state transition of Lighthouse is the one of the spec

`state_transition_mainnet` advances the state to the slot of the block, builds the caches, runs the block, and compares
the root of the state. `specTransition` is EthLib's `stateTransitionAcross`.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {config : Config} {spec : types.core.chain_spec.ChainSpec} {budget scoreBound : Nat} {f : Live}

theorem state_transition_early (x : AnyView) (block : BlockOf f) (early : ¬ x.view.abs.slot < block.abs.message.slot) :
    state_transition_mainnet x.state block.signed spec = ok (.Err .BlockNotAfterState, x.state) := by
  have reached : block.abs.message.slot ≤ u64 x.view.slot := by
    rw [← View.abs_slot]; exact UInt64.not_lt.mp early
  simp [state_transition_mainnet, lh, AnyView.state, reached]

section Later
variable {x : AnyView} {block : BlockOf f}

theorem state_transition_slot_error (later : x.view.abs.slot < block.abs.message.slot)
    {e : state_processing.state_advance.Error} {state : types.state.beacon_state.BeaconState}
    (ran : state_processing.state_advance.complete_state_advance x.state none (toU64 block.abs.message.slot) none spec =
      ok (.Err e, state)) :
    state_transition_mainnet x.state block.signed spec = ok (.Err (.Advance e), state) := by
  have before : ¬ block.abs.message.slot ≤ u64 x.view.slot := by
    rw [← View.abs_slot]; exact UInt64.not_le.mpr later
  have read : types.state.beacon_state.BeaconState.slot x.state = ok x.view.slot := View.slot_state x.view
  simp [state_transition_mainnet, lh, read, before, ran, branch_err,
    lean_entry.lean_entry.StateTransitionError.Advance.as_FnOnce.call_once, StateTransitionError.Advance.constructor]

variable {state1 state2 state3 : types.state.beacon_state.BeaconState}
  {ctxt ctxt' : state_processing.consensus_context.ConsensusContext}

theorem state_transition_block_error (later : x.view.abs.slot < block.abs.message.slot)
    (ran : state_processing.state_advance.complete_state_advance x.state none (toU64 block.abs.message.slot) none spec =
      ok (.Ok (), state1))
    (built : types.state.beacon_state.BeaconState.build_caches state1 spec = ok (.Ok (), state2))
    (made : state_processing.consensus_context.ConsensusContext.new (toU64 block.abs.message.slot) = ok ctxt)
    {e : state_processing.per_block_processing.errors.BlockProcessingError}
    (applied : state_processing.per_block_processing.per_block_processing state2 block.signed .VerifyIndividual .True
      ctxt spec = ok (.Err e, state3, ctxt')) :
    state_transition_mainnet x.state block.signed spec = ok (.Err (.Block e), state3) := by
  have before : ¬ block.abs.message.slot ≤ u64 x.view.slot := by
    rw [← View.abs_slot]; exact UInt64.not_le.mpr later
  have read : types.state.beacon_state.BeaconState.slot x.state = ok x.view.slot := View.slot_state x.view
  simp [state_transition_mainnet, lh, read, before, ran, built, made, applied, branch_ok, branch_err,
    lean_entry.lean_entry.StateTransitionError.Block.as_FnOnce.call_once, StateTransitionError.Block.constructor]

theorem state_transition_block_ok (later : x.view.abs.slot < block.abs.message.slot)
    (ran : state_processing.state_advance.complete_state_advance x.state none (toU64 block.abs.message.slot) none spec =
      ok (.Ok (), state1))
    (built : types.state.beacon_state.BeaconState.build_caches state1 spec = ok (.Ok (), state2))
    (made : state_processing.consensus_context.ConsensusContext.new (toU64 block.abs.message.slot) = ok ctxt)
    (applied : state_processing.per_block_processing.per_block_processing state2 block.signed .VerifyIndividual .True
      ctxt spec = ok (.Ok (), state3, ctxt'))
    {r : alloy_primitives.bits.fixed.FixedBytes 32#usize}
    (rooted : types.state.beacon_state.BeaconState.canonical_root state3 = ok (.Ok r, state3)) :
    state_transition_mainnet x.state block.signed spec =
      if block.abs.message.stateRoot = root r then ok (.Ok (), state3) else ok (.Err .StateRootMismatch, state3) := by
  have before : ¬ block.abs.message.slot ≤ u64 x.view.slot := by
    rw [← View.abs_slot]; exact UInt64.not_le.mpr later
  have read : types.state.beacon_state.BeaconState.slot x.state = ok x.view.slot := View.slot_state x.view
  obtain ⟨b, committed, same⟩ := message_state_root_eq block
  by_cases equal : block.abs.message.stateRoot = root r <;>
    simp [state_transition_mainnet, lh, read, before, ran, built, made, applied, rooted, committed, same, equal, branch_ok]

end Later

/-- `BlockReadyStart`, from the state after the slots and `build_caches`. -/
theorem blockReadyStart_of {slot : Consensus.Slot} {live : Live} {w v : View live} (advanced : Advanced slot ⟨live, w⟩)
    (caches : CachesOk v) (total : TotalBuilt v) (cached : live = .gloas → PubkeysBuilt v)
    (same : ∃ caches total keys exits slashings, v = { w with
      committee_caches := caches, total_active_balance := total, pubkey_cache := keys, exit_cache := exits,
      slashings_cache := slashings }) (abs : v.abs = w.abs) : BlockReadyStart v := by
  have bits : BitsShaped v := by
    obtain ⟨_, _, _, _, _, rfl⟩ := same
    refine ⟨advanced.bits.justification, ?_⟩
    have := advanced.bits.availability
    cases live <;> exact this
  have progressive : ProgressiveCurrent v := by
    intro inner found
    have built : w.progressive_balances_cache.inner = some inner := by
      obtain ⟨_, _, _, _, _, rfl⟩ := same
      exact found
    rw [View.currentEpoch, abs]
    exact advanced.progressive inner built
  exact ⟨caches, bits, total, progressive, cached⟩

/-- The spec's transition is the block on the state after the slots, for a block of the fork of that state. -/
theorem stateTransitionAcross_same {fork : Fork} {engine : ExecutionEngine Preset.mainnet fork}
    {forked : ForkedBeaconState Preset.mainnet} {signed : SignedBeaconBlock Preset.mainnet fork}
    {t : BeaconState Preset.mainnet fork} (consensus : fork.consensus = fork)
    (slots : processSlotsAcross config .bls forked signed.message.slot = .ok ⟨fork, t⟩) :
    stateTransitionAcross config .bls engine forked signed true = applySignedBlock config .bls engine t signed true := by
  unfold stateTransitionAcross
  rw [slots]
  exact dite_eq_left ⟨rfl, consensus⟩

theorem stateTransitionAcross_other {fork post : Fork} {engine : ExecutionEngine Preset.mainnet fork}
    {forked : ForkedBeaconState Preset.mainnet} {signed : SignedBeaconBlock Preset.mainnet fork}
    {t : BeaconState Preset.mainnet post} (differ : post ≠ fork)
    (slots : processSlotsAcross config .bls forked signed.message.slot = .ok ⟨post, t⟩) :
    stateTransitionAcross config .bls engine forked signed true = .error (.blockForkMismatch fork post) := by
  unfold stateTransitionAcross
  rw [slots]
  exact dite_eq_right fun same => differ same.1

/-- The accepted results of the two sides. -/
abbrev Accepts (r : core.result.Result Unit StateTransitionError × types.state.beacon_state.BeaconState)
    (t : BeaconState Preset.mainnet f.fork) : Prop :=
  ∃ w : View f, r = (.Ok (), w.state) ∧ w.abs = t ∧ BlockKeep w

/-- After the slots, for a block of the fork of the state. -/
theorem same_fork_corr (setting : Setting spec config) (steps : AreaSteps spec config budget scoreBound) {x : AnyView}
    {block : BlockOf f} (later : x.view.abs.slot < block.abs.message.slot)
    {state1 : types.state.beacon_state.BeaconState} {v : View f}
    (ran : state_processing.state_advance.complete_state_advance x.state none (toU64 block.abs.message.slot) none spec =
      ok (.Ok (), state1))
    (built : types.state.beacon_state.BeaconState.build_caches state1 spec = ok (.Ok (), v.state))
    {ctxt : state_processing.consensus_context.ConsensusContext}
    (made : state_processing.consensus_context.ConsensusContext.new (toU64 block.abs.message.slot) = ok ctxt)
    (start : BlockReadyStart v) (needs : BlockNeeds config v block) (fresh : FreshContext v ctxt) :
    Corr (state_transition_mainnet x.state block.signed spec)
      (applySignedBlock config .bls (.constant true) v.abs block.abs true) Accepts (fun r => ∃ e, r.1 = .Err e) := by
  rw [applySignedBlock_eq]
  rcases steps.block v start block needs ctxt fresh with
    ⟨_, t, applied, accepted, ⟨⟩, w, ctxt', rfl, rfl, keep⟩ | ⟨⟨r, after, ctxt'⟩, err, applied, rejected, e, stopped⟩
  · -- The block is right. The roots decide.
    obtain ⟨b, rooted, hashed⟩ := canonical_root_ok setting.h64 w
    have whole := state_transition_block_ok later ran built made applied rooted
    have check : checkStateRoot true w.abs block.abs.message =
        if block.abs.message.stateRoot = root b then .ok () else
          .error (.wrongStateRoot block.abs.message.stateRoot (root b)) := by
      simp only [checkStateRoot, ↓reduceIte, hashed, ensure]
      rfl
    rw [accepted]
    show Corr _ (checkStateRoot true w.abs block.abs.message >>= fun _ => return w.abs) _ _
    rw [whole, check]
    by_cases equal : block.abs.message.stateRoot = root b
    · rw [ite_eq_left equal, ite_eq_left equal]
      exact .inl ⟨_, w.abs, rfl, rfl, w, rfl, rfl, keep⟩
    · rw [ite_eq_right equal, ite_eq_right equal]
      exact .inr ⟨_, _, rfl, rfl, _, rfl⟩
  · dsimp only at stopped
    subst stopped
    rw [rejected]
    exact .inr ⟨_, err, state_transition_block_error later ran built made applied, rfl, _, rfl⟩

/-- After the slots, a block of another fork is an error. -/
theorem other_fork_error (setting : Setting spec config) {live : Live} {x : AnyView} {block : BlockOf f}
    (later : x.view.abs.slot < block.abs.message.slot) {state1 : types.state.beacon_state.BeaconState} {v : View live}
    (ran : state_processing.state_advance.complete_state_advance x.state none (toU64 block.abs.message.slot) none spec =
      ok (.Ok (), state1))
    (built : types.state.beacon_state.BeaconState.build_caches state1 spec = ok (.Ok (), v.state))
    {ctxt : state_processing.consensus_context.ConsensusContext}
    (made : state_processing.consensus_context.ConsensusContext.new (toU64 block.abs.message.slot) = ok ctxt)
    (held : ChainSpecState config ⟨live.fork, v.abs⟩) (slot : v.abs.slot = block.abs.message.slot)
    (early : block.abs.message.slot.toNat < 2 ^ 61)
    (heze : block.abs.message.slot.toNat < config.HEZE_FORK_EPOCH.toNat * 32) (differ : live.fork ≠ f.fork) :
    ∃ e, state_transition_mainnet x.state block.signed spec = ok (.Err (.Block e), v.state) := by
  have epoch : computeEpochAtSlot Preset.mainnet block.abs.message.slot = getCurrentEpoch v.abs := by
    rw [← slot]; rfl
  have number : (getCurrentEpoch v.abs).toNat = block.abs.message.slot.toNat / 32 := by
    rw [← slot]; exact getCurrentEpoch_toNat v.abs
  have scheduled : config.consensusForkAtEpoch (getCurrentEpoch v.abs) = live.fork :=
    forkAtEpoch_of_tracks held.tracks ⟨held.started, by rw [number]; omega⟩
  obtain ⟨e, applied⟩ := per_block_processing_wrong_fork setting block
    (by
      rw [epoch]
      intro far
      rw [far] at number
      have big : FAR_FUTURE_EPOCH.toNat = 2 ^ 64 - 1 := by decide
      omega)
    (by rw [epoch, scheduled]; exact differ) v.state .VerifyIndividual .True ctxt
  exact ⟨e, state_transition_block_error later ran built made applied⟩

/-- **The state transition of Lighthouse is the state transition of the spec.**

Lighthouse accepts the block exactly when the spec does, and the state is then the one of the spec. It never panics. -/
theorem state_transition_mainnet_corr (setting : Setting spec config) (steps : AreaSteps spec config budget scoreBound)
    (ready : ConfigReady config budget scoreBound) {x : AnyView} (state : ChainState config x) (block : BlockOf f)
    (needs : SlotsNeeds config budget scoreBound x.forked block.abs.message.slot)
    (formed : ∀ t, processSlotsAcross config .bls x.forked block.abs.message.slot = .ok ⟨f.fork, t⟩ →
      BlockWellFormed config t block) :
    Corr (state_transition_mainnet x.state block.signed spec) (specTransition config x block) Accepts
      (fun r => ∃ e, r.1 = .Err e) := by
  unfold specTransition
  by_cases later : x.view.abs.slot < block.abs.message.slot
  swap
  · refine .inr ⟨_, .slotNotAfter block.abs.message.slot x.view.abs.slot, state_transition_early x block later, ?_, _, rfl⟩
    have : ¬ x.forked.state.slot < block.abs.message.slot := later
    simp only [stateTransitionAcross, processSlotsAcross, ensure, this, ↓reduceIte]
    rfl
  rcases advance_corr steps ready (state.before _) needs later with
    ⟨r, t, ran, walked, ⟨live, w⟩, rfl, rfl, advanced, -⟩ | ⟨⟨r, after⟩, err, ran, walked, e, stopped⟩
  swap
  · dsimp only at stopped
    subst stopped
    exact .inr ⟨_, err, state_transition_slot_error later ran, by
      rw [stateTransitionAcross, walked]; rfl, _, rfl⟩
  -- The slots succeed, and the caches can be built.
  have walked' : processSlotsAcross config .bls x.forked block.abs.message.slot = .ok ⟨live.fork, w.abs⟩ := walked
  have notHeze : live.fork < .hegota := by cases live <;> decide
  have held : ChainSpecState config ⟨live.fork, w.abs⟩ := state.spec.after_slots needs notHeze walked'
  have fits : RegistryFits w.abs := state.spec.registry held needs.few walked'
  have load : registryLoad w.abs ≤ 2 ^ 24 := by
    have advancedOk := walked'
    simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at advancedOk
    obtain ⟨_, _, advancedOk⟩ := advancedOk
    exact Nat.le_trans (advanceSlotsAcross_registryLoad_le advancedOk (Nat.le_trans (by decide) state.spec.fulu)) needs.few
  have time : w.abs.genesisTime = x.forked.state.genesisTime := genesisTime_processSlotsAcross state.spec.fulu walked'
  have reached : w.abs.slot = block.abs.message.slot := advanced.slot
  obtain ⟨v, built, same, caches, -, total, -, cached, writes⟩ := steps.caches w advanced.caches advanced.total fits
    held.carried.keys
  have start := blockReadyStart_of advanced caches total (fun _ => cached) writes same
  obtain ⟨ctxt, made, fresh⟩ := context_new_ok v
  rw [← same] at walked' held fits load time reached
  have made' : state_processing.consensus_context.ConsensusContext.new (toU64 block.abs.message.slot) = ok ctxt := by
    rw [← reached, View.abs_slot, toU64_u64]; exact made
  by_cases here : live = f
  · subst here
    rw [stateTransitionAcross_same (by cases live <;> rfl) walked']
    exact same_fork_corr setting steps later ran built made' start (blockNeeds_of ready held fits load
      (by rw [reached]; exact needs.early) (by rw [reached, time]; exact needs.time) (by rw [reached]; exact needs.heze)
      (formed _ walked')) fresh
  · have differ : live.fork ≠ f.fork := fun same => here (by cases live <;> cases f <;> first | rfl | cases same)
    rw [stateTransitionAcross_other differ walked']
    obtain ⟨e, run⟩ := other_fork_error setting later ran built made' held reached needs.early needs.heze differ
    exact .inr ⟨_, _, run, rfl, _, rfl⟩

end LeanLh.Refines
