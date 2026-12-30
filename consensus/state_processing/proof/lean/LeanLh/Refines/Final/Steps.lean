module

public import LeanLh.Refines.Final.BlockReady
public import LeanLh.Refines.Final.Advance
public import LeanLh.Refines.Final.Pieces

/-!
# The slots before a block

`AreaSteps` lists the four theorems about the parts of the transition. `advance_corr` puts the first two together:
`complete_state_advance` is the spec's `processSlotsAcross`.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {config : Config} {spec : types.core.chain_spec.ChainSpec} {budget scoreBound : Nat}

/-- The theorems about the parts of the transition. -/
structure AreaSteps (spec : types.core.chain_spec.ChainSpec) (config : Config) (budget scoreBound : Nat) : Prop where
  /-- `process_epoch_keep_corr` -/
  epoch : ∀ {f : Live} (v : View f), CachesOk v → BitsShaped v → EpochReady config budget scoreBound v →
    StepCorr (state_processing.per_epoch_processing.process_epoch v.state spec) (processEpoch config .bls v.abs)
      (fun _ w => EpochKeep v w)
  /-- `advanceStates_corr` -/
  slots : ∀ {f : Live} (count : Nat) (v : View f), CachesOk v → BitsShaped v →
    (∀ m < count, ∀ x : AnyView, advanceSlotsAcross config .bls m ⟨f.fork, v.abs⟩ = .ok x.forked →
      SlotsGive v x → SlotNeeds spec config x.view) →
    SlotCorr (advanceStates .FullVerification spec count none v.state)
      (advanceSlotsAcross config .bls count ⟨f.fork, v.abs⟩)
      (fun w => w.view.slot.val = v.slot.val + count ∧ SlotsGive v w)
  /-- `build_caches_ok` -/
  caches : ∀ {f : Live} (v : View f), CachesOk v → TotalFresh v → RegistryFits v.abs →
    (v.abs.validators.data.toList.map (·.pubkey)).Nodup →
    ∃ w, types.state.beacon_state.BeaconState.build_caches v.state spec = ok (.Ok (), View.state w) ∧
      w.abs = v.abs ∧ CachesOk w ∧ (∀ relative, CommitteesBuilt w relative) ∧ TotalBuilt w ∧ SlashingsBuilt w ∧
      w.pubkey_cache.len.val = w.validators.vals.length ∧
      ∃ caches total keys exits slashings, w = { v with
        committee_caches := caches, total_active_balance := total, pubkey_cache := keys, exit_cache := exits,
        slashings_cache := slashings }
  /-- `per_block_processing_corr` -/
  block : ∀ {f : Live} (v : View f), BlockReadyStart v → ∀ (block : BlockOf f), BlockNeeds config v block →
    ∀ ctxt : state_processing.consensus_context.ConsensusContext, FreshContext v ctxt →
    BlockStepCorr
      (state_processing.per_block_processing.per_block_processing v.state block.signed .VerifyIndividual .True ctxt spec)
      (blockOnState config v.abs block) (fun _ w _ => BlockKeep w)

/-- Each slot on the way to the block has what it needs. -/
theorem slotNeeds_onWay (steps : AreaSteps spec config budget scoreBound) (ready : ConfigReady config budget scoreBound)
    {s : ForkedBeaconState Preset.mainnet} {slot : Consensus.Slot} (held : ChainSpecState config s)
    (needs : SlotsNeeds config budget scoreBound s slot) {m : Nat} {x : AnyView}
    (way : OnWay config s slot.toNat m x.forked) (slashings : x.live = .gloas → LastSlot x.view.abs → SlashingsBuilt x.view)
    (progressive : ProgressiveCurrent x.view) : SlotNeeds spec config x.view where
  schedule := onSchedule_onWay ready.ordered held.tracks held.started needs.heze way
  room := by
    have reached : x.view.abs.slot.toNat = s.state.slot.toNat + m := way.slot
    have := way.before
    have := needs.early
    rw [View.abs_slot, u64_toNat] at reached
    omega
  epoch last c slot caches bits cached slash prog :=
    (steps.epoch c caches bits (epochReady_onWay ready held.carried held.facts held.tracks held.previous held.started
      needs.heze (by have := needs.early; omega) needs.few needs.supplies way last cached (fun gloas => slash (slashings gloas last))
      (prog progressive))).mono
      (fun _ _ ⟨r, w, run, state, keep⟩ => ⟨r, w, run, state, keep, keep.bits⟩) fun _ stop => stop
  registry _ t stepped := registryFits_onWay held.carried held.facts.floor held.previous held.fulu needs.few needs.supplies way
    (by cases x.live <;> decide) stepped
  keys _ t stepped := keys_onWay held.carried way stepped

/-- What `complete_state_advance` gives to the block. -/
structure Advanced (slot : Consensus.Slot) (w : AnyView) : Prop where
  slot : w.view.abs.slot = slot
  caches : CachesOk w.view
  bits : BitsShaped w.view
  progressive : ProgressiveCurrent w.view
  total : TotalFresh w.view

/-- The first `count` slots, for each `count` up to `slot`. -/
theorem slots_run (steps : AreaSteps spec config budget scoreBound) (ready : ConfigReady config budget scoreBound)
    {x : AnyView} {slot : Consensus.Slot} (state : SlotsState config slot.toNat x)
    (needs : SlotsNeeds config budget scoreBound x.forked slot) (count : Nat) (le : x.view.slot.val + count ≤ slot.toNat) :
    SlotCorr (advanceStates .FullVerification spec count none x.view.state) (advanceSlotsAcross config .bls count x.forked)
      fun w => w.view.slot.val = x.view.slot.val + count ∧ SlotsGive x.view w :=
  steps.slots count x.view state.keep.caches state.keep.bits fun m small y walked give => by
    have way : OnWay config x.forked slot.toNat m y.forked := ⟨walked, by
      show x.view.abs.slot.toNat + m < slot.toNat
      rw [View.abs_slot, u64_toNat]
      omega⟩
    have before : y.view.slot.val < slot.toNat := by
      have := way.slot
      have := way.before
      have here : y.forked.state.slot.toNat = y.view.slot.val := by
        show y.view.abs.slot.toNat = _
        rw [View.abs_slot, u64_toNat]
      omega
    exact slotNeeds_onWay steps ready state.spec needs way ((state.keep.after give).atEnd before)
      (give.progressive state.keep.progressive)

theorem advance_corr (steps : AreaSteps spec config budget scoreBound) (ready : ConfigReady config budget scoreBound)
    {x : AnyView} {slot : Consensus.Slot} (state : SlotsState config slot.toNat x)
    (needs : SlotsNeeds config budget scoreBound x.forked slot) (later : x.view.abs.slot < slot) :
    Corr (state_processing.state_advance.complete_state_advance x.state none (toU64 slot) none spec)
      (processSlotsAcross config .bls x.forked slot)
      (fun r t => ∃ w : AnyView, r = (.Ok (), w.state) ∧ w.forked = t ∧ Advanced slot w ∧ SlotsGive x.view w)
      (fun r => ∃ e, r.1 = .Err e) := by
  have order : x.view.slot.val < slot.toNat := by
    have := UInt64.lt_iff_toNat_lt.mp later
    rwa [View.abs_slot, u64_toNat] at this
  have run := slots_run steps ready state needs
  have moves : Moves spec x.view.state none x.view.slot.val (slot.toNat - x.view.slot.val) := by
    intro m small
    rcases run m (by omega) with ⟨r, t, ran, _, value, w, rfl, _, reached, _⟩ | ⟨⟨r, after⟩, _, ran, _, e, stopped⟩
    · exact ⟨_, _, ran, fun _ => ⟨w.view.slot, View.slot_state w.view, reached⟩⟩
    · exact ⟨r, after, ran, fun good => by
        dsimp only at stopped
        rw [stopped] at good
        exact nomatch good⟩
  have here : (toU64 slot).val = x.view.slot.val + (slot.toNat - x.view.slot.val) := by
    rw [toU64_val]; omega
  have same : processSlotsAcross config .bls x.forked slot =
      advanceSlotsAcross config .bls (slot.toNat - x.view.slot.val) x.forked := by
    unfold processSlotsAcross ensure
    have : x.forked.state.slot < slot := later
    rw [ite_eq_left this]
    show advanceSlotsAcross config .bls (slot.toNat - x.view.abs.slot.toNat) x.forked = _
    rw [View.abs_slot, u64_toNat]
  rw [same]
  rcases run _ (Nat.le_of_eq (by omega : x.view.slot.val + (slot.toNat - x.view.slot.val) = slot.toNat)) with
    ⟨r, t, ran, walked, value, w, rfl, landed, reached, give⟩ |
    ⟨⟨r, after⟩, err, ran, walked, e, stopped⟩
  · refine .inl ⟨_, t, complete_state_advance_eq (View.slot_state x.view) here moves ran, walked, w, rfl, landed, ⟨?_, give.caches,
      give.bits, give.progressive state.keep.progressive, give.total state.keep.total⟩, give⟩
    apply UInt64.toNat_inj.mp
    rw [View.abs_slot, u64_toNat]
    omega
  · dsimp only at stopped
    subst stopped
    exact .inr ⟨_, err, complete_state_advance_eq (View.slot_state x.view) here moves ran, walked, _, rfl⟩

end LeanLh.Refines
