module

public import LeanLh.Refines.Bulk.SignStateGiven
public import LeanLh.Refines.Final.Main

/-!
# What a slot needs, on the state with wrong state roots

The theorems of the slots and of the epoch ask for facts about the spec state. The final theorem has them for the right
state. No fact is about the state roots, so each one also holds for the state with other roots.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs LeanLh.Spec lean_entry LeanLh.Refines.Hashing

variable {f : Live} {fork : Base.Fork} {spec : types.core.chain_spec.ChainSpec} {config : Config} {budget scoreBound : Nat}

/-! ## A view for the right state -/

/-- The view with other state roots and other historical summaries. -/
def _root_.LeanLh.Refines.View.withRoots (v : View f)
    (roots : milhouse.vector.Vector.U8192 (alloy_primitives.bits.fixed.FixedBytes 32#usize)
      (milhouse.update_map.MaxMap (vec_map.VecMap (alloy_primitives.bits.fixed.FixedBytes 32#usize))))
    (summaries : milhouse.list.List.U16777216 types.state.historical_summary.HistoricalSummary
      (milhouse.update_map.MaxMap (vec_map.VecMap types.state.historical_summary.HistoricalSummary))) : View f :=
  { v with state_roots := roots, historical_summaries := summaries }

theorem rooted_surjective {N : Nat} (xs : RootedVector Root N) : ∃ ys : Model.FixedList N B256, rooted root ys = xs := by
  refine ⟨⟨xs.elements.toList.map toRoot, by simp⟩, RootedVector.ext ?_⟩
  simp only [rooted, RootedVector.elements_ofVector]
  apply Vector.toArray_inj.mp
  apply Array.toList_inj.mp
  simp only [vec, List.map_map, Function.comp_def, root_toRoot, List.map_id_fun', id_eq]
  rfl

theorem summaries_surjective {N : Nat} (fits : N ≤ Usize.max) (xs : SszList HistoricalSummary N) :
    ∃ ys : Model.BoundedList N types.state.historical_summary.HistoricalSummary, list historicalSummary ys = xs := by
  obtain ⟨data, small⟩ := xs
  refine ⟨⟨data.toList.map fun s => ⟨toRoot s.blockSummaryRoot, toRoot s.stateSummaryRoot⟩, by simpa using small, by simpa using Nat.le_trans small fits⟩, ?_⟩
  simp [list, List.map_map, Function.comp_def, historicalSummary]

/-- A spec state that differs from the one of a view only in the state roots has a view with the same caches. -/
theorem view_of_same {v : View f} {t : BeaconState Preset.mainnet f.fork} (same : SameButRoots v.abs t) :
    ∃ roots summaries, (v.withRoots roots summaries).abs = t := by
  obtain ⟨roots, rootsOk⟩ := rooted_surjective t.stateRoots
  obtain ⟨summaries, summariesOk⟩ := summaries_surjective (by show 16777216 ≤ Usize.max; scalar_tac) (t.historicalSummaries (by cases f <;> decide))
  refine ⟨roots, summaries, ?_⟩
  have shape : (v.withRoots roots summaries).abs =
      { v.abs with stateRoots := rooted root roots, historicalSummaries := fun _ => list historicalSummary summaries } := by
    cases f <;> rfl
  rw [shape, rootsOk, summariesOk]
  exact same.rest.symm

/-! ## The facts carry over -/

section Carry
variable {s t : BeaconState Preset.mainnet fork}

theorem SameButRoots.slot (same : SameButRoots s t) : t.slot = s.slot := by rw [same.rest]
theorem SameButRoots.validators (same : SameButRoots s t) : t.validators = s.validators := by rw [same.rest]
theorem SameButRoots.header (same : SameButRoots s t) : t.latestBlockHeader = s.latestBlockHeader := by rw [same.rest]

theorem SameButRoots.registryFits (same : SameButRoots s t) (h : RegistryFits s) : RegistryFits t :=
  h.of_same same.validators same.slot

theorem SameButRoots.onSchedule (same : SameButRoots s t) (h : OnSchedule config s) : OnSchedule config t := by
  have epoch : getCurrentEpoch t = getCurrentEpoch s := by simp only [getCurrentEpoch, same.slot]
  exact ⟨h.ordered, by rw [epoch]; exact h.now⟩

theorem SameButRoots.epochStart {bound : Nat} (same : SameButRoots s t) (h : EpochStart config budget scoreBound bound s) :
    EpochStart config budget scoreBound bound t := by
  obtain ⟨rest, count⟩ := same
  revert rest count
  generalize t.stateRoots = a
  generalize t.historicalSummaries = b
  rintro rfl count
  exact {
    altair := h.altair
    shaped := ⟨h.shaped.1, h.shaped.2, h.shaped.3, h.shaped.4, h.shaped.5⟩
    keys := h.keys
    load := h.load
    queue := h.queue
    slashed := h.slashed
    history := fun capella => by
      have := h.history capella
      rw [← count capella] at this
      exact this
    based := h.based
    summed := h.summed
    balances := h.balances
    scored := h.scored
    room := h.room
    fits := h.fits
    invariant := ⟨h.invariant.1, h.invariant.2, h.invariant.3, h.invariant.4, h.invariant.5, h.invariant.6,
      h.invariant.7, h.invariant.8, h.invariant.9⟩
    supplied := h.supplied
    valid := h.valid }

end Carry

/-- What the epoch needs does not depend on the state roots. -/
theorem epochReady_of_roots {c c' : View f} (same : SameButRoots c.abs c'.abs) (slashings : c'.slashings_cache = c.slashings_cache)
    (header : c'.latest_block_header = c.latest_block_header)
    (progressive : c'.progressive_balances_cache = c.progressive_balances_cache) (slot : c'.slot = c.slot)
    (h : EpochReady config budget scoreBound c') : EpochReady config budget scoreBound c := by
  have back := same.symm
  have spec := back.rest
  obtain ⟨bound, start⟩ := h.start
  have epoch : getCurrentEpoch c.abs = getCurrentEpoch c'.abs := by simp only [getCurrentEpoch, back.slot]
  exact {
    start := ⟨bound, back.epochStart start⟩
    constants := h.constants
    registry := back.registryFits h.registry
    ahead := by
      have := h.ahead
      have active : ∀ e, getActiveValidatorIndices c.abs e = getActiveValidatorIndices c'.abs e := by
        intro e; simp only [getActiveValidatorIndices, back.validators]
      rw [epoch, active]; exact this
    flags := by
      have := h.flags
      rw [spec]
      exact this
    scheduled := by rw [epoch]; exact h.scheduled
    lastSlot := by
      have := h.lastSlot
      unfold LastSlot at this ⊢
      rw [back.slot]; exact this
    early := by rw [back.slot]; exact h.early
    slashings := fun gloas => by
      have := h.slashings gloas
      unfold SlashingsBuilt at this ⊢
      rw [← slashings, ← header]; exact this
    progressive := h.progressive.moved progressive.symm (currentEpoch_congr slot.symm)
    slashedStarted := by
      have := h.slashedStarted
      unfold SinglePass.SlashedStarted at this ⊢
      rw [back.validators, epoch]; exact this
    queued := Spec.activatedWereQueued_of_validators (congrArg (·.data) back.validators) h.queued
    payments := by
      intro gloas
      have := h.payments gloas
      rw [spec]
      exact this }

/-! ## One slot -/

/-- `slotNeeds_onWay` for the state with other roots. `t` is the right state. -/
theorem givenNeeds_onWay (setting : Setting spec config) (ready : ConfigReady config budget scoreBound)
    {s : ForkedBeaconState Preset.mainnet} {slot : Consensus.Slot} (held : ChainSpecState config s)
    (needs : SlotsNeeds config budget scoreBound s slot) {m : Nat} {v : View f} {t c' : BeaconState Preset.mainnet f.fork}
    (way : OnWay config s slot.toNat m ⟨f.fork, t⟩) (same : SameButRoots v.abs t) (caches : CachesOk v) (bits : BitsShaped v)
    (slashings : f = .gloas → LastSlot v.abs → SlashingsBuilt v) (progressive : ProgressiveCurrent v)
    {r blockRoot : alloy_primitives.bits.fixed.FixedBytes 32#usize} (cached : cacheSlot t = .ok c')
    (same' : SameButRoots (v.cached r blockRoot).abs c') : GivenNeeds spec config v (v.cached r blockRoot) := by
  obtain ⟨roots, summaries, rfl⟩ := view_of_same same
  obtain ⟨roots', summaries', rfl⟩ := view_of_same same'
  have right : SlotNeeds spec config (v.withRoots roots summaries) :=
    slotNeeds_onWay (x := ⟨f, v.withRoots roots summaries⟩) (areaSteps setting) ready held needs way
      (fun gloas last => slashings gloas (by unfold LastSlot at last ⊢; rw [← same.slot]; exact last))
      (progressive.moved rfl (currentEpoch_congr rfl))
  have stepped : ∀ u, slotRest config .bls (v.cached r blockRoot).abs = .ok u →
      ∃ u', advanceSlot config .bls (v.withRoots roots summaries).abs = .ok u' ∧ SameButRoots u' u := by
    intro u ran
    rcases (same'.slotRest config .bls (by cases f <;> decide)).cases with ⟨a, u', ran', other, related⟩ | ⟨e, ran', -⟩
    · rw [ran] at ran'
      cases ran'
      exact ⟨u', by rw [advanceSlot_eq config .bls cached]; exact other, related.symm⟩
    · rw [ran] at ran'; cases ran'
  have last : LastSlot v.abs → LastSlot (v.withRoots roots summaries).abs := fun h => by
    unfold LastSlot at h ⊢
    rw [same.slot]; exact h
  exact {
    schedule := same.symm.onSchedule right.schedule
    room := right.room
    epoch := fun h => by
      have epochReady : EpochReady config budget scoreBound (v.cached r blockRoot) := by
        refine epochReady_of_roots same' rfl rfl rfl rfl
          (epochReady_onWay (w := v.withRoots roots summaries) ready held.carried held.facts held.tracks held.previous held.started
            (by have := needs.early; omega) needs.few needs.supplies way (last h) cached
            (fun gloas => cached_slashings (slashings gloas h) r blockRoot) (progressive.moved rfl (currentEpoch_congr rfl)))
      refine (process_epoch_keep_corr setting (v.cached r blockRoot) (cached_caches caches _ _) ?_ epochReady).mono
        (fun _ _ ⟨r, w, run, state, keep⟩ => ⟨r, w, run, state, keep, keep.bits⟩) fun _ stop => stop
      cases f <;> exact ⟨bits.justification, bits.availability⟩
    registry := fun h u ran => by
      obtain ⟨u', ran', related⟩ := stepped u ran
      exact related.registryFits (right.registry (last h) u' ran')
    keys := fun h u ran => by
      obtain ⟨u', ran', related⟩ := stepped u ran
      rw [related.validators]
      exact right.keys (last h) u' ran' }

end LeanLh.Refines.Bulk
