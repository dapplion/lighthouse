module

public import LeanLh.Spec.SpecStart
public import LeanLh.Refines.Final.Walk
public import LeanLh.Refines.Slots.Availability

/-!
# What the epoch transition of Lighthouse needs, at each epoch end on the way to a block

`EpochReady` holds there. The spec clears the bit of the payload of the next slot before the epoch transition, and
Lighthouse after it, so the state that Lighthouse starts from differs in this one field.
-/

@[expose] public section

namespace LeanLh.Refines

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs LeanLh.Spec
open Availability (withAvail)

variable {fork f : Base.Fork} {config : Config} {budget scoreBound : Nat}

/-- The spec state differs from the one of Lighthouse only in the availability of the payloads. -/
theorem processSlot_of_cacheSlot {w c : BeaconState Preset.mainnet fork} (cached : cacheSlot w = .ok c)
    (room : w.slot.toNat + 1 < 2 ^ 64) (same : c.slot = w.slot) : ∃ a, processSlot w = .ok (withAvail a c) := by
  rw [processSlot_eq, cached]
  show ∃ a, processNextPayloadAvailability c = .ok (withAvail a c)
  unfold processNextPayloadAvailability
  by_cases gloas : .glamsterdam ≤ fork
  · obtain ⟨next, nextOk⟩ : ∃ next, addChecked c.slot 1 = .ok next :=
      ⟨c.slot + 1, Uint64.addChecked_ok_iff.mpr ⟨by rw [same]; exact room, by
        rw [UInt64.toNat_add, same]
        exact Nat.mod_eq_of_lt room⟩⟩
    haveI : NeZero Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT.toNat := ⟨by decide⟩
    obtain ⟨bits, bitsOk⟩ := writeCircular_total (c.executionPayloadAvailability gloas).bits next false
    refine ⟨fun _ => ⟨bits⟩, ?_⟩
    rw [dif_pos gloas]
    refine EthLib.Consensus.liftAccessor_ok.mpr ?_
    unfold unsetNextPayloadAvailability
    exact bind_ok_iff.mpr ⟨next, by rw [nextOk]; rfl, bind_ok_iff.mpr ⟨bits, bitsOk, rfl⟩⟩
  · refine ⟨c.executionPayloadAvailability, ?_⟩
    simp only [gloas, ↓reduceDIte]
    rfl

/-- The caching of the roots writes three fields. -/
theorem cacheSlot_writes {w c : BeaconState Preset.mainnet fork} (cached : cacheSlot w = .ok c) :
    ∃ stateRoots latestBlockHeader blockRoots, c = { w with stateRoots, latestBlockHeader, blockRoots } := by
  simp only [cacheSlot, bind_ok_iff, EthLib.Consensus.liftAccessor_ok, liftSsz_ok, pure, Except.pure, Except.ok.injEq]
    at cached
  obtain ⟨_, _, stateRoots, _, _, _, blockRoots, _, rfl⟩ := cached
  exact ⟨_, _, _, rfl⟩

theorem epochStart_of_avail {bound : Nat} {a : .glamsterdam ≤ fork → _} {s : BeaconState Preset.mainnet fork}
    (h : EpochStart config budget scoreBound bound (withAvail a s)) : EpochStart config budget scoreBound bound s where
  altair := h.altair
  shaped := ⟨h.shaped.1, h.shaped.2, h.shaped.3, h.shaped.4, h.shaped.5⟩
  keys := h.keys
  load := h.load
  queue := h.queue
  slashed := h.slashed
  history := h.history
  based := h.based
  summed := h.summed
  balances := h.balances
  scored := h.scored
  room := h.room
  fits := h.fits
  invariant := ⟨h.invariant.1, h.invariant.2, h.invariant.3, h.invariant.4, h.invariant.5, h.invariant.6,
    h.invariant.7, h.invariant.8, h.invariant.9⟩
  supplied := h.supplied
  valid := h.valid

/-- The caches can be built for a state with the same validators at the same slot. -/
theorem RegistryFits.of_same {s t : BeaconState Preset.mainnet fork} (h : RegistryFits s)
    (validators : t.validators = s.validators) (slot : t.slot = s.slot) : RegistryFits t := by
  have active : ∀ epoch, getActiveValidatorIndices t epoch = getActiveValidatorIndices s epoch := by
    intro epoch
    simp only [getActiveValidatorIndices, validators]
  have now : getCurrentEpoch t = getCurrentEpoch s := by simp only [getCurrentEpoch, slot]
  have before : getPreviousEpoch t = getPreviousEpoch s := by simp only [getPreviousEpoch, now]
  refine ⟨?_, fun relative => ?_, ?_⟩
  · have := h.registry
    unfold BeaconState.RegistryWithinLimit at this ⊢
    rw [validators]
    exact this
  · have same : epochOf t relative = epochOf s relative := by cases relative <;> simp only [epochOf, now, before]
    exact ⟨by rw [active, same]; exact (h.active relative).some, by rw [active, same]; exact (h.active relative).few⟩
  · rw [validators, now]
    exact h.total

/-- At each epoch end on the way to a block, `process_epoch` has what it needs.

`c` is the state of Lighthouse there, with the roots of the slot cached. -/
theorem epochReady_onWay {s : ForkedBeaconState Preset.mainnet} {limit m : Nat} {live : Live} {w : View live} {c : View live}
    (ready : ConfigReady config budget scoreBound) (held : Carried s) (facts : CarriedFacts config s)
    (tracks : ForkTracks config s) (previous : PreviousActive s.state)
    (started : config.FULU_FORK_EPOCH.toNat ≤ (getCurrentEpoch s.state).toNat) (room : limit < 2 ^ 61)
    (few : registryLoad s.state ≤ 2 ^ 24) (supplies : Supplies config budget scoreBound s limit)
    (way : OnWay config s limit m ⟨live.fork, w.abs⟩) (last : LastSlot w.abs)
    (cached : cacheSlot w.abs = .ok c.abs) (slashings : live = .gloas → SlashingsBuilt c) (progressive : ProgressiveCurrent c) :
    EpochReady config budget scoreBound c := by
  have load : registryLoad s.state < 2 ^ 32 := Nat.lt_of_le_of_lt few (by decide)
  have fulu : .fusaka ≤ s.fork := tracks.late.1
  have later : .fusaka ≤ live.fork := by cases live <;> decide
  have reached : w.abs.slot.toNat = s.state.slot.toNat + m := way.slot
  have before := way.before
  -- The state with the roots cached has the validators and the slot of the one before.
  obtain ⟨slot, validators, flags⟩ : c.abs.slot = w.abs.slot ∧ c.abs.validators = w.abs.validators ∧
      Consensus.FlagsActive c.abs := by
    have active : Consensus.FlagsActive w.abs := (advanceSlotsAcross_walk
      (property := fun st => Consensus.FlagsActive st.state) (fun _ step held => held.of_advanceSlot step)
      (fun fulu _ step held => held.of_upgradeNext (.of_altair (Nat.le_trans (by decide) fulu) _) step)
      fulu way.walked facts.flags).2
    obtain ⟨stateRoots, header, blockRoots, same⟩ := cacheSlot_writes cached
    rw [same]
    exact ⟨rfl, rfl, active⟩
  obtain ⟨a, slotOk⟩ := processSlot_of_cacheSlot cached (by omega) slot
  have boundary : ((withAvail a c.abs).slot.toNat + 1) % 32 = 0 := by
    show (c.abs.slot.toNat + 1) % 32 = 0
    rw [slot]; exact last
  have small : (withAvail a c.abs).slot.toNat < limit := by
    show c.abs.slot.toNat < limit
    rw [slot]; omega
  have altair : Fork.altair ≤ live.fork := Nat.le_trans (by decide) later
  obtain ⟨bound, chain⟩ := chains_of_supplies held facts.floor fulu supplies
    m live.fork w.abs _ way.walked slotOk boundary small
  have start := chain.start held.shaped held.keys load held.invariant (Nat.le_trans (by decide) fulu) way.walked slotOk
  have count : c.abs.validators.data.size ≤ 2 ^ 24 := by
    rw [validators]
    exact Nat.le_trans (size_le_registryLoad w.abs) (Nat.le_trans
      (advanceSlotsAcross_registryLoad_le way.walked (Nat.le_trans (by decide) fulu)) few)
  have registry : RegistryFits c.abs := by
    refine RegistryFits.of_same (s := w.abs) ?_ validators slot
    exact registryFits_of later (advanceSlotsAcross_lookaheadActive way.walked held.lookahead)
      (previousActive_advanceSlotsAcross (after := ⟨live.fork, w.abs⟩) way.walked fulu held.lookahead previous)
      (way.effective held facts.floor fulu load supplies) (by rw [← validators]; exact count)
  exact {
    start := ⟨bound, epochStart_of_avail start⟩
    constants := ready.constants
    registry
    ahead := Nat.le_trans (getActiveValidatorIndices_length_le _ _) count
    flags
    scheduled := by
      have now : getCurrentEpoch c.abs = getCurrentEpoch w.abs := by simp only [getCurrentEpoch, slot]
      rw [now]
      exact (onSchedule_onWay ready.ordered tracks started way).now
    lastSlot := boundary
    early := by rw [slot]; omega
    slashings := slashings
    progressive
    slashedStarted := by
      have active : SlashedWereActive w.abs := (advanceSlotsAcross_walk
        (property := fun st => SlashedWereActive st.state) (fun _ step held => slashedWereActive_advanceSlot step held)
        (fun fulu _ step held => slashedWereActive_upgradeNext fulu step held) fulu way.walked facts.slashed).2
      intro v member slashed
      rw [validators] at member
      have := active v member slashed
      simpa only [getCurrentEpoch, slot] using this
    queued := activatedWereQueued_of_validators (congrArg (·.data) validators)
      (activatedWereQueued_advanceSlotsAcross fulu held.invariant way.walked facts.queued)
    payments := by
      intro gloas
      have bound : BuilderQueueBound w.abs := (advanceSlotsAcross_walk
        (property := fun st => BuilderQueueBound st.state) (fun _ step held => builderQueueBound_advanceSlot step held)
        (fun fulu _ step held => builderQueueBound_upgradeNext fulu step held) fulu way.walked facts.queue).2
      have header : w.abs.latestBlockHeader.slot = s.state.latestBlockHeader.slot := advanceSlotsAcross_headerSlot way.walked
      have first := UInt64.le_iff_toNat_le.mp held.header
      have size := bound gloas
      have same : c.abs.builderPendingWithdrawals gloas = w.abs.builderPendingWithdrawals gloas := by
        obtain ⟨stateRoots, header, blockRoots, eq⟩ := cacheSlot_writes cached
        rw [eq]
      rw [header] at size
      rw [same]
      omega }

end LeanLh.Refines
