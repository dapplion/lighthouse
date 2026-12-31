module

public import LeanLh.Refines.EpochRest.ForSlots
public import LeanLh.Refines.Slots.PerSlot
public import LeanLh.Refines.Slots.Keep

/-!
# One slot, with the upgrade

`per_slot_processing` is the spec's `advanceSlotAcross`.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry
open state_processing.per_slot_processing types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The upgrade fails: the slot fails. -/
theorem per_slot_upgrade_err (setting : Setting spec config) (v : View .fulu)
    (passed : Option (alloy_primitives.bits.fixed.FixedBytes 32#usize))
    (gloas_context : state_processing.upgrade.gloas.GloasVerificationContext)
    (now : config.consensusForkAtEpoch (getCurrentEpoch v.abs) = .fusaka)
    (room : v.slot.val + 1 < 2 ^ 64) (last : (v.slot.val + 1) % 32 = 0) {c w : View .fulu} (slot : c.slot = v.slot)
    (slot' : w.slot = v.slot)
    (run : cache_state v.state passed = ok (.Ok (), c.state)) {summary}
    (epoch : state_processing.per_epoch_processing.process_epoch c.state spec = ok (.Ok summary, w.state))
    {next : U64} (value : next.val = v.slot.val + 1) (tests : Tests spec config next)
    (due : config.GLOAS_FORK_EPOCH = computeEpochAtSlot Preset.mainnet (u64 next)) {e state}
    (upgrade : state_processing.upgrade.gloas.upgrade_to_gloas (View.state { w with slot := next }) gloas_context spec =
      ok (.Err e, state)) :
    ∃ e, per_slot_processing v.state passed gloas_context spec = ok (.Err e, state) := by
  obtain ⟨next', up, value', -⟩ := next_slot room
  obtain rfl : next' = next := u64_val_ext (value'.trans value.symm)
  obtain ⟨rem, first⟩ := next_mod value
  have on : u64 (toU64 (u64 next' % 32)) = 0 := first.mpr last
  have label := fork_name_ok setting v now
  have after : u64 v.slot > u64 spec.genesis_slot := by
    rw [setting.fits.genesis_slot]
    show GENESIS_SLOT.toNat < v.slot.val
    rw [show GENESIS_SLOT.toNat = 0 from rfl]
    omega
  refine ⟨.BeaconStateError e, ?_⟩
  unfold per_slot_processing
  simp only [label, run, lh, slot, slot', up, rem, on, after, decide_true, ↓reduceIte, epoch,
    show Live.fulu.forkName = .Fulu from rfl, Selection.gloas_enabled_fulu, tests.altair, tests.bellatrix,
    tests.capella, tests.deneb, tests.electra, tests.fulu, tests.gloas, due, decide_false, Bool.false_eq_true]
  simp only [upgrade, lh]

/-- The rest of the slot after the epoch transition, when Gloas starts. -/
theorem per_slot_upgrade_ok (setting : Setting spec config) (v : View .fulu)
    (passed : Option (alloy_primitives.bits.fixed.FixedBytes 32#usize))
    (gloas_context : state_processing.upgrade.gloas.GloasVerificationContext)
    (now : config.consensusForkAtEpoch (getCurrentEpoch v.abs) = .fusaka)
    (room : v.slot.val + 1 < 2 ^ 64) (last : (v.slot.val + 1) % 32 = 0) {c w : View .fulu} (slot : c.slot = v.slot)
    (slot' : w.slot = v.slot)
    (run : cache_state v.state passed = ok (.Ok (), c.state)) {summary}
    (epoch : state_processing.per_epoch_processing.process_epoch c.state spec = ok (.Ok summary, w.state))
    {next : U64} (value : next.val = v.slot.val + 1) (tests : Tests spec config next)
    (due : config.GLOAS_FORK_EPOCH = computeEpochAtSlot Preset.mainnet (u64 next)) {g : View .gloas} (kept : g.slot = next)
    (upgrade : state_processing.upgrade.gloas.upgrade_to_gloas (View.state { w with slot := next }) gloas_context spec =
      ok (.Ok (), g.state)) {built : types.state.beacon_state.BeaconState}
    (caches : BeaconState.build_caches g.state spec = ok (.Ok (), built)) :
    per_slot_processing v.state passed gloas_context spec = ok (.Ok (some summary), built) := by
  obtain ⟨next', up, value', -⟩ := next_slot room
  obtain rfl : next' = next := u64_val_ext (value'.trans value.symm)
  obtain ⟨rem, first⟩ := next_mod value
  have on : u64 (toU64 (u64 next' % 32)) = 0 := first.mpr last
  have label := fork_name_ok setting v now
  have after : u64 v.slot > u64 spec.genesis_slot := by
    rw [setting.fits.genesis_slot]
    show GENESIS_SLOT.toNat < v.slot.val
    rw [show GENESIS_SLOT.toNat = 0 from rfl]
    omega
  unfold per_slot_processing
  simp only [label, run, lh, slot, slot', up, rem, on, after, decide_true, ↓reduceIte, epoch,
    show Live.fulu.forkName = .Fulu from rfl, Selection.gloas_enabled_fulu, tests.altair, tests.bellatrix,
    tests.capella, tests.deneb, tests.electra, tests.fulu, tests.gloas, due, decide_false, Bool.false_eq_true]
  simp only [upgrade, lh, tests.heze g kept, tests.izar g kept, Bool.false_eq_true, ↓reduceIte, caches]

/-! ## The spec's side -/

theorem with_slot_abs (v : View f) (slot : U64) :
    ({ v with slot := slot } : View f).abs = { v.abs with slot := u64 slot } := by cases f <;> rfl

theorem advanceSlot_inside_eq {v c : View f} (cached : cacheSlot v.abs = .ok c.abs) (slot : c.slot = v.slot)
    (bits : BitsShaped c) (room : v.slot.val + 1 < 2 ^ 64) {next : U64} (value : next.val = v.slot.val + 1)
    (inside : ¬ (v.slot.val + 1) % 32 = 0) :
    advanceSlot config .bls v.abs = .ok ({ c.nextUnset with slot := next } : View f).abs := by
  have after : (u64 next).toNat = v.abs.slot.toNat + 1 := by rw [View.abs_slot]; exact value
  rw [advanceSlot_inside after (by rw [after, View.abs_slot]; exact inside), processSlot_eq, cached, except_ok_bind,
    nextUnset_abs c bits (by rw [slot]; exact room), except_ok_bind]
  exact congrArg Except.ok (with_slot_abs c.nextUnset next).symm

theorem advanceSlot_last_eq {v c : View f} (cached : cacheSlot v.abs = .ok c.abs) (slot : c.slot = v.slot)
    (bits : BitsShaped c) (room : v.slot.val + 1 < 2 ^ 64) {next : U64} (value : next.val = v.slot.val + 1)
    (last : (v.slot.val + 1) % 32 = 0) :
    advanceSlot config .bls v.abs = processEpoch config .bls c.abs >>= fun t =>
      processNextPayloadAvailability t >>= fun t => pure { t with slot := u64 next } := by
  have after : (u64 next).toNat = v.abs.slot.toNat + 1 := by rw [View.abs_slot]; exact value
  have order := processEpoch_nextUnset config c bits (by rw [slot]; exact room)
  rw [advanceSlot_last after (by rw [after, View.abs_slot]; exact last), processSlot_eq, cached, except_ok_bind,
    ← bind_assoc, order, bind_assoc]

/-! ## What the caches need of the state after the slot -/

theorem totalFresh_of_next {w : View f} (total : TotalNext w) {next : U64} (value : next.val = w.slot.val + 1)
    (last : next.val % 32 = 0) : TotalFresh ({ w.nextUnset with slot := next } : View f) := by
  rcases total with empty | ⟨epoch, balance, built, same⟩
  · exact .inl ((nextUnset_total w).trans empty)
  · refine .inr ⟨balance, ((nextUnset_total w).trans built).trans ?_⟩
    have : epoch = ({ w.nextUnset with slot := next } : View f).currentEpoch := by
      refine u64_val_ext ?_
      rw [View.currentEpoch, toU64_val, getCurrentEpoch_toNat, View.abs_slot]
      show epoch.val = next.val / 32
      omega
    rw [this]

theorem totalFresh_inside {v : View f} (total : TotalFresh v) {w : View f}
    (kept : w.total_active_balance = v.total_active_balance) {next : U64} (value : next.val = v.slot.val + 1)
    (inside : ¬ (v.slot.val + 1) % 32 = 0) : TotalFresh ({ w with slot := next } : View f) := by
  rcases total with empty | ⟨balance, built⟩
  · exact .inl (kept.trans empty)
  · refine .inr ⟨balance, (kept.trans built).trans ?_⟩
    have : v.currentEpoch = ({ w with slot := next } : View f).currentEpoch := by
      refine u64_val_ext ?_
      rw [View.currentEpoch, View.currentEpoch, toU64_val, toU64_val, getCurrentEpoch_toNat, getCurrentEpoch_toNat,
        View.abs_slot, View.abs_slot]
      show v.slot.val / 32 = next.val / 32
      omega
    rw [this]

theorem currentEpoch_congr {g : Live} {v : View f} {w : View g} (slot : w.slot = v.slot) :
    w.currentEpoch = v.currentEpoch := by
  simp only [View.currentEpoch, getCurrentEpoch, View.abs_slot, slot]

theorem ProgressiveCurrent.moved {g : Live} {v : View f} {w : View g} (h : ProgressiveCurrent v)
    (cache : w.progressive_balances_cache = v.progressive_balances_cache) (epoch : w.currentEpoch = v.currentEpoch) :
    ProgressiveCurrent w := by
  intro inner built
  rw [epoch]
  exact h inner (cache ▸ built)

theorem nextUnset_progressive (v : View f) : v.nextUnset.progressive_balances_cache = v.progressive_balances_cache := by
  cases f <;> rfl

theorem currentEpoch_val (v : View f) : v.currentEpoch.val = v.slot.val / 32 := by
  rw [View.currentEpoch, toU64_val, getCurrentEpoch_toNat, View.abs_slot]; rfl

/-- The epoch after the current one, as a number. -/
theorem nextEpoch_toNat (v : View f) : (getCurrentEpoch v.abs + 1).toNat = v.slot.val / 32 + 1 := by
  have small := getCurrentEpoch_lt v.abs
  have value : (getCurrentEpoch v.abs).toNat = v.slot.val / 32 := by rw [getCurrentEpoch_toNat, View.abs_slot]; rfl
  rw [UInt64.toNat_add, value, show (1 : UInt64).toNat = 1 from rfl]
  omega

theorem EpochKeep.totalNext {v w : View f} (h : EpochKeep v w) : TotalNext w := by
  obtain ⟨epoch, balance, built, value⟩ := h.total
  refine .inr ⟨epoch, balance, built, ?_⟩
  have : (u64 epoch).toNat = v.slot.val / 32 + 1 := by rw [value]; exact nextEpoch_toNat v
  rw [h.slot]; exact this

theorem RegistryFits.moved {fork fork' : Fork} {t : BeaconState Preset.mainnet fork} {t' : BeaconState Preset.mainnet fork'}
    (h : RegistryFits t) (validators : t'.validators.data = t.validators.data) (slot : t'.slot = t.slot) :
    RegistryFits t' := by
  have current : getCurrentEpoch t' = getCurrentEpoch t := by simp only [getCurrentEpoch, slot]
  have epochs : ∀ relative, epochOf t' relative = epochOf t relative := by
    intro relative; cases relative <;> simp only [epochOf, getPreviousEpoch, current]
  have active : ∀ epoch, getActiveValidatorIndices t' epoch = getActiveValidatorIndices t epoch := by
    intro epoch; simp only [getActiveValidatorIndices, validators]
  refine ⟨?_, fun relative => ?_, ?_⟩
  · have := h.registry
    unfold BeaconState.RegistryWithinLimit at this ⊢
    rw [validators]; exact this
  · obtain ⟨some, few⟩ := h.active relative
    exact ⟨by rw [epochs, active]; exact some, by rw [epochs, active]; exact few⟩
  · rw [validators, current]; exact h.total

theorem cached_slashings {v : View f} (built : SlashingsBuilt v) (stateRoot blockRoot : B256) :
    SlashingsBuilt (v.cached stateRoot blockRoot) :=
  Eq.trans built (congrArg some (filled_slot v.latest_block_header stateRoot).symm)

/-! ## One slot -/

/-- One call of `per_slot_processing` is one slot of the spec, given the theorem of the upgrade. -/
theorem per_slot_processing_of_upgrade (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (bits : BitsShaped v) (passed : Option (alloy_primitives.bits.fixed.FixedBytes 32#usize)) (right : RootGiven v passed)
    (gloas_context : state_processing.upgrade.gloas.GloasVerificationContext) (needs : SlotNeeds spec config v)
    (upgrade : ∀ x : View .fulu, CachesOk x → BitsShaped x → UpgradeNeeds x.abs →
      Corr (state_processing.upgrade.gloas.upgrade_to_gloas x.state gloas_context spec) (upgradeToGloas config .bls x.abs)
        (fun r t => ∃ w : View .gloas, r = (.Ok (), w.state) ∧ w.abs = t ∧ UpgradeKeep x w)
        (fun r => ∃ e, r.1 = .Err e)) :
    SlotCorr (per_slot_processing v.state passed gloas_context spec)
      (advanceSlotAcross config .bls ⟨f.fork, v.abs⟩) (SlotKeep v) := by
  have room := needs.room
  obtain ⟨next, -, value, -⟩ := next_slot (slot := v.slot) (by omega)
  by_cases last : (v.slot.val + 1) % 32 = 0
  · obtain ⟨stateRoot, blockRoot, run, cached⟩ := cache_state_ok setting v passed right room
    generalize same : v.cached stateRoot blockRoot = c at run cached
    have slot : c.slot = v.slot := by rw [← same]; rfl
    have shaped : BitsShaped c := by subst same; cases f <;> exact ⟨bits.justification, bits.availability⟩
    have slashed : SlashingsBuilt v → SlashingsBuilt c := fun built => by subst same; exact cached_slashings built _ _
    have cachesC : CachesOk c := by rw [← same]; exact cached_caches caches _ _
    have lastSlot : LastSlot v.abs := by unfold LastSlot; rw [View.abs_slot]; exact last
    have current : ProgressiveCurrent v → ProgressiveCurrent c := fun held => by subst same; exact held.moved rfl (currentEpoch_congr rfl)
    have step := needs.epoch lastSlot c slot cachesC shaped cached slashed current
    have advanced := advanceSlot_last_eq (config := config) cached slot shaped (by omega) value last
    have turn := (needs.schedule.turn lastSlot (epoch := computeEpochAtSlot Preset.mainnet (u64 next))
      (by rw [View.abs_slot]; show (u64 next / 32).toNat = _; rw [UInt64.toNat_div]; show next.val / 32 = _; rw [value]; rfl))
    have tests := turn.tests setting
    have first : u64 next % Preset.mainnet.SLOTS_PER_EPOCH = 0 :=
      (slot_mod_iff _).mpr (by show next.val % 32 = 0; rw [value]; exact last)
    rcases step with ⟨r, t, ran, spec₁, summary, w, rfl, rfl, keepW, bitsW⟩ |
      ⟨⟨r, state⟩, err, ran, spec₁, e, failed⟩
    · have slot' : w.slot = v.slot := by
        have := processEpoch_slot (config := config) spec₁
        rw [View.abs_slot, View.abs_slot] at this
        rw [← slot]; exact u64_injective this
      have advanced' : advanceSlot config .bls v.abs = .ok ({ w.nextUnset with slot := next } : View f).abs := by
        rw [advanced, spec₁, except_ok_bind, nextUnset_abs w bitsW (by rw [slot']; omega), except_ok_bind]
        exact congrArg Except.ok (with_slot_abs w.nextUnset next).symm
      have fits := needs.registry lastSlot _ advanced'
      have keys := needs.keys lastSlot _ advanced'
      have cachesX : CachesOk ({ w.nextUnset with slot := next } : View f) :=
        keepW.caches_nextUnset (by rw [value, slot])
      have totalX := totalFresh_of_next keepW.totalNext (next := next) (by rw [slot']; exact value) (by rw [value]; exact last)
      have currentX : ProgressiveCurrent ({ w.nextUnset with slot := next } : View f) := by
        refine keepW.progressiveCurrent (nextUnset_progressive w) (UInt64.toNat_inj.mp ?_)
        rw [nextEpoch_toNat, getCurrentEpoch_toNat, View.abs_slot, slot]
        show next.val / 32 = _
        omega
      by_cases due : config.GLOAS_FORK_EPOCH = computeEpochAtSlot Preset.mainnet (u64 next)
      · cases f with
        | gloas => exact absurd due (turn.gloas rfl)
        | fulu =>
          have bitsX : BitsShaped ({ w with slot := next } : View .fulu) := ⟨bitsW.justification, trivial⟩
          have spec₂ : advanceSlotAcross config .bls ⟨.fusaka, v.abs⟩ =
              upgradeToGloas config .bls ({ w with slot := next } : View .fulu).abs >>= fun g =>
                processUpgrades config .bls ⟨.glamsterdam, g⟩ := by
            have isDue : upgradeDue config ⟨.fusaka, ({ w with slot := next } : View .fulu).abs⟩ = true := by
              rw [fulu_due first]; exact decide_eq_true due
            rw [advanceSlotAcross, advanced']; exact processUpgrades_fusaka isDue
          rcases upgrade { w with slot := next } cachesX bitsX ⟨fits, keys⟩ with
            ⟨r, t, ran', upgraded, g, rfl, rfl, kept⟩ | ⟨⟨r, state⟩, err, ran', upgraded, e, failed⟩
          · have data : g.abs.validators.data = ({ w with slot := next } : View .fulu).abs.validators.data := by
              rw [View.abs_validators_data, View.abs_validators_data, kept.validators]
            have slotG : g.abs.slot = u64 next := by rw [View.abs_slot, kept.slot]
            have totalG : TotalFresh g := by
              rcases totalX with empty | ⟨balance, built⟩
              · exact .inl (kept.total.trans empty)
              · refine .inr ⟨balance, (kept.total.trans built).trans ?_⟩
                have : ({ w with slot := next } : View .fulu).currentEpoch = g.currentEpoch := by
                  simp only [View.currentEpoch, getCurrentEpoch, slotG, with_slot_abs]
                exact congrArg (fun epoch => some (epoch, balance)) this
            obtain ⟨y, built, abs, cachesY, committees, totalY, slashingsY, pubkeysY, _, _, _, _, _, frame⟩ :=
              build_caches_ok setting g kept.caches totalG
                (RegistryFits.moved fits data (by rw [slotG]; rfl)) (by rw [data]; exact keys)
            have run' := per_slot_upgrade_ok setting v passed gloas_context needs.schedule.now (by omega) last
              slot slot' run ran value tests due kept.slot ran' built
            refine .inl ⟨_, _, run', ?_, some summary, ⟨.gloas, y⟩, rfl, rfl, ?_⟩
            · refine spec₂.trans ?_
              rw [upgraded, except_ok_bind, ← abs]
              exact gloas_not_due (by rw [abs, slotG]; exact turn.heze)
            · refine ⟨?_, cachesY, ?_, fun _ => slashingsY, fun _ => ?_, fun _ => .inr totalY, fun _ => committees,
                fun _ => pubkeysY, fun _ => ⟨slashingsY, pubkeysY⟩, fun inside => absurd lastSlot inside⟩
              · subst frame; exact (congrArg (·.val) kept.slot).trans value
              · subst frame; exact ⟨kept.bits.justification, kept.bits.availability⟩
              · subst frame; exact (currentX.moved kept.progressive (currentEpoch_congr kept.slot)).moved rfl rfl
          · obtain rfl : r = .Err e := failed
            obtain ⟨e', run'⟩ := per_slot_upgrade_err setting v passed gloas_context needs.schedule.now (by omega) last
              slot slot' run ran value tests due ran'
            refine .inr ⟨_, err, run', ?_, e', rfl⟩
            exact spec₂.trans (by rw [upgraded]; rfl)
      · obtain ⟨y, built, abs, cachesY, committees, totalY, slashingsY, pubkeysY, _, _, _, _, _, frame⟩ :=
          build_caches_ok setting _ cachesX totalX fits keys
        have run' := per_slot_last_same setting v passed gloas_context needs.schedule.now (by omega) last slot slot' bitsW
          run ran value tests due built
        have stays : processUpgrades config .bls ⟨f.fork, y.abs⟩ = .ok ⟨f.fork, y.abs⟩ := by
          have slotY : y.abs.slot = u64 next := by rw [abs, with_slot_abs]
          cases f with
          | fulu =>
            refine processUpgrades_of_not_due ?_
            rw [fulu_due (by rw [slotY]; exact first), slotY]
            exact decide_eq_false due
          | gloas => exact gloas_not_due (by rw [slotY]; exact turn.heze)
        refine .inl ⟨_, _, run', ?_, some summary, ⟨f, y⟩, rfl, rfl, ?_⟩
        · rw [advanceSlotAcross, advanced', ← abs]; exact stays
        · refine ⟨?_, cachesY, ?_, fun _ => slashingsY, fun _ => ?_, fun _ => .inr totalY, fun _ => committees,
                fun _ => pubkeysY, fun _ => ⟨slashingsY, pubkeysY⟩, fun inside => absurd lastSlot inside⟩
          · subst frame; exact value
          · have := nextUnset_bits bitsW
            subst frame; cases f <;> exact ⟨this.justification, this.availability⟩
          · subst frame; exact currentX.moved rfl (currentEpoch_congr rfl)
    · obtain ⟨e, rfl⟩ : ∃ e, r = .Err e := ⟨e, failed⟩
      obtain ⟨e', run'⟩ := per_slot_epoch_err setting v passed gloas_context needs.schedule.now (by omega) last slot run ran
      refine .inr ⟨_, err, run', ?_, e', rfl⟩
      rw [advanceSlotAcross, advanced, spec₁]; rfl
  · obtain ⟨stateRoot, blockRoot, next, value, cached, run⟩ :=
      per_slot_inside setting v bits passed right gloas_context needs.schedule room last
    have shaped : BitsShaped (v.cached stateRoot blockRoot) := by cases f <;> exact ⟨bits.justification, bits.availability⟩
    have advanced := advanceSlot_inside_eq (config := config) cached rfl shaped (by omega) value last
    have notFirst : ¬ u64 next % Preset.mainnet.SLOTS_PER_EPOCH = 0 := fun h =>
      last (by rw [← value]; exact (slot_mod_iff _).mp h)
    have stays := processUpgrades_of_not_due (config := config) (checks := .bls) (upgradeDue_of_not_first (config := config)
      (forked := ⟨f.fork, ({ (v.cached stateRoot blockRoot).nextUnset with slot := next } : View f).abs⟩)
      (by rw [with_slot_abs]; exact notFirst))
    refine .inl ⟨_, _, run, ?_, none, ⟨f, _⟩, rfl, rfl, ?_⟩
    · rw [advanceSlotAcross, advanced]; exact stays
    · refine ⟨value, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, fun _ => rfl⟩
      · exact (nextUnset_caches (cached_caches caches _ _)).with_slot (by rw [nextUnset_slot, value]; exact Nat.le_succ _)
      · have := nextUnset_bits shaped
        cases f <;> exact ⟨this.justification, this.availability⟩
      · intro built
        have := nextUnset_slashings (cached_slashings built stateRoot blockRoot)
        exact this
      · intro held
        refine held.moved (nextUnset_progressive (v.cached stateRoot blockRoot)) (u64_val_ext ?_)
        rw [currentEpoch_val, currentEpoch_val]
        show next.val / 32 = _
        omega
      · intro total
        exact totalFresh_inside total (nextUnset_total (v.cached stateRoot blockRoot)) value last
      · intro h
        unfold LastSlot at h; rw [View.abs_slot] at h; exact absurd h last
      · intro filled
        cases f <;> exact filled
      · intro h
        unfold LastSlot at h; rw [View.abs_slot] at h; exact absurd h last

end LeanLh.Refines
