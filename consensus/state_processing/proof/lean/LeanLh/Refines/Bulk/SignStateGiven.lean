module

public import LeanLh.Refines.Bulk.SignStateSlot
public import LeanLh.Refines.Slots.Upgrade

/-!
# One slot of Lighthouse with any state root

A caller of `per_slot_processing` can give any root for the state. The slot is then the one of the spec, `slotRestAcross`,
after this root is cached. The proof is the one of `per_slot_processing_of_upgrade`.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry
open state_processing.per_slot_processing types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The spec's side -/

theorem next_checked {c v : View f} (slot : c.slot = v.slot) (room : v.slot.val + 1 < 2 ^ 64) {next : U64}
    (value : next.val = v.slot.val + 1) : addChecked c.abs.slot 1 = .ok (u64 next) := by
  have same : u64 next = c.abs.slot + 1 := by
    apply UInt64.toNat_inj.mp
    rw [View.abs_slot, slot, UInt64.toNat_add]
    show next.val = (v.slot.val + 1) % 2 ^ 64
    omega
  rw [same]
  exact Uint64.addChecked_ok_iff.mpr ⟨by rw [View.abs_slot, slot]; exact room, by
    rw [UInt64.toNat_add, View.abs_slot, slot]; exact Nat.mod_eq_of_lt room⟩

theorem slotRest_eq {v c : View f} (slot : c.slot = v.slot) (room : v.slot.val + 1 < 2 ^ 64) {next : U64}
    (value : next.val = v.slot.val + 1) : slotRest config .bls c.abs = processNextPayloadAvailability c.abs >>= fun t =>
      processEpochIfLastSlot config .bls (u64 next) t >>= fun t => pure { t with slot := u64 next } := by
  unfold slotRest
  rw [next_checked slot room value]
  rfl

theorem slotRest_inside_eq {v c : View f} (slot : c.slot = v.slot) (bits : BitsShaped c) (room : v.slot.val + 1 < 2 ^ 64)
    {next : U64} (value : next.val = v.slot.val + 1) (inside : ¬ (v.slot.val + 1) % 32 = 0) :
    slotRest config .bls c.abs = .ok ({ c.nextUnset with slot := next } : View f).abs := by
  have notFirst : ¬ u64 next % Preset.mainnet.SLOTS_PER_EPOCH = 0 := fun h =>
    inside (by rw [← value]; exact (slot_mod_iff _).mp h)
  rw [slotRest_eq slot room value, nextUnset_abs c bits (by rw [slot]; exact room), except_ok_bind, processEpochIfLastSlot,
    ite_eq_right notFirst]
  exact congrArg Except.ok (with_slot_abs c.nextUnset next).symm

theorem slotRest_last_eq {v c : View f} (slot : c.slot = v.slot) (bits : BitsShaped c) (room : v.slot.val + 1 < 2 ^ 64)
    {next : U64} (value : next.val = v.slot.val + 1) (last : (v.slot.val + 1) % 32 = 0) :
    slotRest config .bls c.abs = processEpoch config .bls c.abs >>= fun t =>
      processNextPayloadAvailability t >>= fun t => pure { t with slot := u64 next } := by
  have first : u64 next % Preset.mainnet.SLOTS_PER_EPOCH = 0 := (slot_mod_iff _).mpr (by
    show next.val % 32 = 0; rw [value]; exact last)
  have order := processEpoch_nextUnset config c bits (by rw [slot]; exact room)
  rw [slotRest_eq slot room value]
  simp only [processEpochIfLastSlot, first, ↓reduceIte]
  rw [← bind_assoc, order, bind_assoc]

/-! ## The code -/

/-- What one slot needs. `c` is the state with the roots of the slot cached. -/
structure GivenNeeds (spec : types.core.chain_spec.ChainSpec) (config : Config) (v c : View f) : Prop where
  schedule : OnSchedule config v.abs
  room : v.slot.val + 8192 < 2 ^ 64
  epoch : LastSlot v.abs → StepCorr (state_processing.per_epoch_processing.process_epoch c.state spec)
    (processEpoch config .bls c.abs) (fun _ w => EpochKeep c w ∧ BitsShaped w)
  registry : LastSlot v.abs → ∀ t, slotRest config .bls c.abs = .ok t → RegistryFits t
  keys : LastSlot v.abs → ∀ t, slotRest config .bls c.abs = .ok t → (t.validators.data.toList.map (·.pubkey)).Nodup

theorem per_slot_inside_given (setting : Setting spec config) (v : View f) (bits : BitsShaped v)
    (r : alloy_primitives.bits.fixed.FixedBytes 32#usize) {blockRoot : alloy_primitives.bits.fixed.FixedBytes 32#usize}
    (run : cache_state v.state (some r) = ok (.Ok (), (v.cached r blockRoot).state))
    (gloas_context : state_processing.upgrade.gloas.GloasVerificationContext) (schedule : OnSchedule config v.abs)
    (room : v.slot.val + 8192 < 2 ^ 64) (inside : ¬ (v.slot.val + 1) % 32 = 0) :
    ∃ next, next.val = v.slot.val + 1 ∧ per_slot_processing v.state (some r) gloas_context spec =
        ok (.Ok none, View.state { (v.cached r blockRoot).nextUnset with slot := next }) := by
  obtain ⟨next, up, value, -⟩ := next_slot (slot := v.slot) (by omega)
  obtain ⟨rem, first⟩ := next_mod value
  refine ⟨next, value, ?_⟩
  have label := fork_name_ok setting v schedule.now
  have off : ¬ u64 (toU64 (u64 next % 32)) = 0 := fun h => inside (first.mp h)
  have slot : (v.cached r blockRoot).slot = v.slot := rfl
  obtain ⟨cast, one, length, nonzero, small, sum, place⟩ := next_place setting.h64 (slot := v.slot) (by omega)
  unfold per_slot_processing
  cases f with
  | fulu =>
    simp only [label, run, lh, slot, up, rem, off, decide_false, Bool.false_eq_true, ↓reduceIte, ite_self,
      show Live.fulu.forkName = .Fulu from rfl, Selection.gloas_enabled_fulu]
    rfl
  | gloas =>
    have long : (v.slot.val + 1) % 8192 < (v.cached r blockRoot).extra.execution_payload_availability.bits.length :=
      Nat.lt_of_lt_of_eq (Nat.mod_lt _ (by decide)) bits.availability.symm
    simp only [label, run, lh, slot, up, rem, off, decide_false, Bool.false_eq_true, ↓reduceIte, ite_self,
      show Live.gloas.forkName = .Gloas from rfl, Selection.gloas_enabled_gloas, cast, one, small, sum, length, nonzero,
      place, ssz.bitfield.Bitfield.set, long]
    rfl

/-- `per_slot_processing` with the root `r`: the root is cached, and the rest is a slot of the spec. -/
theorem per_slot_processing_given (setting : Setting spec config) (v : View f) (caches : CachesOk v) (bits : BitsShaped v)
    (r : alloy_primitives.bits.fixed.FixedBytes 32#usize) {blockRoot : alloy_primitives.bits.fixed.FixedBytes 32#usize}
    (run : cache_state v.state (some r) = ok (.Ok (), (v.cached r blockRoot).state))
    (gloas_context : state_processing.upgrade.gloas.GloasVerificationContext)
    (needs : GivenNeeds spec config v (v.cached r blockRoot)) :
    SlotCorr (per_slot_processing v.state (some r) gloas_context spec)
      (slotRestAcross config .bls ⟨f.fork, (v.cached r blockRoot).abs⟩)
      (fun w => SlotKeep v w ∧ w.view.latest_block_header = filled v.latest_block_header r) := by
  have upgrade := upgradeStep setting gloas_context
  have room := needs.room
  obtain ⟨next, -, value, -⟩ := next_slot (slot := v.slot) (by omega)
  by_cases last : (v.slot.val + 1) % 32 = 0
  · have header : (v.cached r blockRoot).latest_block_header = filled v.latest_block_header r := rfl
    generalize same : v.cached r blockRoot = c at run needs header ⊢
    rw [← header]
    have slot : c.slot = v.slot := by rw [← same]; rfl
    have shaped : BitsShaped c := by subst same; cases f <;> exact ⟨bits.justification, bits.availability⟩
    have lastSlot : LastSlot v.abs := by unfold LastSlot; rw [View.abs_slot]; exact last
    have step := needs.epoch lastSlot
    have advanced := slotRest_last_eq (config := config) slot shaped (by omega) value last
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
      have advanced' : slotRest config .bls c.abs = .ok ({ w.nextUnset with slot := next } : View f).abs := by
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
          have spec₂ : slotRestAcross config .bls ⟨.fusaka, c.abs⟩ =
              upgradeToGloas config .bls ({ w with slot := next } : View .fulu).abs >>= fun g =>
                processUpgrades config .bls ⟨.glamsterdam, g⟩ := by
            have isDue : upgradeDue config ⟨.fusaka, ({ w with slot := next } : View .fulu).abs⟩ = true := by
              rw [fulu_due first]; exact decide_eq_true due
            rw [slotRestAcross, advanced']; exact processUpgrades_fusaka isDue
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
            have run' := per_slot_upgrade_ok setting v (some r) gloas_context needs.schedule.now (by omega) last
              slot slot' run ran value tests due kept.slot ran' built
            refine .inl ⟨_, _, run', ?_, some summary, ⟨.gloas, y⟩, rfl, rfl, ?_, by subst frame; exact kept.header.trans keepW.header⟩
            · refine spec₂.trans ?_
              rw [upgraded, except_ok_bind, ← abs]
              exact gloas_not_due (by rw [abs, slotG]; exact turn.heze)
            · refine ⟨?_, cachesY, ?_, fun _ => slashingsY, fun _ => ?_, fun _ => .inr totalY, fun _ => committees,
                fun _ => pubkeysY, fun _ => ⟨slashingsY, pubkeysY⟩, fun inside => absurd lastSlot inside⟩
              · subst frame; exact (congrArg (·.val) kept.slot).trans value
              · subst frame; exact ⟨kept.bits.justification, kept.bits.availability⟩
              · subst frame; exact (currentX.moved kept.progressive (currentEpoch_congr kept.slot)).moved rfl rfl
          · obtain rfl : r = .Err e := failed
            obtain ⟨e', run'⟩ := per_slot_upgrade_err setting v (some r) gloas_context needs.schedule.now (by omega) last
              slot slot' run ran value tests due ran'
            refine .inr ⟨_, err, run', ?_, e', rfl⟩
            exact spec₂.trans (by rw [upgraded]; rfl)
      · obtain ⟨y, built, abs, cachesY, committees, totalY, slashingsY, pubkeysY, _, _, _, _, _, frame⟩ :=
          build_caches_ok setting _ cachesX totalX fits keys
        have run' := per_slot_last_same setting v (some r) gloas_context needs.schedule.now (by omega) last slot slot' bitsW
          run ran value tests due built
        have stays : processUpgrades config .bls ⟨f.fork, y.abs⟩ = .ok ⟨f.fork, y.abs⟩ := by
          have slotY : y.abs.slot = u64 next := by rw [abs, with_slot_abs]
          cases f with
          | fulu =>
            refine processUpgrades_of_not_due ?_
            rw [fulu_due (by rw [slotY]; exact first), slotY]
            exact decide_eq_false due
          | gloas => exact gloas_not_due (by rw [slotY]; exact turn.heze)
        refine .inl ⟨_, _, run', ?_, some summary, ⟨f, y⟩, rfl, rfl, ?_, by
          subst frame; exact Eq.trans (by cases f <;> rfl) keepW.header⟩
        · rw [slotRestAcross, advanced', ← abs]; exact stays
        · refine ⟨?_, cachesY, ?_, fun _ => slashingsY, fun _ => ?_, fun _ => .inr totalY, fun _ => committees,
                fun _ => pubkeysY, fun _ => ⟨slashingsY, pubkeysY⟩, fun inside => absurd lastSlot inside⟩
          · subst frame; exact value
          · have := nextUnset_bits bitsW
            subst frame; cases f <;> exact ⟨this.justification, this.availability⟩
          · subst frame; exact currentX.moved rfl (currentEpoch_congr rfl)
    · obtain ⟨e, rfl⟩ : ∃ e, r = .Err e := ⟨e, failed⟩
      obtain ⟨e', run'⟩ := per_slot_epoch_err setting v (some r) gloas_context needs.schedule.now (by omega) last slot run ran
      refine .inr ⟨_, err, run', ?_, e', rfl⟩
      rw [slotRestAcross, advanced, spec₁]; rfl
  · obtain ⟨next, value, ran⟩ := per_slot_inside_given setting v bits r run gloas_context needs.schedule room last
    have shaped : BitsShaped (v.cached r blockRoot) := by cases f <;> exact ⟨bits.justification, bits.availability⟩
    have advanced := slotRest_inside_eq (config := config) (v := v) (c := v.cached r blockRoot) rfl shaped (by omega) value last
    have notFirst : ¬ u64 next % Preset.mainnet.SLOTS_PER_EPOCH = 0 := fun h =>
      last (by rw [← value]; exact (slot_mod_iff _).mp h)
    have stays := processUpgrades_of_not_due (config := config) (checks := .bls) (upgradeDue_of_not_first (config := config)
      (forked := ⟨f.fork, ({ (v.cached r blockRoot).nextUnset with slot := next } : View f).abs⟩)
      (by rw [with_slot_abs]; exact notFirst))
    refine .inl ⟨_, _, ran, ?_, none, ⟨f, _⟩, rfl, rfl, ?_, by cases f <;> rfl⟩
    · rw [slotRestAcross, advanced]; exact stays
    · refine ⟨value, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, fun _ => rfl⟩
      · exact (nextUnset_caches (cached_caches caches _ _)).with_slot (by rw [nextUnset_slot, value]; exact Nat.le_succ _)
      · have := nextUnset_bits shaped
        cases f <;> exact ⟨this.justification, this.availability⟩
      · intro built
        have := nextUnset_slashings (cached_slashings built r blockRoot)
        exact this
      · intro held
        refine held.moved (nextUnset_progressive (v.cached r blockRoot)) (u64_val_ext ?_)
        rw [currentEpoch_val, currentEpoch_val]
        show next.val / 32 = _
        omega
      · intro total
        exact totalFresh_inside total (nextUnset_total (v.cached r blockRoot)) value last
      · intro h
        unfold LastSlot at h; rw [View.abs_slot] at h; exact absurd h last
      · intro filled
        cases f <;> exact filled
      · intro h
        unfold LastSlot at h; rw [View.abs_slot] at h; exact absurd h last

end LeanLh.Refines.Bulk
