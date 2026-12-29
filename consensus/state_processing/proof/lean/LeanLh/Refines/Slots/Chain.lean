module

public import LeanLh.Refines.Slots.PerSlotEnd

/-!
# A chain of slots

The loop of `complete_state_advance` is the spec's `advanceSlotsAcross`.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry
open state_processing.per_slot_processing types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The theorem of the upgrade, for one context. -/
def UpgradeStep (spec : types.core.chain_spec.ChainSpec) (config : Config)
    (gloas_context : state_processing.upgrade.gloas.GloasVerificationContext) : Prop :=
  ∀ x : View .fulu, CachesOk x → BitsShaped x → UpgradeNeeds x.abs →
    Corr (state_processing.upgrade.gloas.upgrade_to_gloas x.state gloas_context spec) (upgradeToGloas config .bls x.abs)
      (fun r t => ∃ w : View .gloas, r = (.Ok (), w.state) ∧ w.abs = t ∧ UpgradeKeep x w)
      (fun r => ∃ e, r.1 = .Err e)

theorem advanceStates_of_upgrade (setting : Setting spec config)
    (gloas_context : state_processing.upgrade.gloas.GloasVerificationContext) (upgrade : UpgradeStep spec config gloas_context)
    (count : Nat) (v : View f) (caches : CachesOk v) (bits : BitsShaped v)
    (passed : Option (alloy_primitives.bits.fixed.FixedBytes 32#usize)) (right : RootGiven v passed)
    (supplies : ∀ m < count, ∀ x : AnyView, advanceSlotsAcross config .bls m ⟨f.fork, v.abs⟩ = .ok x.forked →
      SlotsGive v x → SlotNeeds spec config x.view) :
    SlotCorr (advanceStates gloas_context spec count passed v.state)
      (advanceSlotsAcross config .bls count ⟨f.fork, v.abs⟩)
      (fun w => w.view.slot.val = v.slot.val + count ∧ SlotsGive v w) := by
  induction count generalizing f v passed with
  | zero => exact .inl ⟨_, _, rfl, rfl, (), ⟨f, v⟩, rfl, rfl, rfl, .refl caches bits⟩
  | succ count ih =>
    have needs := supplies 0 (Nat.succ_pos _) ⟨f, v⟩ rfl (.refl caches bits)
    rcases per_slot_processing_of_upgrade setting v caches bits passed right gloas_context needs upgrade with
      ⟨r, t, run, stepped, summary, w, rfl, rfl, keep⟩ | ⟨⟨r, state⟩, err, run, stepped, e, failed⟩
    · have rest := ih w.view keep.caches keep.bits none (fun r absurd => nomatch absurd) (fun m small x reached give =>
        supplies (m + 1) (Nat.succ_lt_succ small) x (by rw [advanceSlotsAcross, stepped]; exact reached) (keep.gives.trans give))
      have run' : advanceStates gloas_context spec (count + 1) passed v.state =
          advanceStates gloas_context spec count none w.view.state := by
        simp only [advanceStates, run, lh]; rfl
      have spec' : advanceSlotsAcross config .bls (count + 1) ⟨f.fork, v.abs⟩ =
          advanceSlotsAcross config .bls count ⟨w.live.fork, w.view.abs⟩ := by
        rw [advanceSlotsAcross, stepped]; rfl
      rw [run', spec']
      refine rest.mono ?_ (fun _ h => h)
      rintro r t ⟨x, y, rfl, rfl, slot, give⟩
      exact ⟨x, y, rfl, rfl, by rw [slot, keep.slot]; omega, keep.gives.trans give⟩
    · obtain rfl : r = .Err e := failed
      refine .inr ⟨(.Err e, state), err, ?_, ?_, e, rfl⟩
      · simp only [advanceStates, run, lh]
      · rw [advanceSlotsAcross, stepped]; rfl

end LeanLh.Refines
