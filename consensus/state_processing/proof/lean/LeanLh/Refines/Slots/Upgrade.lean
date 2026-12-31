module

public import LeanLh.Refines.Slots.UpgradeState
public import LeanLh.Refines.Slots.Keep
public import LeanLh.Refines.Slots.Moved
public import LeanLh.Refines.Slots.Chain
public import LeanLh.Refines.Selection.PtcUpgrade

/-!
# The upgrade to Gloas is the one of the spec

It holds for each `GloasVerificationContext`: a cached signature check is the check itself.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry LeanLh.Refines.Onboard LeanLh.Refines.Upgrade LeanLh.Refines.Hashing LeanLh.Spec

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Upgrade

variable (v : View .fulu) (requestsRoot : B256)

theorem upgraded_inputs : SameInputs v.abs (upgraded spec v requestsRoot).abs (live_altair .fulu) (live_altair .gloas) :=
  ⟨rfl, rfl, rfl, rfl, rfl, Nat.le_refl _⟩

theorem upgraded_caches {v : View .fulu} (caches : CachesOk v) : CachesOk (upgraded spec v requestsRoot) :=
  caches.moved ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩ (upgraded_inputs v requestsRoot)

theorem all_but_now_length (slot : types.core.slot_epoch.Slot) : (allButNow slot).bits.length = 8192 := by
  rw [allButNow, List.length_set, List.length_replicate]

/-- The spec's upgrade, on the new state of Lighthouse. -/
theorem upgradeToGloas_eq (setting : Setting spec config) {requestsRoot : B256}
    (rooted : SszType.hashTreeRoot (ExecutionRequests.empty Preset.mainnet .glamsterdam) = .ok (root requestsRoot)) :
    upgradeToGloas config .bls v.abs = (do
      let window ← liftAccessor (initializePtcWindow (upgraded spec v requestsRoot).abs)
      (onboardBuildersFromPendingDeposits config .bls (upgraded spec v requestsRoot).abs).map (withWindow fun _ => window)) := by
  unfold upgradeToGloas
  rw [rooted, upgraded_abs setting]
  exact congrArg (liftAccessor (initializePtcWindow (upgradeGloasFields config v.abs (root requestsRoot))) >>= ·)
    (funext fun window => onboard_window (fun _ => window) _ config .bls)

/-- The state after the onboarding has the same registry. -/
theorem window_ready {v : View .fulu} (needs : UpgradeNeeds v.abs) (keyCache deposits builders) :
    let w : View .gloas := { upgraded spec v requestsRoot with
      pubkey_cache := keyCache, pending_deposits := deposits,
      extra := { (upgraded spec v requestsRoot).extra with builders := builders } }
    w.abs.RegistryWithinLimit ∧ ActiveFits w.abs (getCurrentEpoch w.abs) ∧ ActiveFits w.abs (getCurrentEpoch w.abs + 1) :=
  ⟨needs.registry.registry, ⟨(needs.registry.active .Current).some, (needs.registry.active .Current).few⟩,
    ⟨(needs.registry.active .Next).some, (needs.registry.active .Next).few⟩⟩

end Upgrade

theorem upgrade_to_gloas_corr (setting : Setting spec config) (v : View .fulu) (caches : CachesOk v) (bits : BitsShaped v)
    (gloas_context : state_processing.upgrade.gloas.GloasVerificationContext) (needs : UpgradeNeeds v.abs) :
    Corr (state_processing.upgrade.gloas.upgrade_to_gloas v.state gloas_context spec) (upgradeToGloas config .bls v.abs)
      (fun r t => ∃ w : View .gloas, r = (.Ok (), w.state) ∧ w.abs = t ∧ UpgradeKeep v w)
      (fun r => ∃ e, r.1 = .Err e) := by
  obtain ⟨requestsRoot, cache, s, s', rooted, run⟩ := upgrade_to_gloas_eq (spec := spec) setting.h64 v gloas_context
  rw [run, upgradeToGloas_eq v setting rooted]
  have caches' := upgraded_caches (spec := spec) requestsRoot caches
  rcases onboard_builders_from_pending_deposits_corr setting (upgraded spec v requestsRoot) caches' rfl needs.keys cache with
    ⟨_, t, onboarded, stepped, x, w, rfl, rfl, caches_w, keyCache, deposits, builders, shape⟩ |
      ⟨⟨r, post⟩, err, onboarded, stepped, e, failed⟩
  · obtain ⟨registry, now, next⟩ := window_ready (spec := spec) requestsRoot needs keyCache deposits builders
    rw [← shape] at registry now next
    have same : initializePtcWindow w.abs = initializePtcWindow (upgraded spec v requestsRoot).abs := by
      rw [shape]
      exact window_builders (upgraded spec v requestsRoot).abs _ _
    rw [onboarded, stepped, ← same]
    simp only [lh]
    rcases initialize_ptc_window_corr setting w registry now next with
      ⟨_, t, windowed, made, x, w', rfl, rfl, window, rfl⟩ | ⟨⟨r, post⟩, err, windowed, made, e, failed⟩
    · cases h : initializePtcWindow w.abs with
      | error e => rw [h] at made; cases made
      | ok window' =>
        rw [h] at made
        rw [windowed]
        refine .inl ⟨_, _, by simp only [lh], rfl, _, rfl, (Except.ok.inj made).symm, ?_⟩
        subst shape
        exact {
          caches := caches_w.moved ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩ ⟨rfl, rfl, rfl, rfl, rfl, Nat.le_refl _⟩
          bits := ⟨bits.justification, all_but_now_length v.slot, Nat.zero_le _⟩
          slot := rfl
          header := rfl
          validators := rfl
          total := rfl
          slashings := rfl
          progressive := rfl }
    · cases h : initializePtcWindow w.abs with
      | ok window => rw [h] at made; cases made
      | error e' =>
        cases failed
        rw [windowed]
        exact .inr ⟨_, _, by simp only [lh]; rfl, rfl, e, rfl⟩
  · cases failed
    rw [onboarded, stepped]
    cases initializePtcWindow (upgraded spec v requestsRoot).abs with
    | error e' => exact .inr ⟨_, _, by simp only [lh]; rfl, rfl, e, rfl⟩
    | ok window => exact .inr ⟨_, _, by simp only [lh]; rfl, rfl, e, rfl⟩

/-- The upgrade, as the theorems of the slots take it. -/
theorem upgradeStep (setting : Setting spec config) (gloas_context : state_processing.upgrade.gloas.GloasVerificationContext) :
    UpgradeStep spec config gloas_context :=
  fun x caches bits needs => upgrade_to_gloas_corr setting x caches bits gloas_context needs

/-- One call of `per_slot_processing` is one slot of the spec, with the upgrade to Gloas at its first slot. -/
theorem per_slot_processing_corr (setting : Setting spec config) (v : View f) (caches : CachesOk v) (bits : BitsShaped v)
    (passed : Option (alloy_primitives.bits.fixed.FixedBytes 32#usize)) (right : RootGiven v passed)
    (gloas_context : state_processing.upgrade.gloas.GloasVerificationContext) (needs : SlotNeeds spec config v) :
    SlotCorr (state_processing.per_slot_processing.per_slot_processing v.state passed gloas_context spec)
      (advanceSlotAcross config .bls ⟨f.fork, v.abs⟩) (SlotKeep v) :=
  per_slot_processing_of_upgrade setting v caches bits passed right gloas_context needs (upgradeStep setting gloas_context)

/-- The loop of `complete_state_advance` is the spec's `advanceSlotsAcross`. -/
theorem advanceStates_corr (setting : Setting spec config)
    (gloas_context : state_processing.upgrade.gloas.GloasVerificationContext)
    (count : Nat) (v : View f) (caches : CachesOk v) (bits : BitsShaped v)
    (passed : Option (alloy_primitives.bits.fixed.FixedBytes 32#usize)) (right : RootGiven v passed)
    (supplies : ∀ m < count, ∀ x : AnyView, advanceSlotsAcross config .bls m ⟨f.fork, v.abs⟩ = .ok x.forked →
      SlotsGive v x → SlotNeeds spec config x.view) :
    SlotCorr (advanceStates gloas_context spec count passed v.state)
      (advanceSlotsAcross config .bls count ⟨f.fork, v.abs⟩)
      (fun w => w.view.slot.val = v.slot.val + count ∧ SlotsGive v w) :=
  advanceStates_of_upgrade setting gloas_context (upgradeStep setting gloas_context) count v caches bits passed right supplies

end LeanLh.Refines
