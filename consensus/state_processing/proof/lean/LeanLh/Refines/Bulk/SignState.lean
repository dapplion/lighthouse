module

public import LeanLh.Refines.Bulk.SignStateAdvance
public import LeanLh.Refines.Bulk.SignStateCheap

/-!
# The state on which the import checks the signatures of a block

`signature_state_mainnet` gives a state of the epoch of the block. In the epoch of the parent state it is this state itself,
with its committees built. Otherwise it is a cheap advance to the first slot of the epoch, with wrong state roots. It fails
exactly when the slots of the spec fail. The state that it gives has the signers of the right state.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config} {budget scoreBound : Nat}

/-- The root that the code takes makes the latest header right, when the one of the caller does. -/
theorem HeaderGiven.firstRoot {v : View f} {t : BeaconState Preset.mainnet f.fork}
    {r : alloy_primitives.bits.fixed.FixedBytes 32#usize} (given : HeaderGiven v t r) : HeaderGiven v t (firstRoot v r) := by
  unfold Bulk.firstRoot
  split
  · rename_i rooted
    exact .inl rooted.2
  · exact given

/-- The code of the cheap advance is the counted loop. -/
theorem partial_state_advance_run (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) {x : AnyView}
    {slot : Consensus.Slot} (state : SlotsState config slot.toNat x) (needs : SlotsNeeds config budget scoreBound x.forked slot)
    {r : alloy_primitives.bits.fixed.FixedBytes 32#usize} (given : HeaderGiven x.view x.view.abs r)
    {target : types.core.slot_epoch.Slot} (start : x.view.slot.val ≤ target.val) (stop : target.val ≤ slot.toNat) :
    ∃ res after, partialStates .FullVerification spec (target.val - x.view.slot.val) (firstRoot x.view r) x.state = ok (res, after) ∧
      state_processing.state_advance.partial_state_advance x.state (some r) target none spec = ok (slotError res, after) := by
  have here : x.forked.state.slot.toNat = x.view.slot.val := by
    show x.view.abs.slot.toNat = _
    rw [View.abs_slot, u64_toNat]
  have moves : PartialMoves spec x.view.state (firstRoot x.view r) x.view.slot.val (target.val - x.view.slot.val) := by
    intro m small
    rcases partialStates_corr setting ready state.spec needs .FullVerification m 0 x.view x.view.abs (firstRoot x.view r) rfl
        (by omega) (.refl _) state.keep given.firstRoot with
      ⟨_, t, run, -, w, rfl, cheap⟩ | ⟨a, e, run, -, code, failed⟩
    · exact ⟨_, _, run, fun _ => ⟨w.view.slot, View.slot_state w.view, cheap.slot⟩⟩
    · refine ⟨a.1, a.2, run, fun good => ?_⟩
      rw [good] at failed
      cases failed
  obtain ⟨res, after, run, -⟩ := moves _ (Nat.le_refl _)
  exact ⟨res, after, run, partial_state_advance_eq x.view r (by omega) moves run⟩

/-- `signature_state_mainnet` against the slots of the spec, for a block after the state. -/
theorem signature_state_mainnet_corr (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) {x : AnyView}
    {slot : types.core.slot_epoch.Slot} (state : SlotsState config (u64 slot).toNat x)
    (needs : SlotsNeeds config budget scoreBound x.forked (u64 slot)) (later : x.forked.state.slot < u64 slot)
    {r : alloy_primitives.bits.fixed.FixedBytes 32#usize} (given : HeaderGiven x.view x.view.abs r) :
    Corr (signature_state_mainnet x.state (some r) slot spec) (processSlotsAcross config .bls x.forked (u64 slot))
      (fun out t => ∃ w x', out = (.Ok (AnyView.state w), AnyView.state x') ∧ SignatureState config (u64 slot) w t ∧
        MoreCaches x x')
      (fun out => ∃ e, out = (.Err e, x.state)) := by
  have order : x.view.slot.val < slot.val := by
    have := UInt64.lt_iff_toNat_lt.mp later
    have here : x.forked.state.slot.toNat = x.view.slot.val := by
      show x.view.abs.slot.toNat = _
      rw [View.abs_slot, u64_toNat]
    rwa [here, u64_toNat] at this
  by_cases epoch : getCurrentEpoch x.view.abs = computeEpochAtSlot Preset.mainnet (u64 slot)
  · obtain ⟨t, slots, signers⟩ := same_epoch_ok (config := config) setting.h64 state.keep.bits epoch.symm later
    obtain ⟨w₁, w₂, run₁, run₂, -, same, keep, pubkeys, both⟩ := build_both_ok setting x.view
      (ChainSpecState.registryFits state.spec needs.few) state.keep
    refine .inl ⟨_, t, ?_, slots, ⟨x.live, w₂⟩, ⟨x.live, w₂⟩, rfl, ⟨both, keep _ state.keep, signers.congr same⟩, ?_, keep, pubkeys⟩
    · show signature_state_mainnet x.view.state (some r) slot spec = _
      simp [signature_state_mainnet, types.state.beacon_state.Clone.clone, lh, epoch, run₁, run₂]
      rfl
    · show (⟨x.live.fork, w₂.abs⟩ : ForkedBeaconState Preset.mainnet) = ⟨x.live.fork, x.view.abs⟩
      rw [same]
  · have before : ¬ u64 slot < u64 x.view.slot := by
      rw [UInt64.lt_iff_toNat_lt, u64_toNat, u64_toNat]; omega
    have apart : x.view.slot.val / 32 ≠ slot.val / 32 := by
      intro same
      apply epoch
      apply UInt64.toNat_inj.mp
      simp only [getCurrentEpoch, computeEpochAtSlot, UInt64.toNat_div, View.abs_slot, u64_toNat,
        show Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 from rfl]
      exact same
    have number : (computeEpochAtSlot Preset.mainnet (u64 slot)).toNat = slot.val / 32 := by
      simp only [computeEpochAtSlot, UInt64.toNat_div, u64_toNat, show Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 from rfl]
    have small : slot.val < 2 ^ 64 := by have := (u64 slot).toNat_lt; rwa [u64_toNat] at this
    obtain ⟨start, begins, value⟩ : ∃ start, computeStartSlotAtEpoch Preset.mainnet (computeEpochAtSlot Preset.mainnet (u64 slot)) = .ok start ∧
        start.toNat = slot.val / 32 * 32 := by
      have fits : (computeEpochAtSlot Preset.mainnet (u64 slot)).toNat * Preset.mainnet.SLOTS_PER_EPOCH.toNat < 2 ^ 64 := by
        rw [number, show Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 from rfl]; omega
      refine ⟨_, by unfold computeStartSlotAtEpoch mulChecked; rw [ite_eq_left fits], ?_⟩
      rw [UInt64.toNat_mul, Nat.mod_eq_of_lt fits, number]
      rfl
    have target : (toU64 start).val = start.toNat := by rw [← u64_toNat, u64_toU64]
    obtain ⟨res, after, counted, advanced⟩ := partial_state_advance_run setting ready state needs given (target := toU64 start)
      (by omega) (by rw [u64_toNat]; omega)
    rw [target] at counted
    have corr := cheap_corr setting ready state needs (start := start) (by rw [u64_toNat]; exact value) (by omega)
      given.firstRoot
    rw [counted] at corr
    have advanced : state_processing.state_advance.partial_state_advance x.view.state (some r) (toU64 start) none spec =
      ok (slotError res, after) := advanced
    rcases corr with ⟨_, t, one, slots, w, rfl, keep, fits, signers⟩ | ⟨a, e, one, slots, code, failed⟩
    · obtain ⟨rfl, rfl⟩ := Prod.mk.inj (ok.injEq.mp one)
      obtain ⟨w₁, w₂, run₁, run₂, -, same, keep', -, both⟩ := build_both_ok setting w.view fits keep
      have advanced : state_processing.state_advance.partial_state_advance x.view.state (some r) (toU64 start) none spec =
        ok (.Ok (), w.view.state) := advanced
      refine .inl ⟨_, t, ?_, slots, ⟨w.live, w₂⟩, x, rfl, ⟨both, keep' _ keep, signers.congr same⟩, rfl, fun _ => id, id⟩
      show signature_state_mainnet x.view.state (some r) slot spec = _
      simp [signature_state_mainnet, types.state.beacon_state.Clone.clone, lh, epoch, before, begins, advanced, run₁, run₂]
      exact ⟨rfl, rfl⟩
    · obtain rfl := ok.injEq.mp one
      obtain rfl : res = .Err code := failed
      refine .inr ⟨_, e, ?_, slots, .Advance (.PerSlotProcessing code), rfl⟩
      show signature_state_mainnet x.view.state (some r) slot spec = _
      simp [signature_state_mainnet, types.state.beacon_state.Clone.clone, lh, epoch, before, begins, advanced, slotError,
        lean_entry.StateTransitionError.Advance.as_FnOnce.call_once, StateTransitionError.Advance.constructor]
      rfl

end LeanLh.Refines.Bulk
