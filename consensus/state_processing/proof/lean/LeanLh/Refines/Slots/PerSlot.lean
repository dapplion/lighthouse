module

public import LeanLh.Refines.Slots.NextBit
public import LeanLh.Refines.Slots.ForkTurn
public import LeanLh.Refines.Slots.BuildCaches
public import LeanLh.Refines.Selection.ForkNames

/-!
# `per_slot_processing`

First the slots inside an epoch, then the last slot of an epoch.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry
open state_processing.per_slot_processing types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The position that the code computes for the next slot. -/
structure NextPlace (slot : types.core.slot_epoch.Slot) : Prop where
  cast : (UScalar.cast .Usize slot : Usize).val = slot.val
  one : (1#usize : Usize).val = 1
  length : (8192#usize : Usize).val = 8192
  nonzero : ¬ (8192 : Nat) = 0
  small : slot.val + 1 < 2 ^ System.Platform.numBits
  sum : (usizeOf (slot.val + 1)).val = slot.val + 1
  place : (usizeOf ((slot.val + 1) % 8192)).val = (slot.val + 1) % 8192

theorem next_place (h64 : System.Platform.numBits = 64) {slot : types.core.slot_epoch.Slot} (room : slot.val + 1 < 2 ^ 64) :
    NextPlace slot where
  cast := by rw [UScalar.cast_val_eq]; exact Nat.mod_eq_of_lt (by simp only [UScalarTy.numBits, h64]; omega)
  one := rfl
  length := rfl
  nonzero := by decide
  small := by rw [h64]; exact room
  sum := usizeOf_val (by rw [h64]; exact room)
  place := usizeOf_val (by rw [h64]; omega)

/-- The slot after `slot`, and its place in the epoch. -/
theorem next_mod {slot next : U64} (value : next.val = slot.val + 1) :
    checked (remChecked (u64 next) (u64 32#u64)) = .Ok (toU64 (u64 next % 32)) ∧
      (u64 (toU64 (u64 next % 32)) = 0 ↔ (slot.val + 1) % 32 = 0) := by
  refine ⟨rfl, ?_⟩
  rw [← UInt64.toNat_inj]
  show (u64 next % 32).toNat = 0 ↔ _
  rw [UInt64.toNat_mod]
  show next.val % 32 = 0 ↔ _
  rw [value]

theorem per_slot_inside (setting : Setting spec config) (v : View f) (bits : BitsShaped v)
    (passed : Option (alloy_primitives.bits.fixed.FixedBytes 32#usize)) (right : RootGiven v passed)
    (gloas_context : state_processing.upgrade.gloas.GloasVerificationContext) (schedule : OnSchedule config v.abs)
    (room : v.slot.val + 8192 < 2 ^ 64) (inside : ¬ (v.slot.val + 1) % 32 = 0) :
    ∃ stateRoot blockRoot next, next.val = v.slot.val + 1 ∧
      cacheSlot v.abs = .ok (v.cached stateRoot blockRoot).abs ∧
      per_slot_processing v.state passed gloas_context spec =
        ok (.Ok none, View.state { (v.cached stateRoot blockRoot).nextUnset with slot := next }) := by
  obtain ⟨stateRoot, blockRoot, run, cached⟩ := cache_state_ok setting v passed right room
  obtain ⟨next, up, value, -⟩ := next_slot (slot := v.slot) (by omega)
  obtain ⟨rem, first⟩ := next_mod value
  refine ⟨stateRoot, blockRoot, next, value, cached, ?_⟩
  have label := fork_name_ok setting v schedule.now
  have off : ¬ u64 (toU64 (u64 next % 32)) = 0 := fun h => inside (first.mp h)
  have slot : (v.cached stateRoot blockRoot).slot = v.slot := rfl
  obtain ⟨cast, one, length, nonzero, small, sum, place⟩ := next_place setting.h64 (slot := v.slot) (by omega)
  unfold per_slot_processing
  cases f with
  | fulu =>
    simp only [label, run, lh, slot, up, rem, off, decide_false, Bool.false_eq_true, ↓reduceIte, ite_self,
      show Live.fulu.forkName = .Fulu from rfl, Selection.gloas_enabled_fulu]
    rfl
  | gloas =>
    have long : (v.slot.val + 1) % 8192 <
        (v.cached stateRoot blockRoot).extra.execution_payload_availability.bits.length :=
      Nat.lt_of_lt_of_eq (Nat.mod_lt _ (by decide)) bits.availability.symm
    simp only [label, run, lh, slot, up, rem, off, decide_false, Bool.false_eq_true, ↓reduceIte, ite_self,
      show Live.gloas.forkName = .Gloas from rfl, Selection.gloas_enabled_gloas, cast, one, small, sum, length, nonzero,
      place, ssz.bitfield.Bitfield.set, long]
    rfl

/-! ## The last slot of an epoch -/

theorem u64_val_ext {a b : U64} (same : a.val = b.val) : a = b := u64_injective (UInt64.toNat_inj.mp same)

theorem bind_of_eq {α β : Type} {m : Result α} {a : α} {k : α → Result β} (run : m = ok a) : (m >>= k) = k a := by
  rw [run, bind_tc_ok]

/-- The fork epochs that the code compares, at the first slot of an epoch. -/
structure Tests (spec : types.core.chain_spec.ChainSpec) (config : Config) (next : U64) : Prop where
  altair : ∀ {g} (y : View g), y.slot = next → core.option.Option.Insts.CoreCmpPartialEqOption.eq
    types.core.slot_epoch.Epoch.Insts.CoreCmpPartialEqEpoch spec.altair_fork_epoch (some y.currentEpoch) = ok false
  bellatrix : ∀ {g} (y : View g), y.slot = next → core.option.Option.Insts.CoreCmpPartialEqOption.eq
    types.core.slot_epoch.Epoch.Insts.CoreCmpPartialEqEpoch spec.bellatrix_fork_epoch (some y.currentEpoch) = ok false
  capella : ∀ {g} (y : View g), y.slot = next → core.option.Option.Insts.CoreCmpPartialEqOption.eq
    types.core.slot_epoch.Epoch.Insts.CoreCmpPartialEqEpoch spec.capella_fork_epoch (some y.currentEpoch) = ok false
  deneb : ∀ {g} (y : View g), y.slot = next → core.option.Option.Insts.CoreCmpPartialEqOption.eq
    types.core.slot_epoch.Epoch.Insts.CoreCmpPartialEqEpoch spec.deneb_fork_epoch (some y.currentEpoch) = ok false
  electra : ∀ {g} (y : View g), y.slot = next → core.option.Option.Insts.CoreCmpPartialEqOption.eq
    types.core.slot_epoch.Epoch.Insts.CoreCmpPartialEqEpoch spec.electra_fork_epoch (some y.currentEpoch) = ok false
  fulu : ∀ {g} (y : View g), y.slot = next → core.option.Option.Insts.CoreCmpPartialEqOption.eq
    types.core.slot_epoch.Epoch.Insts.CoreCmpPartialEqEpoch spec.fulu_fork_epoch (some y.currentEpoch) = ok false
  gloas : ∀ {g} (y : View g), y.slot = next → core.option.Option.Insts.CoreCmpPartialEqOption.eq
    types.core.slot_epoch.Epoch.Insts.CoreCmpPartialEqEpoch spec.gloas_fork_epoch (some y.currentEpoch) =
      ok (decide (config.GLOAS_FORK_EPOCH = computeEpochAtSlot Preset.mainnet (u64 next)))
  heze : ∀ {g} (y : View g), y.slot = next → core.option.Option.Insts.CoreCmpPartialEqOption.eq
    types.core.slot_epoch.Epoch.Insts.CoreCmpPartialEqEpoch spec.heze_fork_epoch (some y.currentEpoch) = ok false
  izar : ∀ {g} (y : View g), y.slot = next → core.option.Option.Insts.CoreCmpPartialEqOption.eq
    types.core.slot_epoch.Epoch.Insts.CoreCmpPartialEqEpoch spec.izar_fork_epoch (some y.currentEpoch) = ok false

theorem Turn.tests (setting : Setting spec config) {next : U64}
    (turn : Turn config f (computeEpochAtSlot Preset.mainnet (u64 next))) : Tests spec config next := by
  have fits := setting.fits
  have test : ∀ {first : Option types.core.slot_epoch.Epoch} {start : Consensus.Epoch}, forkEpoch first = start →
      ∀ {g} (y : View g), y.slot = next → core.option.Option.Insts.CoreCmpPartialEqOption.eq
        types.core.slot_epoch.Epoch.Insts.CoreCmpPartialEqEpoch first (some y.currentEpoch) =
          ok (decide (start = computeEpochAtSlot Preset.mainnet (u64 next))) := by
    intro first start fit g y now
    have same : getCurrentEpoch y.abs = computeEpochAtSlot Preset.mainnet (u64 next) := by subst now; cases g <;> rfl
    have small := getCurrentEpoch_lt y.abs
    have known : y.currentEpoch.val < 2 ^ 64 - 1 := by
      have : y.currentEpoch.val = (getCurrentEpoch y.abs).toNat := by rw [← u64_currentEpoch]; rfl
      omega
    rw [fork_epoch_test fit known, u64_currentEpoch, same]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, fun y now => test fits.gloas_fork_epoch y now, ?_, fun y _ => ?_⟩
  · intro g y now; rw [test fits.altair_fork_epoch y now, decide_eq_false turn.altair]
  · intro g y now; rw [test fits.bellatrix_fork_epoch y now, decide_eq_false turn.bellatrix]
  · intro g y now; rw [test fits.capella_fork_epoch y now, decide_eq_false turn.capella]
  · intro g y now; rw [test fits.deneb_fork_epoch y now, decide_eq_false turn.deneb]
  · intro g y now; rw [test fits.electra_fork_epoch y now, decide_eq_false turn.electra]
  · intro g y now; rw [test fits.fulu_fork_epoch y now, decide_eq_false turn.fulu]
  · intro g y now; rw [test fits.heze_fork_epoch y now, decide_eq_false turn.heze]
  · rw [fits.izar_fork_epoch]; rfl

/-- The epoch transition fails: the slot fails. -/
theorem per_slot_epoch_err (setting : Setting spec config) (v : View f)
    (passed : Option (alloy_primitives.bits.fixed.FixedBytes 32#usize))
    (gloas_context : state_processing.upgrade.gloas.GloasVerificationContext)
    (now : config.consensusForkAtEpoch (getCurrentEpoch v.abs) = f.fork)
    (room : v.slot.val + 1 < 2 ^ 64) (last : (v.slot.val + 1) % 32 = 0) {c : View f} (slot : c.slot = v.slot)
    (run : cache_state v.state passed = ok (.Ok (), c.state)) {e state}
    (epoch : state_processing.per_epoch_processing.process_epoch c.state spec = ok (.Err e, state)) :
    ∃ e, per_slot_processing v.state passed gloas_context spec = ok (.Err e, state) := by
  obtain ⟨next, up, value, -⟩ := next_slot room
  obtain ⟨rem, first⟩ := next_mod value
  have on : u64 (toU64 (u64 next % 32)) = 0 := first.mpr last
  have label := fork_name_ok setting v now
  have after : u64 v.slot > u64 spec.genesis_slot := by
    rw [setting.fits.genesis_slot]
    show GENESIS_SLOT.toNat < v.slot.val
    rw [show GENESIS_SLOT.toNat = 0 from rfl]
    omega
  refine ⟨.EpochProcessingError e, ?_⟩
  unfold per_slot_processing
  simp only [label, run, lh, slot, up, rem, on, after, decide_true, ↓reduceIte, epoch]

/-- The rest of the slot after the epoch transition, when no upgrade is due. -/
theorem per_slot_last_same (setting : Setting spec config) (v : View f)
    (passed : Option (alloy_primitives.bits.fixed.FixedBytes 32#usize))
    (gloas_context : state_processing.upgrade.gloas.GloasVerificationContext)
    (now : config.consensusForkAtEpoch (getCurrentEpoch v.abs) = f.fork)
    (room : v.slot.val + 1 < 2 ^ 64) (last : (v.slot.val + 1) % 32 = 0) {c w : View f} (slot : c.slot = v.slot)
    (slot' : w.slot = v.slot) (bits : BitsShaped w)
    (run : cache_state v.state passed = ok (.Ok (), c.state)) {summary}
    (epoch : state_processing.per_epoch_processing.process_epoch c.state spec = ok (.Ok summary, w.state))
    {next : U64} (value : next.val = v.slot.val + 1)
    (tests : Tests spec config next)
    (stays : config.GLOAS_FORK_EPOCH ≠ computeEpochAtSlot Preset.mainnet (u64 next))
    {built : types.state.beacon_state.BeaconState}
    (caches : BeaconState.build_caches (View.state { w.nextUnset with slot := next }) spec = ok (.Ok (), built)) :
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
  obtain ⟨cast, one, length, nonzero, small, sum, place⟩ := next_place setting.h64 (slot := v.slot) room
  unfold per_slot_processing
  cases f with
  | fulu =>
    simp only [label, run, lh, slot, slot', up, rem, on, after, decide_true, ↓reduceIte, epoch,
      show Live.fulu.forkName = .Fulu from rfl, Selection.gloas_enabled_fulu, tests.altair, tests.bellatrix, tests.capella, tests.deneb,
      tests.electra, tests.fulu, tests.gloas, tests.heze, tests.izar, stays, decide_false, Bool.false_eq_true]
    simp only [View.nextUnset] at caches
    simp only [caches, lh]
  | gloas =>
    have long : (v.slot.val + 1) % 8192 < w.extra.execution_payload_availability.bits.length :=
      Nat.lt_of_lt_of_eq (Nat.mod_lt _ (by decide)) bits.availability.symm
    simp only [label, run, lh, slot, slot', up, rem, on, after, decide_true, ↓reduceIte, epoch,
      show Live.gloas.forkName = .Gloas from rfl, Selection.gloas_enabled_gloas, cast, one, small, sum, length, nonzero,
      place, ssz.bitfield.Bitfield.set, long, tests.altair, tests.bellatrix, tests.capella, tests.deneb,
      tests.electra, tests.fulu, tests.gloas, tests.heze, tests.izar, stays, decide_false, Bool.false_eq_true]
    simp only [View.nextUnset, slot'] at caches
    simp only [caches, lh]

end LeanLh.Refines
