module

public import LeanLh.Refines.Compare
public import LeanLh.Refines.Step

/-!
# The preset constants, and the epochs of a state

`v.currentEpoch` and `v.previousEpoch` are the values that the code computes; `u64` maps them to the
epochs of the spec.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry

/-! ## The preset -/

@[simp, lh] theorem slots_per_epoch_eq : types.core.eth_spec.EthSpec.slots_per_epoch = ok 32#u64 := rfl
@[simp, lh] theorem slots_per_historical_root_eq : types.core.eth_spec.EthSpec.slots_per_historical_root = ok 8192#usize := rfl
@[simp, lh] theorem pending_partial_withdrawals_limit_eq :
    types.core.eth_spec.EthSpec.pending_partial_withdrawals_limit = ok 134217728#usize := rfl
@[simp, lh] theorem max_withdrawals_per_payload_eq : types.core.eth_spec.EthSpec.max_withdrawals_per_payload = ok 16#usize := rfl
@[simp, lh] theorem max_builders_per_withdrawals_sweep_eq :
    types.core.eth_spec.EthSpec.max_builders_per_withdrawals_sweep = ok 16384#usize := rfl
@[simp, lh] theorem max_pending_deposits_per_epoch_eq : types.core.eth_spec.EthSpec.max_pending_deposits_per_epoch = ok 16#usize := rfl
@[simp, lh] theorem ptc_size_eq : types.core.eth_spec.EthSpec.ptc_size = ok 512#usize := rfl
@[simp, lh] theorem proposer_lookahead_slots_eq : types.core.eth_spec.EthSpec.proposer_lookahead_slots = ok 64#usize := rfl
@[simp, lh] theorem genesis_epoch_eq : types.core.eth_spec.EthSpec.genesis_epoch = ok 0#u64 := by
  simp only [types.core.eth_spec.EthSpec.genesis_epoch, typenum.uint.Unsigned.to_u64, lh]

/-! ## Slots and epochs -/

theorem slots_per_epoch_toNat : (Preset.mainnet.SLOTS_PER_EPOCH : UInt64).toNat = 32 := rfl

/-- `Slot::epoch`: the division does not panic, as an epoch has 32 slots. -/
@[simp, lh] theorem slot_epoch_eq (s : types.core.slot_epoch.Slot) :
    types.core.slot_epoch.Slot.epoch s 32#u64 = ok (toU64 (computeEpochAtSlot Preset.mainnet (u64 s))) := by
  have nonzero : (u64 32#u64) ≠ 0 := by decide
  simp only [types.core.slot_epoch.Slot.epoch, lh, divChecked, nonzero, ↓reduceIte, core.result.Result.expect]
  rfl

variable {f : Live}

/-- The current epoch of the state, as the code computes it. -/
def View.currentEpoch (v : View f) : types.core.slot_epoch.Epoch := toU64 (getCurrentEpoch v.abs)

/-- The previous epoch of the state, as the code computes it. -/
def View.previousEpoch (v : View f) : types.core.slot_epoch.Epoch := toU64 (getPreviousEpoch v.abs)

@[simp, lh] theorem u64_currentEpoch (v : View f) : u64 v.currentEpoch = getCurrentEpoch v.abs := rfl
@[simp, lh] theorem u64_previousEpoch (v : View f) : u64 v.previousEpoch = getPreviousEpoch v.abs := rfl
@[simp, lh] theorem u64_one : u64 1#u64 = 1 := rfl
@[simp, lh] theorem u64_zero : u64 0#u64 = 0 := rfl

@[simp, lh] theorem current_epoch_eq (v : View f) :
    types.state.beacon_state.BeaconState.current_epoch v.state = ok v.currentEpoch := by
  simp only [types.state.beacon_state.BeaconState.current_epoch, lh]
  simp only [View.currentEpoch, getCurrentEpoch, View.abs_slot]

@[simp, lh] theorem previous_epoch_eq (v : View f) :
    types.state.beacon_state.BeaconState.previous_epoch v.state = ok v.previousEpoch := by
  simp only [types.state.beacon_state.BeaconState.previous_epoch, lh, View.previousEpoch, getPreviousEpoch,
    subChecked, saturatingSub]
  by_cases later : 1 ≤ getCurrentEpoch v.abs
  · simp only [later, ↓reduceIte, checked_ok]
    split
    · rfl
    · rename_i first
      have same : getCurrentEpoch v.abs = 1 := by
        apply UInt64.toNat_inj.mp
        have a := UInt64.le_iff_toNat_le.mp later
        have b := mt UInt64.lt_iff_toNat_lt.mpr first
        simp only [UInt64.toNat_one] at a b ⊢
        omega
      rw [same]; rfl
  · obtain ⟨e, failed⟩ := checked_error (.underflow (getCurrentEpoch v.abs) 1)
    have zero : getCurrentEpoch v.abs = 0 := by
      apply UInt64.toNat_inj.mp
      have a := mt UInt64.le_iff_toNat_le.mpr later
      simp only [UInt64.toNat_one, UInt64.toNat_zero] at a ⊢
      omega
    simp only [later, ↓reduceIte, failed, View.currentEpoch]
    rw [zero]; rfl

@[simp, lh] theorem next_epoch_eq (v : View f) :
    types.state.beacon_state.BeaconState.next_epoch v.state =
      ok (match checked (addChecked (getCurrentEpoch v.abs) 1) with
        | .Ok e => .Ok e
        | .Err e => .Err (.ArithError e)) := by
  simp only [types.state.beacon_state.BeaconState.next_epoch, lh]
  cases checked (addChecked (getCurrentEpoch v.abs) 1) <;> simp only [lh]

/-- `Epoch::start_slot` saturates where the spec overflows. -/
@[simp, lh] theorem start_slot_eq (e : types.core.slot_epoch.Epoch) :
    types.core.slot_epoch.Epoch.start_slot e 32#u64 =
      ok (match computeStartSlotAtEpoch Preset.mainnet (u64 e) with
        | .ok s => toU64 s
        | .error _ => toU64 (0 - 1)) := by
  simp only [types.core.slot_epoch.Epoch.start_slot, core.num.U64.saturating_mul, lh, computeStartSlotAtEpoch, mulChecked]
  refine congrArg ok (u64_injective (UInt64.toNat_inj.mp ?_))
  have size : UInt64.toNat Preset.mainnet.SLOTS_PER_EPOCH = 32 := rfl
  by_cases fits : (u64 e).toNat * UInt64.toNat Preset.mainnet.SLOTS_PER_EPOCH < 2 ^ 64
  · rw [if_pos fits]
    show min (e.val * 32) (2 ^ 64 - 1) = (u64 e * Preset.mainnet.SLOTS_PER_EPOCH).toNat
    rw [UInt64.toNat_mul, Nat.mod_eq_of_lt fits]
    rw [size, u64_toNat] at *
    omega
  · rw [if_neg fits]
    show min (e.val * 32) (2 ^ 64 - 1) = 2 ^ 64 - 1
    rw [size, u64_toNat] at fits
    omega

end LeanLh.Refines
