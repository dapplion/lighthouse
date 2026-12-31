module

public import LeanLh.Spec.Lemmas
public import EthLib.Consensus.Transition.StateTransition

/-!
# The time of a slot, in seconds

Source: `Refines/SlotTime.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

/-- EthLib counts the time of a slot in milliseconds, and Silver in seconds.
Both give `t` when the slot lasts a whole number of seconds and `t` fits in milliseconds. -/
theorem computeTimeAtSlot_seconds (config : Config) (genesis slot t : UInt64) (seconds : Nat)
    (hduration : config.SLOT_DURATION_MS.toNat = 1000 * seconds)
    (ht : t.toNat = genesis.toNat + slot.toNat * seconds) (hfits : 1000 * t.toNat < 2 ^ 64) :
    computeTimeAtSlot config genesis slot = .ok t := by
  have hproduct : slot.toNat * config.SLOT_DURATION_MS.toNat = 1000 * (slot.toNat * seconds) := by
    rw [hduration]
    exact Nat.mul_left_comm _ _ _
  generalize slot.toNat * seconds = p at ht hproduct
  have hmax : (UINT64_MAX / 1000).toNat = 18446744073709551 := by decide
  have hthousand : (1000 : UInt64).toNat = 1000 := rfl
  have hgenesis : secondsToMilliseconds genesis = genesis * 1000 := by
    unfold secondsToMilliseconds
    have hsmall : ¬ UINT64_MAX / 1000 < genesis := by
      rw [UInt64.lt_iff_toNat_lt, hmax]
      omega
    simp only [hsmall, ↓reduceIte]
  have hgenesisNat : (genesis * 1000).toNat = genesis.toNat * 1000 := by
    rw [UInt64.toNat_mul, hthousand]
    exact Nat.mod_eq_of_lt (by omega)
  have hslotNat : (slot * config.SLOT_DURATION_MS).toNat = 1000 * p := by
    rw [UInt64.toNat_mul, hproduct]
    exact Nat.mod_eq_of_lt (by omega)
  unfold computeTimeAtSlot computeTimeAtSlotMs
  have hmul : Uint64.mulChecked slot config.SLOT_DURATION_MS = .ok (slot * config.SLOT_DURATION_MS) := by
    unfold Uint64.mulChecked
    have hsmall : slot.toNat * config.SLOT_DURATION_MS.toNat < 2 ^ 64 := by
      rw [hproduct]
      omega
    simp only [hsmall, ↓reduceIte]
  have hadd : Uint64.addChecked (genesis * 1000) (slot * config.SLOT_DURATION_MS) =
      .ok (genesis * 1000 + slot * config.SLOT_DURATION_MS) := by
    unfold Uint64.addChecked
    have hsmall : (genesis * 1000).toNat + (slot * config.SLOT_DURATION_MS).toNat < 2 ^ 64 := by
      rw [hgenesisNat, hslotNat]
      omega
    simp only [hsmall, ↓reduceIte]
  simp only [hgenesis, hmul, hadd, Bind.bind, Except.bind, pure, Except.pure]
  congr 1
  apply UInt64.toNat_inj.1
  unfold millisecondsToSeconds
  rw [UInt64.toNat_div, UInt64.toNat_add, hgenesisNat, hslotNat, hthousand, Nat.mod_eq_of_lt (by omega)]
  omega

end LeanLh.Spec
