module

public import LeanLh.Refines.EpochRest.Defs
public import LeanLh.Refines.Slots.NextBit

/-!
# The caches after the epoch transition, in the form that a slot takes
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open lean_entry LeanLh.StateAbs

variable {f : Live}

/-- After the epoch transition the code clears a bit of the payload availability and moves the slot on. -/
theorem EpochKeep.caches_nextUnset {v w : View f} (h : EpochKeep v w) {next : types.core.slot_epoch.Slot}
    (value : next.val = v.slot.val + 1) : CachesOk ({ w.nextUnset with slot := next } : View f) := by
  have epochs : getCurrentEpoch ({ w with slot := next } : View f).abs =
      getCurrentEpoch ({ w.nextUnset with slot := next } : View f).abs := by
    simp only [getCurrentEpoch, View.abs_slot]
  refine (h.caches next value).moved (by cases f <;> exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩) ?_
  have later := Nat.le_of_eq (congrArg UInt64.toNat epochs)
  cases f <;> exact ⟨rfl, rfl, rfl, rfl, rfl, later⟩

end LeanLh.Refines
