module

public import LeanLh.Refines.Final.Steps

/-!
# The slots with a known state root

The import knows the root of the state of the parent, as the block of the parent has it, and passes it to the first slot.
The run is the same as the one that computes the root.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open LeanLh.StateAbs lean_entry
open state_processing.state_advance

variable {f : Live} {spec : types.core.chain_spec.ChainSpec}

theorem per_slot_given (v : View f) {r : B256} (right : EthLib.Serialization.Ssz.SszType.hashTreeRoot v.abs = .ok (root r))
    (gloas_context : state_processing.upgrade.gloas.GloasVerificationContext) :
    state_processing.per_slot_processing.per_slot_processing v.state (some r) gloas_context spec =
      state_processing.per_slot_processing.per_slot_processing v.state none gloas_context spec := by
  unfold state_processing.per_slot_processing.per_slot_processing
  rw [cache_state_none v right]

/-- `complete_state_advance` with the right root is `complete_state_advance` with no root. -/
theorem complete_state_advance_given (v : View f) {r : B256}
    (right : EthLib.Serialization.Ssz.SszType.hashTreeRoot v.abs = .ok (root r)) (target : types.core.slot_epoch.Slot) :
    complete_state_advance v.state (some r) target none spec = complete_state_advance v.state none target none spec := by
  have loops : complete_state_advance_loop v.state (some r) target none spec =
      complete_state_advance_loop v.state none target none spec := by
    have turn : complete_state_advance_loop.body target none spec v.state (some r) =
        complete_state_advance_loop.body target none spec v.state none := by
      simp only [complete_state_advance_loop.body, core.option.Option.take, uncurry_apply_pair, per_slot_given v right]
    unfold complete_state_advance_loop
    rw [loop.eq_1, loop.eq_1 (x := (v.state, none))]
    simp only [turn]
  simp only [complete_state_advance, loops]

end LeanLh.Refines
