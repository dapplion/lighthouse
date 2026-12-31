module

public import LeanLh.Refines.Payload.Defs
public import LeanLh.Refines.Withdrawals.Predicates
public import LeanLh.Spec.SlotTime
import all Aeneas.Std.Core.Cmp

/-!
# The time of a slot, and whether the merge is over
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The duration of a slot in whole seconds. -/
theorem slot_seconds_ok : ∃ d s, types.core.chain_spec.ChainSpec.get_slot_duration spec = ok d ∧
    core.time.Duration.as_secs d = ok s ∧ s.val = spec.slot_duration_ms.val / 1000 := by
  have value : spec.slot_duration_ms.val * 10 ^ 6 / 10 ^ 9 = spec.slot_duration_ms.val / 1000 := by omega
  have small : spec.slot_duration_ms.val * 10 ^ 6 / 10 ^ 9 ≤ U64.max := by
    have := spec.slot_duration_ms.hmax
    simp only [UScalarTy.numBits] at this
    rw [value]; simp only [U64.max, U64.numBits, UScalarTy.numBits]; omega
  refine ⟨⟨spec.slot_duration_ms.val * 10 ^ 6⟩, U64.ofNatCore (spec.slot_duration_ms.val * 10 ^ 6 / 10 ^ 9) (by
    simp only [U64.max, U64.numBits, UScalarTy.numBits] at small ⊢; omega), rfl, ?_, ?_⟩
  · simp only [core.time.Duration.as_secs, small, ↓reduceDIte]
  · rw [← value]; simp

theorem compute_timestamp_at_slot_ok (setting : Setting spec config) (v : View f)
    (slot : types.core.slot_epoch.Slot) (time : SlotTimeFits config v.abs.genesisTime (u64 slot)) :
    ∃ t, state_processing.per_block_processing.compute_timestamp_at_slot v.state slot spec = ok (.Ok t) ∧
      computeTimeAtSlot config v.abs.genesisTime (u64 slot) = .ok (u64 t) := by
  obtain ⟨d, s, run, secs, seconds⟩ := slot_seconds_ok (spec := spec)
  have duration : config.SLOT_DURATION_MS.toNat = 1000 * s.val := by
    have same : config.SLOT_DURATION_MS.toNat = spec.slot_duration_ms.val := by
      rw [← setting.fits.slot_duration_ms]; rfl
    have := time.seconds
    omega
  have fits := time.fits
  rw [duration] at fits
  have genesis : v.abs.genesisTime = u64 v.genesis_time := View.abs_genesis_time v
  rw [genesis] at fits ⊢
  simp only [u64_toNat] at fits
  have part : slot.val * (1000 * s.val) = 1000 * (slot.val * s.val) := by ring
  rw [part] at fits
  have sub : subChecked (u64 slot) (u64 spec.genesis_slot) = .ok (u64 slot) := by
    rw [setting.fits.genesis_slot]
    simp [subChecked, GENESIS_SLOT]
  have product : (u64 slot * u64 s).toNat = slot.val * s.val := by
    rw [UInt64.toNat_mul, u64_toNat, u64_toNat, Nat.mod_eq_of_lt (by omega)]
  have mul : mulChecked (u64 slot) (u64 s) = .ok (u64 slot * u64 s) := by
    simp only [mulChecked, u64_toNat]; exact ite_eq_left (by omega)
  have add : addChecked (u64 v.genesis_time) (u64 slot * u64 s) = .ok (u64 v.genesis_time + u64 slot * u64 s) := by
    simp only [addChecked, u64_toNat, product]; exact ite_eq_left (by omega)
  refine ⟨toU64 (u64 v.genesis_time + u64 slot * u64 s), ?_, ?_⟩
  · simp only [state_processing.per_block_processing.compute_timestamp_at_slot, lh, sub, run, secs, u64_toU64, mul, add, core.result.Result.and_then, View.genesis_time_state,
      state_processing.per_block_processing.compute_timestamp_at_slot.closure.Insts.CoreOpsFunctionFnOnceTupleU64ResultU64ArithError.call_once]
  · have sum : (u64 v.genesis_time + u64 slot * u64 s).toNat = v.genesis_time.val + slot.val * s.val := by
      rw [UInt64.toNat_add, product, u64_toNat, Nat.mod_eq_of_lt (by omega)]
    rw [u64_toU64]
    exact Spec.computeTimeAtSlot_seconds config _ _ _ s.val duration (by rw [sum]; rfl) (by rw [sum]; omega)

/-! ## The merge -/

theorem capella_enabled_eq : types.fork.fork_name.ForkName.capella_enabled f.forkName = ok true := by
  cases f <;>
  · simp only [types.fork.fork_name.ForkName.capella_enabled, core.cmp.PartialOrd.ge.trait_default,
      core.cmp.PartialOrd.ge.default, core.cmp.PartialOrd.ge_body,
      types.fork.fork_name.ForkName.Insts.CoreCmpPartialOrdForkName,
      types.fork.fork_name.ForkName.Insts.CoreCmpPartialOrdForkName.partial_cmp,
      types.fork.fork_name.ForkName.Insts.CoreCmpOrd.cmp, core.cmp.impls.OrdIsize.cmp, bind_ok, bind_tc_ok]
    simp [compare_gt_iff_gt, compare_eq_iff_eq, types.fork.fork_name.ForkName.read_discriminant]

theorem is_merge_transition_complete_eq (v : View f) :
    state_processing.per_block_processing.is_merge_transition_complete v.state = ok true := by
  simp only [state_processing.per_block_processing.is_merge_transition_complete, Withdrawals.fork_name_eq, bind_ok,
    capella_enabled_eq, ↓reduceIte]

/-- After the merge there is no transition block. -/
theorem is_merge_transition_block_eq (v : View f) (body : BodyOf f) :
    state_processing.per_block_processing.is_merge_transition_block v.state body.ref = ok false := by
  cases f <;>
  simp only [state_processing.per_block_processing.is_merge_transition_block, BodyOf.ref,
    types.block.beacon_block_body.BeaconBlockBodyRef.execution_payload, bind_ok, bind_tc_ok, core.result.Result.map,
    types.execution.payload.From.from.FullPayloadRef_FullPayloadFulu,
    core.result.Result.unwrap_or,
    state_processing.per_block_processing.is_merge_transition_block.closure.Insts.CoreOpsFunctionFnOnceTupleFullPayloadRefBool.call_once,
    is_merge_transition_complete_eq, ↓reduceIte]

theorem is_execution_enabled_eq (v : View f) (body : BodyOf f) :
    state_processing.per_block_processing.is_execution_enabled v.state body.ref = ok true := by
  simp only [state_processing.per_block_processing.is_execution_enabled, is_merge_transition_block_eq,
    is_merge_transition_complete_eq, bind_ok, Bool.false_eq_true, ↓reduceIte]

end LeanLh.Refines
