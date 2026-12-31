module

public import LeanLh.Refines.Selection.Defs
public import LeanLh.Refines.Committees.Circular

/-!
# The proposer of the slot of a state

From Fulu, the code and the spec both read it from the lookahead of the state.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Hashing

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The proposer of the slot of the state, from the lookahead. It never fails. -/
theorem get_beacon_proposer_index_ok (setting : Setting spec config) (v : View f) :
    ∃ i, types.state.beacon_state.BeaconState.get_beacon_proposer_index v.state v.slot spec = ok (.Ok i) ∧
      getBeaconProposerIndex v.abs = .ok (index i) := by
  have h64 := setting.h64
  have low : v.slot.val % 32 < 64 := by omega
  obtain ⟨x, entry⟩ := Committees.fixed_entry v.proposer_lookahead (i := v.slot.val % 32) low
  have fulu : Fork.fusaka ≤ f.fork := by cases f <;> decide
  refine ⟨UScalar.cast .Usize x, ?_, ?_⟩
  · have here : u64 (toU64 (computeEpochAtSlot Preset.mainnet (u64 v.slot))) = getCurrentEpoch v.abs := by
      rw [u64_toU64, getCurrentEpoch, View.abs_slot]
    have rest : (usizeOf (v.slot.val % 32)).val = v.slot.val % 32 := Committees.usizeOf_u64 h64 (by omega)
    simp only [types.state.beacon_state.BeaconState.get_beacon_proposer_index,
      types.core.slot_epoch.Slot.as_usize, lh, here, ne_eq, not_true_eq_false, ↓reduceIte, cast_usize_val h64,
      show (32#u64).val = 32 from rfl, OfNat.ofNat_ne_zero, milhouse.vector.Vector.get.U64, rest, entry,
      types.state.beacon_state.BeaconState.get_beacon_proposer_index.closure.Insts.CoreOpsFunctionFnOnceTupleU64Usize.call_once]
  · unfold getBeaconProposerIndex
    rw [dite_eq_left fulu, dite_eq_right (by decide)]
    refine congrArg Except.ok ?_
    have place : (v.abs.slot % Preset.mainnet.SLOTS_PER_EPOCH).toNat = v.slot.val % 32 := by
      rw [UInt64.toNat_mod, slots_per_epoch_toNat, View.abs_slot, u64_toNat]
    have value : (vec u64 v.proposer_lookahead).toList[v.slot.val % 32]? = some (u64 x) := by
      rw [Committees.vec_toList, List.getElem?_map, entry]; rfl
    obtain ⟨bound, value⟩ := List.getElem?_eq_some_iff.mp value
    simp only [View.abs_proposer_lookahead, place]
    refine Eq.trans value (UInt64.toNat_inj.mp ?_)
    rw [index_toNat h64, cast_usize_val h64, u64_toNat]

/-- The context gives the proposer of the state and stores it. It never fails. -/
theorem get_proposer_index_ok (setting : Setting spec config) (v : View f)
    (ctxt : state_processing.consensus_context.ConsensusContext) (good : ContextOk v ctxt) :
    ∃ i, state_processing.consensus_context.ConsensusContext.get_proposer_index ctxt v.state spec =
        ok (.Ok i, { ctxt with proposer_index := some i }) ∧
      getBeaconProposerIndex v.abs = .ok (u64 i) ∧
      ContextOk v { ctxt with proposer_index := some i } := by
  have keep : ∀ i, getBeaconProposerIndex v.abs = .ok (u64 i) → ContextOk v { ctxt with proposer_index := some i } :=
    fun i same => ⟨good.slot, good.current, good.previous, fun j h => by cases h; exact same⟩
  cases cached : ctxt.proposer_index with
  | some i =>
    have same := good.proposer i cached
    refine ⟨i, ?_, same, keep i same⟩
    have whole : { ctxt with proposer_index := some i } = ctxt := by rw [← cached]
    simp only [state_processing.consensus_context.ConsensusContext.get_proposer_index,
      state_processing.consensus_context.ConsensusContext.check_slot,
      state_processing.consensus_context.ConsensusContext.get_proposer_index_no_checks, lh, good.slot, cached, ↓reduceIte]
    rw [← good.slot, whole]
  | none =>
    obtain ⟨i, run, same⟩ := get_beacon_proposer_index_ok setting v
    have cast : u64 (UScalar.cast .U64 i) = index i := by
      apply UInt64.toNat_inj.mp
      rw [index_toNat setting.h64, u64_toNat, cast_u64_val setting.h64]
    refine ⟨UScalar.cast .U64 i, ?_, by rw [cast]; exact same, keep _ (by rw [cast]; exact same)⟩
    simp only [state_processing.consensus_context.ConsensusContext.get_proposer_index,
      state_processing.consensus_context.ConsensusContext.check_slot,
      state_processing.consensus_context.ConsensusContext.get_proposer_index_no_checks, lh, good.slot, cached, run, ↓reduceIte]

end LeanLh.Refines
