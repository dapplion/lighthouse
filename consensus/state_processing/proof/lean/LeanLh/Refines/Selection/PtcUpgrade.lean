module

public import LeanLh.Refines.Selection.PtcInit

/-!
# `initialize_ptc_window`, which the upgrade to Gloas calls
-/

@[expose] public section

namespace LeanLh.Refines.Selection

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Hashing

theorem fixedVec_replicate {n : Nat} (xs : Model.FixedVec n U64) (zeros : xs.vec.val = List.replicate n 0#u64) :
    fixedVec u64 xs = Vector.replicate n 0 := by
  refine Vector.toArray_inj.mp (_root_.Array.toList_inj.mp ?_)
  rw [Vector.toArray_replicate, _root_.Array.toList_replicate]
  show xs.vec.val.map u64 = _
  rw [zeros, List.map_replicate]; rfl

/-- The code makes a committee whose every seat is validator 0. -/
theorem zero_row (h64 : System.Platform.numBits = 64) :
    ∃ zero : Row, ssz_types.fixed_vector.FixedVector.from_elem.U512 0#u64 = ok zero ∧
      rowPtc zero = Vector.replicate Preset.mainnet.PTC_SIZE.toNat 0 := by
  have small : (List.replicate 512 0#u64).length ≤ Usize.max := by
    rw [List.length_replicate]; have := usize_max h64; omega
  refine ⟨⟨.from (List.replicate 512 0#u64) small, by rw [alloc.vec.Vec.from_val, List.length_replicate]⟩, ?_,
    fixedVec_replicate _ (alloc.vec.Vec.from_val _ _)⟩
  unfold ssz_types.fixed_vector.FixedVector.from_elem.U512
  exact dite_eq_left small

end LeanLh.Refines.Selection

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Hashing Selection
open types.state.beacon_state types.state.committee_cache
open state_processing.upgrade.gloas

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

attribute [-lh] start_slot_eq

/-- The upgrade to Gloas writes the first window, and nothing else in this function. -/
theorem initialize_ptc_window_corr (setting : Setting spec config) (v : View .gloas) (registry : v.abs.RegistryWithinLimit)
    (fits : ActiveFits v.abs (getCurrentEpoch v.abs)) (fits' : ActiveFits v.abs (getCurrentEpoch v.abs + 1)) :
    StepCorr (initialize_ptc_window v.state spec)
      ((initializePtcWindow v.abs).map fun window => { v.abs with ptcWindow := fun _ => window })
      (fun _ w => ∃ window, w = { v with extra := { v.extra with ptc_window := window } }) := by
  have h64 := setting.h64
  have low := getCurrentEpoch_lt v.abs
  have ahead : spec.min_seed_lookahead = 1#u64 :=
    UScalar.eq_of_val_eq ((u64_toNat _).symm.trans ((congrArg UInt64.toNat setting.fits.min_seed_lookahead).trans rfl))
  have range : core.ops.range.RangeInclusive.new 0#u64 spec.min_seed_lookahead = ok ⟨0#u64, 1#u64, false⟩ := by
    rw [ahead]; rfl
  obtain ⟨balances, balancesRun, same⟩ := collect_balances_ok v
    initialize_ptc_window.closure.Insts.CoreOpsFunctionFnMutTupleValidatorU64 () (fun _ => rfl)
  obtain ⟨zero, zeroRun, zeroVal⟩ := zero_row h64
  obtain ⟨first, firstRun, firstVal⟩ : ∃ first, alloc.vec.from_elem_global
      (ssz_types.fixed_vector.FixedVector.U512.Insts.CoreCloneClone U64) zero (UScalar.cast UScalarTy.Usize 32#u64) = ok first ∧
      first.val = List.replicate 32 zero := by
    obtain ⟨first, run, value, -⟩ := spec_imp_exists (alloc.vec.from_elem_global_spec
      (ssz_types.fixed_vector.FixedVector.U512.Insts.CoreCloneClone U64) zero (UScalar.cast UScalarTy.Usize 32#u64) rfl)
    exact ⟨first, run, by rw [value, cast_usize_val h64]; rfl⟩
  unfold initialize_ptc_window
  simp only [lh, zeroRun, firstRun, core.iter.traits.iterator.Iterator.map, balancesRun, range]
  unfold initialize_ptc_window_loop0
  let Err : core.result.Result Unit BeaconStateError → Prop := fun r => ∃ e, r = .Err e
  refine epochs_bind (fun x => StepCorr x _ _) (fun w : alloc.vec.Vec Row => w.val)
    (fun a => (List.range' 0 32).mapM (rowAt v.abs (getCurrentEpoch v.abs + u64 a))) Err
    (fun r r' w over => ?_) (fun r r' a w nextRun near room => ?_) (by rw [firstVal, List.length_replicate])
    (fun w' xs ys added count count' value value' => ?_) (fun w' e failed value => ?_)
  · unfold initialize_ptc_window_loop0.body
    simp only [over, lh]
  · -- One epoch.
    have aheadVal : (u64 a).toNat ≤ 1 := by rw [u64_toNat]; exact near
    have total : (getCurrentEpoch v.abs + u64 a).toNat = (getCurrentEpoch v.abs).toNat + a.val := by
      rw [UInt64.toNat_add, u64_toNat]; omega
    have sum : addChecked (getCurrentEpoch v.abs) (u64 a) = .ok (getCurrentEpoch v.abs + u64 a) :=
      ite_eq_left (by omega)
    have active : ActiveFits v.abs (getCurrentEpoch v.abs + u64 a) := by
      have two : u64 a = 0 ∨ u64 a = 1 := by
        rcases Nat.le_one_iff_eq_zero_or_eq_one.mp aheadVal with h | h
        · exact .inl (UInt64.toNat_inj.mp h)
        · exact .inr (UInt64.toNat_inj.mp h)
      rcases two with h | h
      · rw [h, UInt64.add_zero]; exact fits
      · rw [h]; exact fits'
    obtain ⟨cache, cacheRun, holds⟩ := initialize_committee_cache_for_lookahead_ok setting v
      (toU64 (getCurrentEpoch v.abs + u64 a)) registry (by rw [toU64_val, total, getPreviousEpoch_toNat]; omega)
      (by rw [toU64_val, total]; omega) (by rw [u64_toU64]; exact active)
    rw [u64_toU64] at holds
    unfold initialize_ptc_window_loop0.body
    simp only [nextRun, lh, start_slot_run, sum, checked, u64_toU64, cacheRun]
    unfold initialize_ptc_window_loop0_loop0
    refine rows_bind (fun x => Corr x _ _ _) (fun w : alloc.vec.Vec Row => w.val) 96 32
      (rowAt v.abs (getCurrentEpoch v.abs + u64 a)) Err
      (fun r w over => ?_) (fun r w inside stop room => ?_) rfl (cast_usize_val h64 32#u64) (by show w.val.length + 32 ≤ 96; omega)
      (fun w' xs added value => ?_) (fun w' e err failed value => ?_)
    · unfold initialize_ptc_window_loop0_loop0.body
      simp only [next_ge_usize r over, lh]
    · obtain ⟨r', start', stop', nextRun⟩ := next_lt_usize r (by omega)
      have offsetVal : (UScalar.cast .U64 r.start).val = r.start.val := cast_u64_val h64 _
      unfold initialize_ptc_window_loop0_loop0.body
      have row := row_corr setting v (getCurrentEpoch v.abs + u64 a) cache.value (alloc.vec.Vec.deref balances) holds same
        (UScalar.cast .U64 r.start) (by omega)
      rw [offsetVal] at row
      simp only [nextRun, lh, alloc.rcs.arc.Arc.Insts.CoreOpsDerefDeref.deref]
      rcases row with ⟨slot, p, q, sum, run, value, eq⟩ | ⟨⟨err, value⟩, ⟨e, sum⟩ | ⟨slot, e, sum, run⟩⟩
      · obtain ⟨it, l, x, iterRun, listRun, newRun, whole⟩ := row_of_ptc h64
          initialize_ptc_window.closure_1.Insts.CoreOpsFunctionFnMutTupleUsizeU64 () (fun _ => by
            simp only [initialize_ptc_window.closure_1.Insts.CoreOpsFunctionFnMutTupleUsizeU64.call_mut, lift, bind_ok]) p
        obtain ⟨w', pushRun, added⟩ := spec_imp_exists (alloc.vec.Vec.push_spec w x
          (by have := usize_max h64; omega))
        simp only [sum, run, iterRun, core.iter.traits.iterator.Iterator.map, listRun, newRun, pushRun, lh]
        exact .inl ⟨_, q, rfl, value, r', w', x, rfl, start', stop', added, whole.trans eq⟩
      · simp only [sum, lh]
        exact .inr ⟨_, err, rfl, value, w, _, rfl, _, rfl⟩
      · simp only [sum, run, lh]
        exact .inr ⟨_, err, rfl, value, w, _, rfl, _, rfl⟩
    · have count : xs.length = 32 := by
        have := EthLib.Base.mapM_ok_length value
        rwa [List.length_map, List.length_range'] at this
      exact .inl ⟨_, _, rfl, value, w', xs, rfl, added, rfl, count⟩
    · exact .inr ⟨_, err, rfl, value, w', e, rfl, failed⟩
  · rw [show u64 0#u64 = 0 from rfl, UInt64.add_zero] at value
    rw [show u64 1#u64 = 1 from rfl] at value'
    have whole : (List.range' 0 96).mapM (initialRow v.abs) =
        .ok (List.replicate 32 (Vector.replicate _ 0) ++ (xs.map rowPtc ++ ys.map rowPtc)) := by
      rw [initial_rows, value, value']; rfl
    obtain ⟨window, made, windowVal⟩ := range_mapM_ok (fun _ _ => rfl) whole
    have full : w'.val.length = 96 := by
      rw [added, firstVal, List.length_append, List.length_append, List.length_replicate, count, count']
    simp only [milhouse.vector.Vector.new.U96, full, ↓reduceDIte, lh, okOr]
    refine .inl ⟨_, _, rfl, by rw [initial_window_eq, made]; rfl, (),
      { v with extra := { v.extra with ptc_window := ⟨w'.val, full⟩ } }, rfl, ?_, _, rfl⟩
    rw [View.abs_with_ptc_window]
    refine congrArg (fun q => { v.abs with ptcWindow := q }) (funext fun _ => ?_)
    refine Serialization.Ssz.RootedVector.ext (Vector.toArray_inj.mp (_root_.Array.toList_inj.mp ?_))
    show w'.val.map rowPtc = window.toList
    rw [windowVal, added, firstVal, List.map_append, List.map_append, List.map_replicate, zeroVal, List.append_assoc]
  · obtain ⟨e, rfl⟩ := failed
    have whole : ∃ err, (List.range' 0 96).mapM (initialRow v.abs) = .error err := by
      rw [initial_rows]
      rcases value with ⟨err, value⟩ | ⟨ps, err, value, value'⟩
      · rw [show u64 0#u64 = 0 from rfl, UInt64.add_zero] at value
        exact ⟨err, by rw [value]; rfl⟩
      · rw [show u64 0#u64 = 0 from rfl, UInt64.add_zero] at value
        rw [show u64 1#u64 = 1 from rfl] at value'
        exact ⟨err, by rw [value, value']; rfl⟩
    obtain ⟨err, whole⟩ := whole
    have made := range_mapM_err (g := initialRow v.abs) (fun _ _ => rfl) whole
    simp only [lh]
    exact .inr ⟨_, err, rfl, by rw [initial_window_eq, made]; rfl, e, rfl⟩

end LeanLh.Refines
