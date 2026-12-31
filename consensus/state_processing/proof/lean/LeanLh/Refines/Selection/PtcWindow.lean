module

public import LeanLh.Refines.Selection.PtcLoop

/-!
# The step of the window of payload timeliness committees

The code drops the first epoch of the window, and adds the committees of the epoch after the next one, slot by slot.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Hashing Selection
open types.state.beacon_state types.state.committee_cache
open state_processing.per_epoch_processing.single_pass

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

attribute [-lh] start_slot_eq

/-- The step of the window. It writes the window only, and gives the committee cache of the epoch it adds. -/
theorem process_ptc_window_corr (setting : Setting spec config) (v : View .gloas) (registry : v.abs.RegistryWithinLimit)
    (fits : ActiveFits v.abs (getCurrentEpoch v.abs + 2)) (gloas : .glamsterdam ≤ Live.gloas.fork)
    (early : v.slot.val + 8192 < 2 ^ 64) :
    StepCorr (process_ptc_window v.state spec) (processPtcWindow v.abs gloas)
      (fun cache w => (∃ window, w = { v with extra := { v.extra with ptc_window := window } }) ∧
        CacheFor v.abs (getCurrentEpoch v.abs + 2) cache.value) := by
  have h64 := setting.h64
  have low := getCurrentEpoch_lt v.abs
  have next := next_toNat v.abs
  have sum : addChecked (getCurrentEpoch v.abs) Preset.mainnet.MIN_SEED_LOOKAHEAD = .ok (getCurrentEpoch v.abs + 1) :=
    ite_eq_left (by show _ + 1 < 2 ^ 64; omega)
  have two : getCurrentEpoch v.abs + 1 + 1 = getCurrentEpoch v.abs + 2 := by rw [UInt64.add_assoc]; rfl
  have twoVal : (getCurrentEpoch v.abs + 2).toNat = (getCurrentEpoch v.abs).toNat + 2 := by
    rw [UInt64.toNat_add]; show (_ + 2) % 2 ^ 64 = _; omega
  have sum' : addChecked (getCurrentEpoch v.abs + 1) 1 = .ok (getCurrentEpoch v.abs + 2) := by
    rw [← two]; exact ite_eq_left (by rw [next]; show _ + 1 + 1 < 2 ^ 64; omega)
  obtain ⟨slots, slotsRun⟩ : ∃ slots, epochSlots Preset.mainnet (getCurrentEpoch v.abs + 2) = .ok slots := by
    refine ⟨_, epochSlots_eq_ok_iff.mpr ⟨?_, rfl⟩⟩
    have now : (getCurrentEpoch v.abs).toNat = v.slot.val / 32 := getCurrentEpoch_toNat v.abs
    rw [twoVal, now, show Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 from rfl]
    omega
  obtain ⟨cache, cacheRun, holds⟩ := initialize_committee_cache_for_lookahead_ok setting v
    (toU64 (getCurrentEpoch v.abs + 2)) registry
    (by rw [toU64_val, twoVal, getPreviousEpoch_toNat]; omega) (by rw [toU64_val, twoVal]; omega) (by rw [u64_toU64]; exact fits)
  rw [u64_toU64] at holds
  obtain ⟨balances, balancesRun, same⟩ := collect_balances_ok v
    process_ptc_window.closure_1.Insts.CoreOpsFunctionFnMutTupleValidatorU64 () (fun _ => rfl)
  obtain ⟨kept, popRun, keptVal⟩ := popFront_ok (n := UScalar.cast UScalarTy.Usize 32#u64)
    (xs := (⟨v.extra.ptc_window.vals, by have := v.extra.ptc_window.len_eq; omega,
      by have := v.extra.ptc_window.len_eq; scalar_tac⟩ : milhouse.list.List.U96 Row Unit))
    (by rw [cast_usize_val h64, v.extra.ptc_window.len_eq]; decide)
  unfold process_ptc_window processPtcWindow
  simp only [lh, start_slot_run, milhouse.vector.Clone.clone.U96, milhouse.vector.From.from.U96, milhouse.list.List.pop_front.U96,
    setting.fits.min_seed_lookahead, sum, sum', slotsRun, checked, u64_toU64, cacheRun, popRun,
    core.iter.traits.iterator.Iterator.map, balancesRun]
  unfold process_ptc_window_loop
  have size : kept.vals.length = 64 := by
    rw [keptVal, List.length_drop, cast_usize_val h64]; show v.extra.ptc_window.vals.length - 32 = 64
    rw [v.extra.ptc_window.len_eq]
  refine rows_bind (fun x => StepCorr x _ _) (fun w : Model.BoundedList 96 Row => w.vals) 96 32
    (rowAt v.abs (getCurrentEpoch v.abs + 2))
    (fun r : core.result.Result (alloc.rcs.arc.Arc CommitteeCache) state_processing.per_epoch_processing.errors.EpochProcessingError =>
      ∃ e, r = .Err e)
    (fun r w over => ?_) (fun r w inside stop room => ?_) rfl (cast_usize_val h64 32#u64) (by show kept.vals.length + 32 ≤ 96; omega)
    (fun w' xs added value => ?_) (fun w' e err failed value => ?_)
  · unfold process_ptc_window_loop.body
    simp only [next_ge_usize r over, lh]
  · obtain ⟨r', start', stop', nextRun⟩ := next_lt_usize r (by omega)
    have offsetVal : (UScalar.cast .U64 r.start).val = r.start.val := cast_u64_val h64 _
    unfold process_ptc_window_loop.body
    have row := row_corr setting v (getCurrentEpoch v.abs + 2) cache.value (alloc.vec.Vec.deref balances) holds same
      (UScalar.cast .U64 r.start) (by omega)
    rw [offsetVal] at row
    simp only [nextRun, lh, alloc.rcs.arc.Arc.Insts.CoreOpsDerefDeref.deref]
    rcases row with ⟨slot, p, q, sum, run, value, eq⟩ | ⟨⟨err, value⟩, ⟨e, sum⟩ | ⟨slot, e, sum, run⟩⟩
    · obtain ⟨it, l, x, iterRun, listRun, newRun, whole⟩ := row_of_ptc h64
        process_ptc_window.closure_2.Insts.CoreOpsFunctionFnMutTupleUsizeU64 () (fun _ => by
          simp only [process_ptc_window.closure_2.Insts.CoreOpsFunctionFnMutTupleUsizeU64.call_mut, lift, bind_ok]) p
      obtain ⟨w', pushRun, added⟩ := push_ok (xs := w) (x := x) (by omega) (by have := w.len_le_max; have := usize_max h64; omega)
      simp only [sum, run, iterRun, core.iter.traits.iterator.Iterator.map, listRun, newRun, milhouse.list.List.push.U96,
        pushRun, lh]
      exact .inl ⟨_, q, rfl, value, r', w', x, rfl, start', stop', added, whole.trans eq⟩
    · simp only [sum, lh]
      exact .inr ⟨_, err, rfl, value, w, _, rfl, _, rfl⟩
    · simp only [sum, run, lh]
      exact .inr ⟨_, err, rfl, value, w, _, rfl, _, rfl⟩
  · have count : xs.length = 32 := by
      have := EthLib.Base.mapM_ok_length value
      rwa [List.length_map, List.length_range'] at this
    have full : w'.vals.length = 96 := by rw [added, List.length_append, size, count]
    obtain ⟨fresh, made, freshVal⟩ := range_mapM_ok
      (fun offset inside => shared_inputs v.abs (getCurrentEpoch v.abs + 2) offset inside) value
    simp only [milhouse.vector.TryFrom.try_from.U96, full, ↓reduceDIte, lh, okOr]
    refine .inl ⟨_, _, rfl, (congrArg (fun fresh => fresh >>= _) made).trans rfl, cache,
      { v with extra := { v.extra with ptc_window := ⟨w'.vals, full⟩ } }, rfl, ?_, ⟨_, rfl⟩, holds⟩
    rw [View.abs_with_ptc_window]
    refine congrArg (fun q => { v.abs with ptcWindow := q }) (funext fun _ => ?_)
    refine Serialization.Ssz.RootedVector.ext (Vector.toArray_inj.mp (_root_.Array.toList_inj.mp ?_))
    have old : v.extra.ptc_window.vals.length = 96 := v.extra.ptc_window.len_eq
    show w'.vals.map rowPtc = ((v.extra.ptc_window.vals.map rowPtc).toArray.extract 32 96 ++ fresh.toArray).toList
    have tail : fresh.toArray.toList = xs.map rowPtc := freshVal
    have front : kept.vals = v.extra.ptc_window.vals.drop 32 := by rw [keptVal, cast_usize_val h64]; rfl
    rw [_root_.Array.toList_append, tail, added, List.map_append, front, _root_.Array.toList_extract, List.extract_eq_drop_take,
      List.map_drop, List.take_of_length_le (by rw [List.length_drop, List.length_map, old])]
  · obtain ⟨e, rfl⟩ := failed
    have made := range_mapM_err (fun offset inside => shared_inputs v.abs (getCurrentEpoch v.abs + 2) offset inside) value
    simp only [lh]
    exact .inr ⟨_, err, rfl, (congrArg (fun fresh => fresh >>= _) made).trans rfl, e, rfl⟩

end LeanLh.Refines
