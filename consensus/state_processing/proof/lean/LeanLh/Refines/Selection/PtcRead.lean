module

public import LeanLh.Refines.Selection.Ptc

/-!
# The payload timeliness committee of a slot, from the window of the state
-/

@[expose] public section

namespace LeanLh.Refines.Selection

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Hashing
open types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config} {fork : Fork}

/-- The code turns the numbers of a committee of the window into indices. -/
theorem collect_window_ok (x : ssz_types.fixed_vector.FixedVector.U512 U64) :
    core.iter.traits.iterator.Iterator.collect.default
      (core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator U64)
        BeaconState.get_ptc.closure_1.Insts.CoreOpsFunctionFnMutTupleU64Usize) (core.iter.traits.collect.FromIteratorVec Usize)
      ⟨⟨alloc.vec.Vec.deref x.vec, 0⟩, ()⟩ =
      ok (.from (x.vec.val.map (UScalar.cast .Usize)) (by rw [List.length_map]; exact x.vec.property)) := by
  have whole : (alloc.vec.Vec.deref x.vec).val = x.vec.val := by simp [alloc.vec.Vec.deref]
  have items := slice_yields (alloc.vec.Vec.deref x.vec)
  rw [whole] at items
  exact (items.map BeaconState.get_ptc.closure_1.Insts.CoreOpsFunctionFnMutTupleU64Usize () (UScalar.cast .Usize)
    (fun _ _ => by
      simp only [BeaconState.get_ptc.closure_1.Insts.CoreOpsFunctionFnMutTupleU64Usize.call_mut, lift, bind_ok])).collect _

/-- The indices are the numbers of the window. -/
theorem window_values (h64 : System.Platform.numBits = 64) (l : List U64) :
    (l.map (UScalar.cast .Usize)).map index = l.map u64 := by
  rw [List.map_map]
  refine List.map_congr_left fun x _ => UInt64.toNat_inj.mp ?_
  rw [Function.comp, index_toNat h64, cast_usize_val h64, u64_toNat]

/-- The window holds a committee for each of its 96 slots. -/
theorem window_entry (v : View .gloas) (gloas : .glamsterdam ≤ Live.gloas.fork) {i : Nat} (inside : i < 96) :
    ∃ x, v.extra.ptc_window.vals[i]? = some x ∧ (v.abs.ptcWindow gloas).elements[i]? = some (fixedVec u64 x) := by
  obtain ⟨x, entry⟩ := Committees.fixed_entry v.extra.ptc_window inside
  refine ⟨x, entry, ?_⟩
  show (vec (fixedVec u64) v.extra.ptc_window)[i]? = _
  rw [← Vector.getElem?_toList, Committees.vec_toList, List.getElem?_map, entry]; rfl

theorem ptcOf_entry (h64 : System.Platform.numBits = 64) (x : ssz_types.fixed_vector.FixedVector.U512 U64)
    (small : (x.vec.val.map (UScalar.cast (tgt_ty := .Usize))).length ≤ Usize.max)
    (full : (alloc.vec.Vec.from (x.vec.val.map (UScalar.cast .Usize)) small).val.length = 512) :
    ptcOf ⟨.from (x.vec.val.map (UScalar.cast .Usize)) small, full⟩ = fixedVec u64 x :=
  Vector.toArray_inj.mp (congrArg List.toArray (by
    rw [alloc.vec.Vec.from_val]; exact window_values h64 x.vec.val))

/-- The code and the spec refuse the same slots of before the fork. -/
theorem before_gloas_eq (setting : Setting spec config) (slot : UInt64) :
    core.option.Option.is_none_or BeaconState.get_ptc.closure.Insts.CoreOpsFunctionFnOnceTupleEpochBool spec.gloas_fork_epoch
      (toU64 (computeEpochAtSlot Preset.mainnet slot)) =
      ok (decide (computeEpochAtSlot Preset.mainnet slot < config.GLOAS_FORK_EPOCH)) := by
  have start := setting.fits.gloas_fork_epoch
  cases forked : spec.gloas_fork_epoch with
  | some epoch =>
    rw [forked] at start
    rw [← start]
    simp only [core.option.Option.is_none_or,
      BeaconState.get_ptc.closure.Insts.CoreOpsFunctionFnOnceTupleEpochBool.call_once, lh, u64_toU64, forkEpoch]
    exact congrArg ok (decide_eq_decide.mpr Iff.rfl)
  | none =>
    rw [forked] at start
    rw [← start]
    have low : computeEpochAtSlot Preset.mainnet slot < FAR_FUTURE_EPOCH := by
      rw [UInt64.lt_iff_toNat_lt, computeEpochAtSlot, UInt64.toNat_div, slots_per_epoch_toNat]
      have := slot.toNat_lt
      have far : FAR_FUTURE_EPOCH.toNat = 2 ^ 64 - 1 := by decide
      omega
    exact congrArg ok (decide_eq_true low).symm

end LeanLh.Refines.Selection

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Hashing Selection
open types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The committee of a slot, from the window. The code and the spec accept the same slots. -/
theorem get_ptc_corr (setting : Setting spec config) (v : View .gloas) (gloas : .glamsterdam ≤ Live.gloas.fork)
    (slot : types.core.slot_epoch.Slot) :
    ReadCorr (BeaconState.get_ptc v.state slot spec) (getPtc config v.abs gloas (u64 slot)) (fun p q => ptcOf p = q) := by
  have h64 := setting.h64
  have low := getCurrentEpoch_lt v.abs
  have low' : (computeEpochAtSlot Preset.mainnet (u64 slot)).toNat < 2 ^ 59 := by
    rw [computeEpochAtSlot, UInt64.toNat_div, slots_per_epoch_toNat]
    have := (u64 slot).toNat_lt
    omega
  have rest : (usizeOf (slot.val % 32)).val = slot.val % 32 := Committees.usizeOf_u64 h64 (by omega)
  have rest' : ((u64 slot) % Preset.mainnet.SLOTS_PER_EPOCH).toNat = slot.val % 32 := by
    rw [UInt64.toNat_mod, slots_per_epoch_toNat, u64_toNat]
  unfold BeaconState.get_ptc getPtc ptcWindowPosition
  simp only [lh, before_gloas_eq setting, decide_eq_true_eq, cast_usize_val h64, show (32#u64).val = 32 from rfl,
    OfNat.ofNat_ne_zero, ↓reduceIte, u64_toU64]
  generalize computeEpochAtSlot Preset.mainnet (u64 slot) = e at *
  by_cases early : e < config.GLOAS_FORK_EPOCH
  · have late : ¬ config.GLOAS_FORK_EPOCH ≤ e := UInt64.not_le.mpr early
    simp only [early, late, ↓reduceIte, lh]
    exact .inr ⟨_, _, rfl, rfl, _, rfl⟩
  have late : config.GLOAS_FORK_EPOCH ≤ e := UInt64.not_lt.mp early
  simp only [early, late, ↓reduceIte, lh]
  by_cases past : e < getCurrentEpoch v.abs
  · -- The epoch before the current one.
    have less := UInt64.lt_iff_toNat_lt.mp past
    have next : (e + 1).toNat = e.toNat + 1 := by rw [UInt64.toNat_add, UInt64.toNat_one]; omega
    have sum : addChecked e 1 = .ok (e + 1) := by
      rw [addChecked, ite_eq_left (by rw [UInt64.toNat_one]; omega)]
    simp only [past, sum, lh, checked, ↓reduceIte, u64_toU64]
    by_cases before : e + 1 = getCurrentEpoch v.abs
    · obtain ⟨x, entry, same⟩ := window_entry v gloas (show slot.val % 32 < 96 by omega)
      have full : (x.vec.val.map (UScalar.cast (tgt_ty := .Usize))).length = 512 := by rw [List.length_map]; exact x.len_eq
      simp only [before, ne_eq, not_true_eq_false, ↓reduceIte, lh, milhouse.vector.Vector.get.U96, rest, entry,
        ssz_types.fixed_vector.Deref.deref.U512, core.slice.Slice.iter, core.iter.traits.iterator.Iterator.map,
        collect_window_ok, ssz_types.fixed_vector.FixedVector.new.U512, alloc.vec.Vec.from_val, full, ↓reduceDIte,
        rest', same]
      exact .inl ⟨_, _, rfl, rfl, _, rfl, ptcOf_entry h64 x _ _⟩
    · simp only [before, ne_eq, not_false_eq_true, ↓reduceIte, lh]
      exact .inr ⟨_, _, rfl, rfl, _, rfl⟩
  · have more := UInt64.le_iff_toNat_le.mp (UInt64.not_lt.mp past)
    have next := next_toNat v.abs
    have sum : addChecked (getCurrentEpoch v.abs) 1 = .ok (getCurrentEpoch v.abs + 1) := by
      rw [addChecked, ite_eq_left (by rw [UInt64.toNat_one]; omega)]
    have ahead : Preset.mainnet.MIN_SEED_LOOKAHEAD = 1 := rfl
    simp only [past, ↓reduceIte, setting.fits.min_seed_lookahead, ahead, sum, lh, checked, u64_toU64]
    by_cases far : e > getCurrentEpoch v.abs + 1
    · simp only [far, UInt64.not_le.mpr far, ↓reduceIte, lh]
      exact .inr ⟨_, _, rfl, rfl, _, rfl⟩
    · have near := UInt64.le_iff_toNat_le.mp (UInt64.not_lt.mp far)
      have gap : (e - getCurrentEpoch v.abs).toNat = e.toNat - (getCurrentEpoch v.abs).toNat :=
        UInt64.toNat_sub_of_le _ _ (UInt64.not_lt.mp past)
      have diff : subChecked e (getCurrentEpoch v.abs) = .ok (e - getCurrentEpoch v.abs) := by
        rw [subChecked, ite_eq_left (by first | exact more | exact UInt64.not_lt.mp past)]
      simp only [far, UInt64.not_lt.mp far, diff, ↓reduceIte, lh, u64_toU64]
      generalize e - getCurrentEpoch v.abs = d at *
      have one : (d + 1).toNat = d.toNat + 1 := by rw [UInt64.toNat_add, UInt64.toNat_one]; omega
      have sum : addChecked d 1 = .ok (d + 1) := by
        rw [addChecked, ite_eq_left (by rw [UInt64.toNat_one]; omega)]
      simp only [sum, lh, types.core.slot_epoch.Epoch.as_usize, cast_usize_val h64, h64]
      have place : (toU64 (d + 1)).val = d.toNat + 1 := by rw [toU64_val, one]
      have start : (usizeOf ((d.toNat + 1) * 32)).val = (d.toNat + 1) * 32 := Committees.usizeOf_u64 h64 (by omega)
      have whole : (usizeOf ((d.toNat + 1) * 32 + slot.val % 32)).val = (d.toNat + 1) * 32 + slot.val % 32 :=
        Committees.usizeOf_u64 h64 (by omega)
      have product : ((d + 1) * Preset.mainnet.SLOTS_PER_EPOCH).toNat = (d.toNat + 1) * 32 := by
        rw [UInt64.toNat_mul, one, slots_per_epoch_toNat]; omega
      have times : mulChecked (d + 1) Preset.mainnet.SLOTS_PER_EPOCH = .ok ((d + 1) * Preset.mainnet.SLOTS_PER_EPOCH) := by
        rw [mulChecked, ite_eq_left (by rw [one, slots_per_epoch_toNat]; omega)]
      have total : addChecked ((d + 1) * Preset.mainnet.SLOTS_PER_EPOCH) (u64 slot % Preset.mainnet.SLOTS_PER_EPOCH) =
          .ok ((d + 1) * Preset.mainnet.SLOTS_PER_EPOCH + u64 slot % Preset.mainnet.SLOTS_PER_EPOCH) := by
        rw [addChecked, ite_eq_left (by rw [product, rest']; omega)]
      have whole' : ((d + 1) * Preset.mainnet.SLOTS_PER_EPOCH + u64 slot % Preset.mainnet.SLOTS_PER_EPOCH).toNat =
          (d.toNat + 1) * 32 + slot.val % 32 := by
        rw [UInt64.toNat_add, product, rest']; omega
      obtain ⟨x, entry, same⟩ := window_entry v gloas (show (d.toNat + 1) * 32 + slot.val % 32 < 96 by omega)
      have full : (x.vec.val.map (UScalar.cast (tgt_ty := .Usize))).length = 512 := by rw [List.length_map]; exact x.len_eq
      have fits : (d.toNat + 1) * 32 < 2 ^ 64 := by omega
      have fits' : (d.toNat + 1) * 32 + slot.val % 32 < 2 ^ 64 := by omega
      simp only [place, fits, start, rest, fits', whole, times, total, whole', ↓reduceIte, lh,
        milhouse.vector.Vector.get.U96, entry,
        ssz_types.fixed_vector.Deref.deref.U512, core.slice.Slice.iter, core.iter.traits.iterator.Iterator.map,
        collect_window_ok, ssz_types.fixed_vector.FixedVector.new.U512, alloc.vec.Vec.from_val, full, ↓reduceDIte, same]
      exact .inl ⟨_, _, rfl, rfl, _, rfl, ptcOf_entry h64 x _ _⟩

end LeanLh.Refines
