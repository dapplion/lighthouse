module

public import LeanLh.Refines.Committees.ActiveSet
public import LeanLh.Spec.Shuffling
public import EthLib.Consensus.Proofs.ShufflePermutation

/-!
# Reading one committee cache

Committee `i` of `c` is the part of the shuffled validators from `floor(L * i / c)` to `floor(L * (i + 1) / c)`,
in the code as in the spec.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs Hashing Committees
open types.state.beacon_state types.state.committee_cache

variable {fork : Base.Fork} {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The spec -/

/-- A committee is cut from the one shuffle of its epoch. -/
theorem getBeaconCommittee_of_shuffle {t : BeaconState Preset.mainnet fork} {slot : Slot}
    {active : Array ValidatorIndex} {positions : Array UInt64}
    (shuffle : attesterShuffle t (computeEpochAtSlot Preset.mainnet slot) = .ok (active, positions)) (i : CommitteeIndex) :
    getBeaconCommittee t slot i = beaconCommitteeOf Preset.mainnet slot i
      (getCommitteeCountPerSlot t (computeEpochAtSlot Preset.mainnet slot)) active positions :=
  getBeaconCommittee_eq_of_attesterShuffle shuffle i

namespace Committees

/-- A shuffle has one position for each active validator, and at most `2^40` of them. -/
theorem attesterShuffle_sizes {t : BeaconState Preset.mainnet fork} {epoch : Epoch}
    {active : Array ValidatorIndex} {positions : Array UInt64} (shuffle : attesterShuffle t epoch = .ok (active, positions)) :
    active = (getActiveValidatorIndices t epoch).toArray ∧ active.size ≤ 2 ^ 40 ∧ positions.size = active.size := by
  obtain ⟨-, -, -, whole⟩ := attesterShuffle_ok shuffle
  simp only [attesterShuffle, bind_ok_iff] at shuffle
  obtain ⟨seed, -, indices, -, rest⟩ := shuffle
  simp only [liftArith, mapError_ok_iff, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at rest
  obtain ⟨count, counted, _, permuted, rfl, rfl⟩ := rest
  obtain ⟨-, value⟩ := ofNatChecked_ok_iff.mp counted
  obtain ⟨some_ | few, -, rfl⟩ := computeShuffledPermutation_ok permuted
  · exact absurd some_ (by decide)
  rw [value] at few
  exact ⟨whole, few, by rw [Shuffle.shuffledPositions_size, value]⟩

/-- Each position of a shuffle is the place of an active validator. -/
theorem attesterShuffle_inBounds {t : BeaconState Preset.mainnet fork} {epoch : Epoch}
    {active : Array ValidatorIndex} {positions : Array UInt64} (shuffle : attesterShuffle t epoch = .ok (active, positions)) :
    Shuffle.InBounds active.size positions := by
  obtain ⟨seed, -, permuted, -⟩ := attesterShuffle_ok shuffle
  have small := length_getActiveValidatorIndices_lt_of_attesterShuffle shuffle
  obtain ⟨-, -, rfl⟩ := computeShuffledPermutation_ok permuted
  have whole := (attesterShuffle_sizes shuffle).1
  subst whole
  rw [UInt64.toNat_ofNat_of_lt' (by simpa using small)]
  exact Shuffle.shuffledPositions_inBounds _ _ _

/-- The number of the committee in its epoch is below the number of committees of the epoch. -/
theorem position_lt {slot i perSlot : Nat} (inside : i < perSlot) : slot % 32 * perSlot + i < perSlot * 32 := by
  have := Nat.mod_lt slot (show 0 < 32 by decide)
  calc slot % 32 * perSlot + i < slot % 32 * perSlot + perSlot := Nat.add_lt_add_left inside _
    _ = (slot % 32 + 1) * perSlot := (Nat.succ_mul _ _).symm
    _ ≤ 32 * perSlot := Nat.mul_le_mul_right _ this
    _ = perSlot * 32 := Nat.mul_comm _ _

/-- The bounds of a committee are in the list. -/
theorem bound_le {n k count : Nat} (inside : k + 1 ≤ count) : n * (k + 1) / count ≤ n :=
  Nat.div_le_of_le_mul (by rw [Nat.mul_comm count]; exact Nat.mul_le_mul_left _ inside)

/-- Committee `k` of `count`, as a part of the shuffled list. -/
def cutAt (active : Array ValidatorIndex) (positions : Array UInt64) (k count : Nat) : Array ValidatorIndex :=
  ((List.range (active.size * (k + 1) / count - active.size * k / count)).map fun j =>
    active.getD (positions.getD (active.size * k / count + j) 0).toNat 0).toArray

theorem shuffledCommittee_eq {active : Array ValidatorIndex} {positions : Array UInt64} {k count : UInt64}
    (inside : k.toNat < count.toNat) (fits : active.size * (k.toNat + 1) < 2 ^ 64)
    (bounded : Shuffle.InBounds active.size positions) :
    shuffledCommittee active positions k count = .ok (cutAt active positions k.toNat count.toNat) :=
  LeanLh.Spec.shuffledCommittee_of_inBounds inside fits bounded

/-- The committee that the spec cuts for a slot and an index. -/
theorem beaconCommitteeOf_eq {slot : Slot} {i : CommitteeIndex} {perSlot : UInt64} {active : Array ValidatorIndex}
    {positions : Array UInt64} (inside : i.toNat < perSlot.toNat) (most : perSlot.toNat ≤ 64) (few : active.size ≤ 2 ^ 40)
    (bounded : Shuffle.InBounds active.size positions) :
    beaconCommitteeOf Preset.mainnet slot i perSlot active positions =
      .ok (cutAt active positions (slot.toNat % 32 * perSlot.toNat + i.toNat) (perSlot.toNat * 32)) := by
  have low := position_lt (slot := slot.toNat) inside
  have slots : (slot % Preset.mainnet.SLOTS_PER_EPOCH).toNat = slot.toNat % 32 := by
    rw [UInt64.toNat_mod, slots_per_epoch_toNat]
  have product : mulChecked (slot % Preset.mainnet.SLOTS_PER_EPOCH) perSlot = .ok (slot % Preset.mainnet.SLOTS_PER_EPOCH * perSlot) :=
    mulChecked_of_lt (by rw [slots]; omega)
  have productv : (slot % Preset.mainnet.SLOTS_PER_EPOCH * perSlot).toNat = slot.toNat % 32 * perSlot.toNat := by
    rw [UInt64.toNat_mul, slots, Nat.mod_eq_of_lt (by omega)]
  have sum : addChecked (slot % Preset.mainnet.SLOTS_PER_EPOCH * perSlot) i =
      .ok (slot % Preset.mainnet.SLOTS_PER_EPOCH * perSlot + i) := addChecked_of_lt (by rw [productv]; omega)
  have sumv : (slot % Preset.mainnet.SLOTS_PER_EPOCH * perSlot + i).toNat = slot.toNat % 32 * perSlot.toNat + i.toNat := by
    rw [UInt64.toNat_add, productv, Nat.mod_eq_of_lt (by omega)]
  have count : mulChecked perSlot Preset.mainnet.SLOTS_PER_EPOCH = .ok (perSlot * Preset.mainnet.SLOTS_PER_EPOCH) :=
    mulChecked_of_lt (by rw [slots_per_epoch_toNat]; omega)
  have countv : (perSlot * Preset.mainnet.SLOTS_PER_EPOCH).toNat = perSlot.toNat * 32 := by
    rw [UInt64.toNat_mul, slots_per_epoch_toNat, Nat.mod_eq_of_lt (by omega)]
  have cut := shuffledCommittee_eq (active := active) (positions := positions)
    (k := slot % Preset.mainnet.SLOTS_PER_EPOCH * perSlot + i) (count := perSlot * Preset.mainnet.SLOTS_PER_EPOCH)
    (by rw [sumv, countv]; exact low) (by
      rw [sumv]
      calc _ ≤ 2 ^ 40 * 2048 := Nat.mul_le_mul few (by omega)
        _ < 2 ^ 64 := by decide) bounded
  rw [sumv, countv] at cut
  simp only [beaconCommitteeOf, product, sum, count, lh, cut]
  rfl

/-! ## The code -/

theorem committee_index_ok (h64 : System.Platform.numBits = 64) (slot i : U64) (count : Usize) (most : count.val ≤ 64)
    (inside : i.val < count.val) :
    compute_committee_index_in_epoch slot (UScalar.cast .Usize 32#u64) count (UScalar.cast .Usize i) =
      ok (.Ok (usizeOf (slot.val % 32 * count.val + i.val))) := by
  have low := position_lt (slot := slot.val) inside
  have a : (usizeOf (slot.val % 32)).val = slot.val % 32 := usizeOf_u64 h64 (by omega)
  have b : (usizeOf (slot.val % 32 * count.val)).val = slot.val % 32 * count.val := usizeOf_u64 h64 (by omega)
  have fits : slot.val % 32 * count.val < 2 ^ 64 := by omega
  have fits' : slot.val % 32 * count.val + i.val < 2 ^ 64 := by omega
  simp only [compute_committee_index_in_epoch, types.core.slot_epoch.Slot.as_usize, lh, cast_usize_val h64,
    show (32#u64).val = 32 from rfl, OfNat.ofNat_ne_zero, ↓reduceIte, a, h64, fits, b, fits']

theorem committee_range_ok (h64 : System.Platform.numBits = 64) (count k len : Usize) (inside : k.val < count.val)
    (fits : len.val * count.val < 2 ^ 64) :
    compute_committee_range_in_epoch count k len = ok (.Ok (some
      { start := usizeOf (len.val * k.val / count.val), «end» := usizeOf (len.val * (k.val + 1) / count.val) })) := by
  have nonzero : ¬ (count = 0#usize) := fun e => by rw [e] at inside; exact Nat.not_lt_zero _ inside
  have nonzero' : ¬ (count.val = 0) := by omega
  have small := usize_lt h64 count
  have low : ¬ (k ≥ count) := by rw [ge_iff_le, UScalar.le_equiv]; omega
  have stop : len.val * (k.val + 1) < 2 ^ 64 := Nat.lt_of_le_of_lt (Nat.mul_le_mul_left _ inside) fits
  have start : len.val * k.val < 2 ^ 64 := Nat.lt_of_le_of_lt (Nat.mul_le_mul_left _ (Nat.le_succ _)) stop
  have one : k.val + (1#usize).val = k.val + 1 := rfl
  have a := usizeOf_u64 h64 start
  have b := usizeOf_u64 h64 stop
  have c := usizeOf_u64 h64 (show k.val + 1 < 2 ^ 64 by omega)
  simp only [compute_committee_range_in_epoch, nonzero, nonzero', low, ↓reduceIte, lh, h64, start, stop, one, a, b, c,
    show k.val + 1 < 2 ^ 64 by omega]

/-- `&s[start..stop]` of a slice, as `get` gives it. -/
theorem slice_get_ok {T : Type} (s : Slice T) (start stop : Usize) (order : start.val ≤ stop.val)
    (inside : stop.val ≤ s.val.length) :
    ∃ part, core.slice.Slice.get (core.slice.index.SliceIndexRangeUsizeSlice T) s { start := start, «end» := stop } =
      ok (some part) ∧ part.val = (s.val.drop start.val).take (stop.val - start.val) := by
  have bounds : start ≤ stop ∧ stop ≤ s.length := ⟨order, inside⟩
  simp only [core.slice.Slice.get, core.slice.index.SliceIndexRangeUsizeSlice.get]
  exact ⟨_, ite_eq_left bounds, by simp [List.slice]⟩

theorem compute_committee_ok (h64 : System.Platform.numBits = 64) {cache : CommitteeCache}
    (slots : cache.slots_per_epoch = 32#u64) (most : cache.committees_per_slot.val ≤ 64)
    (few : cache.shuffling.val.length ≤ 2 ^ 40) (k : Usize) (inside : k.val < cache.committees_per_slot.val * 32) :
    ∃ part, CommitteeCache.compute_committee cache k = ok (.Ok (some part)) ∧
      part.val = (cache.shuffling.val.drop (cache.shuffling.val.length * k.val / (cache.committees_per_slot.val * 32))).take
        (cache.shuffling.val.length * (k.val + 1) / (cache.committees_per_slot.val * 32) -
          cache.shuffling.val.length * k.val / (cache.committees_per_slot.val * 32)) := by
  have product : cache.committees_per_slot.val * 32 < 2 ^ 64 := by omega
  have countv := usizeOf_u64 h64 product
  have len : (alloc.vec.Vec.len cache.shuffling).val = cache.shuffling.val.length := by simp
  have fits : cache.shuffling.val.length * (cache.committees_per_slot.val * 32) < 2 ^ 64 := by
    calc _ ≤ 2 ^ 40 * 2048 := Nat.mul_le_mul few (by omega)
      _ < 2 ^ 64 := by decide
  have range := committee_range_ok h64 (usizeOf (cache.committees_per_slot.val * 32)) k (alloc.vec.Vec.len cache.shuffling)
    (by rw [countv]; exact inside) (by rw [countv, len]; exact fits)
  rw [countv, len] at range
  have stop := bound_le (n := cache.shuffling.val.length) inside
  have order : cache.shuffling.val.length * k.val / (cache.committees_per_slot.val * 32) ≤
      cache.shuffling.val.length * (k.val + 1) / (cache.committees_per_slot.val * 32) :=
    Nat.div_le_div_right (Nat.mul_le_mul_left _ (Nat.le_succ _))
  have startv := usizeOf_u64 h64 (Nat.lt_of_le_of_lt (Nat.le_trans order stop) (Nat.lt_of_le_of_lt few (by decide)))
  have stopv := usizeOf_u64 h64 (Nat.lt_of_le_of_lt stop (Nat.lt_of_le_of_lt few (by decide)))
  obtain ⟨part, got, value⟩ := slice_get_ok (alloc.vec.Vec.deref cache.shuffling)
    (usizeOf (cache.shuffling.val.length * k.val / (cache.committees_per_slot.val * 32)))
    (usizeOf (cache.shuffling.val.length * (k.val + 1) / (cache.committees_per_slot.val * 32)))
    (by rw [startv, stopv]; exact order) (by rw [stopv, vec_deref_val]; exact stop)
  rw [startv, stopv, vec_deref_val] at value
  refine ⟨part, ?_, value⟩
  simp only [CommitteeCache.compute_committee, CommitteeCache.compute_committee_range, CommitteeCache.epoch_committee_count,
    slots, lh, cast_usize_val h64, show (32#u64).val = 32 from rfl, h64, product, ↓reduceIte, range, got]

/-- The part of the shuffling is the committee that the spec cuts. -/
theorem part_eq (h64 : System.Platform.numBits = 64) {shuffling part : List Usize} {active : Array ValidatorIndex}
    {positions : Array UInt64} (length : shuffling.length = active.size) {k count : Nat} (inside : k < count)
    (entries : ∀ j < active.size, ∃ i, shuffling[j]? = some i ∧ i.val = (active.getD (positions.getD j 0).toNat 0).toNat)
    (value : part = (shuffling.drop (shuffling.length * k / count)).take
      (shuffling.length * (k + 1) / count - shuffling.length * k / count)) :
    (part.map index).toArray = cutAt active positions k count := by
  rw [length] at value
  have stop := bound_le (n := active.size) inside
  rw [cutAt, value]
  refine congrArg List.toArray (List.ext_getElem? fun j => ?_)
  simp only [List.getElem?_map, List.getElem?_take, List.getElem?_drop]
  split
  · rename_i low
    obtain ⟨i, at_, same⟩ := entries (active.size * k / count + j) (by omega)
    rw [at_, List.getElem?_range low]
    simp only [Option.map_some]
    exact congrArg some (UInt64.toNat_inj.mp (by rw [index_toNat h64, same]))
  · rename_i high
    rw [List.getElem?_eq_none (by simpa using high)]
    rfl

end Committees

/-! ## The cache -/

/-- What a cache holds, in the form that the reads use. -/
theorem CacheFor.shape {t : BeaconState Preset.mainnet fork} {epoch : Epoch} {cache : CommitteeCache}
    (h : CacheFor t epoch cache) :
    cache.slots_per_epoch = 32#u64 ∧ cache.committees_per_slot.val = (getCommitteeCountPerSlot t epoch).toNat ∧
      0 < cache.committees_per_slot.val ∧ cache.committees_per_slot.val ≤ 64 ∧
      ∃ active positions, attesterShuffle t epoch = .ok (active, positions) ∧ active.size ≤ 2 ^ 40 ∧
        cache.shuffling.val.length = active.size ∧
        ∀ j < active.size, ∃ i, cache.shuffling.val[j]? = some i ∧
          i.val = (active.getD (positions.getD j 0).toNat 0).toNat := by
  have count : cache.committees_per_slot.val = (getCommitteeCountPerSlot t epoch).toNat := by rw [← h.count]; rfl
  have least := UInt64.le_iff_toNat_le.mp (one_le_getCommitteeCountPerSlot t epoch)
  have most : (getCommitteeCountPerSlot t epoch).toNat ≤ 64 := by
    have limit : (Preset.mainnet.MAX_COMMITTEES_PER_SLOT : UInt64).toNat = 64 := rfl
    simp only [getCommitteeCountPerSlot, committeeCountOf, toNat_max, toNat_min, limit, UInt64.toNat_one]
    omega
  obtain ⟨active, positions, shuffle, same⟩ := h.shuffle
  obtain ⟨-, few, size⟩ := attesterShuffle_sizes shuffle
  have length : cache.shuffling.val.length = active.size := by
    have := congrArg List.length same; simpa [size] using this
  refine ⟨UScalar.eq_of_val_eq h.slots, count, by rw [count]; exact least, by rw [count]; exact most, active, positions,
    shuffle, few, length, fun j low => ?_⟩
  have at_ := congrArg (·[j]?) same
  simp only [List.getElem?_map, Array.getElem?_toList] at at_
  rw [List.getElem?_eq_getElem (by omega), Array.getElem?_eq_getElem (by omega)] at at_
  refine ⟨_, List.getElem?_eq_getElem (by omega), ?_⟩
  rw [Array.getD_eq_getD_getElem? (xs := positions), Array.getElem?_eq_getElem (by omega)]
  exact Option.some.inj at_

theorem CacheFor.is_initialized {t : BeaconState Preset.mainnet fork} {epoch : Epoch} {cache : CommitteeCache}
    (h : CacheFor t epoch cache) (e : types.core.slot_epoch.Epoch) :
    CommitteeCache.is_initialized_at cache e = ok (decide (u64 e = epoch)) := by
  simp only [CommitteeCache.is_initialized_at, h.key, core.option.Option.Insts.CoreCmpPartialEqOption.eq, lh, u64_toU64]
  exact congrArg ok (decide_eq_decide.mpr Iff.rfl)

/-- A cache has no committee for another epoch, or past the number of committees of a slot. -/
theorem CacheFor.get_beacon_committee_none {t : BeaconState Preset.mainnet fork} {epoch : Epoch}
    {cache : CommitteeCache} (h : CacheFor t epoch cache) (slot : types.core.slot_epoch.Slot) (i : U64)
    (outside : computeEpochAtSlot Preset.mainnet (u64 slot) ≠ epoch ∨ getCommitteeCountPerSlot t epoch ≤ u64 i) :
    CommitteeCache.get_beacon_committee cache slot i = ok none := by
  obtain ⟨slots, count, -⟩ := h.shape
  simp only [CommitteeCache.get_beacon_committee, h.key, core.option.Option.is_none, Option.isNone_some, slots, lh,
    h.is_initialized, u64_toU64]
  by_cases here : computeEpochAtSlot Preset.mainnet (u64 slot) = epoch
  · have past : i ≥ cache.committees_per_slot := by
      rw [ge_iff_le, UScalar.le_equiv, count]
      exact UInt64.le_iff_toNat_le.mp (outside.resolve_left (fun other => other here))
    simp only [here, past, Bool.false_eq_true, ↓reduceIte]
  · simp only [here, Bool.false_eq_true, ↓reduceIte]

/-- A committee of a cache is the committee of the spec. -/
theorem CacheFor.get_beacon_committee_ok {t : BeaconState Preset.mainnet fork} {epoch : Epoch}
    {cache : CommitteeCache} (setting : Setting spec config) (h : CacheFor t epoch cache)
    (slot : types.core.slot_epoch.Slot) (i : U64) (here : computeEpochAtSlot Preset.mainnet (u64 slot) = epoch)
    (inside : u64 i < getCommitteeCountPerSlot t epoch) :
    ∃ committee, CommitteeCache.get_beacon_committee cache slot i = ok (some ⟨slot, i, committee⟩) ∧
      getBeaconCommittee t (u64 slot) (u64 i) = .ok (committee.val.map index).toArray := by
  obtain ⟨slots, count, some_, most, active, positions, shuffle, few, length, entries⟩ := h.shape
  have low : i.val < cache.committees_per_slot.val := by rw [count]; exact inside
  subst here
  rw [getBeaconCommittee_of_shuffle shuffle, beaconCommitteeOf_eq (by rw [← count]; exact low) (by rw [← count]; exact most) few
    (attesterShuffle_inBounds shuffle)]
  simp only [CommitteeCache.get_beacon_committee, h.key, core.option.Option.is_none, Option.isNone_some, slots, lh,
    h.is_initialized, u64_toU64]
  have low' : ¬ (i ≥ cache.committees_per_slot) := by rw [ge_iff_le, UScalar.le_equiv]; omega
  have countv : (UScalar.cast .Usize cache.committees_per_slot).val = cache.committees_per_slot.val := cast_usize_val setting.h64 _
  have place := position_lt (slot := slot.val) low
  have k := committee_index_ok setting.h64 slot i (UScalar.cast .Usize cache.committees_per_slot) (by rw [countv]; exact most)
    (by rw [countv]; exact low)
  rw [countv] at k
  have kv := usizeOf_u64 setting.h64 (show slot.val % 32 * cache.committees_per_slot.val + i.val < 2 ^ 64 by omega)
  obtain ⟨part, cut, value⟩ := compute_committee_ok setting.h64 slots most (by rw [length]; exact few)
    (usizeOf (slot.val % 32 * cache.committees_per_slot.val + i.val)) (by rw [kv]; exact place)
  rw [kv] at value
  refine ⟨part, ?_, ?_⟩
  · simp only [Bool.false_eq_true, low', ↓reduceIte, k, lh, core.result.Result.ok, cut]
  · rw [part_eq setting.h64 length place entries value, ← count]
    rfl

end LeanLh.Refines
