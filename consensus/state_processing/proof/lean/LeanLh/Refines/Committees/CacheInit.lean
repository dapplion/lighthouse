module

public import LeanLh.Refines.Committees.Seeds
public import LeanLh.Refines.Committees.ActiveSet
public import LeanLh.Refines.Shuffle

/-!
# Building one committee cache

`CommitteeCache::initialized` shuffles the active validators of an epoch, and lists them in the shuffled order.
It is the spec's `attesterShuffle` for 1 to `2^24` active validators.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs Hashing Committees
open types.state.beacon_state types.state.committee_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The positions

The code also keeps the place of each validator in the shuffled order. The state transition does not read it. -/

namespace Committees

theorem slice_next_some {T : Type} (s : Slice T) (i : Nat) {x : T} (at_ : s.val[i]? = some x) :
    core.slice.iter.IteratorSliceIter.next ⟨s, i⟩ = ok (some x, ⟨s, i + 1⟩) := by
  obtain ⟨inside, rfl⟩ := List.getElem?_eq_some_iff.mp at_
  simp [core.slice.iter.IteratorSliceIter.next, inside]
  rfl

theorem slice_next_none {T : Type} (s : Slice T) (i : Nat) (done : s.val.length ≤ i) :
    core.slice.iter.IteratorSliceIter.next ⟨s, i⟩ = ok (none, ⟨s, i⟩) := by
  simp [core.slice.iter.IteratorSliceIter.next, done]

theorem usizeMax_val (h64 : System.Platform.numBits = 64) : core.num.Usize.MAX.val = 2 ^ 64 - 1 := by
  rw [← usize_max h64]; simp [core.num.Usize.MAX]

/-- `Epoch::saturating_sub` with an epoch, in the form that `lh` leaves. -/
theorem saturating_sub_same (e g : types.core.slot_epoch.Epoch) :
    types.core.slot_epoch.Epoch.saturating_sub (core.convert.IntoFrom { «from» := fun x => ok x }) e g =
      ok (core.num.U64.saturating_sub e g) := epoch_epoch_saturating_sub_eq e g

theorem none_clone : NonZeroUsizeOption.Insts.CoreCloneClone.clone none = ok none := by
  simp only [NonZeroUsizeOption.Insts.CoreCloneClone.clone, core.option.Option.Insts.CoreCloneClone.clone, bind_ok]

theorem nonzero_new_ok (x : Usize) : ∃ o, core.num.nonzero.NonZero.new
    Usize.Insts.CoreNumNonzeroZeroablePrimitiveNonZeroUsizeInner x = ok o := by
  unfold core.num.nonzero.NonZero.new
  exact ⟨_, dite_eq_left rfl⟩

/-- The state of the loop after it has seen `n` entries. -/
def PositionsAt (shuffling : alloc.vec.Vec Usize) (size n : Nat)
    (s : core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter Usize) × alloc.vec.Vec NonZeroUsizeOption) : Prop :=
  s.1.iter = ⟨alloc.vec.Vec.deref shuffling, n⟩ ∧ s.1.count.val = n ∧ s.2.val.length = size

theorem positions_step (h64 : System.Platform.numBits = 64) (slots : U64) (epoch : types.core.slot_epoch.Epoch)
    (count : U64) {shuffling : alloc.vec.Vec Usize} {size n : Nat} {x : Usize}
    (at_ : shuffling.val[n]? = some x) (inside : x.val < size) {s} (h : PositionsAt shuffling size n s) :
    ∃ s', CommitteeCache.initialized_unchecked_loop.body slots epoch count shuffling s.1 s.2 = ok (.cont s') ∧
      PositionsAt shuffling size (n + 1) s' := by
  obtain ⟨⟨iter, k⟩, positions⟩ := s
  obtain ⟨rfl, value, len⟩ := h
  simp only at value len
  have room := (List.getElem?_eq_some_iff.mp at_).1
  have small := shuffling.property
  obtain ⟨k', next, value'⟩ := count_succ k value (by omega)
  have fits : k.val + (1#usize).val < 2 ^ System.Platform.numBits := by
    have := usize_max h64; rw [value, h64]; simp only [show (1#usize).val = 1 from rfl]; omega
  obtain ⟨o, new⟩ := nonzero_new_ok (usizeOf (k.val + (1#usize).val))
  obtain ⟨old, entry⟩ : ∃ old, positions.val[x.val]? = some old := ⟨_, List.getElem?_eq_getElem (by omega)⟩
  have read : (alloc.vec.Vec.deref shuffling).val[n]? = some x := by rw [vec_deref_val]; exact at_
  simp only [CommitteeCache.initialized_unchecked_loop.body, core.iter.adapters.enumerate.IteratorEnumerate.next,
    lh, slice_next_some _ _ read, next, fits, ↓reduceIte, new, core.convert.IntoFrom.into,
    NonZeroUsizeOption.Insts.CoreConvertFromOptionNonZeroUsizeNonZeroUsizeInner.from, alloc.vec.Vec.deref_mut,
    core.slice.Slice.get_mut, core.option.Option.ok_or.ok_or_at_mut, show positions.slice[x]? = some old from entry]
  exact ⟨_, rfl, rfl, value', by simpa [alloc.vec.Vec.val] using len⟩

theorem positions_loop_ok (h64 : System.Platform.numBits = 64) (slots : U64) (epoch : types.core.slot_epoch.Epoch)
    (count : U64) (shuffling : alloc.vec.Vec Usize) (positions : alloc.vec.Vec NonZeroUsizeOption)
    (inside : ∀ i ∈ shuffling.val, i.val < positions.val.length) :
    ∃ positions', CommitteeCache.initialized_unchecked_loop slots
        { iter := ⟨alloc.vec.Vec.deref shuffling, 0⟩, count := 0#usize } epoch count shuffling positions =
      ok (.Ok ⟨⟨some epoch, shuffling, positions', count, slots⟩⟩) := by
  obtain ⟨b, run, positions', rfl⟩ := loop_prefix
    (body := fun s => CommitteeCache.initialized_unchecked_loop.body slots epoch count shuffling s.1 s.2)
    (all := shuffling.val) (Rel := fun before _ s => PositionsAt shuffling positions.val.length before.length s)
    (Fin := fun b => ∃ positions', b = .Ok ⟨⟨some epoch, shuffling, positions', count, slots⟩⟩)
    (by
      rintro ⟨⟨iter, n⟩, positions'⟩ ⟨rfl, -, -⟩
      refine ⟨_, ?_, positions', rfl⟩
      simp only [CommitteeCache.initialized_unchecked_loop.body, core.iter.adapters.enumerate.IteratorEnumerate.next,
        core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator, lh, slice_next_none, vec_deref_val, le_refl,
        alloc.rcs.arc.Arc.new])
    (by
      intro before x after s whole rel
      obtain ⟨s', run, rel'⟩ := positions_step h64 slots epoch count (x := x) (by rw [← whole]; simp)
        (inside x (by rw [← whole]; simp)) rel
      exact ⟨s', run, by rw [List.length_append]; exact rel'⟩)
    ({ iter := ⟨alloc.vec.Vec.deref shuffling, 0⟩, count := 0#usize }, positions) ⟨rfl, rfl, rfl⟩
  exact ⟨positions', run⟩

/-! ## The shuffle -/

/-- The spec's shuffle, when the seed exists and the active validators are few. -/
theorem attesterShuffle_eq {fork : Base.Fork} {t : BeaconState Preset.mainnet fork} {epoch : Epoch} {seed : Bytes32}
    (seeded : getSeed t epoch DOMAIN_BEACON_ATTESTER = .ok seed)
    (checked : getActiveValidatorIndicesChecked t epoch = .ok (getActiveValidatorIndices t epoch))
    (few : (getActiveValidatorIndices t epoch).length ≤ 2 ^ 24) :
    attesterShuffle t epoch = .ok ((getActiveValidatorIndices t epoch).toArray,
      Shuffle.shuffledPositions Preset.mainnet.SHUFFLE_ROUND_COUNT.toNat seed (getActiveValidatorIndices t epoch).length) := by
  have small : (getActiveValidatorIndices t epoch).length < 2 ^ 64 := by omega
  have value : (UInt64.ofNat (getActiveValidatorIndices t epoch).length).toNat = (getActiveValidatorIndices t epoch).length :=
    UInt64.toNat_ofNat_of_lt' small
  have permuted := computeShuffledPermutation_eq (preset := Preset.mainnet) (seed := seed)
    (count := UInt64.ofNat (getActiveValidatorIndices t epoch).length) (.inr (by rw [value]; omega)) (by decide)
  rw [value] at permuted
  simp only [attesterShuffle, seeded, checked, lh, List.size_toArray, ofNatChecked_of_lt small, Nat.toUInt64_eq, permuted]
  rfl

/-- The list that `shuffle_list` returns is the list of the active validators at the shuffled positions. -/
theorem shuffling_eq (h64 : System.Platform.numBits = 64) {active out : List Usize} {rounds : Nat} {seed : Bytes32}
    (len : out.length = active.length) (few : active.length ≤ 2 ^ 24)
    (entries : ∀ i < active.length, out[i]? = active[Shuffle.shuffledIndex rounds seed active.length i]?) :
    out.map (·.val) = (Shuffle.shuffledPositions rounds seed active.length).toList.map
      (fun position => ((active.map index).toArray.getD position.toNat 0).toNat) := by
  refine List.ext_getElem? fun i => ?_
  simp only [List.getElem?_map, Array.getElem?_toList]
  by_cases inside : i < active.length
  · have low := Shuffle.shuffledIndex_lt (rounds := rounds) (seed := seed) inside
    rw [entries i inside, Shuffle.shuffledPositions_getElem inside, List.getElem?_eq_getElem low]
    simp only [Option.map_some, Array.getD_eq_getD_getElem?, List.getElem?_toArray, List.getElem?_map,
      UInt64.toNat_ofNat_of_lt' (show Shuffle.shuffledIndex rounds seed active.length i < 2 ^ 64 by omega),
      List.getElem?_eq_getElem low, Option.getD_some, index_toNat h64]
  · rw [List.getElem?_eq_none (by omega), Array.getElem?_eq_none (by rw [Shuffle.shuffledPositions_size]; omega)]
    rfl

end Committees

/-! ## The cache -/

theorem initialized_unchecked_ok (setting : Setting spec config) (v : View f) (epoch : types.core.slot_epoch.Epoch)
    (registry : v.abs.RegistryWithinLimit) (room : epoch.val + 65536 < 2 ^ 64) (fits : ActiveFits v.abs (u64 epoch)) :
    ∃ cache, CommitteeCache.initialized_unchecked v.state epoch spec = ok (.Ok cache) ∧
      CacheFor v.abs (u64 epoch) cache.value := by
  obtain ⟨active, listed, same⟩ := active_validator_indices_ok v epoch
  have length : active.val.length = (getActiveValidatorIndices v.abs (u64 epoch)).length := by rw [← same]; simp
  obtain ⟨nonempty, few⟩ := fits
  rw [← length] at nonempty few
  have limit : (Preset.mainnet.VALIDATOR_REGISTRY_LIMIT : UInt64).toNat = 2 ^ 40 := rfl
  have size : v.validators.vals.length ≤ 2 ^ 40 := by
    rw [← limit]
    simpa only [BeaconState.RegistryWithinLimit, View.abs_validators_data, List.size_toArray, List.length_map] using registry
  have max := usize_max setting.h64
  have registryLen : v.validators.len.val = v.validators.vals.length := by simp
  obtain ⟨count, counted, countv⟩ := get_committee_count_per_slot_ok setting (alloc.vec.Vec.len active)
  obtain ⟨seed', seeded⟩ := getSeed_ok (state := v.abs) (epoch := u64 epoch) DOMAIN_BEACON_ATTESTER room (by decide)
  obtain ⟨r, seedRun, seed, rfl, seedv⟩ := (get_seed_corr setting v epoch .BeaconAttester DOMAIN_BEACON_ATTESTER
    spec.domain_beacon_attester rfl setting.fits.domain_beacon_attester).of_spec_ok seeded
  have rounds : spec.shuffle_round_count.val = Preset.mainnet.SHUFFLE_ROUND_COUNT.toNat := setting.fits.shuffle_round_count
  obtain ⟨out, shuffled, outLen, entries⟩ := shuffle_list_backward setting.h64 active spec.shuffle_round_count
    (Array.to_slice seed) (by simp) (by omega) few (by rw [rounds]; decide)
  obtain ⟨empty, made, -, emptyLen⟩ := spec_imp_exists (alloc.vec.from_elem_global_spec
    NonZeroUsizeOption.Insts.CoreCloneClone (none : NonZeroUsizeOption) v.validators.len none_clone)
  have inside : ∀ i ∈ out.val, i.val < empty.val.length := by
    intro i member
    obtain ⟨j, at_, value⟩ := List.getElem_of_mem member
    have entry := entries j (by omega)
    rw [List.getElem?_eq_getElem at_, value] at entry
    have active' : index i ∈ getActiveValidatorIndices v.abs (u64 epoch) := by
      rw [← same]; exact List.mem_map_of_mem (List.mem_of_getElem? entry.symm)
    have low := lt_size_of_mem_getActiveValidatorIndices active'
    rw [index_toNat setting.h64, View.abs_validators_data, List.size_toArray, List.length_map] at low
    rw [show empty.val.length = v.validators.len.val from emptyLen, registryLen]; exact low
  obtain ⟨positions, filled⟩ := positions_loop_ok setting.h64 32#u64 epoch (UScalar.cast .U64 count) out empty inside
  have slots : ¬ (32#u64 = 0#u64) := by decide
  have notMax : ¬ (v.validators.len = core.num.Usize.MAX) := fun e => by
    have := congrArg UScalar.val e
    rw [registryLen, usizeMax_val setting.h64] at this; omega
  have many : ¬ active.length = 0 := by rw [show active.length = active.val.length from rfl]; omega
  refine ⟨⟨⟨some epoch, out, positions, UScalar.cast .U64 count, 32#u64⟩⟩, ?_, rfl, rfl, ?_, ?_⟩
  · simp only [CommitteeCache.initialized_unchecked, lh, listed, counted, seedRun, fixed_index_full, shuffled, slots,
      notMax, ↓reduceIte, alloc.vec.Vec.is_empty, many,
      NonZeroUsizeOption.Insts.CoreDefaultDefault.default, core.option.Option.Insts.CoreDefaultDefault.default, made,
      core.slice.Slice.iter, enumerate_eq]
    exact filled
  · rw [getCommitteeCountPerSlot, ← length]
    apply UInt64.toNat_inj.mp
    rw [u64_toNat, cast_u64_val setting.h64, countv]
    simp
  · refine ⟨_, _, attesterShuffle_eq seeded (active_checked setting v _) (by rw [← length]; exact few), ?_⟩
    rw [← length, ← same]
    refine shuffling_eq setting.h64 outLen few fun i low => ?_
    rw [entries i low, rounds, sliceBytes_root _ _ seed (by simp), seedv]

/-- What the lookahead check asks for: the mix of the seed is in the buffer. -/
theorem required_mix (v : View f) {epoch : types.core.slot_epoch.Epoch}
    (later : (getPreviousEpoch v.abs).toNat ≤ epoch.val) (room : epoch.val + 65536 < 2 ^ 64) :
    ∃ first, BeaconState.min_randao_epoch v.state = ok first ∧
      ¬ (saturatingSub (saturatingSub (u64 epoch) Preset.mainnet.MIN_SEED_LOOKAHEAD) 1 < u64 first) := by
  have low := getCurrentEpoch_lt v.abs
  have previous := getPreviousEpoch_toNat v.abs
  have one : (Preset.mainnet.MIN_SEED_LOOKAHEAD : UInt64).toNat = 1 := rfl
  refine ⟨_, by simp only [BeaconState.min_randao_epoch, lh]; rfl, ?_⟩
  rw [UInt64.lt_iff_toNat_lt]
  simp only [saturatingSub_toNat, one, u64_toNat, saturating_sub_val, saturating_add_val, View.currentEpoch, toU64_val,
    show (1#u64).val = 1 from rfl, show (65536#u64).val = 65536 from rfl, UInt64.toNat_one]
  omega

/-- The cache for the lookahead: Lighthouse does not check that the epoch is near. -/
theorem initialize_committee_cache_for_lookahead_ok (setting : Setting spec config) (v : View f)
    (epoch : types.core.slot_epoch.Epoch) (registry : v.abs.RegistryWithinLimit)
    (later : (getPreviousEpoch v.abs).toNat ≤ epoch.val) (room : epoch.val + 65536 < 2 ^ 64)
    (fits : ActiveFits v.abs (u64 epoch)) :
    ∃ cache, BeaconState.initialize_committee_cache_for_lookahead v.state epoch spec = ok (.Ok cache) ∧
      CacheFor v.abs (u64 epoch) cache.value := by
  obtain ⟨cache, run, holds⟩ := initialized_unchecked_ok setting v epoch registry room fits
  obtain ⟨first, oldest, kept⟩ := required_mix v later room
  refine ⟨cache, ?_, holds⟩
  simp only [BeaconState.initialize_committee_cache_for_lookahead, CommitteeCache.initialized_for_lookahead, lh, oldest,
    saturating_sub_same, setting.fits.min_seed_lookahead, kept, ↓reduceIte, run]

/-- `CommitteeCache::initialized`, for the previous, the current or the next epoch. -/
theorem committee_cache_initialized_ok (setting : Setting spec config) (v : View f) (epoch : types.core.slot_epoch.Epoch)
    (registry : v.abs.RegistryWithinLimit) (recent : RecentEpoch v.abs (u64 epoch)) (fits : ActiveFits v.abs (u64 epoch)) :
    ∃ cache, CommitteeCache.initialized v.state epoch spec = ok (.Ok cache) ∧ CacheFor v.abs (u64 epoch) cache.value := by
  have low := getCurrentEpoch_lt v.abs
  have next := next_toNat v.abs
  obtain ⟨early, late⟩ := recent
  rw [u64_toNat] at early late
  have room : epoch.val + 65536 < 2 ^ 64 := by omega
  obtain ⟨cache, run, holds⟩ := initialized_unchecked_ok setting v epoch registry room fits
  obtain ⟨first, oldest, kept⟩ := required_mix v early room
  refine ⟨cache, ?_, holds⟩
  have one : addChecked (getCurrentEpoch v.abs) 1 = .ok (getCurrentEpoch v.abs + 1) :=
    ite_eq_left (by simp only [UInt64.toNat_one]; omega)
  have near : ¬ (getCurrentEpoch v.abs + 1 < u64 epoch) := by
    rw [UInt64.lt_iff_toNat_lt, next]; exact Nat.not_lt.mpr late
  simp only [CommitteeCache.initialized, lh, oldest, saturating_sub_same, setting.fits.min_seed_lookahead,
    kept, one, near, u64_toU64, ↓reduceIte, run]

end LeanLh.Refines
