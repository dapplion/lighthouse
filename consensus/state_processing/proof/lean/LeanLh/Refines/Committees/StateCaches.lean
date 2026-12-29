module

public import LeanLh.Refines.Committees.SlotCommittees

/-!
# Reading the committees of the state

The state has a cache for the previous, the current and the next epoch. The code finds the cache of the epoch of
a slot, and returns an error when it is not built.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs Hashing Committees
open types.state.beacon_state types.core.relative_epoch types.state.committee_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## Relative epochs -/

namespace Committees

@[lh] theorem arc_deref_eq {T : Type} (a : alloc.rcs.arc.Arc T) :
    alloc.rcs.arc.Arc.Insts.CoreOpsDerefDeref.deref alloc.alloc.Global a = ok a.value := rfl

@[lh] theorem relative_epoch_error_eq (e : types.core.relative_epoch.Error) :
    BeaconStateError.From_types_core_relative_epoch_Error.BeaconStateError.From_types_core_relative_epoch_Error.from e =
      ok (.RelativeEpochError e) := rfl

theorem one_more (v : View f) : addChecked (getCurrentEpoch v.abs) 1 = .ok (getCurrentEpoch v.abs + 1) := by
  have := getCurrentEpoch_lt v.abs
  exact addChecked_of_lt (by simp only [UInt64.toNat_one]; omega)

theorem into_epoch_eq (v : View f) (relative : RelativeEpoch) :
    RelativeEpoch.into_epoch relative v.currentEpoch = ok (toU64 (epochOf v.abs relative)) := by
  have low := getCurrentEpoch_lt v.abs
  have next := next_toNat v.abs
  have previous := getPreviousEpoch_toNat v.abs
  cases relative <;> simp only [RelativeEpoch.into_epoch, lh, epochOf]
  all_goals refine congrArg ok (UScalar.eq_of_val_eq ?_)
  · simp only [saturating_sub_val, View.currentEpoch, toU64_val, show (1#u64).val = 1 from rfl, previous]
  · rfl
  · simp only [saturating_add_val, View.currentEpoch, toU64_val, show (1#u64).val = 1 from rfl, next]
    omega

theorem committee_cache_index_ok (relative : RelativeEpoch) :
    ∃ i, BeaconState.committee_cache_index relative = ok i ∧ i.val = placeOf relative := by
  cases relative <;> exact ⟨_, rfl, rfl⟩

theorem placeOf_lt (relative : RelativeEpoch) : placeOf relative < 3 := by cases relative <;> decide

end Committees

/-- `RelativeEpoch::from_epoch` names each recent epoch. At genesis the previous epoch is the current one. -/
theorem relative_epoch_from_epoch_ok (v : View f) (epoch : types.core.slot_epoch.Epoch) (recent : RecentEpoch v.abs (u64 epoch)) :
    ∃ relative, RelativeEpoch.from_epoch v.currentEpoch epoch = ok (.Ok relative) ∧ epochOf v.abs relative = u64 epoch := by
  have low := getCurrentEpoch_lt v.abs
  have next := next_toNat v.abs
  have previous := getPreviousEpoch_toNat v.abs
  obtain ⟨early, late⟩ := recent
  have one : (1 : UInt64).toNat = 1 := rfl
  have sum : addChecked (u64 epoch) 1 = .ok (u64 epoch + 1) := addChecked_of_lt (by omega)
  have sumv : (u64 epoch + 1).toNat = (u64 epoch).toNat + 1 := by rw [toNat_add_of_lt (by omega)]; rfl
  by_cases same : u64 epoch = getCurrentEpoch v.abs
  · exact ⟨.Current, by simp only [RelativeEpoch.from_epoch, lh, same, ↓reduceIte], same.symm⟩
  · have differ : (u64 epoch).toNat ≠ (getCurrentEpoch v.abs).toNat := fun e => same (UInt64.toNat_inj.mp e)
    by_cases before : u64 epoch + 1 = getCurrentEpoch v.abs
    · refine ⟨.Previous, by simp only [RelativeEpoch.from_epoch, lh, same, sum, before, ↓reduceIte, u64_toU64], ?_⟩
      refine UInt64.toNat_inj.mp ?_
      have := congrArg UInt64.toNat before
      simp only [epochOf]; omega
    · have after : u64 epoch = getCurrentEpoch v.abs + 1 := UInt64.toNat_inj.mp (by
        have : (u64 epoch + 1).toNat ≠ (getCurrentEpoch v.abs).toNat := fun e => before (UInt64.toNat_inj.mp e)
        omega)
      refine ⟨.Next, ?_, after.symm⟩
      rw [after] at same sum before
      simp only [RelativeEpoch.from_epoch, lh, after, same, sum, before, one_more, ↓reduceIte, u64_toU64, decide_false,
        Bool.false_eq_true]

/-- It is an error for any other epoch. -/
theorem relative_epoch_from_epoch_err (v : View f) (epoch : types.core.slot_epoch.Epoch) (other : ¬ RecentEpoch v.abs (u64 epoch)) :
    ∃ e, RelativeEpoch.from_epoch v.currentEpoch epoch = ok (.Err e) := by
  have next := next_toNat v.abs
  have previous := getPreviousEpoch_toNat v.abs
  have same : ¬ (u64 epoch = getCurrentEpoch v.abs) := fun e => other (by rw [e]; exact ⟨by omega, by omega⟩)
  cases sum : addChecked (u64 epoch) 1 with
  | error e =>
    obtain ⟨e', failed⟩ := checked_error e
    simp only [RelativeEpoch.from_epoch, lh, same, sum, failed, ↓reduceIte]
    exact ⟨_, rfl⟩
  | ok total =>
    obtain ⟨-, value⟩ := addChecked_ok_iff.mp sum
    rw [UInt64.toNat_one] at value
    have before : ¬ (total = getCurrentEpoch v.abs) := fun e => other (by
      rw [e] at value; exact ⟨by omega, by omega⟩)
    have after : ¬ (u64 epoch = getCurrentEpoch v.abs + 1) := fun e => other (by rw [e]; exact ⟨by omega, by omega⟩)
    simp only [RelativeEpoch.from_epoch, lh, same, sum, before, one_more, after, ↓reduceIte, u64_toU64]
    split <;> exact ⟨_, rfl⟩

/-! ## The cache of a relative epoch -/

/-- The cache at a place of the state. -/
theorem Committees.committee_cache_at_index_ok (v : View f) {i : Usize} {cache : alloc.rcs.arc.Arc CommitteeCache}
    (place : v.committee_caches.val[i.val]? = some cache) :
    BeaconState.committee_cache_at_index v.state i = ok (.Ok cache) := by
  simp only [BeaconState.committee_cache_at_index, lh, core.slice.Slice.get, core.slice.index.Usize.get,
    show (Array.to_slice v.committee_caches)[i]? = some cache from by simpa using place, core.option.Option.ok_or]

/-- Each relative epoch has a place in the state. -/
theorem Committees.cache_exists (v : View f) (relative : RelativeEpoch) :
    ∃ cache, v.committee_caches.val[placeOf relative]? = some cache :=
  ⟨_, List.getElem?_eq_getElem (by have := placeOf_lt relative; simpa using this)⟩

/-- `is_initialized_at` compares the epoch of the cache. -/
theorem Committees.is_initialized_eq (cache : CommitteeCache) (epoch : Epoch) :
    CommitteeCache.is_initialized_at cache (toU64 epoch) = ok (decide (cache.initialized_epoch = some (toU64 epoch))) := by
  cases h : cache.initialized_epoch with
  | none => simp only [CommitteeCache.is_initialized_at, h, core.option.Option.Insts.CoreCmpPartialEqOption.eq]; rfl
  | some e =>
    simp only [CommitteeCache.is_initialized_at, h, core.option.Option.Insts.CoreCmpPartialEqOption.eq, lh]
    exact congrArg ok (decide_eq_decide.mpr ⟨fun e => by rw [u64_injective e], fun e => by rw [Option.some.inj e]⟩)

/-- The code returns the cache of a relative epoch when it is built. -/
theorem committee_cache_ok (v : View f) (caches : CachesOk v) (relative : RelativeEpoch) (built : CommitteesBuilt v relative) :
    ∃ cache, BeaconState.committee_cache v.state relative = ok (.Ok cache) ∧
      CacheFor v.abs (epochOf v.abs relative) cache.value := by
  obtain ⟨cache, place, epoch⟩ := built
  obtain ⟨i, at_, value⟩ := committee_cache_index_ok relative
  refine ⟨cache, ?_, caches.cacheFor place epoch⟩
  rw [← value] at place
  simp only [BeaconState.committee_cache, at_, committee_cache_at_index_ok v place, lh, into_epoch_eq, is_initialized_eq,
    epoch, ↓reduceIte]

/-- An error when it is not built. -/
theorem committee_cache_err (v : View f) (relative : RelativeEpoch) (missing : ¬ CommitteesBuilt v relative) :
    ∃ e, BeaconState.committee_cache v.state relative = ok (.Err e) := by
  obtain ⟨i, at_, value⟩ := committee_cache_index_ok relative
  obtain ⟨cache, place⟩ := cache_exists v relative
  have other : ¬ (cache.value.initialized_epoch = some (toU64 (epochOf v.abs relative))) := fun e => missing ⟨cache, place, e⟩
  rw [← value] at place
  simp only [BeaconState.committee_cache, at_, committee_cache_at_index_ok v place, lh, into_epoch_eq, is_initialized_eq,
    other, ↓reduceIte]
  exact ⟨_, rfl⟩

/-! ## The cache of the epoch of a slot -/

/-- The relative epoch of a slot, and its cache. -/
theorem Committees.cache_of_slot (v : View f) (caches : CachesOk v) (slot : types.core.slot_epoch.Slot)
    (recent : RecentEpoch v.abs (computeEpochAtSlot Preset.mainnet (u64 slot)))
    (built : ∀ relative, epochOf v.abs relative = computeEpochAtSlot Preset.mainnet (u64 slot) → CommitteesBuilt v relative) :
    ∃ relative cache,
      RelativeEpoch.from_epoch v.currentEpoch (toU64 (computeEpochAtSlot Preset.mainnet (u64 slot))) = ok (.Ok relative) ∧
      BeaconState.committee_cache v.state relative = ok (.Ok cache) ∧
      CacheFor v.abs (computeEpochAtSlot Preset.mainnet (u64 slot)) cache.value := by
  obtain ⟨relative, named, same⟩ := relative_epoch_from_epoch_ok v (toU64 (computeEpochAtSlot Preset.mainnet (u64 slot)))
    (by rw [u64_toU64]; exact recent)
  rw [u64_toU64] at same
  obtain ⟨cache, run, holds⟩ := committee_cache_ok v caches relative (built relative same)
  exact ⟨relative, cache, named, run, same ▸ holds⟩

/-- The same for the epoch of a slot. `built_of_attestable` gives `built` for the previous and the current epoch. -/
theorem committee_cache_at_slot_ok (v : View f) (caches : CachesOk v) (slot : types.core.slot_epoch.Slot)
    (recent : RecentEpoch v.abs (computeEpochAtSlot Preset.mainnet (u64 slot)))
    (built : ∀ relative, epochOf v.abs relative = computeEpochAtSlot Preset.mainnet (u64 slot) → CommitteesBuilt v relative) :
    ∃ cache, BeaconState.committee_cache_at_slot v.state slot = ok (.Ok cache) ∧
      CacheFor v.abs (computeEpochAtSlot Preset.mainnet (u64 slot)) cache.value := by
  obtain ⟨relative, cache, named, run, holds⟩ := cache_of_slot v caches slot recent built
  exact ⟨cache, by simp only [BeaconState.committee_cache_at_slot, lh, named, run], holds⟩

/-- An error for the slot of an epoch that is not recent. -/
theorem committee_cache_at_slot_far (v : View f) (slot : types.core.slot_epoch.Slot)
    (far : ¬ RecentEpoch v.abs (computeEpochAtSlot Preset.mainnet (u64 slot))) :
    ∃ e, BeaconState.committee_cache_at_slot v.state slot = ok (.Err e) := by
  obtain ⟨e, failed⟩ := relative_epoch_from_epoch_err v (toU64 (computeEpochAtSlot Preset.mainnet (u64 slot)))
    (by rw [u64_toU64]; exact far)
  simp only [BeaconState.committee_cache_at_slot, lh, failed]
  exact ⟨_, rfl⟩

/-! ## Committees -/

/-- The committee of the spec. The spec cuts a committee for an index past the number of committees of a
slot too, and its callers check the index. Lighthouse returns an error for it. -/
theorem get_beacon_committee_ok (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (slot : types.core.slot_epoch.Slot) (i : U64)
    (recent : RecentEpoch v.abs (computeEpochAtSlot Preset.mainnet (u64 slot)))
    (built : ∀ relative, epochOf v.abs relative = computeEpochAtSlot Preset.mainnet (u64 slot) → CommitteesBuilt v relative)
    (inside : u64 i < getCommitteeCountPerSlot v.abs (computeEpochAtSlot Preset.mainnet (u64 slot))) :
    ∃ committee, BeaconState.get_beacon_committee v.state slot i = ok (.Ok ⟨slot, i, committee⟩) ∧
      getBeaconCommittee v.abs (u64 slot) (u64 i) = .ok (committee.val.map index).toArray := by
  obtain ⟨relative, cache, named, run, holds⟩ := cache_of_slot v caches slot recent built
  obtain ⟨committee, read, same⟩ := holds.get_beacon_committee_ok setting slot i rfl inside
  exact ⟨committee, by simp only [BeaconState.get_beacon_committee, lh, named, run, read, core.option.Option.ok_or], same⟩

/-- An error for an index past the number of committees. -/
theorem get_beacon_committee_err (v : View f) (caches : CachesOk v)
    (slot : types.core.slot_epoch.Slot) (i : U64)
    (recent : RecentEpoch v.abs (computeEpochAtSlot Preset.mainnet (u64 slot)))
    (built : ∀ relative, epochOf v.abs relative = computeEpochAtSlot Preset.mainnet (u64 slot) → CommitteesBuilt v relative)
    (outside : getCommitteeCountPerSlot v.abs (computeEpochAtSlot Preset.mainnet (u64 slot)) ≤ u64 i) :
    ∃ e, BeaconState.get_beacon_committee v.state slot i = ok (.Err e) := by
  obtain ⟨relative, cache, named, run, holds⟩ := cache_of_slot v caches slot recent built
  have read := holds.get_beacon_committee_none slot i (.inr outside)
  exact ⟨_, by simp only [BeaconState.get_beacon_committee, lh, named, run, read, core.option.Option.ok_or]; rfl⟩

/-- An error for the slot of an epoch that is not recent, built or not. -/
theorem get_beacon_committee_far (v : View f) (slot : types.core.slot_epoch.Slot) (i : U64)
    (far : ¬ RecentEpoch v.abs (computeEpochAtSlot Preset.mainnet (u64 slot))) :
    ∃ e, BeaconState.get_beacon_committee v.state slot i = ok (.Err e) := by
  obtain ⟨e, failed⟩ := relative_epoch_from_epoch_err v (toU64 (computeEpochAtSlot Preset.mainnet (u64 slot)))
    (by rw [u64_toU64]; exact far)
  simp only [BeaconState.get_beacon_committee, lh, failed]
  exact ⟨_, rfl⟩

/-- All the committees of a slot, in the order of their indices. -/
theorem get_beacon_committees_at_slot_ok (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (slot : types.core.slot_epoch.Slot)
    (recent : RecentEpoch v.abs (computeEpochAtSlot Preset.mainnet (u64 slot)))
    (built : ∀ relative, epochOf v.abs relative = computeEpochAtSlot Preset.mainnet (u64 slot) → CommitteesBuilt v relative) :
    ∃ committees, BeaconState.get_beacon_committees_at_slot v.state slot = ok (.Ok committees) ∧
      committees.val.length = (getCommitteeCountPerSlot v.abs (computeEpochAtSlot Preset.mainnet (u64 slot))).toNat ∧
      ∀ (i : Nat) committee, committees.val[i]? = some committee →
        committee.slot = slot ∧ committee.index.val = i ∧
        getBeaconCommittee v.abs (u64 slot) (u64 committee.index) = .ok (committee.committee.val.map index).toArray := by
  obtain ⟨cache, run, holds⟩ := committee_cache_at_slot_ok v caches slot recent built
  obtain ⟨committees, read, all⟩ := holds.get_beacon_committees_at_slot_ok setting slot rfl
  exact ⟨committees, by simp only [BeaconState.get_beacon_committees_at_slot, run, lh, read], all⟩

/-- An error for the slot of an epoch that is not recent. -/
theorem get_beacon_committees_at_slot_far (v : View f) (slot : types.core.slot_epoch.Slot)
    (far : ¬ RecentEpoch v.abs (computeEpochAtSlot Preset.mainnet (u64 slot))) :
    ∃ e, BeaconState.get_beacon_committees_at_slot v.state slot = ok (.Err e) := by
  obtain ⟨e, run⟩ := committee_cache_at_slot_far v slot far
  exact ⟨_, by simp only [BeaconState.get_beacon_committees_at_slot, run, lh]; rfl⟩

theorem get_committee_count_at_slot_ok (v : View f) (caches : CachesOk v) (slot : types.core.slot_epoch.Slot)
    (recent : RecentEpoch v.abs (computeEpochAtSlot Preset.mainnet (u64 slot)))
    (built : ∀ relative, epochOf v.abs relative = computeEpochAtSlot Preset.mainnet (u64 slot) → CommitteesBuilt v relative) :
    BeaconState.get_committee_count_at_slot v.state slot =
      ok (.Ok (toU64 (getCommitteeCountPerSlot v.abs (computeEpochAtSlot Preset.mainnet (u64 slot))))) := by
  obtain ⟨cache, run, holds⟩ := committee_cache_at_slot_ok v caches slot recent built
  simp only [BeaconState.get_committee_count_at_slot, run, lh, CommitteeCache.impl.committees_per_slot, ← holds.count,
    toU64_u64]

end LeanLh.Refines
