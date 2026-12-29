module

public import LeanLh.Refines.Epochs
public import LeanLh.Refines.Balances
public import LeanLh.Refines.Hashing
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Transition.Committees

/-!
# Committees: the definitions

- `epochOf` is the epoch that a relative epoch names, and `placeOf` the place of its cache in the state.
- `ActiveFits` and `RegistryFits` are the bounds that the caches need. The spec does not have them.
- `CacheFor` says what a committee cache holds for one epoch. `CommitteesOk` gives it for a recent epoch.
- `CommitteesBuilt` and `TotalBuilt` say that a cache of the state is built.
- `BuildsFrom` relates the state before and after a step that only builds caches.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open lean_entry LeanLh.StateAbs

variable {fork : Base.Fork} {f : Live}

/-- The epoch of a state that a relative epoch names. -/
def epochOf (t : BeaconState Preset.mainnet fork) : types.core.relative_epoch.RelativeEpoch → Epoch
  | .Previous => getPreviousEpoch t
  | .Current => getCurrentEpoch t
  | .Next => getCurrentEpoch t + 1

/-- The place of the cache of a relative epoch among the caches of the state. -/
def placeOf : types.core.relative_epoch.RelativeEpoch → Nat
  | .Previous => 0
  | .Current => 1
  | .Next => 2

/-- The number of validators active in an epoch is one that Lighthouse can shuffle.

Lighthouse returns an error for an epoch with no active validator, and above `2^24` of them. -/
structure ActiveFits (t : BeaconState Preset.mainnet fork) (epoch : Epoch) : Prop where
  some : 0 < (getActiveValidatorIndices t epoch).length
  few : (getActiveValidatorIndices t epoch).length ≤ 2 ^ 24

/-- What the caches of the committees and of the total active balance need of a state. -/
structure RegistryFits (t : BeaconState Preset.mainnet fork) : Prop where
  registry : t.RegistryWithinLimit
  active : ∀ relative, ActiveFits t (epochOf t relative)
  total : activeSum t.validators.data.toList (getCurrentEpoch t) < 2 ^ 64

/-- A committee cache holds the spec's shuffle of an epoch. -/
structure CacheFor (t : BeaconState Preset.mainnet fork) (epoch : Epoch)
    (cache : types.state.committee_cache.CommitteeCache) : Prop where
  key : cache.initialized_epoch = some (toU64 epoch)
  slots : cache.slots_per_epoch.val = 32
  count : u64 cache.committees_per_slot = getCommitteeCountPerSlot t epoch
  shuffle : ∃ active positions, attesterShuffle t epoch = .ok (active, positions) ∧
    cache.shuffling.val.map (·.val) =
      positions.toList.map (fun position => (active.getD position.toNat 0).toNat)

/-- The committee cache of a relative epoch is built. -/
def CommitteesBuilt (v : View f) (relative : types.core.relative_epoch.RelativeEpoch) : Prop :=
  ∃ cache, v.committee_caches.val[placeOf relative]? = some cache ∧
    cache.value.initialized_epoch = some (toU64 (epochOf v.abs relative))

/-- The total active balance of the current epoch is built. -/
def TotalBuilt (v : View f) : Prop := ∃ balance, v.total_active_balance = some (v.currentEpoch, balance)

/-- An epoch that has a cache in the state: the previous, the current or the next one. -/
def RecentEpoch (t : BeaconState Preset.mainnet fork) (epoch : Epoch) : Prop :=
  (getPreviousEpoch t).toNat ≤ epoch.toNat ∧ epoch.toNat ≤ (getCurrentEpoch t).toNat + 1

/-- `w` is `v` after a step that only builds committee caches and the total active balance. -/
structure BuildsFrom (v w : View f) : Prop where
  same : ∃ caches total, w = { v with committee_caches := caches, total_active_balance := total }
  caches : CachesOk v → CachesOk w
  built : ∀ relative, CommitteesBuilt v relative → CommitteesBuilt w relative
  total : TotalBuilt v → TotalBuilt w

/-! ## Epochs -/

theorem getCurrentEpoch_lt (t : BeaconState Preset.mainnet fork) : (getCurrentEpoch t).toNat < 2 ^ 59 := by
  have := t.slot.toNat_lt
  simp only [getCurrentEpoch, computeEpochAtSlot, UInt64.toNat_div, slots_per_epoch_toNat]
  omega

theorem getPreviousEpoch_toNat (t : BeaconState Preset.mainnet fork) :
    (getPreviousEpoch t).toNat = (getCurrentEpoch t).toNat - 1 := by
  rw [getPreviousEpoch, saturatingSub_toNat]; rfl

theorem next_toNat (t : BeaconState Preset.mainnet fork) :
    (getCurrentEpoch t + 1).toNat = (getCurrentEpoch t).toNat + 1 := by
  have := getCurrentEpoch_lt t
  rw [UInt64.toNat_add, Nat.mod_eq_of_lt (by simp only [UInt64.toNat_one]; omega)]; rfl

theorem recent_epochOf (t : BeaconState Preset.mainnet fork) (relative) : RecentEpoch t (epochOf t relative) := by
  have := getPreviousEpoch_toNat t
  have := next_toNat t
  cases relative <;> simp only [RecentEpoch, epochOf] <;> omega

/-- Every recent epoch has a relative epoch. -/
theorem RecentEpoch.relative {t : BeaconState Preset.mainnet fork} {epoch : Epoch} (recent : RecentEpoch t epoch) :
    ∃ relative, epochOf t relative = epoch := by
  have := getPreviousEpoch_toNat t
  have := next_toNat t
  obtain ⟨low, high⟩ := recent
  by_cases same : epoch.toNat = (getCurrentEpoch t).toNat
  · exact ⟨.Current, UInt64.toNat_inj.mp same.symm⟩
  · by_cases later : (getCurrentEpoch t).toNat < epoch.toNat
    · exact ⟨.Next, UInt64.toNat_inj.mp (by simp only [epochOf]; omega)⟩
    · exact ⟨.Previous, UInt64.toNat_inj.mp (by simp only [epochOf]; omega)⟩

/-- The previous and the current cache serve the slots of the previous and of the current epoch. -/
theorem built_of_attestable {v : View f} {epoch : Epoch} (previous : CommitteesBuilt v .Previous)
    (current : CommitteesBuilt v .Current) (attestable : epoch = getPreviousEpoch v.abs ∨ epoch = getCurrentEpoch v.abs) :
    ∀ relative, epochOf v.abs relative = epoch → CommitteesBuilt v relative := by
  intro relative same
  cases relative with
  | Previous => exact previous
  | Current => exact current
  | Next =>
    have := getPreviousEpoch_toNat v.abs
    have := next_toNat v.abs
    have := congrArg UInt64.toNat same
    simp only [epochOf] at this
    rcases attestable with rfl | rfl <;> omega

/-! ## Caches -/

theorem CommitteesOk.cacheFor {t : BeaconState Preset.mainnet fork} {cache : types.state.committee_cache.CommitteeCache}
    (h : CommitteesOk t cache) {epoch : Epoch} (built : cache.initialized_epoch = some (toU64 epoch))
    (recent : (getPreviousEpoch t).toNat ≤ epoch.toNat) : CacheFor t epoch cache := by
  obtain ⟨slots, count, shuffle⟩ := (h _ built).2 recent
  exact ⟨built, slots, count, shuffle⟩

theorem CacheFor.committeesOk {t : BeaconState Preset.mainnet fork} {cache : types.state.committee_cache.CommitteeCache}
    {epoch : Epoch} (h : CacheFor t epoch cache) (near : NotAhead t epoch) : CommitteesOk t cache := by
  intro e built
  obtain rfl : toU64 epoch = e := Option.some.inj (h.key.symm.trans built)
  exact ⟨near, fun _ => ⟨h.slots, h.count, h.shuffle⟩⟩

/-- A cache of the state that is built holds the committees of its epoch. -/
theorem CachesOk.cacheFor {v : View f} (h : CachesOk v) {relative : types.core.relative_epoch.RelativeEpoch}
    {cache : alloc.rcs.arc.Arc types.state.committee_cache.CommitteeCache}
    (place : v.committee_caches.val[placeOf relative]? = some cache)
    (built : cache.value.initialized_epoch = some (toU64 (epochOf v.abs relative))) :
    CacheFor v.abs (epochOf v.abs relative) cache.value :=
  (h.committees cache (List.mem_of_getElem? place)).cacheFor built (recent_epochOf v.abs relative).1

/-! ## Steps that build caches -/

theorem abs_with_caches (v : View f) (caches total) :
    ({ v with committee_caches := caches, total_active_balance := total } : View f).abs = v.abs := by
  cases f <;> rfl

theorem CachesOk.with_committees {v : View f} (h : CachesOk v) {caches total}
    (committees : ∀ cache ∈ caches.val, CommitteesOk v.abs cache.value) (balance : TotalOk v.abs total) :
    CachesOk { v with committee_caches := caches, total_active_balance := total } := by
  cases f <;> exact ⟨balance, committees, h.progressive, h.pubkeys, h.exits, h.slashed, h.epoch⟩

namespace BuildsFrom

theorem abs {v w : View f} (h : BuildsFrom v w) : w.abs = v.abs := by
  obtain ⟨caches, total, rfl⟩ := h.same
  exact abs_with_caches v caches total

theorem refl (v : View f) : BuildsFrom v v := ⟨⟨_, _, rfl⟩, id, fun _ => id, id⟩

theorem trans {u v w : View f} (one : BuildsFrom u v) (two : BuildsFrom v w) : BuildsFrom u w := by
  refine ⟨?_, two.caches ∘ one.caches, fun relative => two.built relative ∘ one.built relative, two.total ∘ one.total⟩
  obtain ⟨caches, total, rfl⟩ := one.same
  obtain ⟨caches', total', rfl⟩ := two.same
  exact ⟨caches', total', rfl⟩

end BuildsFrom

end LeanLh.Refines
