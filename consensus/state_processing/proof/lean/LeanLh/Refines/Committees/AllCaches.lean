module

public import LeanLh.Refines.Committees.BuildCaches

/-!
# The three committee caches together

`build_all_committee_caches` builds the three caches. `advance_caches` moves them at the end of an epoch.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs Hashing Committees
open types.state.beacon_state types.core.relative_epoch types.state.committee_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem build_all_committee_caches_ok (setting : Setting spec config) (v : View f) (fits : RegistryFits v.abs) :
    ∃ w, BeaconState.build_all_committee_caches v.state spec = ok (.Ok (), View.state w) ∧
      BuildsFrom v w ∧ (∀ relative, CommitteesBuilt w relative) ∧
      (v.total_active_balance = none ∨ TotalBuilt v → TotalBuilt w) := by
  obtain ⟨a, runA, fromV, previous, -, -, keptA⟩ := build_committee_cache_total setting v fits .Previous
  obtain ⟨b, runB, fromA, current, total, -⟩ := build_committee_cache_ok setting a (by rw [fromV.abs]; exact fits) .Current
  obtain ⟨w, runW, fromB, next, -, -⟩ := build_committee_cache_ok setting b
    (by rw [fromA.abs, fromV.abs]; exact fits) .Next
  refine ⟨w, by simp only [BeaconState.build_all_committee_caches, runA, runB, runW, lh], (fromV.trans fromA).trans fromB,
    fun relative => ?_, fun h => fromB.total (total rfl ?_)⟩
  · cases relative with
    | Previous => exact fromB.built _ (fromA.built _ previous)
    | Current => exact fromB.built _ current
    | Next => exact next
  · exact h.imp (keptA (by simp)).trans fromV.total

/-- `set_committee_cache` writes one cache. -/
theorem set_committee_cache_ok (v : View f) (relative : RelativeEpoch) (cache : alloc.rcs.arc.Arc CommitteeCache)
    (holds : CacheFor v.abs (epochOf v.abs relative) cache.value) :
    ∃ w, BeaconState.set_committee_cache v.state relative cache = ok (.Ok (), View.state w) ∧
      BuildsFrom v w ∧ CommitteesBuilt w relative ∧ w.total_active_balance = v.total_active_balance := by
  obtain ⟨i, at_, value⟩ := committee_cache_index_ok relative
  obtain ⟨old, back, borrowed, written⟩ := committee_cache_at_index_mut_ok v i (by rw [value]; exact placeOf_lt relative)
  obtain ⟨builds, built⟩ := putCache_builds value holds
  exact ⟨putCache v i cache, by simp only [BeaconState.set_committee_cache, lh, at_, borrowed, written], builds, built, rfl⟩

/-! ## The next epoch -/

/-- The empty cache is for no epoch. -/
theorem Committees.default_cache_ok :
    ∃ cache, CommitteeCache.Insts.CoreDefaultDefault.default = ok cache ∧ cache.initialized_epoch = none := by
  simp only [CommitteeCache.Insts.CoreDefaultDefault.default, core.option.Option.Insts.CoreDefaultDefault.default,
    alloc.vec.Vec.Insts.CoreDefaultDefault.default, bind_ok]
  refine ⟨_, rfl, ?_⟩
  rfl

/-- `rotate_left(1)` on the three caches. -/
theorem Committees.rotate_caches {T : Type} (caches : Array T 3#usize) :
    ∃ turned, core.slice.Slice.rotate_left (Array.to_slice caches) 1#usize = ok turned ∧
      (caches.from_slice turned).val = caches.val.drop 1 ++ caches.val.take 1 := by
  have size : caches.val.length = 3 := by simp
  refine ⟨_, ite_eq_left ?_, ?_⟩
  · rw [to_slice_val, size]; decide
  · rw [Array.from_slice_val]
    · simp
    · simp

/-- An empty cache is right for each state. -/
theorem Committees.empty_ok {fork : Fork} (t : BeaconState Preset.mainnet fork) {cache : CommitteeCache}
    (empty : cache.initialized_epoch = none) : CommitteesOk t cache := by
  intro epoch initialized
  simp [empty] at initialized

/-- `advance_caches` moves each cache one place back and leaves an empty cache for the next epoch.

The slot is still the old one, so `CachesOk` holds of the old epoch. `CommitteesOk.of_same` moves it on. -/
theorem advance_caches_ok (v : View f) :
    ∃ w caches, BeaconState.advance_caches v.state = ok (.Ok (), View.state w) ∧
      w = { v with committee_caches := caches } ∧ (CachesOk v → CachesOk w) ∧
      caches.val[0]? = v.committee_caches.val[1]? ∧ caches.val[1]? = v.committee_caches.val[2]? ∧
      ∃ empty, caches.val[2]? = some empty ∧ empty.value.initialized_epoch = none := by
  have size : v.committee_caches.val.length = 3 := by simp
  obtain ⟨cache, default_, none_⟩ := default_cache_ok
  obtain ⟨turned, rotated, values⟩ := rotate_caches v.committee_caches
  obtain ⟨i, at_, value⟩ := committee_cache_index_ok .Next
  replace value : i.val = 2 := value
  let u : View f := { v with committee_caches := v.committee_caches.from_slice turned }
  obtain ⟨old, back, borrowed, written⟩ := committee_cache_at_index_mut_ok u i (by omega)
  have entry (j : Nat) (low : j < 2) : (putCache u i ⟨cache⟩).committee_caches.val[j]? = v.committee_caches.val[j + 1]? := by
    rw [putCache_at u i _ _ (by omega), ite_eq_right (by omega)]
    show (v.committee_caches.from_slice turned).val[j]? = _
    rw [values, List.getElem?_append_left (by simp [size]; omega), List.getElem?_drop, Nat.add_comm]
  have last : (putCache u i ⟨cache⟩).committee_caches.val[2]? = some ⟨cache⟩ := by
    rw [putCache_at u i _ _ (by omega), ite_eq_left value.symm]
  refine ⟨putCache u i ⟨cache⟩, _, ?_, rfl, fun h => ?_, entry 0 (by omega), entry 1 (by omega), _, last, none_⟩
  · simp only [BeaconState.advance_caches, lh, Array.to_slice_mut, rotated, at_, default_, alloc.rcs.arc.Arc.new]
    rw [borrowed]
    simp only [lh, written]
  · refine h.with_committees (total := v.total_active_balance) (fun c member => ?_) h.total
    obtain ⟨j, place⟩ := List.getElem?_of_mem member
    have low : j < 3 := by
      have := (List.getElem?_eq_some_iff.mp place).1
      simpa using this
    by_cases two : j = 2
    · subst two
      obtain rfl := Option.some.inj (last.symm.trans place)
      exact empty_ok _ none_
    · exact h.committees c (List.mem_of_getElem? ((entry j (by omega)).symm.trans place))

/-- A cache of `t` is right for a later state `t'` that has the same shuffles. -/
theorem CommitteesOk.of_same {fork fork' : Fork} {t : BeaconState Preset.mainnet fork} {t' : BeaconState Preset.mainnet fork'}
    {cache : CommitteeCache} (h : CommitteesOk t cache) (later : (getCurrentEpoch t).toNat ≤ (getCurrentEpoch t').toNat)
    (same : ∀ epoch, (getPreviousEpoch t').toNat ≤ epoch.toNat → epoch.toNat ≤ (getCurrentEpoch t).toNat + 1 →
      attesterShuffle t' epoch = attesterShuffle t epoch ∧
        getCommitteeCountPerSlot t' epoch = getCommitteeCountPerSlot t epoch) : CommitteesOk t' cache := by
  intro epoch initialized
  obtain ⟨near, holds⟩ := h epoch initialized
  have bound : epoch.val ≤ (getCurrentEpoch t).toNat + 1 := near
  refine ⟨show epoch.val ≤ _ from by omega, fun used => ?_⟩
  obtain ⟨slots, count, shuffle⟩ := holds (by
    have := getPreviousEpoch_toNat t
    have := getPreviousEpoch_toNat t'
    omega)
  obtain ⟨shuffles, counts⟩ := same (u64 epoch) used bound
  exact ⟨slots, count.trans counts.symm, by rw [shuffles]; exact shuffle⟩

end LeanLh.Refines
