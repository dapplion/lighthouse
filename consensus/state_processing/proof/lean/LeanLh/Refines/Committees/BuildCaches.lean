module

public import LeanLh.Refines.Committees.CacheInit
public import LeanLh.Refines.Committees.StateCaches
public import LeanLh.Refines.Committees.Totals

/-!
# Building the caches of the state

`build_committee_cache` builds the cache of an epoch when it is missing, and the total active balance with the
cache of the current epoch when there is no total.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs Hashing Committees
open types.state.beacon_state types.core.relative_epoch types.state.committee_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## Writing one cache -/

namespace Committees

/-- The view with another cache at one place. -/
def putCache (v : View f) (i : Usize) (cache : alloc.rcs.arc.Arc CommitteeCache) : View f :=
  { v with committee_caches := v.committee_caches.set i cache }

theorem putCache_at (v : View f) (i : Usize) (cache) (j : Nat) (low : i.val < 3) :
    (putCache v i cache).committee_caches.val[j]? = if j = i.val then some cache else v.committee_caches.val[j]? := by
  have size : v.committee_caches.val.length = 3 := by simp
  show (v.committee_caches.set i cache).val[j]? = _
  rw [Array.set_val_eq, List.getElem?_set]
  by_cases same : i.val = j
  · simp only [same, ↓reduceIte]
    exact ite_eq_left (by omega)
  · simp only [same, Ne.symm same, ↓reduceIte]

theorem set_opt_some {α : Type} (l : List α) (i : Nat) (x : α) : l.set_opt i (some x) = l.set i x := by
  induction l generalizing i with
  | nil => simp
  | cons y l ih => cases i <;> simp [ih]

theorem putCache_abs (v : View f) (i : Usize) (cache) : (putCache v i cache).abs = v.abs :=
  abs_with_caches v _ v.total_active_balance

/-- `&mut self.committee_caches[i]`. -/
theorem committee_cache_at_index_mut_ok (v : View f) (i : Usize) (low : i.val < 3) :
    ∃ old back, BeaconState.committee_cache_at_index_mut v.state i = ok (.Ok old, back) ∧
      ∀ cache, back (.Ok cache) = (putCache v i cache).state := by
  obtain ⟨old, place⟩ : ∃ old, v.committee_caches.val[i.val]? = some old :=
    ⟨_, List.getElem?_eq_getElem (by simpa using low)⟩
  simp only [BeaconState.committee_cache_at_index_mut, lh, Array.to_slice_mut, core.slice.Slice.get_mut,
    show (Array.to_slice v.committee_caches)[i]? = some old from by simpa using place,
    core.option.Option.ok_or.ok_or_at_mut]
  refine ⟨old, _, rfl, fun cache => ?_⟩
  have same : v.committee_caches.from_slice ((Array.to_slice v.committee_caches).set_opt i (some cache)) =
      v.committee_caches.set i cache := by
    apply Aeneas.Std.Array.ext
    rw [Array.from_slice_val _ _ (by simp), Slice.set_opt_val_eq, Array.set_val_eq, to_slice_val]
    exact set_opt_some ..
  simp only [same, putCache]

theorem placeOf_injective {a b : RelativeEpoch} (h : placeOf a = placeOf b) : a = b := by
  cases a <;> cases b <;> first | rfl | exact absurd h (by decide)

/-- Writing the right cache for a relative epoch builds it. -/
theorem putCache_builds {v : View f} {relative : RelativeEpoch} {i : Usize} (at_ : i.val = placeOf relative)
    {cache : alloc.rcs.arc.Arc CommitteeCache} (holds : CacheFor v.abs (epochOf v.abs relative) cache.value) :
    BuildsFrom v (putCache v i cache) ∧ CommitteesBuilt (putCache v i cache) relative := by
  have low := placeOf_lt relative
  have here : CommitteesBuilt (putCache v i cache) relative :=
    ⟨cache, by rw [putCache_at v i cache _ (by omega), ite_eq_left at_.symm], by rw [putCache_abs]; exact holds.key⟩
  refine ⟨⟨⟨_, v.total_active_balance, rfl⟩, fun h => ?_, ?_, ?_⟩, here⟩
  · refine h.with_committees (total := v.total_active_balance) (fun c member => ?_) h.total
    obtain ⟨j, place⟩ := List.getElem?_of_mem member
    rw [show (v.committee_caches.set i cache).val[j]? = _ from putCache_at v i cache j (by omega)] at place
    split at place
    · obtain rfl := Option.some.inj place
      exact holds.committeesOk (recent_epochOf v.abs relative).2
    · exact h.committees c (List.mem_of_getElem? place)
  · rintro other ⟨c, place, epoch⟩
    by_cases same : other = relative
    · exact same ▸ here
    · have apart : ¬ (placeOf other = i.val) := fun e => same (placeOf_injective (e.trans at_))
      exact ⟨c, by rw [putCache_at v i cache _ (by omega), ite_eq_right apart, place], by rw [putCache_abs]; exact epoch⟩
  · rintro ⟨balance, cached⟩
    exact ⟨balance, by simp only [View.currentEpoch, putCache_abs]; exact cached⟩

end Committees

/-! ## Building one cache -/

/-- `force_build_committee_cache` builds the cache of the epoch again, and changes nothing else. -/
theorem force_build_committee_cache_ok (setting : Setting spec config) (v : View f)
    (registry : v.abs.RegistryWithinLimit) (relative : RelativeEpoch) (fits : ActiveFits v.abs (epochOf v.abs relative)) :
    ∃ w, BeaconState.force_build_committee_cache v.state relative spec = ok (.Ok (), View.state w) ∧
      BuildsFrom v w ∧ CommitteesBuilt w relative ∧ w.total_active_balance = v.total_active_balance := by
  obtain ⟨i, at_, value⟩ := committee_cache_index_ok relative
  obtain ⟨cache, run, holds⟩ := committee_cache_initialized_ok setting v (toU64 (epochOf v.abs relative)) registry
    (by rw [u64_toU64]; exact recent_epochOf v.abs relative) (by rw [u64_toU64]; exact fits)
  rw [u64_toU64] at holds
  obtain ⟨old, back, borrowed, written⟩ := committee_cache_at_index_mut_ok v i (by rw [value]; exact placeOf_lt relative)
  obtain ⟨builds, built⟩ := putCache_builds value holds
  refine ⟨putCache v i cache, ?_, builds, built, rfl⟩
  simp only [BeaconState.force_build_committee_cache, lh, into_epoch_eq, at_, BeaconState.initialize_committee_cache, run,
    borrowed, written]

theorem Committees.relative_eq (a : RelativeEpoch) :
    RelativeEpoch.Insts.CoreCmpPartialEqRelativeEpoch.eq a .Current =
      ok (match a with | .Current => true | .Previous => false | .Next => false) := by
  cases a <;> simp [RelativeEpoch.Insts.CoreCmpPartialEqRelativeEpoch.eq, RelativeEpoch.read_discriminant]

/-- The last part of `build_committee_cache`: the total of the current epoch, when there is none. -/
theorem Committees.build_total_part (setting : Setting spec config) (v : View f) (relative : RelativeEpoch)
    (small : activeSum v.abs.validators.data.toList (getCurrentEpoch v.abs) < 2 ^ 64) :
    ∃ w, BuildsFrom v w ∧ (relative = .Current → v.total_active_balance = none ∨ TotalBuilt v → TotalBuilt w) ∧
      (v.total_active_balance = none ∨ w.total_active_balance = v.total_active_balance) ∧
      ((v.total_active_balance = none ∧ relative = .Current ∧
          BeaconState.build_total_active_balance_cache v.state spec = ok (.Ok (), w.state)) ∨
        ((v.total_active_balance.isNone = false ∨ relative ≠ .Current) ∧ w = v)) := by
  cases cached : v.total_active_balance with
  | some pair => exact ⟨v, .refl v, fun _ h => h.resolve_left (by simp), .inr cached, .inr ⟨.inl rfl, rfl⟩⟩
  | none =>
    by_cases current : relative = .Current
    · obtain ⟨w, run, builds, built⟩ := build_total_active_balance_cache_ok setting v small
      exact ⟨w, builds, fun _ _ => built, .inl rfl, .inl ⟨rfl, current, run⟩⟩
    · exact ⟨v, .refl v, fun e => absurd e current, .inl rfl, .inr ⟨.inr current, rfl⟩⟩

/-- `build_committee_cache_ok` with one more fact: only the current epoch changes the total active balance. -/
theorem Committees.build_committee_cache_total (setting : Setting spec config) (v : View f) (fits : RegistryFits v.abs)
    (relative : RelativeEpoch) :
    ∃ w, BeaconState.build_committee_cache v.state relative spec = ok (.Ok (), View.state w) ∧
      BuildsFrom v w ∧ CommitteesBuilt w relative ∧
      (relative = .Current → v.total_active_balance = none ∨ TotalBuilt v → TotalBuilt w) ∧
      (v.total_active_balance = none ∨ w.total_active_balance = v.total_active_balance) ∧
      (relative ≠ .Current → w.total_active_balance = v.total_active_balance) := by
  obtain ⟨i, at_, value⟩ := committee_cache_index_ok relative
  obtain ⟨cache, place⟩ := cache_exists v relative
  have place' := place
  rw [← value] at place'
  by_cases built : cache.value.initialized_epoch = some (toU64 (epochOf v.abs relative))
  · obtain ⟨w, builds, total, kept, part⟩ := build_total_part setting v relative fits.total
    refine ⟨w, ?_, builds, builds.built relative ⟨cache, place, built⟩, total, kept, fun other => ?_⟩
    rotate_left
    · rcases part with ⟨-, current, -⟩ | ⟨-, rfl⟩
      · exact absurd current other
      · rfl
    simp only [BeaconState.build_committee_cache, at_, committee_cache_at_index_ok v place', lh, into_epoch_eq,
      is_initialized_eq, built, ↓reduceIte, core.option.Option.is_none]
    rcases part with ⟨none_, rfl, part⟩ | ⟨some_ | other, rfl⟩
    · simp only [none_, Option.isNone_none, ↓reduceIte, relative_eq, bind_ok, part, lh]
    · simp only [some_, Bool.false_eq_true, ↓reduceIte]
    · cases relative with
      | Current => exact absurd rfl other
      | Previous => simp only [relative_eq, bind_ok, Bool.false_eq_true, ↓reduceIte, ite_self]
      | Next => simp only [relative_eq, bind_ok, Bool.false_eq_true, ↓reduceIte, ite_self]
  · obtain ⟨u, run, builds, built', same⟩ := force_build_committee_cache_ok setting v fits.registry relative (fits.active relative)
    obtain ⟨w, builds', total, kept, part⟩ := build_total_part setting u relative (by rw [builds.abs]; exact fits.total)
    rw [same] at total kept
    refine ⟨w, ?_, builds.trans builds', builds'.built relative built',
      fun current h => total current (h.imp_right builds.total), kept, fun other => ?_⟩
    rotate_left
    · rcases part with ⟨-, current, -⟩ | ⟨-, rfl⟩
      · exact absurd current other
      · exact same
    simp only [BeaconState.build_committee_cache, at_, committee_cache_at_index_ok v place', lh, into_epoch_eq,
      is_initialized_eq, built, ↓reduceIte, core.option.Option.is_none, run]
    rcases part with ⟨none_, rfl, part⟩ | ⟨some_ | other, rfl⟩
    · simp only [none_, Option.isNone_none, ↓reduceIte, relative_eq, bind_ok, part, lh]
    · simp only [some_, Bool.false_eq_true, ↓reduceIte]
    · cases relative with
      | Current => exact absurd rfl other
      | Previous => simp only [relative_eq, bind_ok, Bool.false_eq_true, ↓reduceIte, ite_self]
      | Next => simp only [relative_eq, bind_ok, Bool.false_eq_true, ↓reduceIte, ite_self]

/-- `build_committee_cache` never fails on a state with `RegistryFits`. For the current epoch it also builds
the total active balance, but only when there is none: it does not replace the total of an older epoch. -/
theorem build_committee_cache_ok (setting : Setting spec config) (v : View f) (fits : RegistryFits v.abs)
    (relative : RelativeEpoch) :
    ∃ w, BeaconState.build_committee_cache v.state relative spec = ok (.Ok (), View.state w) ∧
      BuildsFrom v w ∧ CommitteesBuilt w relative ∧
      (relative = .Current → v.total_active_balance = none ∨ TotalBuilt v → TotalBuilt w) ∧
      (v.total_active_balance = none ∨ w.total_active_balance = v.total_active_balance) := by
  obtain ⟨w, run, builds, built, total, kept, -⟩ := build_committee_cache_total setting v fits relative
  exact ⟨w, run, builds, built, total, kept⟩

end LeanLh.Refines
