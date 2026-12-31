module

public import LeanLh.Refines.Registry.Basics
public import LeanLh.Refines.Compare
public import LeanLh.Refines.Hashing
import all Aeneas.Std.Core.Cmp

/-!
# Loops over a slice, and pushes on a list of the state
-/

@[expose] public section

namespace LeanLh.Refines.Operations

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs lean_entry

universe u v w

variable {f : Live}

/-! ## Loops over a slice -/

/-- What an iterator over a slice has still to visit. -/
def rest {T : Type} (it : core.slice.iter.Iter T) : List T := it.slice.val.drop it.i

theorem rest_start {T : Type} (s : Slice T) : rest ⟨s, 0⟩ = s.val := rfl

theorem slice_next_nil {T : Type} {it : core.slice.iter.Iter T} (h : rest it = []) :
    core.slice.iter.IteratorSliceIter.next it = ok (none, it) := by
  have done : ¬ it.i < it.slice.len := by
    simpa [rest, List.drop_eq_nil_iff] using h
  simp only [core.slice.iter.IteratorSliceIter.next, done, ↓reduceDIte]

theorem slice_next_cons {T : Type} {it : core.slice.iter.Iter T} {x : T} {xs : List T} (h : rest it = x :: xs) :
    ∃ it', core.slice.iter.IteratorSliceIter.next it = ok (some x, it') ∧ rest it' = xs := by
  have lt : it.i < it.slice.val.length := by
    by_contra out
    rw [rest, List.drop_eq_nil_of_le (by omega)] at h
    cases h
  have more : it.i < it.slice.len := by simpa using lt
  rw [rest, List.drop_eq_getElem_cons lt, List.cons.injEq] at h
  refine ⟨{ it with i := it.i + 1 }, ?_, h.2⟩
  simp only [core.slice.iter.IteratorSliceIter.next, more, ↓reduceDIte]
  exact congrArg (fun y => ok (some y, _)) h.1

theorem into_iter_eq {T : Type} (s : Slice T) :
    SharedSlice.Insts.CoreIterTraitsCollectIntoIteratorSharedIter.into_iter s = ok ⟨s, 0⟩ := rfl

/-- A loop over a slice that changes the state, against the fold of the spec over the same items.

`Inv xs w` holds when `xs` is still to visit. -/
theorem slice_fold_corr {T U E ε : Type}
    {body : core.slice.iter.Iter T → types.state.beacon_state.BeaconState →
      Result (ControlFlow (core.slice.iter.Iter T × types.state.beacon_state.BeaconState)
        (core.result.Result Unit E × types.state.beacon_state.BeaconState))}
    (g : T → U) {step : BeaconState Preset.mainnet f.fork → U → Except ε (BeaconState Preset.mainnet f.fork)}
    (Inv : List T → View f → Prop)
    (done : ∀ it s, rest it = [] → body it s = ok (.done (.Ok (), s)))
    (one : ∀ it x xs v, rest it = x :: xs → Inv (x :: xs) v →
      Corr (body it v.state) (step v.abs (g x))
        (fun c t => ∃ it' w, c = .cont (it', View.state w) ∧ rest it' = xs ∧ w.abs = t ∧ Inv xs w)
        (fun c => ∃ e s, c = .done (.Err e, s)))
    (s : Slice T) (v : View f) (start : Inv s.val v) :
    StepCorr (loop (fun (it, s) => body it s) (⟨s, 0⟩, v.state))
      ((s.val.map g).toArray.foldlM step v.abs) (fun _ w => Inv [] w) := by
  rw [List.foldlM_toArray, List.foldlM_map]
  refine Corr.mono (Corr.loop_foldlM
    (Rel := fun xs (c : core.slice.iter.Iter T × types.state.beacon_state.BeaconState) t =>
      ∃ w : View f, c.2 = w.state ∧ rest c.1 = xs ∧ w.abs = t ∧ Inv xs w)
    (Fin := fun r t => ∃ x w, r = (.Ok x, View.state w) ∧ w.abs = t ∧ Inv [] w)
    (Stop := fun r => ∃ e, r.1 = .Err e) ?_ ?_ s.val _ _ ⟨v, rfl, rest_start s, rfl, start⟩) ?_ ?_
  · rintro ⟨it, _⟩ t ⟨w, rfl, empty, rfl, inv⟩
    exact ⟨_, done it _ empty, (), w, rfl, rfl, inv⟩
  · rintro x xs ⟨it, _⟩ t ⟨w, rfl, items, rfl, inv⟩
    refine (one it x xs w items inv).mono ?_ ?_
    · rintro _ t' ⟨it', w', rfl, items', rfl, inv'⟩
      exact ⟨_, rfl, w', rfl, items', rfl, inv'⟩
    · rintro _ ⟨e, s', rfl⟩
      exact ⟨_, rfl, e, rfl⟩
  · exact fun _ _ h => h
  · exact fun _ h => h

/-- A loop over a slice that runs one step for each item, and stops at the first error. -/
theorem slice_steps_corr {T U E ε : Type}
    {body : core.slice.iter.Iter T → types.state.beacon_state.BeaconState →
      Result (ControlFlow (core.slice.iter.Iter T × types.state.beacon_state.BeaconState)
        (core.result.Result Unit E × types.state.beacon_state.BeaconState))}
    (g : T → U) {step : BeaconState Preset.mainnet f.fork → U → Except ε (BeaconState Preset.mainnet f.fork)}
    (item : types.state.beacon_state.BeaconState → T →
      Result (core.result.Result Unit E × types.state.beacon_state.BeaconState))
    (Inv : List T → View f → Prop)
    (done : ∀ it s, rest it = [] → body it s = ok (.done (.Ok (), s)))
    (more : ∀ it it' s x, core.slice.iter.IteratorSliceIter.next it = ok (some x, it') →
      body it s = item s x >>= fun r => match r.1 with
        | .Ok _ => ok (.cont (it', r.2))
        | .Err e => ok (.done (.Err e, r.2)))
    (one : ∀ x xs v, Inv (x :: xs) v → StepCorr (item v.state x) (step v.abs (g x)) (fun _ w => Inv xs w))
    (s : Slice T) (v : View f) (start : Inv s.val v) :
    StepCorr (loop (fun (it, s) => body it s) (⟨s, 0⟩, v.state))
      ((s.val.map g).toArray.foldlM step v.abs) (fun _ w => Inv [] w) := by
  refine slice_fold_corr g Inv done (fun it x xs w items inv => ?_) s v start
  obtain ⟨it', next, items'⟩ := slice_next_cons items
  rw [more it it' w.state x next]
  rcases one x xs w inv with ⟨_, _, run, spec, u, w', rfl, rfl, inv'⟩ | ⟨⟨_, s'⟩, err, run, spec, e, rfl⟩
  · exact .inl ⟨_, _, by rw [run, bind_tc_ok], spec, it', w', rfl, items', rfl, inv'⟩
  · exact .inr ⟨_, err, by rw [run, bind_tc_ok], spec, e, s', rfl⟩

/-- What one round of such a loop gives: the next item with a new state, or the end with an error. -/
abbrev Round (I E : Type) : Type :=
  ControlFlow (I × types.state.beacon_state.BeaconState)
    (core.result.Result Unit E × types.state.beacon_state.BeaconState)

/-- One round of a loop against one step of the fold of the spec. `it'` is the iterator after the item. -/
def RoundCorr {I E ε : Type} (it' : I) (x : Result (Round I E))
    (y : Except ε (BeaconState Preset.mainnet f.fork)) (Keep : View f → Prop) : Prop :=
  Corr x y (fun c t => ∃ w, c = .cont (it', View.state w) ∧ w.abs = t ∧ Keep w) (fun c => ∃ e s, c = .done (.Err e, s))

theorem RoundCorr.ok {I E ε : Type} {it' : I} {w : View f} {Keep : View f → Prop} (keep : Keep w) :
    RoundCorr it' (Result.ok (.cont (it', w.state)) : Result (Round I E)) (.ok w.abs : Except ε _) Keep :=
  .inl ⟨_, _, rfl, rfl, w, rfl, rfl, keep⟩

theorem RoundCorr.err {I E ε : Type} {it' : I} {e : E} {s} {err : ε} {Keep : View f → Prop} :
    RoundCorr it' (Result.ok (.done (.Err e, s)) : Result (Round I E)) (.error err) Keep :=
  .inr ⟨_, _, rfl, rfl, e, s, rfl⟩

/-- A round may use that the spec accepts, to show what it keeps. -/
theorem RoundCorr.with_spec {I E ε : Type} {it' : I} {x : Result (Round I E)} {y : Except ε _}
    {Keep Keep' : View f → Prop} (h : RoundCorr it' x y Keep) (more : ∀ w, y = .ok w.abs → Keep w → Keep' w) :
    RoundCorr it' x y Keep' := by
  rcases h with ⟨_, _, run, spec, w, rfl, rfl, keep⟩ | stopped
  · exact .inl ⟨_, _, run, spec, w, rfl, rfl, more w spec keep⟩
  · exact .inr stopped

theorem slice_rounds_corr {T U E ε : Type}
    {body : core.slice.iter.Iter T → types.state.beacon_state.BeaconState → Result (Round (core.slice.iter.Iter T) E)}
    (g : T → U) {step : BeaconState Preset.mainnet f.fork → U → Except ε (BeaconState Preset.mainnet f.fork)}
    (Inv : List T → View f → Prop)
    (done : ∀ it s, rest it = [] → body it s = ok (.done (.Ok (), s)))
    (one : ∀ it it' x xs v, core.slice.iter.IteratorSliceIter.next it = ok (some x, it') → Inv (x :: xs) v →
      RoundCorr it' (body it v.state) (step v.abs (g x)) (Inv xs))
    (s : Slice T) (v : View f) (start : Inv s.val v) :
    StepCorr (loop (fun (it, s) => body it s) (⟨s, 0⟩, v.state))
      ((s.val.map g).toArray.foldlM step v.abs) (fun _ w => Inv [] w) := by
  refine slice_fold_corr g Inv done (fun it x xs w items inv => ?_) s v start
  obtain ⟨it', next, items'⟩ := slice_next_cons items
  rcases one it it' x xs w next inv with ⟨_, _, run, spec, w', rfl, rfl, inv'⟩ | ⟨_, _, run, spec, e, s', rfl⟩
  · exact .inl ⟨_, _, run, spec, it', w', rfl, items', rfl, inv'⟩
  · exact .inr ⟨_, _, run, spec, e, s', rfl⟩

/-! ## Loops over a slice with the positions -/

/-- `slice.iter().enumerate()`: the next item, with its position. The count does not overflow. -/
theorem enumerate_next_cons {T : Type} {it : core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter T)} {x : T}
    {xs : List T} (h : rest it.iter = x :: xs) (counted : it.count.val = it.iter.i) :
    ∃ it', core.iter.adapters.enumerate.IteratorEnumerate.next (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator T)
        it = ok (some (it.count, x), it') ∧ rest it'.iter = xs ∧ it'.count.val = it'.iter.i := by
  have lt : it.iter.i < it.iter.slice.val.length := by
    by_contra out
    rw [rest, List.drop_eq_nil_of_le (by omega)] at h
    cases h
  have more : it.iter.i < it.iter.slice.len := by simpa using lt
  rw [rest, List.drop_eq_getElem_cons lt, List.cons.injEq] at h
  have small : it.count.val + (1#usize).val ≤ Usize.max := by
    have := it.iter.slice.property
    show it.count.val + 1 ≤ _
    omega
  obtain ⟨count, sum, value⟩ := Hashing.spec_imp_exists (UScalar.add_spec (x := it.count) (y := 1#usize) (by scalar_tac))
  refine ⟨⟨{ it.iter with i := it.iter.i + 1 }, count⟩, ?_, h.2, by rw [value, counted]; rfl⟩
  simp only [core.iter.adapters.enumerate.IteratorEnumerate.next, core.slice.iter.IteratorSliceIter.next, more,
    ↓reduceDIte, lh, sum]
  exact congrArg (fun y => ok (some (it.count, y), _)) h.1

theorem enumerate_next_nil {T : Type} {it : core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter T)}
    (h : rest it.iter = []) :
    core.iter.adapters.enumerate.IteratorEnumerate.next (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator T) it =
      ok (none, it) := by
  simp only [core.iter.adapters.enumerate.IteratorEnumerate.next, slice_next_nil h, lh]

theorem enumerated_rounds_corr {T U E ε : Type}
    {body : core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter T) → types.state.beacon_state.BeaconState →
      Result (Round (core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter T)) E)}
    (g : T → U) {step : BeaconState Preset.mainnet f.fork → U → Except ε (BeaconState Preset.mainnet f.fork)}
    (Inv : List T → View f → Prop)
    (done : ∀ it s, core.iter.adapters.enumerate.IteratorEnumerate.next
      (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator T) it = ok (none, it) → body it s = ok (.done (.Ok (), s)))
    (one : ∀ it it' i x xs v, core.iter.adapters.enumerate.IteratorEnumerate.next
      (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator T) it = ok (some (i, x), it') → Inv (x :: xs) v →
      RoundCorr it' (body it v.state) (step v.abs (g x)) (Inv xs))
    (s : Slice T) (v : View f) (start : Inv s.val v) :
    StepCorr (loop (fun (it, s) => body it s) (⟨⟨s, 0⟩, 0#usize⟩, v.state))
      ((s.val.map g).toArray.foldlM step v.abs) (fun _ w => Inv [] w) := by
  rw [List.foldlM_toArray, List.foldlM_map]
  refine Corr.mono (Corr.loop_foldlM
    (Rel := fun xs (c : core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter T) × types.state.beacon_state.BeaconState) t =>
      ∃ w : View f, c.2 = w.state ∧ rest c.1.iter = xs ∧ c.1.count.val = c.1.iter.i ∧ w.abs = t ∧ Inv xs w)
    (Fin := fun r t => ∃ x w, r = (.Ok x, View.state w) ∧ w.abs = t ∧ Inv [] w)
    (Stop := fun r => ∃ e, r.1 = .Err e) ?_ ?_ s.val _ _ ⟨v, rfl, rest_start s, rfl, rfl, start⟩) ?_ ?_
  · rintro ⟨it, _⟩ t ⟨w, rfl, empty, -, rfl, inv⟩
    exact ⟨_, done it _ (enumerate_next_nil empty), (), w, rfl, rfl, inv⟩
  · rintro x xs ⟨it, _⟩ t ⟨w, rfl, items, counted, rfl, inv⟩
    obtain ⟨it', next, items', counted'⟩ := enumerate_next_cons items counted
    refine (one it it' _ x xs w next inv).mono ?_ ?_
    · rintro _ t' ⟨w', rfl, rfl, inv'⟩
      exact ⟨_, rfl, w', rfl, items', counted', rfl, inv'⟩
    · rintro _ ⟨e, s', rfl⟩
      exact ⟨_, rfl, e, rfl⟩
  · exact fun _ _ h => h
  · exact fun _ h => h

/-! ## Pushes -/

theorem forkList_ext {switch fork : Fork} {α : Type} {limit : Nat} {later : Option Nat}
    {xs ys : Serialization.Ssz.ForkList switch fork α limit later}
    (h : xs.data = ys.data) : xs = ys := by
  cases xs; cases ys; cases h; rfl

theorem usize_max_big (h64 : System.Platform.numBits = 64) : 2 ^ 63 < Usize.max :=
  (lt_iff_le_usize_max (2 ^ 63 + 1)).mp (by rw [h64]; decide)

/-- A push on a list of the state is `appendWithinLimit`. -/
theorem push_append {T U : Type} {N : Nat} (h64 : System.Platform.numBits = 64) (small : N < 2 ^ 63) (g : T → U)
    (xs : Model.BoundedList (f.limit N) T) (x : T) (room : f = .gloas → xs.vals.length < 2 ^ 63) :
    (∃ ys, xs.push x = (.Ok (), ys) ∧ ys.vals = xs.vals ++ [x] ∧
      appendWithinLimit (View.vals g xs) (g x) = .ok (View.vals g ys)) ∨
    (∃ e, xs.push x = (.Err e, xs) ∧ appendWithinLimit (View.vals g xs) (g x) = .error (.listFull N)) := by
  have big := usize_max_big h64
  have size : (View.vals g xs).data.size = xs.vals.length := by simp
  by_cases fits : Serialization.Ssz.withinBound (Serialization.Ssz.forkLimit Fork.glamsterdam f.fork N none)
      ((View.vals g xs).data.size + 1) = true
  · have both : xs.vals.length < f.limit N ∧ xs.vals.length < Usize.max := by
      cases f with
      | fulu => have := Serialization.Ssz.le_of_forkLimit fits (by decide); simp only [Live.limit]; omega
      | gloas => have := room rfl; simp only [Live.limit]; omega
    obtain ⟨ys, run, eq⟩ := push_ok (x := x) both.1 both.2
    refine .inl ⟨ys, run, eq, ?_⟩
    rw [appendWithinLimit, dite_eq_left fits]
    exact congrArg Except.ok (forkList_ext (by simp [eq]))
  · have full : f.limit N ≤ xs.vals.length := by
      cases f with
      | fulu =>
        have := mt (fun h => Serialization.Ssz.withinBound_forkLimit_none fun _ => h) fits
        simp only [Live.limit]; omega
      | gloas => exact absurd (Serialization.Ssz.withinBound_forkLimit_none fun h => absurd h (by decide)) fits
    refine .inr ⟨_, push_full (.inl full), ?_⟩
    rw [appendWithinLimit, dite_eq_right fits]
    cases f with
    | fulu => rfl
    | gloas => exact absurd (Serialization.Ssz.withinBound_forkLimit_none fun h => absurd h (by decide)) fits

/-! ## The fork of the state -/

@[lh] theorem fulu_enabled_eq : types.fork.fork_name.ForkName.fulu_enabled f.forkName = ok true := by
  cases f <;>
  · simp only [types.fork.fork_name.ForkName.fulu_enabled,
      core.cmp.PartialOrd.ge.trait_default, core.cmp.PartialOrd.ge.default, core.cmp.PartialOrd.ge_body,
      types.fork.fork_name.ForkName.Insts.CoreCmpPartialOrdForkName,
      types.fork.fork_name.ForkName.Insts.CoreCmpPartialOrdForkName.partial_cmp,
      types.fork.fork_name.ForkName.Insts.CoreCmpOrd.cmp, core.cmp.impls.OrdIsize.cmp, bind_ok, bind_tc_ok]
    simp [compare_gt_iff_gt, compare_eq_iff_eq, types.fork.fork_name.ForkName.read_discriminant]

end LeanLh.Refines.Operations
