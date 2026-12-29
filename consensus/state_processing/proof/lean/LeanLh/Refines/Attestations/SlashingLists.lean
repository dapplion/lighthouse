module

public import LeanLh.Refines.Attestations.Lists
public import LeanLh.Refines.Attestations.Slashed
public import LeanLh.Spec.AttesterSlashings

/-!
# The validators of an attester slashing

* `intersection_ok`: the ordered set that `get_slashable_indices` makes from two ascending lists.
* `fold_slashable`: the spec asks at each validator whether it is slashable in the state so far. The code asks for all of them in the
  state before the first slashing. The two are the same: a slashing changes no other validator.
-/

@[expose] public section

namespace LeanLh.Refines.Attestations

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Withdrawals LeanLh.Refines.Operations

/-! ## The ordered set -/

theorem cloned_yields {I : Type} (inst : core.iter.traits.iterator.Iterator I U64) (xs : List U64) (it : I) (h : Yields inst xs it) :
    Yields (core.iter.adapters.cloned.Cloned.Insts.CoreIterTraitsIteratorIterator inst core.clone.CloneU64) xs ⟨it⟩ := by
  induction xs generalizing it with
  | nil =>
    obtain ⟨it', next⟩ := h
    exact ⟨⟨it'⟩, by simp only [core.iter.adapters.cloned.Cloned.Insts.CoreIterTraitsIteratorIterator.next, next, bind_ok]; rfl⟩
  | cons x xs ih =>
    obtain ⟨it', next, rest⟩ := h
    exact ⟨⟨it'⟩, by simp only [core.iter.adapters.cloned.Cloned.Insts.CoreIterTraitsIteratorIterator.next, next, bind_ok]; rfl, ih it' rest⟩

/-- A value above all others goes to the end. -/
theorem insertSorted_last (x : U64) (ys : List U64) (above : ∀ y ∈ ys, y.val < x.val) :
    Model.insertSorted core.cmp.OrdU64.cmp x ys = ok (true, ys ++ [x]) := by
  induction ys with
  | nil => rfl
  | cons y ys ih =>
    have order : core.cmp.OrdU64.cmp x y = ok .gt := by
      have := above y List.mem_cons_self
      show ok (compare x.val y.val) = _
      rw [Nat.compare_eq_gt.mpr this]
    rw [Model.insertSorted, order, bind_ok, ih fun z inside => above z (List.mem_cons_of_mem _ inside)]
    simp only [bind_ok, List.cons_append]
    rfl

theorem insertAll_sorted (xs acc : List U64) (sorted : (acc ++ xs).Pairwise fun a b => a.val < b.val) :
    Model.insertAll core.cmp.OrdU64.cmp acc xs = ok (acc ++ xs) := by
  induction xs generalizing acc with
  | nil => simp [Model.insertAll]
  | cons x xs ih =>
    have above : ∀ y ∈ acc, y.val < x.val := fun y inside => (List.pairwise_append.mp sorted).2.2 y inside x List.mem_cons_self
    rw [Model.insertAll, insertSorted_last x acc above, bind_ok]
    show Model.insertAll core.cmp.OrdU64.cmp (acc ++ [x]) xs = _
    rw [ih (acc ++ [x]) (by simpa using sorted), List.append_assoc, List.singleton_append]

/-- `collect::<BTreeSet<_>>()` on an ascending list. -/
theorem collect_set_ok {I : Type} (inst : core.iter.traits.iterator.Iterator I U64) (xs : List U64) (it : I) (h : Yields inst xs it)
    (sorted : xs.Pairwise fun a b => a.val < b.val) :
    core.iter.traits.iterator.Iterator.collect.default inst
      (alloc.collections.btree.set.BTreeSetTGlobal.Insts.CoreIterTraitsCollectFromIterator core.cmp.OrdU64) it = ok ⟨xs⟩ := by
  simp only [core.iter.traits.iterator.Iterator.collect.default,
    alloc.collections.btree.set.BTreeSetTGlobal.Insts.CoreIterTraitsCollectFromIterator.from_iter,
    core.iter.traits.collect.IntoIterator.Blanket, core.iter.traits.collect.IntoIterator.Blanket.into_iter, bind_ok,
    collect_yields inst xs it h, List.reverse_nil, List.nil_append]
  have made := insertAll_sorted xs [] sorted
  simp only [List.nil_append] at made
  simp only [made, bind_ok]

theorem member_eq (x : U64) (ys : List U64) :
    Model.any (fun y => do
      let c ← core.cmp.OrdU64.cmp x y
      match c with
      | .lt => ok false
      | .eq => ok true
      | .gt => ok false) ys = ok (decide (x ∈ ys)) := by
  induction ys with
  | nil => rfl
  | cons y ys ih =>
    have order : core.cmp.OrdU64.cmp x y = ok (compare x.val y.val) := rfl
    rw [Model.any, ih, order, bind_ok]
    rcases Nat.lt_trichotomy x.val y.val with less | same | more
    · have : x ≠ y := fun h => by subst h; omega
      rw [Nat.compare_eq_lt.mpr less]
      simp [this]
    · have : x = y := UScalar.eq_of_val_eq same
      rw [Nat.compare_eq_eq.mpr same]
      simp [this]
    · have : x ≠ y := fun h => by subst h; omega
      rw [Nat.compare_eq_gt.mpr more]
      simp [this]

theorem filter_model {T : Type} (test : T → Result Bool) (p : T → Bool) (same : ∀ x, test x = ok (p x)) (xs : List T) :
    Model.filter test xs = ok (xs.filter p) := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    simp only [Model.filter, same, ih, bind_ok, List.filter_cons]

/-- `&a & &b`. -/
theorem intersection_ok (xs ys : List U64) (c a) :
    alloc.collections.btree.set.BTreeSet.Insts.CoreOpsBitBitAndBTreeSetBTreeSet.bitand (A := alloc.alloc.Global) core.cmp.OrdU64 c a ⟨xs⟩ ⟨ys⟩ =
      ok ⟨xs.filter (· ∈ ys)⟩ := by
  unfold alloc.collections.btree.set.BTreeSet.Insts.CoreOpsBitBitAndBTreeSetBTreeSet.bitand
  exact Committees.bind_eq (filter_model _ (fun x => decide (x ∈ ys)) (fun x => member_eq x ys) xs) rfl

/-- The candidates of the spec, from two ascending lists. -/
theorem candidates_eq {fork : Fork} (s : AttesterSlashing Preset.mainnet fork) (xs ys : List U64)
    (first : s.attestation1.attestingIndices.data.toList = xs.map u64) (second : s.attestation2.attestingIndices.data.toList = ys.map u64)
    (sorted : xs.Pairwise fun a b => a.val < b.val) : slashingIndices s = (xs.filter (· ∈ ys)).map u64 := by
  rw [slashingIndices_eq (by rw [first, List.pairwise_map]; exact sorted), first, second, List.filter_map]
  congr 1
  apply List.filter_congr
  intro x _
  simp only [Function.comp, decide_eq_decide, List.mem_map]
  exact ⟨fun ⟨y, inside, same⟩ => u64_injective same ▸ inside, fun inside => ⟨x, inside, rfl⟩⟩

/-! ## The spec, with the check before the first slashing -/

variable {config : Config} {fork : Fork}

/-- Whether a validator of the state can be slashed. -/
def canSlash (s : BeaconState Preset.mainnet fork) (i : ValidatorIndex) : Bool :=
  match getValidator s i with
  | .ok x => isSlashableValidator x (getCurrentEpoch s)
  | .error _ => false

/-- The slashings of a list of validators, with no check. -/
def slashAll (config : Config) (s : BeaconState Preset.mainnet fork) (is : List ValidatorIndex) :
    Except TransitionError (BeaconState Preset.mainnet fork) :=
  is.foldlM (fun s i => liftAccessor (slashValidator config s i)) s

theorem slashed_epoch {s t : BeaconState Preset.mainnet fork} {i : ValidatorIndex} {w : Option ValidatorIndex}
    (slashed : slashValidator config s i w = .ok t) : getCurrentEpoch t = getCurrentEpoch s := by
  simp only [getCurrentEpoch, (stepKept_slashValidator slashed).slot]

/-- The check at each turn is the check before the first slashing. `start` is the state before the first slashing. -/
theorem fold_slashable (start : BeaconState Preset.mainnet fork) (is : List ValidatorIndex) (distinct : is.Nodup)
    (s : BeaconState Preset.mainnet fork) (any : Bool) (same : ∀ i ∈ is, getValidator s i = getValidator start i)
    (epoch : getCurrentEpoch s = getCurrentEpoch start) (inside : ∀ i ∈ is, ∃ x, getValidator start i = .ok x) :
    is.foldlM (slashIfSlashable config) (s, any) =
      (slashAll config s (is.filter (canSlash start))).map fun t => (t, any || !(is.filter (canSlash start)).isEmpty) := by
  induction is generalizing s any with
  | nil => simp [slashAll, Except.map, pure, Except.pure]
  | cons i is ih =>
    obtain ⟨x, found⟩ := inside i List.mem_cons_self
    have here : getValidator s i = .ok x := (same i List.mem_cons_self).trans found
    obtain ⟨new, distinct⟩ := List.nodup_cons.mp distinct
    rw [List.foldlM_cons]
    have asked : canSlash start i = isSlashableValidator x (getCurrentEpoch start) := by simp only [canSlash, found]
    cases slashable : isSlashableValidator x (getCurrentEpoch start) with
    | false =>
      have turn : slashIfSlashable config (s, any) i = .ok (s, any) := by
        simp [slashIfSlashable, here, liftAccessor, Except.mapError, epoch, slashable, lh]
      rw [turn, List.filter_cons_of_neg (by rw [asked, slashable]; simp)]
      exact ih distinct s any (fun j member => same j (List.mem_cons_of_mem _ member)) epoch
        fun j member => inside j (List.mem_cons_of_mem _ member)
    | true =>
      rw [List.filter_cons_of_pos (by rw [asked, slashable])]
      cases slashed : slashValidator config s i with
      | error e =>
        simp [slashIfSlashable, here, liftAccessor, Except.mapError, epoch, slashable, lh, slashed, slashAll, Except.map]
      | ok t =>
        have turn : slashIfSlashable config (s, any) i = .ok (t, true) := by
          simp [slashIfSlashable, here, liftAccessor, Except.mapError, epoch, slashable, lh, slashed]
        have others := (slash_validators slashed).2
        have rest := ih distinct t true (fun j member => (others j fun e => new (e ▸ member)).trans (same j (List.mem_cons_of_mem _ member)))
          ((slashed_epoch slashed).trans epoch) fun j member => inside j (List.mem_cons_of_mem _ member)
        rw [turn]
        refine Eq.trans rest ?_
        simp [slashAll, slashed, liftAccessor, Except.mapError, lh]

/-- With a validator that is not in the state the spec stops. -/
theorem fold_missing (start : BeaconState Preset.mainnet fork) (is : List ValidatorIndex) (distinct : is.Nodup)
    (s : BeaconState Preset.mainnet fork) (any : Bool) (same : ∀ i ∈ is, getValidator s i = getValidator start i)
    (missing : ∃ i ∈ is, ∃ e, getValidator start i = .error e) :
    ∃ e, is.foldlM (slashIfSlashable config) (s, any) = .error e := by
  induction is generalizing s any with
  | nil => obtain ⟨_, inside, _⟩ := missing; cases inside
  | cons i is ih =>
    obtain ⟨new, distinct⟩ := List.nodup_cons.mp distinct
    rw [List.foldlM_cons]
    cases turn : slashIfSlashable config (s, any) i with
    | error e => exact ⟨e, rfl⟩
    | ok next =>
      obtain ⟨t, any'⟩ := next
      obtain ⟨x, here⟩ : ∃ x, getValidator s i = .ok x := by
        cases here : getValidator s i with
        | ok x => exact ⟨x, rfl⟩
        | error e => simp [slashIfSlashable, here, liftAccessor, Except.mapError, lh] at turn
      have others : ∀ j, j ≠ i → getValidator t j = getValidator s j := by
        intro j other
        by_cases slashable : isSlashableValidator x (getCurrentEpoch s) = true
        · cases slashed : slashValidator config s i with
          | error e => simp [slashIfSlashable, here, slashable, slashed, liftAccessor, Except.mapError, lh] at turn
          | ok t' =>
            simp [slashIfSlashable, here, slashable, slashed, liftAccessor, Except.mapError, lh, pure, Except.pure] at turn
            rw [← turn.1]
            exact (slash_validators slashed).2 j other
        · simp [slashIfSlashable, here, slashable, liftAccessor, Except.mapError, lh, pure, Except.pure] at turn
          rw [turn.1]
      obtain ⟨j, member, e, lost⟩ := missing
      have : j ≠ i := by
        rintro rfl
        rw [← same j List.mem_cons_self, here] at lost
        cases lost
      exact ih distinct t any' (fun j member => (others j fun e => new (e ▸ member)).trans (same j (List.mem_cons_of_mem _ member)))
        ⟨j, (List.mem_cons.mp member).resolve_left this, e, lost⟩

end LeanLh.Refines.Attestations
