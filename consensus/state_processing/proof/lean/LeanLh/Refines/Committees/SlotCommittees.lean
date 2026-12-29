module

public import LeanLh.Refines.Committees.CacheRead
import all Aeneas.Std.Alloc.Vec.IntoIter

/-!
# All the committees of a slot

The code maps the indices of the committees of a slot to committees, and collects them up to the first error.
A cache has a committee for each index, so there is no error.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs Hashing Committees
open types.state.beacon_state types.state.committee_cache

variable {fork : Base.Fork} {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Committees

theorem bind_eq {α β : Type} {x : Result α} {k : α → Result β} {a : α} {y : Result β} (run : x = ok a) (next : k a = y) :
    (x >>= k) = y := by rw [run]; exact (bind_tc_ok ..).trans next

open core.iter.range core.ops.range in
theorem next_lt_u64 (r : Range U64) (h : r.start.val < r.end.val) :
    ∃ r' : Range U64, r'.start.val = r.start.val + 1 ∧ r'.end = r.end ∧
      IteratorRange.next StepU64 r = ok (some r.start, r') := by
  obtain ⟨⟨o, r'⟩, hnext, ho, hs, he⟩ := spec_imp_exists
    (IteratorRange.next_UScalar_some_spec (ty := .U64) (cloneInst := core.clone.CloneU64)
      (partialOrdInst := core.cmp.PartialOrdU64) (fun _ => rfl)
      (fun a b => by simp [core.cmp.impls.PartialOrdU64.lt, liftFun2]) r h)
  exact ⟨r', hs, he, by rw [← ho]; exact hnext⟩

open core.iter.range core.ops.range in
theorem next_ge_u64 (r : Range U64) (h : r.end.val ≤ r.start.val) :
    IteratorRange.next StepU64 r = ok (none, r) := by
  obtain ⟨⟨o, r'⟩, hnext, ho, hr⟩ := spec_imp_exists
    (IteratorRange.next_UScalar_none_spec (ty := .U64) (cloneInst := core.clone.CloneU64)
      (partialOrdInst := core.cmp.PartialOrdU64)
      (fun a b => by simp [core.cmp.impls.PartialOrdU64.lt, liftFun2]) r h)
  subst ho hr
  exact hnext

/-- The values that a list iterator returns are the list. -/
theorem list_collect_ok {T : Type} (xs : List T) (small : xs.length ≤ Usize.max) :
    ∃ v : alloc.vec.Vec T, alloc.vec.FromIteratorVec.from_iter (Model.listIterator T) xs = ok v ∧ v.val = xs := by
  have walk : ∀ (xs acc : List T),
      alloc.vec.FromIteratorVec.iterToList (Model.listIterator T).iteratorInst xs acc = ok (acc.reverse ++ xs) := by
    intro xs
    induction xs with
    | nil => intro acc; rw [alloc.vec.FromIteratorVec.iterToList.eq_1]; simp [Model.listIterator]
    | cons x xs ih =>
      intro acc
      rw [alloc.vec.FromIteratorVec.iterToList.eq_1]
      simp only [Model.listIterator, bind_ok]
      exact (ih (x :: acc)).trans (by simp)
  refine ⟨.from xs small, ?_, by simp⟩
  simp only [alloc.vec.FromIteratorVec.from_iter, show (Model.listIterator T).into_iter xs = ok xs from rfl, bind_ok,
    walk, List.reverse_nil, List.nil_append, small, ↓reduceDIte]

/-- `(0..n).map(call).collect::<Result<Vec<_>, _>>()`, when no call fails. -/
theorem collect_range_ok {F T E : Type} (inst : core.ops.function.FnMut F U64 (core.result.Result T E)) (c : F) (n : U64)
    (P : Nat → T → Prop) (calls : ∀ i : U64, i.val < n.val → ∃ x, inst.call_mut c i = ok (.Ok x, c) ∧ P i.val x)
    (left : Nat) (r : core.ops.range.Range U64) (stop : r.end = n) (size : r.start.val + left = n.val) (acc : List T) :
    ∃ items, Model.collectOk (core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator
        (core.iter.traits.iterator.IteratorRange core.iter.range.StepU64) inst) ⟨r, c⟩ acc = ok (acc.reverse ++ items, none) ∧
      items.length = left ∧ ∀ (j : Nat) x, items[j]? = some x → P (r.start.val + j) x := by
  induction left generalizing r acc with
  | zero =>
    refine ⟨[], ?_, rfl, fun j x h => by simp at h⟩
    rw [Model.collectOk.eq_1]
    simp only [core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator.next, next_ge_u64 r (by rw [stop]; omega),
      bind_ok, uncurry_apply_pair, List.append_nil]
  | succ left ih =>
    obtain ⟨r', start, stop', next⟩ := next_lt_u64 r (by rw [stop]; omega)
    obtain ⟨x, call, holds⟩ := calls r.start (by omega)
    obtain ⟨items, run, len, all⟩ := ih r' (by rw [stop', stop]) (by omega) (x :: acc)
    refine ⟨x :: items, ?_, by simp [len], ?_⟩
    · rw [Model.collectOk.eq_1]
      simp only [core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator.next, next, bind_ok, uncurry_apply_pair,
        call]
      exact run.trans (by simp)
    · intro j y at_
      cases j with
      | zero => obtain rfl : x = y := by simpa using at_
                exact holds
      | succ j => have := all j y (by simpa using at_); rwa [start, Nat.add_assoc, Nat.add_comm 1] at this

end Committees

/-- All the committees of a slot from the cache, in the order of their indices. -/
theorem CacheFor.get_beacon_committees_at_slot_ok {t : BeaconState Preset.mainnet fork} {epoch : Epoch}
    {cache : CommitteeCache} (setting : Setting spec config) (h : CacheFor t epoch cache)
    (slot : types.core.slot_epoch.Slot) (here : computeEpochAtSlot Preset.mainnet (u64 slot) = epoch) :
    ∃ committees, CommitteeCache.get_beacon_committees_at_slot cache slot = ok (.Ok committees) ∧
      committees.val.length = (getCommitteeCountPerSlot t epoch).toNat ∧
      ∀ (i : Nat) committee, committees.val[i]? = some committee →
        committee.slot = slot ∧ committee.index.val = i ∧
        getBeaconCommittee t (u64 slot) (u64 committee.index) = .ok (committee.committee.val.map index).toArray := by
  obtain ⟨-, count, -, most, -⟩ := h.shape
  obtain ⟨items, run, len, all⟩ := collect_range_ok
    CommitteeCache.get_beacon_committees_at_slot.closure.Insts.CoreOpsFunctionFnMutTupleU64ResultBeaconCommitteeBeaconStateError
    (cache, slot) cache.committees_per_slot
    (fun i committee => committee.slot = slot ∧ committee.index.val = i ∧
      getBeaconCommittee t (u64 slot) (u64 committee.index) = .ok (committee.committee.val.map index).toArray)
    (by
      intro i low
      obtain ⟨committee, read, same⟩ := h.get_beacon_committee_ok setting slot i here
        (by rw [UInt64.lt_iff_toNat_lt, ← count]; exact low)
      refine ⟨⟨slot, i, committee⟩, ?_, rfl, rfl, same⟩
      exact bind_eq read (by simp only [core.option.Option.ok_or, bind_ok]))
    cache.committees_per_slot.val { start := 0#u64, «end» := cache.committees_per_slot } rfl (by simp) []
  obtain ⟨committees, made, content⟩ := list_collect_ok items (by
    have := usize_max setting.h64; omega)
  refine ⟨committees, ?_, by rw [content, len, count], fun i committee at_ => ?_⟩
  · simp only [CommitteeCache.get_beacon_committees_at_slot, h.key, core.option.Option.is_none, Option.isNone_some,
      Bool.false_eq_true, ↓reduceIte, CommitteeCache.impl.committees_per_slot, bind_ok,
      core.iter.traits.iterator.Iterator.map, core.iter.traits.iterator.Iterator.collect.default,
      core.result.Result.Insts.CoreIterTraitsCollectFromIteratorResult.from_iter,
      core.iter.traits.collect.IntoIterator.Blanket.into_iter, run, List.reverse_nil, List.nil_append,
      uncurry_apply_pair, made]
  · rw [content] at at_
    simpa using all i committee at_

end LeanLh.Refines
