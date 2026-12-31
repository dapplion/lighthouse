module

public import LeanLh.Refines.Registry.Written
public import LeanLh.Refines.Committees.Circular
public import LeanLh.Refines.Committees.ActiveSet
public import LeanLh.Refines.Selection.Collect

/-!
# Registry: the slashed balances of an epoch, and the cache of the slashed validators
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry LeanLh.Refines.Registry Hashing Committees
open types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Registry

@[lh] theorem copied_u64 (x : Option U64) : core.option.OptionShared0T.copied core.marker.CopyU64 x = ok x := by
  cases x <;> rfl

@[lh] theorem slot_option_eq (a b : Option types.core.slot_epoch.Slot) :
    core.option.Option.Insts.CoreCmpPartialEqOption.eq types.core.slot_epoch.Slot.Insts.CoreCmpPartialEqSlot a b =
      ok (decide (a = b)) := by
  cases a <;> cases b <;> try rfl
  rename_i a b
  show types.core.slot_epoch.Slot.Insts.CoreCmpPartialEqSlot.eq a b = _
  simp only [lh, Option.some.injEq]
  exact congrArg ok (decide_eq_decide.mpr (eq_iff_u64 a b).symm)

/-! ## The buffer of the slashed balances -/

@[lh] theorem slashings_vector_u64 : typenum.uint.Unsigned.to_u64.U4096_U0 = ok 8192#u64 := rfl

@[lh] theorem slashings_vector_usize : typenum.uint.Unsigned.to_usize.U4096_U0 = ok 8192#usize := rfl

theorem currentEpoch_val (v : View f) : v.currentEpoch.val = (getCurrentEpoch v.abs).toNat := toU64_val _

/-- The position of the current epoch in the buffer. Both bounds of the code hold for it. -/
theorem get_slashings_index_ok (setting : Setting spec config) (v : View f) (next : AllowNextEpoch) :
    ∃ i, BeaconState.get_slashings_index v.state v.currentEpoch next = ok (.Ok i) ∧
      i.val = (getCurrentEpoch v.abs).toNat % 8192 := by
  have low := getCurrentEpoch_lt v.abs
  have small : (getCurrentEpoch v.abs).toNat + 8192 < 2 ^ 64 := by omega
  have sum : addChecked (getCurrentEpoch v.abs) (u64 8192#u64) = .ok (getCurrentEpoch v.abs + u64 8192#u64) := by
    simp only [addChecked]; exact ite_eq_left small
  have sumv : (getCurrentEpoch v.abs + u64 8192#u64).toNat = (getCurrentEpoch v.abs).toNat + 8192 := by
    rw [UInt64.toNat_add]; exact Nat.mod_eq_of_lt small
  have after : getCurrentEpoch v.abs < getCurrentEpoch v.abs + u64 8192#u64 := by
    rw [UInt64.lt_iff_toNat_lt, sumv]; omega
  have upper : ∃ bound, AllowNextEpoch.upper_bound_of next v.currentEpoch = ok (.Ok bound) ∧
      getCurrentEpoch v.abs ≤ u64 bound := by
    cases next with
    | False => exact ⟨_, rfl, UInt64.le_refl _⟩
    | True =>
      have one : addChecked (getCurrentEpoch v.abs) 1 = .ok (getCurrentEpoch v.abs + 1) := by
        simp only [addChecked]; exact ite_eq_left (by simp only [UInt64.toNat_one]; omega)
      refine ⟨_, by simp only [AllowNextEpoch.upper_bound_of, lh, one]; rfl, ?_⟩
      rw [u64_toU64, UInt64.le_iff_toNat_le, next_toNat]; omega
  obtain ⟨bound, bounded, under⟩ := upper
  refine ⟨usizeOf ((getCurrentEpoch v.abs).toNat % 8192), ?_, usizeOf_u64 setting.h64 (by omega)⟩
  simp only [BeaconState.get_slashings_index, lh, sum, bounded, u64_toU64, after, under, decide_true, ↓reduceIte,
    types.core.slot_epoch.Epoch.as_usize, cast_usize_val setting.h64, currentEpoch_val,
    show (8192#usize).val = 8192 from rfl, OfNat.ofNat_ne_zero]

/-- The vector with another value at a position. -/
def setFixed {N : Nat} {α : Type} (xs : Model.FixedList N α) (i : Nat) (x : α) : Model.FixedList N α :=
  ⟨xs.vals.set i x, by simp [xs.len_eq]⟩

theorem writeCircularRooted_abs {α β : Type} [SszType β] (g : α → β) {n : UInt64} (nonzero : n ≠ 0)
    (xs : Model.FixedList n.toNat α) (i : UInt64) (x : α) :
    writeCircularRooted (rooted g xs) i (g x) = .ok (rooted g (setFixed xs (i.toNat % n.toNat) x)) := by
  simp only [writeCircularRooted, nonzero, ↓reduceDIte]
  refine congrArg Except.ok (RootedVector.ext ?_)
  simp only [rooted, RootedVector.elements_set, RootedVector.elements_ofVector]
  apply Vector.toArray_inj.mp
  simp [vec, setFixed, UInt64.toNat_mod]

/-! ## The set of the slashed validators -/

theorem mem_insertVal {T : Type} (xs : List T) (x y : T) : y ∈ Model.insertVal xs x ↔ y ∈ xs ∨ y = x := by
  unfold Model.insertVal
  split
  · rename_i here
    exact ⟨.inl, fun h => h.elim id fun same => same ▸ here⟩
  · simp

theorem mem_insertAll {T : Type} (items : List T) : ∀ (xs : List T) (y : T),
    y ∈ items.foldl Model.insertVal xs ↔ y ∈ xs ∨ y ∈ items := by
  induction items with
  | nil => simp
  | cons x items ih =>
    intro xs y
    rw [List.foldl_cons, ih, mem_insertVal, List.mem_cons, or_assoc]

/-- The iterator over the slashed validators gives their indices. -/
theorem slashed_yields {F : Type} (fn : core.ops.function.FnMut F (Usize × types.validator.validator.Validator) (Option Usize))
    (c : F) (call : ∀ i x, fn.call_mut c (i, x) = ok (if x.slashed then some i else none, c)) :
    ∀ (xs : List types.validator.validator.Validator) (start : Usize), start.val + xs.length ≤ Usize.max →
    ∃ items : List Usize, Selection.Yields
      (core.iter.adapters.filter_map.FilterMap.Insts.CoreIterTraitsIteratorIterator
        (core.iter.traits.iterator.IteratorEnumerate
          (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator types.validator.validator.Validator
            (alloc.collections.btree.map.BTreeMap Usize types.validator.validator.Validator alloc.alloc.Global))) fn)
      ⟨⟨View.iterOf f xs, start⟩, c⟩ items ∧
      ∀ index : Usize, index ∈ items ↔ start.val ≤ index.val ∧ (xs[index.val - start.val]?).map (·.slashed) = some true := by
  intro xs
  induction xs with
  | nil =>
    intro start _
    refine ⟨[], .nil (i' := ⟨⟨View.iterOf f [], start⟩, c⟩) ?_, by simp⟩
    show core.iter.adapters.filter_map.FilterMap.Insts.CoreIterTraitsIteratorIterator.next _ fn _ = _
    rw [core.iter.adapters.filter_map.FilterMap.Insts.CoreIterTraitsIteratorIterator.next.eq_1]
    simp only [core.iter.traits.iterator.IteratorEnumerate, core.iter.adapters.enumerate.IteratorEnumerate.next, lh]
  | cons x xs ih =>
    intro start small
    rw [List.length_cons] at small
    obtain ⟨start', next, value⟩ := count_succ start rfl (by omega)
    obtain ⟨items, yields, mem⟩ := ih start' (by omega)
    have give : core.iter.adapters.filter_map.FilterMap.Insts.CoreIterTraitsIteratorIterator.next
        (core.iter.traits.iterator.IteratorEnumerate
          (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator types.validator.validator.Validator
            (alloc.collections.btree.map.BTreeMap Usize types.validator.validator.Validator alloc.alloc.Global))) fn
        ⟨⟨View.iterOf f (x :: xs), start⟩, c⟩ = if x.slashed then ok (some start, ⟨⟨View.iterOf f xs, start'⟩, c⟩)
          else core.iter.adapters.filter_map.FilterMap.Insts.CoreIterTraitsIteratorIterator.next
            (core.iter.traits.iterator.IteratorEnumerate
              (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator types.validator.validator.Validator
                (alloc.collections.btree.map.BTreeMap Usize types.validator.validator.Validator alloc.alloc.Global))) fn
            ⟨⟨View.iterOf f xs, start'⟩, c⟩ := by
      rw [core.iter.adapters.filter_map.FilterMap.Insts.CoreIterTraitsIteratorIterator.next.eq_1]
      simp only [core.iter.traits.iterator.IteratorEnumerate, core.iter.adapters.enumerate.IteratorEnumerate.next, lh,
        next, call]
      cases x.slashed <;> rfl
    have place : ∀ index : Usize, index ≠ start → (start.val ≤ index.val ∧
        ((x :: xs)[index.val - start.val]?).map (·.slashed) = some true ↔ start'.val ≤ index.val ∧
          (xs[index.val - start'.val]?).map (·.slashed) = some true) := by
      intro index other
      have other : index.val ≠ start.val := fun e => other (UScalar.eq_of_val_eq e)
      by_cases later : start'.val ≤ index.val
      · obtain ⟨k, e⟩ : ∃ k, index.val - start.val = k + 1 := ⟨index.val - start.val - 1, by omega⟩
        have e' : index.val - start'.val = k := by omega
        rw [e, e', List.getElem?_cons_succ]
        simp only [later, true_and]
        exact and_iff_right (by omega)
      · constructor <;> intro h <;> omega
    cases slashed : x.slashed with
    | true =>
      refine ⟨start :: items, .cons (by rw [slashed] at give; exact give) yields, fun index => ?_⟩
      rw [List.mem_cons, mem]
      by_cases same : index = start
      · subst same; simp [slashed]
      · rw [place index same]; simp [same]
    | false =>
      rw [slashed] at give
      refine ⟨items, ?_, fun index => ?_⟩
      · cases yields with
        | nil stop => exact .nil (give.trans stop)
        | cons one rest => exact .cons (give.trans one) rest
      · rw [mem]
        by_cases same : index = start
        · subst same; simp [slashed]; omega
        · exact (place index same).symm

open types.state.slashings_cache.SlashingsCache.new.closure.Insts in
theorem slashed_call {V I C : Type} (a : core.iter.traits.collect.IntoIterator V types.validator.validator.Validator I)
    (b : lean_entry.core.iter.traits.exact_size.ExactSizeIterator I C)
    (c : core.iter.traits.iterator.Iterator I types.validator.validator.Validator) (i : Usize)
    (x : types.validator.validator.Validator) :
    (CoreOpsFunctionFnMutTuplePairUsizeValidatorOptionUsize a b c).call_mut () (i, x) =
      ok (if x.slashed then some i else none, ()) := by
  have same : (CoreOpsFunctionFnMutTuplePairUsizeValidatorOptionUsize a b c).call_mut () (i, x) =
      CoreOpsFunctionFnMutTuplePairUsizeValidatorOptionUsize.call_mut a b c () (i, x) := rfl
  rw [same]
  simp only [CoreOpsFunctionFnMutTuplePairUsizeValidatorOptionUsize.call_mut, core.bool.Bool.then_some, lh]

end Registry

/-- The read of the current epoch never fails. -/
theorem Registry.get_slashings_ok (setting : Setting spec config) (v : View f) :
    ∃ x, BeaconState.get_slashings v.state v.currentEpoch = ok (.Ok x) ∧
      readCircular v.abs.slashings.elements (getCurrentEpoch v.abs) = .ok (u64 x) := by
  obtain ⟨i, run, value⟩ := get_slashings_index_ok setting v .False
  obtain ⟨x, entry⟩ := fixed_entry v.slashings (i := (getCurrentEpoch v.abs).toNat % 8192) (Nat.mod_lt _ (by decide))
  refine ⟨x, by simp only [BeaconState.get_slashings, run, lh, milhouse.vector.Vector.get.U8192, value, entry], ?_⟩
  refine readCircular_eq (by decide) _ _ ?_
  rw [View.abs_slashings]
  show (vec u64 v.slashings).toList[(getCurrentEpoch v.abs).toNat % 8192]? = _
  rw [vec_toList, List.getElem?_map, entry]; rfl

/-- The write of the current epoch never fails. -/
theorem Registry.set_slashings_ok (setting : Setting spec config) (v : View f) (value : U64) :
    ∃ slashings, BeaconState.set_slashings v.state v.currentEpoch value =
        ok (.Ok (), ({ v with slashings := slashings } : View f).state) ∧
      writeCircularRooted v.abs.slashings (getCurrentEpoch v.abs) (u64 value) = .ok (rooted u64 slashings) := by
  obtain ⟨i, run, place⟩ := get_slashings_index_ok setting v .True
  obtain ⟨x, entry⟩ := fixed_entry v.slashings (i := (getCurrentEpoch v.abs).toNat % 8192) (Nat.mod_lt _ (by decide))
  refine ⟨setFixed v.slashings ((getCurrentEpoch v.abs).toNat % 8192) value, ?_, ?_⟩
  · simp only [BeaconState.set_slashings, run, lh, milhouse.vector.Vector.get_mut.U8192, place, entry, Model.writeBack]
    rfl
  · rw [View.abs_slashings]
    exact writeCircularRooted_abs (β := UInt64) u64 (by decide : (8192 : UInt64) ≠ 0) v.slashings (getCurrentEpoch v.abs) value

theorem get_slashings_corr (setting : Setting spec config) (v : View f) :
    ReadCorr (types.state.beacon_state.BeaconState.get_slashings v.state v.currentEpoch)
      (readCircular v.abs.slashings.elements (getCurrentEpoch v.abs)) (fun x y => u64 x = y) := by
  obtain ⟨x, run, read⟩ := get_slashings_ok setting v
  exact .inl ⟨_, _, run, read, x, rfl, rfl⟩

theorem set_slashings_corr (setting : Setting spec config) (v : View f) (value : U64) :
    StepCorr (types.state.beacon_state.BeaconState.set_slashings v.state v.currentEpoch value)
      ((writeCircularRooted v.abs.slashings (getCurrentEpoch v.abs) (u64 value)).map
        fun slashings => { v.abs with slashings })
      (fun _ w => ∃ slashings, w = { v with slashings }) := by
  obtain ⟨slashings, run, write⟩ := set_slashings_ok setting v value
  rw [run]
  exact .inl ⟨_, _, rfl, by rw [write]; rfl, (), _, rfl, View.abs_with_slashings v _, _, rfl⟩

theorem build_slashings_cache_ok (setting : Setting spec config) (v : View f) (caches : CachesOk v) :
    ∃ cache, types.state.beacon_state.BeaconState.build_slashings_cache v.state =
        ok (.Ok (), ({ v with slashings_cache := cache } : View f).state) ∧
      cache.latest_block_slot = some v.latest_block_header.slot ∧
      CachesOk { v with slashings_cache := cache } := by
  by_cases built : v.slashings_cache.latest_block_slot = some v.latest_block_header.slot
  · refine ⟨v.slashings_cache, ?_, built, caches⟩
    simp only [BeaconState.build_slashings_cache, types.state.slashings_cache.SlashingsCache.is_initialized, lh, built,
      decide_true, ↓reduceIte]
  · obtain ⟨items, yields, mem⟩ := slashed_yields (f := f)
      (types.state.slashings_cache.SlashingsCache.new.closure.Insts.CoreOpsFunctionFnMutTuplePairUsizeValidatorOptionUsize
        (milhouse.any_list.AnyListRef.U1099511627776.Insts.CoreIterTraitsCollectIntoIteratorT0AnyListIter
          types.validator.validator.Validator
          (alloc.collections.btree.map.BTreeMap Usize types.validator.validator.Validator alloc.alloc.Global))
        (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsExact_sizeExactSizeIterator types.validator.validator.Validator
          (alloc.collections.btree.map.BTreeMap Usize types.validator.validator.Validator alloc.alloc.Global))
        (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator types.validator.validator.Validator
          (alloc.collections.btree.map.BTreeMap Usize types.validator.validator.Validator alloc.alloc.Global)))
      () (slashed_call _ _ _) v.validators.vals 0#usize (by simpa using v.validators.len_le_max)
    refine ⟨⟨some v.latest_block_header.slot, ⟨items.foldl Model.insertVal []⟩⟩, ?_, rfl, ?_⟩
    · simp only [BeaconState.build_slashings_cache, types.state.slashings_cache.SlashingsCache.is_initialized, lh,
        types.state.slashings_cache.SlashingsCache.new, enumerate_eq, core.iter.traits.iterator.Iterator.filter_map,
        core.iter.traits.iterator.Iterator.collect.default, built, decide_false, Bool.false_eq_true, ↓reduceIte,
        rpds.set.hash_trie_set.HashTrieSet.Insts.CoreIterTraitsCollectFromIterator.from_iter, Model.collect,
        core.iter.traits.collect.IntoIterator.Blanket.into_iter, yields.toList, List.reverse_nil, List.nil_append]
    · have good : SlashedOk v.abs (⟨some v.latest_block_header.slot, ⟨items.foldl Model.insertVal []⟩⟩ :
          types.state.slashings_cache.SlashingsCache) := by
        intro slot _ _ index
        show index ∈ items.foldl Model.insertVal [] ↔ _
        rw [mem_insertAll, mem]
        simp [validator, Function.comp_def]
      cases f <;> exact ⟨caches.total, caches.committees, caches.progressive, caches.pubkeys, caches.exits, good,
        caches.epoch⟩

end LeanLh.Refines
