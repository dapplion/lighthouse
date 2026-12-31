module

public import LeanLh.Refines.EpochRest.EpochCache
public import LeanLh.Refines.Committees.Roots
public import LeanLh.Refines.Committees.Totals
import all Aeneas.Std.Core.Cmp

/-!
# Building the epoch cache of the current epoch, and reading it
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open lean_entry.state_processing.epoch_cache
open lean_entry.types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace EpochRest

/-! ## The parts of `initialize_epoch_cache` -/

/-- The activation queue is a sorted set. An insertion never fails. -/
theorem insertSorted_ok {T : Type} (cmp : T → T → Result Ordering) (total : ∀ a b, ∃ o, cmp a b = ok o) (x : T) :
    ∀ l : List T, ∃ r, Model.insertSorted cmp x l = ok r
  | [] => ⟨_, rfl⟩
  | y :: l => by
    obtain ⟨o, run⟩ := total x y
    obtain ⟨r, rest⟩ := insertSorted_ok cmp total x l
    cases o <;> simp only [Model.insertSorted, run, rest, bind_ok] <;> exact ⟨_, rfl⟩

theorem add_to_queue_ok (queue : types.state.activation_queue.ActivationQueue) (i : Usize) (x : types.validator.validator.Validator)
    (e : types.core.slot_epoch.Epoch) (spec : types.core.chain_spec.ChainSpec) :
    ∃ queue', types.state.activation_queue.ActivationQueue.add_if_could_be_eligible_for_activation queue i x e spec = ok queue' := by
  have total : ∀ a b, ∃ o, (Pair.Insts.CoreCmpOrd types.core.slot_epoch.Epoch.Insts.CoreCmpOrd core.cmp.OrdUsize).cmp a b = ok o :=
    fun a b => by
      show ∃ o, Pair.Insts.CoreCmpOrd.cmp types.core.slot_epoch.Epoch.Insts.CoreCmpOrd core.cmp.OrdUsize a b = ok o
      have first : types.core.slot_epoch.Epoch.Insts.CoreCmpOrd.cmp a.1 b.1 = ok (core.cmp.impls.OrdU64.cmp a.1 b.1) := rfl
      simp only [Pair.Insts.CoreCmpOrd.cmp, first, bind_ok]
      cases core.cmp.impls.OrdU64.cmp a.1 b.1 <;> exact ⟨_, rfl⟩
  obtain ⟨⟨new, vals⟩, run⟩ := insertSorted_ok _ total (x.activation_eligibility_epoch, i) queue.queue.vals
  have eligible : ∃ b, types.validator.validator.Validator.could_be_eligible_for_activation_at x e spec = ok b := by
    simp only [types.validator.validator.Validator.could_be_eligible_for_activation_at, lh]
    split <;> exact ⟨_, rfl⟩
  obtain ⟨b, eligible⟩ := eligible
  cases b
  · exact ⟨queue, by simp only [types.state.activation_queue.ActivationQueue.add_if_could_be_eligible_for_activation, eligible,
      bind_ok, Bool.false_eq_true, ↓reduceIte]⟩
  · refine ⟨⟨⟨vals⟩⟩, ?_⟩
    simp only [types.state.activation_queue.ActivationQueue.add_if_could_be_eligible_for_activation, eligible,
      bind_ok, ↓reduceIte, alloc.collections.btree.set.BTreeSet.insert, run]
    show Aeneas.Std.bind (ok (new, (⟨vals⟩ : alloc.collections.btree.set.BTreeSet _ _))) _ = _
    simp only [bind_ok]
    rfl

/-- The loop collects the effective balances of all validators. -/
theorem collect_loop (spec : types.core.chain_spec.ChainSpec) (next_epoch : types.core.slot_epoch.Epoch)
    (xs : List types.validator.validator.Validator) (i : Usize) (balances : alloc.vec.Vec U64)
    (queue : types.state.activation_queue.ActivationQueue) (size : balances.val.length = i.val)
    (small : i.val + xs.length ≤ Usize.max) :
    ∃ balances' queue', initialize_epoch_cache_loop ⟨View.iterOf f xs, i⟩ spec next_epoch balances queue = ok (balances', queue') ∧
      balances'.val = balances.val ++ xs.map (·.effective_balance) := by
  induction xs generalizing i balances queue with
  | nil =>
    refine ⟨balances, queue, ?_, by simp⟩
    simp only [initialize_epoch_cache_loop]
    rw [loop.eq_1]
    simp only [initialize_epoch_cache_loop.body, core.iter.adapters.enumerate.IteratorEnumerate.next, lh]
  | cons x xs ih =>
    rw [List.length_cons] at small
    obtain ⟨balances', push, content⟩ := push_ok balances x.effective_balance (by omega)
    obtain ⟨queue', add⟩ := add_to_queue_ok queue i x next_epoch spec
    obtain ⟨k, up, value⟩ : ∃ k : Usize, i + 1#usize = ok k ∧ k.val = i.val + 1 := by
      have := Usize.add_spec (x := i) (y := 1#usize) (by simp; omega)
      revert this
      cases h : i + 1#usize <;> simp
    obtain ⟨balances'', queue'', rest, content'⟩ := ih k balances' queue' (by rw [content, value]; simp [size]) (by omega)
    refine ⟨balances'', queue'', ?_, by rw [content', content]; simp⟩
    simp only [initialize_epoch_cache_loop] at rest ⊢
    rw [loop.eq_1]
    simp only [initialize_epoch_cache_loop.body, core.iter.adapters.enumerate.IteratorEnumerate.next, lh, up, push, add]
    exact rest

/-- The root that the cache is stored under exists. -/
theorem epoch_cache_decision_root_ok (setting : Setting spec config) (v : View f) (early : v.slot.val + 8192 < 2 ^ 64)
    (given : alloy_primitives.bits.fixed.FixedBytes 32#usize) :
    ∃ r, BeaconState.epoch_cache_decision_root v.state given = ok (.Ok r) := by
  have epoch : (getCurrentEpoch v.abs).toNat = v.slot.val / 32 := by
    simp only [getCurrentEpoch, computeEpochAtSlot, UInt64.toNat_div, slots_per_epoch_toNat, View.abs_slot, u64_toNat]
  have product : (getCurrentEpoch v.abs).toNat * (Preset.mainnet.SLOTS_PER_EPOCH : UInt64).toNat < 2 ^ 64 := by
    rw [slots_per_epoch_toNat, epoch]; omega
  have start : computeStartSlotAtEpoch Preset.mainnet (getCurrentEpoch v.abs) =
      .ok (getCurrentEpoch v.abs * Preset.mainnet.SLOTS_PER_EPOCH) := by
    simp only [computeStartSlotAtEpoch, mulChecked, product, ↓reduceIte]
  obtain ⟨d, decided, value⟩ : ∃ d : types.core.slot_epoch.Slot,
      BeaconState.attester_shuffling_decision_slot v.state .Next = ok d ∧ d.val = v.slot.val / 32 * 32 - 1 := by
    refine ⟨toU64 (saturatingSub (getCurrentEpoch v.abs * Preset.mainnet.SLOTS_PER_EPOCH) 1), ?_, ?_⟩
    · simp only [BeaconState.attester_shuffling_decision_slot, lh, start]
      exact congrArg ok (u64_injective (by simp))
    · rw [toU64_val, saturatingSub_toNat, UInt64.toNat_mul, Nat.mod_eq_of_lt product, slots_per_epoch_toNat, epoch]; rfl
  simp only [BeaconState.epoch_cache_decision_root, BeaconState.attester_shuffling_decision_root, decided, lh]
  by_cases now : u64 v.slot = u64 d
  · exact ⟨given, by simp only [now, ↓reduceIte]⟩
  · have other : v.slot.val ≠ d.val := fun same => now (u64_of_val same)
    obtain ⟨i, found, place⟩ := get_latest_block_roots_index_ok setting v d (by omega) (by omega) (by omega)
    obtain ⟨r, entry⟩ := Committees.fixed_entry v.block_roots (Nat.mod_lt d.val (by decide : 0 < 8192))
    refine ⟨r, ?_⟩
    simp only [now, ↓reduceIte, BeaconState.get_block_root, found, lh, core.result.ResultShared0TE.copied,
      milhouse.vector.Vector.get.U8192, place, entry]

/-- `build_total_active_balance_cache` writes only the total. -/
theorem build_total_ok (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (small : activeSum v.abs.validators.data.toList (getCurrentEpoch v.abs) < 2 ^ 64) :
    ∃ total : U64, BeaconState.build_total_active_balance_cache v.state spec =
        ok (.Ok (), View.state { v with total_active_balance := some (v.currentEpoch, total) }) ∧
      total.val = max (10 ^ 9) (activeSum v.abs.validators.data.toList (getCurrentEpoch v.abs)) := by
  by_cases already : TotalBuilt v
  · obtain ⟨total, cached⟩ := already
    have value := (caches.total _ _ cached).2 (.inl (by simp [View.currentEpoch]))
    rw [View.currentEpoch, u64_toU64] at value
    refine ⟨total, ?_, value⟩
    have same : ({ v with total_active_balance := some (v.currentEpoch, total) } : View f) = v := by rw [← cached]
    rw [same]
    simp only [BeaconState.build_total_active_balance_cache, BeaconState.get_total_active_balance_at_epoch, lh, cached,
      core.option.Option.ok_or, core.result.Result.is_err, ↓reduceIte, Bool.false_eq_true]
  · obtain ⟨total, run, value⟩ := compute_total_active_balance_slow_ok setting v small
    refine ⟨total, ?_, value⟩
    have failed : ∃ e, BeaconState.get_total_active_balance_at_epoch v.state v.currentEpoch = ok (.Err e) := by
      cases cached : v.total_active_balance with
      | none =>
        simp only [BeaconState.get_total_active_balance_at_epoch, lh, cached, core.option.Option.ok_or]
        exact ⟨_, rfl⟩
      | some pair =>
        obtain ⟨epoch, total⟩ := pair
        have other : ¬ (u64 epoch = getCurrentEpoch v.abs) := fun same =>
          already ⟨total, by rw [cached, View.currentEpoch, ← same, toU64_u64]⟩
        simp only [BeaconState.get_total_active_balance_at_epoch, lh, cached, core.option.Option.ok_or, other, decide_false,
          Bool.false_eq_true, ↓reduceIte]
        exact ⟨_, rfl⟩
    obtain ⟨e, failed⟩ := failed
    simp only [BeaconState.build_total_active_balance_cache, failed, lh, core.result.Result.is_err,
      BeaconState.force_build_total_active_balance_cache, run, ↓reduceIte]

end EpochRest

/-- Another total and epoch cache that agree with the state. -/
theorem CachesOk.with_totals {v : View f} (h : CachesOk v) {total : Option (types.core.slot_epoch.Epoch × U64)}
    {cache : types.state.epoch_cache.EpochCache} (sum : TotalOk v.abs total) (new : EpochCacheOk v.abs cache) :
    CachesOk { v with total_active_balance := total, epoch_cache := cache } := by
  cases f <;> exact ⟨sum, h.committees, h.progressive, h.pubkeys, h.exits, h.slashed, new⟩

/-- `initialize_epoch_cache`: the cache of the current epoch is there after it, built or old. -/
theorem EpochRest.epoch_cache_built (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (ready : EpochCacheReady config v) :
    ∃ total cache, initialize_epoch_cache v.state spec =
        ok (.Ok (), View.state { v with total_active_balance := total, epoch_cache := cache }) ∧
      CachesOk { v with total_active_balance := total, epoch_cache := cache } ∧
      (total = v.total_active_balance ∨ ∃ balance, total = some (v.currentEpoch, balance)) ∧
      ∃ inner, cache.inner = some inner ∧ inner.value.key.epoch = v.currentEpoch := by
  obtain ⟨root, decided⟩ := EpochRest.epoch_cache_decision_root_ok setting v ready.early (Array.repeat 32#usize 0#u8)
  obtain ⟨b, checked, valid⟩ : ∃ b, is_epoch_cache_initialized v.state = ok (.Ok b) ∧
      (b = true → ∃ inner, v.epoch_cache.inner = some inner ∧ inner.value.key.epoch = v.currentEpoch) := by
    simp only [is_epoch_cache_initialized, lh, decided, types.state.epoch_cache.EpochCache.check_validity,
      alloy_primitives.bits.fixed.FixedBytes.Insts.Fixed_bytesFixedBytesExtended.zero]
    cases cached : v.epoch_cache.inner with
    | none =>
      refine ⟨false, ?_, nofun⟩
      simp only [lh, core.result.Result.is_ok]
    | some inner =>
      by_cases now : u64 inner.value.key.epoch = getCurrentEpoch v.abs
      · have epoch : inner.value.key.epoch = v.currentEpoch := u64_injective now
        obtain ⟨b, differ⟩ : ∃ b, core.cmp.PartialEq.ne.trait_default
            (alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCmpPartialEqFixedBytes 32#usize)
            inner.value.key.decision_block_root root = ok b := by
          simp only [core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default,
            alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCmpPartialEqFixedBytes.eq, bind_tc_ok]
          exact ⟨_, rfl⟩
        refine ⟨!b, ?_, fun _ => ⟨inner, rfl, epoch⟩⟩
        simp only [lh, alloc.rcs.arc.Arc.Insts.CoreOpsDerefDeref.deref, now, ne_eq, not_true_eq_false, ↓reduceIte, differ]
        cases b <;> simp only [Bool.false_eq_true, ↓reduceIte, bind_ok, core.result.Result.is_ok] <;> rfl
      · refine ⟨false, ?_, nofun⟩
        simp only [lh, alloc.rcs.arc.Arc.Insts.CoreOpsDerefDeref.deref, now, ne_eq, not_false_eq_true, ↓reduceIte, core.result.Result.is_ok]
  cases b with
  | true =>
    refine ⟨v.total_active_balance, v.epoch_cache, ?_, caches.with_totals caches.total caches.epoch, .inl rfl, valid rfl⟩
    simp only [initialize_epoch_cache, checked, lh, ↓reduceIte]
  | false =>
    obtain ⟨total, build, value⟩ := EpochRest.build_total_ok setting v caches ready.total
    have small := getCurrentEpoch_lt v.abs
    have later : addChecked (getCurrentEpoch v.abs) 1 = .ok (getCurrentEpoch v.abs + 1) := by
      rw [addChecked, ite_eq_left (by rw [UInt64.toNat_one]; omega)]
    have slice : (0#usize).val = 0 := rfl
    obtain ⟨balances, queue, collect, content⟩ := EpochRest.collect_loop (f := f) spec (toU64 (getCurrentEpoch v.abs + 1))
      v.validators.vals 0#usize (alloc.vec.Vec.with_capacity U64 v.validators.len) ⟨⟨[]⟩⟩ rfl
      (by rw [slice, Nat.zero_add]; exact v.validators.len_le_max)
    obtain ⟨inner, make, key, same, _, holds⟩ := EpochRest.into_epoch_cache_holds setting f
      ⟨⟨v.currentEpoch, root⟩, balances, total⟩ queue (validators := v.abs.validators.data.toList)
      (by rw [content]; simp [alloc.vec.Vec.with_capacity, validator, Function.comp_def]) (by rw [value]; exact Nat.max_eq_right (Nat.le_max_left _ _))
      (by rw [u64_currentEpoch]; intro far; rw [far] at small; exact absurd small (by decide)) ready.started
    refine ⟨some (v.currentEpoch, total), ⟨some ⟨inner⟩⟩, ?_, ?_, .inr ⟨total, rfl⟩, ⟨inner⟩, rfl, by rw [key]⟩
    · have ready_total : BeaconState.get_total_active_balance_at_epoch
          (View.state { v with total_active_balance := some (v.currentEpoch, total) }) v.currentEpoch = ok (.Ok total) := by
        simp only [BeaconState.get_total_active_balance_at_epoch, lh, core.option.Option.ok_or, ↓reduceIte]
      have default_queue : types.state.activation_queue.ActivationQueue.Insts.CoreDefaultDefault.default = ok ⟨⟨[]⟩⟩ := by
        simp only [types.state.activation_queue.ActivationQueue.Insts.CoreDefaultDefault.default,
          alloc.collections.btree.set.BTreeSetTGlobal.Insts.CoreDefaultDefault.default, bind_ok]
      simp only [initialize_epoch_cache, checked, lh, Bool.false_eq_true, ↓reduceIte, decided, later, build,
        alloy_primitives.bits.fixed.FixedBytes.Insts.Fixed_bytesFixedBytesExtended.zero, ready_total, default_queue,
        core.iter.traits.iterator.Iterator.enumerate.trait_default, core.iter.traits.iterator.Iterator.enumerate.default,
        collect, make]
    · refine caches.with_totals (.of_current value) (holds.epochCacheOk ?_)
      rw [key]; exact Nat.le_succ _

/-- The cache of the current epoch, built or already there. -/
theorem initialize_epoch_cache_ok (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (ready : EpochCacheReady config v) :
    ∃ w total cache, initialize_epoch_cache v.state spec = ok (.Ok (), View.state w) ∧
      w = { v with total_active_balance := total, epoch_cache := cache } ∧ CachesOk w ∧ (TotalBuilt v → TotalBuilt w) ∧
      (v.total_active_balance = none → w.total_active_balance = none ∨ TotalBuilt w) ∧
      ∃ inner, w.epoch_cache.inner = some inner ∧ u64 inner.value.key.epoch = getCurrentEpoch v.abs := by
  obtain ⟨total, cache, run, ok, built, inner, there, epoch⟩ := EpochRest.epoch_cache_built setting v caches ready
  have slot : { v with total_active_balance := total, epoch_cache := cache }.currentEpoch = v.currentEpoch := by
    simp only [View.currentEpoch, getCurrentEpoch, View.abs_slot]
  refine ⟨_, total, cache, run, rfl, ok, fun known => ?_, fun empty => ?_, inner, there, by rw [epoch, u64_currentEpoch]⟩
  · rcases built with same | ⟨balance, new⟩
    · obtain ⟨balance, old⟩ := known
      exact ⟨balance, by rw [slot, ← old, ← same]⟩
    · exact ⟨balance, by rw [slot, ← new]⟩
  · rcases built with same | ⟨balance, new⟩
    · exact .inl (same.trans empty)
    · exact .inr ⟨balance, by rw [slot, ← new]⟩

end LeanLh.Refines
