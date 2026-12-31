module

public import LeanLh.Refines.EpochRest.BaseRewards
public import LeanLh.Refines.EpochRest.ProgressiveInit
public import LeanLh.Refines.Slots.CacheState

/-!
# The epoch cache

`PreEpochCache` collects the effective balances for the next epoch, and `into_epoch_cache` makes the cache of it.
`initialize_epoch_cache` builds the cache of the current epoch from the state.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open lean_entry.state_processing.epoch_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The cache holds the effective balances of `validators` and the base rewards for the total of its epoch. -/
structure CacheHolds (inner : types.state.epoch_cache.Inner) (validators : List Validator) : Prop where
  increment : inner.effective_balance_increment.val = 10 ^ 9
  balances : inner.effective_balances.val.map u64 = validators.map (·.effectiveBalance)
  rewards : ∃ perIncrement,
    getBaseRewardPerIncrement Preset.mainnet (max (10 ^ 9) (activeSum validators (u64 inner.key.epoch))).toUInt64 =
      .ok perIncrement ∧
    ∀ increments ≤ 2048, ∃ reward, inner.base_rewards.val[increments]? = some reward ∧
      reward.val = increments * perIncrement.toNat

/-- A cache that holds the registry of the state is a good cache. -/
theorem CacheHolds.epochCacheOk {fork : Fork} {t : BeaconState Preset.mainnet fork} {inner : types.state.epoch_cache.Inner}
    (h : CacheHolds inner t.validators.data.toList) (near : NotAhead t (u64 inner.key.epoch)) : EpochCacheOk t ⟨some ⟨inner⟩⟩ := by
  rintro _ ⟨⟩
  have size : inner.effective_balances.val.length = t.validators.data.size := by
    simpa using congrArg List.length h.balances
  refine ⟨near, fun _ => ⟨h.increment, Nat.le_of_eq size, fun i v here => .inl ?_, h.rewards⟩⟩
  have := congrArg (·[i]?) h.balances
  simp only [List.getElem?_map, Array.getElem?_toList, here, Option.map_some] at this
  obtain ⟨x, at_, value⟩ := Option.map_eq_some_iff.mp this
  simp only [at_, Option.map_some, Option.some.injEq]
  rw [← value, u64_toNat]

/-- `into_epoch_cache` makes the cache of what was collected.

`total` allows a total that has the minimum of one increment already: `initialize_epoch_cache` gives one. -/
theorem EpochRest.into_epoch_cache_holds (setting : Setting spec config) (f : Live) (next : PreEpochCache)
    (queue : types.state.activation_queue.ActivationQueue) {validators : List Validator}
    (balances : next.effective_balances.val.map u64 = validators.map (·.effectiveBalance))
    (sum : max (10 ^ 9) next.total_active_balance.val = max (10 ^ 9) (activeSum validators (u64 next.epoch_key.epoch)))
    (near : u64 next.epoch_key.epoch ≠ FAR_FUTURE_EPOCH)
    (started : f.start config ≤ u64 next.epoch_key.epoch) :
    ∃ inner, PreEpochCache.into_epoch_cache next queue spec = ok (.Ok ⟨some ⟨inner⟩⟩) ∧ inner.key = next.epoch_key ∧
      inner.effective_balances = next.effective_balances ∧ inner.activation_queue = queue ∧ CacheHolds inner validators := by
  obtain ⟨total, largest, amount⟩ := u64_max_ok next.total_active_balance spec.effective_balance_increment
  rw [setting.increment_val, Nat.max_comm, sum] at amount
  obtain ⟨root, root_eq, _⟩ := EpochRest.integer_sqrt_ok total
  obtain ⟨per, per_eq, spec_per, value⟩ := EpochRest.base_reward_per_increment_ok setting total (by omega)
  have small : per.val ≤ 2023908 := value ▸ LeanLh.Spec.per_increment_le total.val (by omega)
  obtain ⟨called, named, _, largest_balance⟩ := EpochRest.max_effective_balance_ok setting.fits f near started
  have count : divChecked (u64 spec.max_effective_balance_electra) (u64 spec.effective_balance_increment) = .ok 2048 := by
    rw [setting.fits.max_effective_balance_electra, setting.fits.effective_balance_increment]; rfl
  have more : addChecked 2048 1 = .ok 2049 := rfl
  obtain ⟨rewards, run, size, table⟩ := EpochRest.rewards_loop setting f near started next.effective_balances queue root per small
    (toU64 2048) (by decide) 2048 0#u64 (alloc.vec.Vec.with_capacity U64 (UScalar.cast .Usize (toU64 2049))) rfl (by decide) rfl
    (fun i x at_ => absurd at_ (by simp [alloc.vec.Vec.with_capacity]))
  refine ⟨⟨next.epoch_key, next.effective_balances, rewards, queue, spec.effective_balance_increment⟩, ?_, rfl, rfl, rfl, ?_⟩
  · simp only [PreEpochCache.into_epoch_cache, largest, state_processing.common.base.SqrtTotalActiveBalance.new, root_eq, per_eq, named, largest_balance,
      lh, count, u64_toU64, more, core.ops.range.RangeInclusive.new]
    exact run
  · refine ⟨setting.increment_val, balances, u64 per, ?_, fun i le => ?_⟩
    · rw [show (max (10 ^ 9) (activeSum validators (u64 next.epoch_key.epoch))).toUInt64 = u64 total from
        (u64_of_val (by rw [amount, UInt64.toNat_ofNat_of_lt' (by have := total.hBounds; rw [amount] at this; exact this)])).symm]
      exact spec_per
    · obtain ⟨reward, here⟩ : ∃ reward, rewards.val[i]? = some reward :=
        ⟨_, List.getElem?_eq_getElem (by rw [size]; exact Nat.lt_succ_of_le le)⟩
      exact ⟨reward, here, table i reward here⟩

/-! ## Collecting the effective balances -/

theorem usize_big (setting : Setting spec config) : Usize.max = 2 ^ 64 - 1 := by
  have := setting.h64
  simp only [Usize.max, Usize.numBits, UScalarTy.numBits, this]

namespace EpochRest

theorem vec_get_mut {α : Type} (xs : alloc.vec.Vec α) (i : Usize) :
    core.slice.Slice.get_mut (core.slice.index.SliceIndexUsizeSlice α) xs.slice i =
      ok (xs.val[i.val]?, xs.slice.set_opt i) := by
  simp [core.slice.Slice.get_mut, alloc.vec.Vec.val]

theorem vec_write_back {α : Type} (xs : alloc.vec.Vec α) (i : Usize) (x : α) :
    (⟨xs.slice.set_opt i (some x)⟩ : alloc.vec.Vec α).val = xs.val.set i.val x := by
  have set : ∀ (l : List α) (k : Nat), l.set_opt k (some x) = l.set k x := by
    intro l
    induction l with
    | nil => intro k; simp
    | cons y l ih => intro k; cases k with
      | zero => simp
      | succ k => simp [ih]
  simp [alloc.vec.Vec.val, Slice.set_opt_val_eq, set]

end EpochRest

/-- The next validator joins the collection, or one that is there gets a new effective balance. -/
theorem PreEpochCache.update_effective_balance_ok (setting : Setting spec config) (next : PreEpochCache) {epoch : Epoch}
    {known : List Validator} (held : NextCacheOk known epoch next) (index : Usize) (balance : U64) (v : Validator)
    (value : u64 balance = v.effectiveBalance) (count : index.val < 2 ^ 40)
    (place : index.val = known.length ∨ ∃ old, known[index.val]? = some old ∧
      (isActiveValidator v epoch = isActiveValidator old epoch))
    (fits : activeSum known epoch + balance.val < 2 ^ 64) :
    ∃ next', PreEpochCache.update_effective_balance next index balance (isActiveValidator v epoch) = ok (.Ok (), next') ∧
      next'.epoch_key = next.epoch_key ∧
      NextCacheOk (if index.val = known.length then known ++ [v] else known.set index.val v) epoch next' := by
  have size : next.effective_balances.val.length = known.length := by simpa using congrArg List.length held.balances
  have len : (index = alloc.vec.Vec.len next.effective_balances) ↔ index.val = known.length := by
    rw [← size]
    exact ⟨fun same => by rw [same]; simp, fun same => by apply UScalar.eq_of_val_eq; simpa using same⟩
  have bval : balance.val = v.effectiveBalance.toNat := by rw [← value, u64_toNat]
  have add : ∀ a : Nat, a = activeSum known epoch → ∀ x : U64, x.val = a →
      addChecked (u64 x) (u64 balance) = .ok (u64 x + u64 balance) ∧ (u64 x + u64 balance).toNat = a + balance.val :=
    fun a same x is => by
      have room : (u64 x).toNat + (u64 balance).toNat < 2 ^ 64 := by rw [u64_toNat, u64_toNat]; omega
      exact ⟨by rw [addChecked, ite_eq_left room], by rw [UInt64.toNat_add, Nat.mod_eq_of_lt room, u64_toNat, u64_toNat, is]⟩
  obtain ⟨added, sum⟩ := add _ rfl next.total_active_balance held.total
  by_cases new : index.val = known.length
  · obtain ⟨balances, push, content⟩ := EpochRest.push_ok next.effective_balances balance (by rw [size, usize_big setting]; omega)
    have all : balances.val.map u64 = (known ++ [v]).map (·.effectiveBalance) := by
      rw [content, List.map_append, List.map_append, held.balances]; simp [value]
    rw [ite_eq_left new]
    cases active : isActiveValidator v epoch with
    | true =>
      refine ⟨⟨next.epoch_key, balances, toU64 (u64 next.total_active_balance + u64 balance)⟩, ?_, rfl, all, ?_⟩
      · simp only [PreEpochCache.update_effective_balance, len.mpr new, ↓reduceIte, push, lh, added]
      · rw [toU64_val, sum, activeSum_append]; simp [activeWeight, active, bval]
    | false =>
      refine ⟨⟨next.epoch_key, balances, next.total_active_balance⟩, ?_, rfl, all, ?_⟩
      · simp only [PreEpochCache.update_effective_balance, len.mpr new, ↓reduceIte, push, lh, Bool.false_eq_true]
      · rw [held.total, activeSum_append]; simp [activeWeight, active]
  · obtain ⟨old, here, same⟩ := place.resolve_left new
    rw [ite_eq_right new]
    have at_ : next.effective_balances.val[index.val]? = some (toU64 old.effectiveBalance) := by
      have := congrArg (·[index.val]?) held.balances
      simp only [List.getElem?_map, here, Option.map_some] at this
      obtain ⟨x, at_, value⟩ := Option.map_eq_some_iff.mp this
      rw [at_, ← value, toU64_u64]
    obtain ⟨change, bound⟩ : activeSum (known.set index.val v) epoch + activeWeight epoch old =
        activeSum known epoch + activeWeight epoch v ∧ activeWeight epoch old ≤ activeSum known epoch := by
      refine ⟨activeSum_set here epoch v, ?_⟩
      rw [activeSum_eq]
      exact le_sum (by simp [here] : (known.map (activeWeight epoch))[index.val]? = _)
    have write : ∀ total : U64, total.val = activeSum (known.set index.val v) epoch →
        NextCacheOk (known.set index.val v) epoch
          ⟨next.epoch_key, ⟨next.effective_balances.slice.set_opt index (some balance)⟩, total⟩ := fun total h => by
      refine ⟨?_, h⟩
      rw [EpochRest.vec_write_back, List.map_set, held.balances, List.map_set, value]
    have ne : ¬ index = alloc.vec.Vec.len next.effective_balances := mt len.mp new
    cases active : isActiveValidator v epoch with
    | true =>
      have was : activeWeight epoch old = old.effectiveBalance.toNat := by simp [activeWeight, ← same, active]
      have now : activeWeight epoch v = balance.val := by simp [activeWeight, active, bval]
      rw [was] at change bound
      rw [now] at change
      have less : subChecked (u64 next.total_active_balance + u64 balance) old.effectiveBalance =
          .ok (u64 next.total_active_balance + u64 balance - old.effectiveBalance) := by
        rw [subChecked, ite_eq_left (UInt64.le_iff_toNat_le.mpr (by rw [sum]; omega))]
      refine ⟨⟨next.epoch_key, _, toU64 (u64 next.total_active_balance + u64 balance - old.effectiveBalance)⟩, ?_, rfl,
        write _ ?_⟩
      · simp only [PreEpochCache.update_effective_balance, ne, ↓reduceIte, alloc.vec.Vec.deref_mut, EpochRest.vec_get_mut, at_, lh, added, u64_toU64, less]
      · rw [toU64_val, UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by rw [sum]; omega)), sum]; omega
    | false =>
      have was : activeWeight epoch old = 0 := by simp [activeWeight, ← same, active]
      have now : activeWeight epoch v = 0 := by simp [activeWeight, active]
      rw [was, now] at change
      refine ⟨⟨next.epoch_key, ⟨next.effective_balances.slice.set_opt index (some balance)⟩, next.total_active_balance⟩, ?_, rfl,
        write _ (by rw [held.total]; omega)⟩
      simp only [PreEpochCache.update_effective_balance, ne, ↓reduceIte, alloc.vec.Vec.deref_mut, EpochRest.vec_get_mut, at_, lh, Bool.false_eq_true]

/-! ## The empty cache of the next epoch -/

/-- `new_for_next_epoch`: nothing is collected yet. -/
theorem PreEpochCache.new_for_next_epoch_ok (setting : Setting spec config) (v : View f) :
    ∃ next, PreEpochCache.new_for_next_epoch v.state = ok (.Ok next, v.state) ∧
      u64 next.epoch_key.epoch = getCurrentEpoch v.abs + 1 ∧ NextCacheOk [] (getCurrentEpoch v.abs + 1) next := by
  have small := getCurrentEpoch_lt v.abs
  have later : addChecked (getCurrentEpoch v.abs) 1 = .ok (getCurrentEpoch v.abs + 1) := by
    rw [addChecked, ite_eq_left (by rw [UInt64.toNat_one]; omega)]
  have empty : ∀ (k : Usize) key, NextCacheOk [] (getCurrentEpoch v.abs + 1) ⟨key, alloc.vec.Vec.with_capacity U64 k, 0#u64⟩ :=
    fun k key => ⟨rfl, rfl⟩
  obtain ⟨computed, made⟩ := v.hashTreeRoot_ok setting.h64
  have filled : ∀ h : types.block.beacon_block_header.BeaconBlockHeader, ∃ r,
      types.block.beacon_block_header.BeaconBlockHeader.canonical_root h = ok r := fun h =>
    let ⟨r, _, run⟩ := header_root_ok h; ⟨r, run⟩
  cases zero : v.latest_block_header.state_root.val.all (· = 0#u8) with
  | true =>
    obtain ⟨r, run⟩ := filled ⟨v.latest_block_header.slot, v.latest_block_header.proposer_index,
      v.latest_block_header.parent_root, toRoot computed, v.latest_block_header.body_root⟩
    refine ⟨⟨⟨toU64 (getCurrentEpoch v.abs + 1), r⟩, alloc.vec.Vec.with_capacity U64 0#usize, 0#u64⟩, ?_, rfl, empty _ _⟩
    simp only [PreEpochCache.new_for_next_epoch, lh, alloy_primitives.bits.fixed.FixedBytes.is_zero, zero, ↓reduceIte,
      types.state.beacon_state.BeaconState.update_tree_hash_cache, View.absState_state, treeRoot_ok made,
      types.state.beacon_state.BeaconState.get_latest_block_root,
      types.block.beacon_block_header.BeaconBlockHeader.Insts.CoreCloneClone.clone,
      alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCloneClone.clone, core.clone.impls.CloneU64.clone, run, later]
    rfl
  | false =>
    obtain ⟨r, run⟩ := filled v.latest_block_header
    refine ⟨⟨⟨toU64 (getCurrentEpoch v.abs + 1), r⟩, alloc.vec.Vec.with_capacity U64 0#usize, 0#u64⟩, ?_, rfl, empty _ _⟩
    simp only [PreEpochCache.new_for_next_epoch, lh, alloy_primitives.bits.fixed.FixedBytes.is_zero, zero, Bool.false_eq_true,
      ↓reduceIte, run, later]
    rfl

/-- The finished cache of the next epoch. -/
theorem PreEpochCache.into_epoch_cache_ok (setting : Setting spec config) (v : View f) (next : PreEpochCache)
    (queue : types.state.activation_queue.ActivationQueue) (started : f.start config ≤ getCurrentEpoch v.abs)
    (epoch : u64 next.epoch_key.epoch = getCurrentEpoch v.abs + 1)
    (full : NextCacheOk v.abs.validators.data.toList (getCurrentEpoch v.abs + 1) next) :
    ∃ cache inner, PreEpochCache.into_epoch_cache next queue spec = ok (.Ok cache) ∧ EpochCacheOk v.abs cache ∧
      cache.inner = some inner ∧ inner.value.key = next.epoch_key := by
  have small := getCurrentEpoch_lt v.abs
  have later := next_toNat v.abs
  obtain ⟨inner, run, key, _, _, holds⟩ := EpochRest.into_epoch_cache_holds setting f next queue full.balances
    (by rw [epoch, full.total])
    (by
      rw [epoch]; intro far
      have := congrArg UInt64.toNat far
      have top : FAR_FUTURE_EPOCH.toNat = 2 ^ 64 - 1 := by decide
      omega)
    (by rw [epoch]; refine UInt64.le_trans started ?_; rw [UInt64.le_iff_toNat_le, later]; omega)
  exact ⟨_, ⟨inner⟩, run, holds.epochCacheOk (by rw [key, epoch]; exact Nat.le_of_eq later), rfl, key⟩

end LeanLh.Refines
