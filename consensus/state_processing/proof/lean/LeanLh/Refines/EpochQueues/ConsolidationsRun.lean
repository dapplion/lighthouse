module

public import LeanLh.Refines.EpochQueues.Consolidations
public import LeanLh.Refines.EpochQueues.RefreshLoops
public import LeanLh.Refines.EpochLoop.Fields

/-!
# `process_pending_consolidations`

The balances move, the queue loses what was read, and the validators in a consolidation get their new effective balance.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs View LeanLh.Refines.Withdrawals
open state_processing.per_epoch_processing.single_pass state_processing.epoch_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem btree_yields {T : Type} (xs : List T) :
    Yields (alloc.collections.btree.set.Iter.Insts.CoreIterTraitsIteratorIterator T) xs ⟨xs⟩ := by
  induction xs with
  | nil => exact ⟨_, rfl⟩
  | cons x xs ih => exact ⟨_, rfl, ih⟩

/-- The new effective balances so far read no balance that moves. -/
theorem Refreshing.move {registry : Array Validator} {balances balances' : Array Gwei} {flags : List ParticipationFlags}
    {epoch : Epoch} {fork : Fork} {done : Nat → Bool} {covered : Nat} {vs : List types.validator.validator.Validator}
    {cache : PreEpochCache} {progressive : types.state.progressive_balances_cache.ProgressiveBalancesCache}
    (state : Refreshing registry balances flags epoch fork done covered vs cache progressive)
    (same : ∀ i, done i = true → balances'[i]? = balances[i]?) :
    Refreshing registry balances' flags epoch fork done covered vs cache progressive := by
  refine ⟨state.registry.trans ?_, state.next, state.current⟩
  refine congrArg Array.toList (Array.ext_getElem? ?_)
  intro i
  rw [refreshedList_getElem?, refreshedList_getElem?]
  cases h : done i with
  | false => simp
  | true => simp [Array.getD_eq_getD_getElem?, same i h]

theorem owned_iter262144 {T U : Type} (xs : Model.BoundedList (f.limit 262144) T) :
    ∃ owned, milhouse.any_list.AnyListRef.to_owned_list.U262144 (refOf262144 (U := U) xs) = ok owned ∧
      milhouse.any_list.AnyList.iter.U262144 owned = ok (iterOf f xs.vals) := by
  cases f <;> exact ⟨_, rfl, rfl⟩

theorem next_epoch_run (v : View f) {ctxt : StateContext} (context : StateContextOk v ctxt) :
    ∃ e : types.core.slot_epoch.Epoch, types.state.beacon_state.BeaconState.next_epoch v.state = ok (.Ok e) ∧
      u64 e = getCurrentEpoch v.abs + 1 := by
  have next := context.next
  have small := ctxt.next_epoch.hBounds
  have fits : (getCurrentEpoch v.abs).toNat + (1 : UInt64).toNat < 2 ^ 64 := by
    simp only [UScalarTy.numBits] at small
    rw [UInt64.toNat_one]
    omega
  have sum : addChecked (getCurrentEpoch v.abs) 1 = .ok (getCurrentEpoch v.abs + 1) :=
    addChecked_of_lt fits
  exact ⟨toU64 (getCurrentEpoch v.abs + 1), by rw [next_epoch_eq, sum]; rfl, u64_toU64 _⟩

/-- The function from its parts. -/
theorem consolidations_run {v w y x : View f} {set : alloc.collections.btree.set.BTreeSet Usize alloc.alloc.Global}
    {cache cache' : PreEpochCache} {band : EffectiveBalancesContext} {ctxt : StateContext} {e : types.core.slot_epoch.Epoch}
    {owned iter count queue a b c d s p ec ec1 back}
    (epoch : types.state.beacon_state.BeaconState.next_epoch v.state = ok (.Ok e))
    (own : milhouse.any_list.AnyListRef.to_owned_list.U262144 (refOf262144 v.pending_consolidations) = ok owned)
    (start : milhouse.any_list.AnyList.iter.U262144 owned = ok iter)
    (runs : process_pending_consolidations_loop0 iter v.state 0#usize e = ok (w.state, count, none))
    (pop : w.pending_consolidations.popFront count = (.Ok (), queue))
    (popped : ({ w with pending_consolidations := queue } : View f) = y)
    (borrow : types.state.beacon_state.BeaconState.mutable_validator_fields y.state = ok (.Ok (a, b, c, d, s, p, ec, ec1), back))
    (runs' : process_pending_consolidations_loop1 back c d s ec ec1 ⟨set.vals⟩ cache band ctxt spec a b d p =
      ok (x.state, cache', none)) :
    process_pending_consolidations v.state set cache band true ctxt spec = ok (.Ok (), x.state, cache') := by
  have elements : alloc.collections.btree.set.BTreeSet.Insts.CoreIterTraitsCollectIntoIteratorTIter.into_iter
      alloc.alloc.Global.Insts.CoreAllocAllocatorClone set = ok ⟨set.vals⟩ := rfl
  simp only [process_pending_consolidations, epoch, lh, own, start, runs, pop, okOr, ofMut262144_mutOf,
    popped, borrow, elements, runs', ↓reduceIte]

theorem process_pending_consolidations_ok (setting : Setting spec config) (v : View f) {ctxt : StateContext}
    (context : StateContextOk v ctxt) {band : EffectiveBalancesContext} (banded : BandOk band)
    (sizes : v.balances.vals.length = v.validators.vals.length)
    (inside : ∀ c ∈ v.pending_consolidations.vals,
      c.source_index.val < v.validators.vals.length ∧ c.target_index.val < v.validators.vals.length)
    (small : v.funds < 2 ^ 63) {registry : Array Validator}
    (fits : RefreshFits registry (v.balances.vals.map u64).toArray (v.current_epoch_participation.vals.map participation)
      (getCurrentEpoch v.abs))
    {done : Nat → Bool} {covered : Nat} {cache : PreEpochCache}
    (state : Refreshing registry (v.balances.vals.map u64).toArray (v.current_epoch_participation.vals.map participation)
      (getCurrentEpoch v.abs) f.fork done covered v.validators.vals cache v.progressive_balances_cache)
    (apart : ∀ i, done i = true → ∀ c ∈ v.pending_consolidations.vals, c.source_index.val ≠ i ∧ c.target_index.val ≠ i)
    (set : alloc.collections.btree.set.BTreeSet Usize alloc.alloc.Global)
    (turn : InTurn registry.size done covered set.vals) :
    ∃ (w x : View f) (read : Nat) (cache' : PreEpochCache),
      passPendingConsolidations (getCurrentEpoch v.abs + 1) v.abs (v.pending_consolidations.vals.map pendingConsolidation) =
        .ok (w.abs, read) ∧
      Moved v.pending_consolidations.vals v w ∧
      process_pending_consolidations v.state set cache band true ctxt spec = ok (.Ok (), x.state, cache') ∧
      (∃ validators queue progressive, x = { w with
        validators, pending_consolidations := queue, progressive_balances_cache := progressive } ∧
        queue.vals = v.pending_consolidations.vals.drop read) ∧
      Refreshing registry (x.balances.vals.map u64).toArray (x.current_epoch_participation.vals.map participation)
        (getCurrentEpoch v.abs) f.fork (doneAfter done set.vals) (coveredAfter covered set.vals) x.validators.vals cache'
        x.progressive_balances_cache ∧
      cache'.epoch_key = cache.epoch_key := by
  have limit : v.pending_consolidations.vals.length < 2 ^ 64 := by
    have := v.pending_consolidations.len_le_max
    rw [Hashing.usize_max setting.h64] at this
    omega
  obtain ⟨e, epoch, value⟩ := next_epoch_run v context
  obtain ⟨w, read, count, counted, le, runs, passes, moved⟩ := consolidations_loop_ok setting e v.pending_consolidations.vals v
    0#usize sizes inside small (by simpa using limit)
  obtain ⟨balances, rfl⟩ := moved.fields
  simp only [UScalar.ofNatCore_val_eq, Nat.zero_add] at counted
  obtain ⟨queue, pop, rest⟩ := popFront_ok (xs := v.pending_consolidations) (n := count) (by omega)
  obtain ⟨owned, own, iter⟩ := owned_iter262144 (U := Values Consolidation) v.pending_consolidations
  obtain ⟨back, borrow, write⟩ := SinglePass.mutable_validator_fields_state
    { v with balances, pending_consolidations := queue }
  have borrow : types.state.beacon_state.BeaconState.mutable_validator_fields
      ({ v with balances, pending_consolidations := queue } : View f).state =
      ok (.Ok (mutOf1099511627776 v.validators, mutOf1099511627776 balances, refOf1099511627776 v.previous_epoch_participation,
        refOf1099511627776 v.current_epoch_participation, mutOf1099511627776 v.inactivity_scores,
        v.progressive_balances_cache, v.exit_cache, v.epoch_cache), back) := borrow
  -- The balances of the updated validators did not move.
  have state' := state.move (balances' := (balances.vals.map u64).toArray) fun i set_ => by
    simp [moved.others i fun c member => apart i set_ c member]
  have fits' : RefreshFits registry (balances.vals.map u64).toArray (v.current_epoch_participation.vals.map participation)
      (getCurrentEpoch v.abs) := by
    have total := moved.funds
    simp only [View.funds] at total
    have old := fits.sum
    exact ⟨by simpa [moved.length] using fits.sizes, fits.flagged, fits.active, fits.room, by
      simp only [List.map_map, Function.comp_def, u64_toNat] at old ⊢
      rw [total]
      exact old⟩
  have view : LoopView v ctxt band registry balances v.current_epoch_participation := ⟨context, banded, fits'⟩
  obtain ⟨validators, cache', progressive, runs', state'', key⟩ := consolidated_loop setting v view back
    (refOf1099511627776 v.previous_epoch_participation) (mutOf1099511627776 v.inactivity_scores) v.exit_cache v.epoch_cache
    set.vals ⟨set.vals⟩ v.validators cache v.progressive_balances_cache done covered (btree_yields _) turn state'
  have written : back (.Ok (mutOf1099511627776 validators, mutOf1099511627776 balances,
      refOf1099511627776 v.previous_epoch_participation, refOf1099511627776 v.current_epoch_participation,
      mutOf1099511627776 v.inactivity_scores, progressive, v.exit_cache, v.epoch_cache)) =
      ({ v with balances, validators, pending_consolidations := queue, progressive_balances_cache := progressive } : View f).state :=
    write validators balances v.inactivity_scores _ _ progressive v.exit_cache v.epoch_cache
  rw [written] at runs'
  refine ⟨_, { v with balances, validators, pending_consolidations := queue, progressive_balances_cache := progressive },
    read, cache', value ▸ passes, moved, ?_, ⟨validators, queue, progressive, rfl, by rw [rest, counted]⟩, state'', key⟩
  exact consolidations_run epoch own iter runs pop rfl borrow runs'

end LeanLh.Refines
