module

public import LeanLh.Refines.EpochQueues.TailTurns

/-!
# After the loop, second part: the effective balances of the new validators
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs View LeanLh.Refines.Withdrawals
open state_processing.per_epoch_processing.single_pass state_processing.epoch_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem unstaked_active {x y : Validator} (same : unstaked x = unstaked y) (epoch : Epoch) :
    isActiveValidator x epoch = isActiveValidator y epoch := by
  have one : isActiveValidator x epoch = isActiveValidator (unstaked x) epoch := rfl
  have two : isActiveValidator y epoch = isActiveValidator (unstaked y) epoch := rfl
  rw [one, two, same]

theorem updated_active {preset : Preset} {fork : Fork} (b : Bool) (x : Validator) (balance : Gwei) (epoch : Epoch) :
    isActiveValidator (if b then refresh preset fork x balance else x) epoch = isActiveValidator x epoch := by
  cases b <;> rfl

/-- What the updates of effective balances need of the state after the deposits. -/
theorem refresh_fits {v w : View f} {s t : BeaconState Preset.mainnet f.fork} {done : Nat → Bool} {credits : Nat → Nat} {added : AddedList}
    (ready : QueuesReady s f.altair' f.electra') (start : v.abs = refreshed done (creditAll credits s))
    (deposits : DepositsDone config s done v w added t) :
    RefreshFits w.abs.validators.data (w.balances.vals.map u64).toArray (w.current_epoch_participation.vals.map participation)
      (getCurrentEpoch w.abs) := by
  have aligned := deposits.room.aligned
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · simp [aligned.balances]
  · simp [aligned.current]
  · intro i x p here flag set
    obtain ⟨q, c, -, xs, -, -, -, flags, -⟩ := deposits.grown
    dsimp only at flags
    -- The new validators have no flags.
    have old : (v.current_epoch_participation.vals.map participation)[i]? = some p := by
      rw [flags, List.map_append, List.getElem?_append] at flag
      split at flag
      · exact flag
      · refine absurd ?_ set
        have member := List.mem_of_getElem? flag
        rw [List.map_replicate] at member
        exact (List.mem_replicate.mp member).2
    have flag' : (s.currentEpochParticipation f.altair').data[i]? = some p := by
      have := congrArg (fun t => (t.currentEpochParticipation f.altair').data) start
      simp only [abs_current_epoch_participation_data] at this
      have same : (s.currentEpochParticipation f.altair').data = (v.current_epoch_participation.vals.map participation).toArray := this.symm
      rw [same, List.getElem?_toArray]; exact old
    have inside : i < s.validators.data.size := by
      rw [← (ready.participation f.altair').2]
      exact (Array.getElem?_eq_some_iff.mp flag').1
    obtain ⟨news, grown, -⟩ := deposits.validators
    have there : t.validators.data[i]? = some s.validators.data[i] := by
      rw [← Array.getElem?_toList, grown, List.getElem?_append_left (by simpa using inside)]
      simp [inside]
    have epoch : getCurrentEpoch w.abs = getCurrentEpoch s := by
      obtain ⟨_, _, _, _, _, _, _, e⟩ := deposits.fields
      rw [deposits.state, e]; rfl
    have on := ready.flags.current i _ p (Array.getElem?_eq_getElem inside) flag' set
    rw [epoch]
    rw [deposits.state, refreshed_getElem?, there, Option.map_some, Option.some.injEq] at here
    rw [← here, updated_active]
    exact on
  · have := deposits.room.room
    simp only [abs_validators_data, List.size_toArray, List.length_map]; omega
  · have := deposits.room.funds
    rw [staked_eq, funds_eq] at this
    have total : effectiveBalanceSum w.abs + balanceSum w.abs < 2 ^ 63 := by omega
    simp only [effectiveBalanceSum, balanceSum, abs_balances_data] at total
    exact total

/-- The run of the updates of the new validators. -/
structure CreatedRun (spec : types.core.chain_spec.ChainSpec) (context : StateContext) (band : EffectiveBalancesContext)
    (v w : View f) (added : AddedList) (cache cache' : PreEpochCache) : Prop where
  steps : ∃ a b c d s p ec ec1 back,
    types.state.beacon_state.BeaconState.mutable_validator_fields v.state = ok (.Ok (a, b, c, d, s, p, ec, ec1), back) ∧
    process_epoch_single_pass_loop3 back c d s ec ec1 ⟨alloc.vec.Vec.deref added, 0⟩ spec context.current_epoch context.next_epoch
      context.finalized_checkpoint context.is_in_inactivity_leak context.total_active_balance context.churn_limit context.fork_name
      cache band a b d p = ok (w.state, cache', none)

theorem created_phase (setting : Setting spec config) {v w : View f} {s t : BeaconState Preset.mainnet f.fork} {done : Nat → Bool}
    {credits : Nat → Nat} {added : AddedList}
    (ready : QueuesReady s f.altair' f.electra') (start : v.abs = refreshed done (creditAll credits s))
    (deposits : DepositsDone config s done v w added t)
    {context : StateContext} (contextOk : StateContextOk w context) {band : EffectiveBalancesContext} (banded : BandOk band)
    {cache : PreEpochCache} (next : NextCacheOk v.abs.validators.data.toList (getCurrentEpoch v.abs + 1) cache)
    (current : CurrentTotalsOk v.abs.validators.data.toList (v.abs.currentEpochParticipation f.altair').data.toList
      (getCurrentEpoch v.abs) v.progressive_balances_cache) :
    ∃ (x : View f) (cache' : PreEpochCache) (made : Nat → Bool), CreatedRun spec context band w x added cache cache' ∧
      (∃ validators progressive, x = { w with validators, progressive_balances_cache := progressive }) ∧
      (∀ j, made j = (decide (s.validators.data.size ≤ j) && decide (j < w.validators.vals.length))) ∧
      Refreshing w.abs.validators.data (w.balances.vals.map u64).toArray (w.current_epoch_participation.vals.map participation)
        (getCurrentEpoch w.abs) f.fork made w.validators.vals.length x.validators.vals cache' x.progressive_balances_cache ∧
      cache'.epoch_key = cache.epoch_key := by
  have fits := refresh_fits ready start deposits
  have aligned := deposits.room.aligned
  have size := size_of_start start
  obtain ⟨q, c, fields, xs, vals, fresh, -, flags, places⟩ := deposits.grown
  dsimp only at vals flags places
  have places : added.val.map (·.2.val) = List.range' s.validators.data.size xs.length := by
    rw [places, size]; simp [alloc.vec.Vec.new]
  have count : (added.val.map (·.2)).length = xs.length := by
    have := congrArg List.length places
    simpa using this
  have long : w.validators.vals.length = s.validators.data.size + xs.length := by rw [vals, List.length_append, size]
  have registrySize : w.abs.validators.data.size = w.validators.vals.length := by simp
  obtain ⟨turn, covered⟩ := inTurn_range (size := w.abs.validators.data.size) (added.val.map (·.2)) (fun _ => false)
    s.validators.data.size (by rw [List.map_map, count]; exact places) (by omega) (fun _ _ => rfl)
  have epoch : getCurrentEpoch w.abs = getCurrentEpoch v.abs := by
    obtain ⟨_, _, _, _, _, _, rfl⟩ := fields
    simp only [getCurrentEpoch, abs_slot]
  have progressive : w.progressive_balances_cache = v.progressive_balances_cache := by
    obtain ⟨_, _, _, _, _, _, rfl⟩ := fields; rfl
  have registry : w.validators.vals.map validator = v.abs.validators.data.toList ++ xs.map validator := by
    rw [vals, List.map_append]; simp
  have before : Refreshing w.abs.validators.data (w.balances.vals.map u64).toArray (w.current_epoch_participation.vals.map participation)
      (getCurrentEpoch w.abs) f.fork (fun _ => false) s.validators.data.size w.validators.vals cache w.progressive_balances_cache := by
    refine ⟨?_, ?_, ?_⟩
    · have : refreshedList Preset.mainnet f.fork (fun _ => false) w.abs.validators.data (w.balances.vals.map u64).toArray =
          w.abs.validators.data := by
        apply Array.ext_getElem?
        intro i
        rw [refreshedList_getElem?]
        simp only [Bool.false_eq_true, ↓reduceIte]
        exact Option.map_id'
      rw [this]; simp
    · refine nextCache_congr ?_ (by rw [epoch]) next
      rw [registry, List.take_append_of_le_length (by simp [size]), List.take_of_length_le (by simp [size])]
    · rw [registry, flags, List.map_append, List.map_replicate, epoch, progressive]
      have := currentTotals_append (news := xs.map validator) (by simp [(aligned_of_start start ready.balances ready.participation ready.scores).current]) current
      rw [List.length_map] at this
      have unset : participation ⟨0#u8⟩ = 0 := rfl
      rw [unset]
      simpa using this
  obtain ⟨back, borrow, back_eq⟩ := SinglePass.mutable_validator_fields_state w
  have view : LoopView w context band w.abs.validators.data w.balances w.current_epoch_participation := ⟨contextOk, banded, fits⟩
  have deref : (alloc.vec.Vec.deref added).val = added.val := by simp [alloc.vec.Vec.deref]
  obtain ⟨vs, cache', progressive', run, after, key⟩ := created_loop setting w view back (refOf1099511627776 w.previous_epoch_participation)
    (mutOf1099511627776 w.inactivity_scores) w.exit_cache w.epoch_cache added.val ⟨alloc.vec.Vec.deref added, 0⟩ w.validators cache
    w.progressive_balances_cache (fun _ => false) s.validators.data.size (deref ▸ Operations.slice_yields (alloc.vec.Vec.deref added)) turn before
  rw [back_eq] at run
  rw [covered, count, ← long] at after
  refine ⟨{ w with validators := vs, progressive_balances_cache := progressive' }, cache', doneAfter (fun _ => false) (added.val.map (·.2)),
    ⟨_, _, _, _, _, _, _, _, back, borrow, run⟩, ⟨vs, progressive', rfl⟩, ?_, after, key⟩
  · intro j
    have listed : ∀ is : List Usize, doneAfter (fun _ => false) is j = decide (j ∈ is.map (·.val)) := by
      intro is
      rw [Bool.eq_iff_iff]
      simp only [doneAfter, Bool.false_or, List.any_eq_true, beq_iff_eq, decide_eq_true_eq, List.mem_map]
      exact ⟨fun ⟨i, member, e⟩ => ⟨i, member, e.symm⟩, fun ⟨i, member, e⟩ => ⟨i, member, e.symm⟩⟩
    rw [listed, List.map_map, Bool.eq_iff_iff]
    have : List.map ((fun i : Usize => i.val) ∘ fun p : Key × Usize => p.2) added.val = List.range' s.validators.data.size xs.length := places
    rw [this]
    simp only [decide_eq_true_eq, List.mem_range'_1, Bool.and_eq_true, long]

end LeanLh.Refines
