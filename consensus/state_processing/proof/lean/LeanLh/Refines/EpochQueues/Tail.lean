module

public import LeanLh.Refines.EpochQueues.TailPaid

/-!
# The code after the loop refines the passes of the queues

The code after the loop reaches the state of the spec after its pending deposits, pending consolidations, payments of the
builders and effective balances. The state after the loop has the credits of the plan and the effective balances of the
validators in no consolidation.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs View
open state_processing.per_epoch_processing.single_pass state_processing.epoch_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The cache of the keys reads only the keys. -/
theorem pubkeys_congr {fork : Fork} {t t' : BeaconState Preset.mainnet fork} {cache : types.state.pubkey_cache.PubkeyCache}
    (same : t'.validators.data.toList.map unstaked = t.validators.data.toList.map unstaked) (old : PubkeysOk t cache) :
    PubkeysOk t' cache := by
  have read : ∀ (a : BeaconState Preset.mainnet fork) (i : Nat),
      (a.validators.data[i]?).map (·.pubkey) = ((a.validators.data.toList.map unstaked)[i]?).map (·.pubkey) := by
    intro a i
    rw [List.getElem?_map, Option.map_map, Array.getElem?_toList]; rfl
  have size : t'.validators.data.size = t.validators.data.size := by
    have := congrArg List.length same
    simpa using this
  refine ⟨by rw [size]; exact old.1, fun key index => ?_⟩
  rw [old.2 key index, read t', read t, same]

/-- Every effective balance after the deposits is far below the limit of 64 bits. -/
theorem effective_small {v w : View f} {s t : BeaconState Preset.mainnet f.fork} {added : AddedList}
    (ready : QueuesReady s f.altair' f.electra') (deposits : DepositsDone config s (loopDone s) v w added t) :
    ∀ x ∈ t.validators.data, x.effectiveBalance.toNat < 2 ^ 63 := by
  intro x member
  obtain ⟨news, grown, -⟩ := deposits.validators
  obtain ⟨i, here⟩ := List.getElem?_of_mem (Array.mem_toList_iff.mpr member)
  by_cases old : i < s.validators.data.size
  · rw [grown, List.getElem?_append_left (by simpa using old)] at here
    have := effectiveBalance_le_effectiveBalanceSum (state := s) (Array.mem_toList_iff.mp (List.mem_of_getElem? here))
    have := ready.supply
    omega
  · have there : w.abs.validators.data[i]? = some x := by
      rw [deposits.state, refreshed_getElem?, ← Array.getElem?_toList, here, loopDone, decide_eq_false old]; rfl
    have := effectiveBalance_le_effectiveBalanceSum (state := w.abs) (Array.mem_of_getElem? there)
    have := deposits.room.funds
    rw [staked_eq] at this
    omega

theorem afterLoop_ok (setting : Setting spec config) {v : View f} {s : BeaconState Preset.mainnet f.fork}
    (ready : QueuesReady s f.altair' f.electra')
    {churn : Gwei} {finalizedSlot : Consensus.Slot} (churnLimit : depositChurnLimitAtFork config s = .ok churn)
    (finality : computeStartSlotAtEpoch Preset.mainnet s.finalizedCheckpoint.epoch = .ok finalizedSlot)
    (available : (s.depositBalanceToConsume f.electra').toNat + churn.toNat < 2 ^ 64)
    {ctxt : PendingDepositsContext}
    (planned : ContextPlan (specPlan s f.electra' churn finalizedSlot)
      ((s.depositBalanceToConsume f.electra').toNat + churn.toNat) ctxt)
    (start : v.abs = refreshed (fun i => decide (i < s.validators.data.size) && !inConsolidation s f.electra' i)
      (creditAll (specPlan s f.electra' churn finalizedSlot).credits s))
    (pubkeys : PubkeysOk v.abs v.pubkey_cache) (whole : v.pubkey_cache.len.val = v.validators.vals.length)
    {context : StateContext} (contextOk : StateContextOk v context)
    (total : getTotalActiveBalance s = .ok (u64 context.total_active_balance))
    {band : EffectiveBalancesContext} (banded : BandOk band)
    {set : alloc.collections.btree.set.BTreeSet Usize alloc.alloc.Global}
    (ordered : set.vals.Pairwise (fun i j => i.val < j.val)) (members : ∀ i : Usize, i ∈ set.vals ↔ inConsolidation s f.electra' i.val = true)
    {cache : PreEpochCache} (next : NextCacheOk v.abs.validators.data.toList (getCurrentEpoch v.abs + 1) cache)
    (current : CurrentTotalsOk v.abs.validators.data.toList (v.abs.currentEpochParticipation f.altair').data.toList
      (getCurrentEpoch v.abs) v.progressive_balances_cache)
    {conf : SinglePassConfig} (effective : conf.effective_balance_updates = true)
    (consolidations : conf.pending_consolidations = true) (payments : conf.builder_pending_payments = true) :
    ∃ (w : View f) (cache' : PreEpochCache), queuePasses config .bls s = .ok w.abs ∧
      (∀ k, afterLoop k v.state spec conf ctxt context.fork_name context.current_epoch context.next_epoch
        context.finalized_checkpoint context.is_in_inactivity_leak context.total_active_balance context.churn_limit
        cache band set = k spec w.state cache') ∧
      QueuesKeep v w ∧ cache'.epoch_key = cache.epoch_key ∧
      NextCacheOk w.abs.validators.data.toList (getCurrentEpoch v.abs + 1) cache' ∧
      CurrentTotalsOk w.abs.validators.data.toList (w.abs.currentEpochParticipation f.altair').data.toList
        (getCurrentEpoch v.abs) w.progressive_balances_cache := by
  have start : v.abs = refreshed (loopDone s) (creditAll (specPlan s f.electra' churn finalizedSlot).credits s) := start
  have outside : ∀ i, s.validators.data.size ≤ i → loopDone s i = false := fun i past => by
    rw [loopDone, decide_eq_false (by omega), Bool.false_and]
  obtain ⟨w, added, t, run1, deposits⟩ := deposits_phase setting ready churnLimit finality available planned outside start pubkeys whole
  obtain ⟨vs, bs, ps, cs, ss, qs, carried, tFields⟩ := deposits.fields
  obtain ⟨news, grown, fresh⟩ := deposits.validators
  have wEpoch : getCurrentEpoch w.abs = getCurrentEpoch v.abs := by
    obtain ⟨_, _, ⟨_, _, _, _, _, _, e⟩, -⟩ := deposits.grown
    simp only [getCurrentEpoch, abs_slot, e]
  have wContext : StateContextOk w context :=
    ⟨by rw [wEpoch]; exact contextOk.current, by rw [wEpoch]; exact contextOk.next, contextOk.fork⟩
  obtain ⟨x, cache3, made, run2, xFields, madeEq, refreshing, key3⟩ :=
    created_phase setting ready start deposits wContext banded next current
  obtain ⟨y, cache4, balances, queue, run3, moved, yAbs, yFields, next4, current4, size4, funds, key4⟩ :=
    moved_phase setting ready start deposits wContext banded ordered members xFields madeEq refreshing
  have total' : getTotalActiveBalance { t with balances, pendingConsolidations := queue } = .ok (u64 context.total_active_balance) := by
    rw [← total]
    exact total_kept (by rw [tFields]) (by rw [tFields]) (by rw [tFields]) grown fresh
  obtain ⟨z, t', run4, paid, zAbs, ⟨extra, zFields⟩, tValidators, tBalances⟩ := paid_phase setting yAbs total' (fun gloas => by
    have := ready.payments gloas
    rw [tFields]; exact this)
  obtain ⟨a, b, c, d, scores, p, ec, ec1, back, borrow, updated⟩ := run2
  have zValidators : z.validators = y.validators := by rw [zFields]
  have zEpoch : z.current_epoch_participation = y.current_epoch_participation := by rw [zFields]
  -- The validators of the end, without the effective balances.
  have tail : z.abs.validators.data.toList.map unstaked = t.validators.data.toList.map unstaked := by
    rw [zAbs, refreshed_unstaked, tValidators]
  have wTail : w.abs.validators.data.toList.map unstaked = t.validators.data.toList.map unstaked := by
    rw [deposits.state, refreshed_unstaked]
  have vTail : v.abs.validators.data.toList.map unstaked = s.validators.data.toList.map unstaked := by
    rw [start, refreshed_unstaked]; rfl
  -- The view of the end, from the view after the loop.
  have fields : ∃ validators balances previous current scores pending_deposits deposit_balance_to_consume
      pending_consolidations progressive_balances_cache pubkey_cache extra,
      z = { v with
        validators, balances, previous_epoch_participation := previous, current_epoch_participation := current,
        inactivity_scores := scores, pending_deposits, deposit_balance_to_consume, pending_consolidations,
        progressive_balances_cache, pubkey_cache, extra } := by
    obtain ⟨_, _, ⟨_, _, _, _, _, _, e⟩, -⟩ := deposits.grown
    obtain ⟨_, _, _, _, e'⟩ := yFields
    exact ⟨_, _, _, _, _, _, _, _, _, _, _, by rw [zFields, e', e]⟩
  have long : Lengthened v.abs z.abs := by
    refine ⟨?_, ?_, ?_, news.map unstaked, ?_, fun x member => ?_⟩
    · obtain ⟨_, _, _, _, _, _, _, _, _, _, _, e⟩ := fields; rw [abs_slot, abs_slot, e]
    · obtain ⟨_, _, _, _, _, _, _, _, _, _, _, e⟩ := fields; rw [abs_randao_mixes, abs_randao_mixes, e]
    · obtain ⟨_, _, _, _, _, _, _, _, _, _, _, e⟩ := fields; rw [abs_latest_block_header, abs_latest_block_header, e]
    · rw [tail, grown, List.map_append, vTail]
    · obtain ⟨n, there, rfl⟩ := List.mem_map.mp member
      exact ⟨(fresh n there).slashed, (fresh n there).activation, (fresh n there).exit⟩
  have keys : z.pubkey_cache = w.pubkey_cache := by
    obtain ⟨_, _, _, _, e⟩ := yFields; rw [zFields, e]
  refine ⟨z, cache4, ?_, fun k => afterLoop_run effective consolidations payments contextOk.fork run1 borrow updated run3 run4 k,
    ⟨fields, by rw [keys]; exact pubkeys_congr (tail.trans wTail.symm) deposits.room.keys, fun _ => long.committees, fun _ => long.exits,
      fun _ => long.slashed⟩, key4.trans key3, ?_, ?_⟩
  · -- The spec.
    have matched : BalancesMatch t' := by
      unfold BalancesMatch
      rw [tValidators, tBalances]
      exact size4.trans deposits.matched
    have low : ∀ b ∈ t'.balances.data, b.toNat + 250000000 < 2 ^ 64 := by
      intro b member
      rw [tBalances] at member
      have same : y.abs.balances.data = balances.data := by rw [yAbs]; rfl
      have here : b ∈ y.abs.balances.data := by rw [same]; exact member
      have := List.le_sum_of_mem (List.mem_map.mpr ⟨b, Array.mem_toList_iff.mpr here, rfl⟩ : b.toNat ∈ y.abs.balances.data.toList.map (·.toNat))
      have sum : y.funds = (y.abs.balances.data.toList.map (·.toNat)).sum := funds_eq y
      have := deposits.room.funds
      omega
    have high : ∀ x ∈ t'.validators.data, x.effectiveBalance.toNat + 1250000000 < 2 ^ 64 := by
      intro x member
      rw [tValidators] at member
      have := effective_small ready deposits x member
      omega
    have last := processEffectiveBalanceUpdates_eq matched low high
    rw [← zAbs] at last
    rw [queuePasses, processPendingBalances, dite_eq_left f.electra', deposits.spec]
    simp only [lh, moved, paid]
    exact last
  · rw [abs_validators_data, zValidators, ← abs_validators_data, ← wEpoch]; exact next4
  · rw [abs_validators_data, zValidators, ← abs_validators_data, abs_current_epoch_participation_data, zEpoch,
      ← abs_current_epoch_participation_data, ← wEpoch]
    have progressive : z.progressive_balances_cache = y.progressive_balances_cache := by rw [zFields]
    rw [progressive]; exact current4

end LeanLh.Refines
