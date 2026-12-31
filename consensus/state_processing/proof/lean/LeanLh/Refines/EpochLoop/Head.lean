module

public import LeanLh.Refines.EpochLoop.Contexts
public import LeanLh.Refines.EpochLoop.Loop
public import LeanLh.Refines.EpochLoop.Prepare
public import LeanLh.Refines.EpochLoop.QueueStart
public import LeanLh.Refines.EpochLoop.Text
public import LeanLh.Refines.EpochQueues.ConsolidationSet
public import LeanLh.Refines.EpochQueues.Effective
public import LeanLh.Refines.EpochQueues.PlanNew

/-!
# The single pass up to the loop

`beforeLoop_run`: what comes before the loop makes the contexts of the loop, or it returns an error where the spec
rejects.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs View
open lean_entry.state_processing.per_epoch_processing.single_pass

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config} {budget scoreBound : Nat}

/-- The plan of the deposits, with the numbers that it needs. -/
structure Planned (config : Config) (env : Env f) (churn : Gwei) (slot : Consensus.Slot) : Prop where
  limit : depositChurnLimitAtFork config env.v.abs = .ok churn
  first : computeStartSlotAtEpoch Preset.mainnet env.v.abs.finalizedCheckpoint.epoch = .ok slot
  available : (env.v.abs.depositBalanceToConsume f.electra').toNat + churn.toNat < 2 ^ 64
  plan : env.plan = earlyPlan config env.v.abs f.electra' churn slot
  holds : ContextPlan env.plan ((env.v.abs.depositBalanceToConsume f.electra').toNat + churn.toNat) env.deposits

/-- What the function knows at the start of the loop. -/
structure Started (config : Config) (budget scoreBound : Nat) (spec : types.core.chain_spec.ChainSpec) (env : Env f) (n : Usize)
    (backs : Backs) (cache : state_processing.epoch_cache.PreEpochCache) : Prop where
  known : env.Ok spec config budget scoreBound
  planned : ∃ churn slot, Planned config env churn slot
  length : n.val = env.list.length
  of : backs.Of env.v
  next : NextCacheOk [] (env.now + 1) cache
  key : u64 cache.epoch_key.epoch = env.now + 1
  totals : CurrentTotalsOk (env.list.map validator) (env.v.current_epoch_participation.vals.map participation) env.now
    env.v.progressive_balances_cache
  whole : env.v.pubkey_cache.len.val = env.list.length
  ordered : env.members.vals.Pairwise fun i j => i.val < j.val
  summed : slashingsSum env.v.abs = .ok env.sum

/-- The loop with its first values. -/
abbrev wholeLoop (env : Env f) (spec : types.core.chain_spec.ChainSpec) (n : Usize) (backs : Backs)
    (cache : state_processing.epoch_cache.PreEpochCache) : Result LoopOut :=
  loop (loopBody env spec backs)
    (itemsFrom f 0#usize n env.v.previous_epoch_participation.vals env.v.current_epoch_participation.vals, allOn, cache,
      some env.v.earliest_exit_epoch, some env.v.exit_balance_to_consume, env.v.progressive_balances_cache, env.v.exit_cache,
      none, env.v.validators.iterCow.1, env.v.balances.iterCow.1, env.v.inactivity_scores.iterCow.1)

theorem beforeLoop_run (setting : Setting spec config) (constants : ConfigReady config budget scoreBound) (v : View f)
    (caches : CachesOk v) (ready : Ready config budget scoreBound v.abs) (draw : DrawReady config v)
    (k : Summary → Option PendingDepositsContext → IndexSet → EffectiveBalancesContext → StateContext → LoopOut → Result PassResult) :
    (∃ env n backs cache summary, Prepared v env.v ∧ Started config budget scoreBound spec env n backs cache ∧
      beforeLoop k v.state spec allOn =
        wholeLoop env spec n backs cache >>= k summary (some env.deposits) env.members env.band env.ctx) ∨
    ((∃ err s, beforeLoop k v.state spec allOn = ok (.Err err, s)) ∧ ∃ failure, runStages config stages v.abs = .error failure) := by
  obtain ⟨v1, v2, v3, v4, v5, u, run1, run2, run3, run4, run5, run6, prepared⟩ := prepare_ok setting v caches ready draw
  have readyU : Ready config budget scoreBound u.abs := by rw [prepared.abs]; exact ready
  have settled := readyU.finalized
  obtain ⟨leak, leakRun, leakSpec⟩ := is_in_inactivity_leak_ok setting u (previous := u.previousEpoch) rfl settled
  obtain ⟨total, totalRun, totalSpec, totalVal⟩ := get_total_active_balance_ok setting u prepared.caches prepared.total
  obtain ⟨⟨churnA, runA⟩, churnB, runB⟩ := old_churn_limits_ok setting constants.divisors u prepared.caches prepared.current
  have nextRun : types.state.beacon_state.BeaconState.next_epoch u.state = ok (.Ok (toU64 (getCurrentEpoch u.abs + 1))) := by
    simp only [next_epoch_eq, nextEpoch_ok, checked_ok]
  have nextVal : (toU64 (getCurrentEpoch u.abs + 1)).val = (getCurrentEpoch u.abs).toNat + 1 := by
    rw [toU64_val, next_toNat]
  let ctx : StateContext := ⟨u.currentEpoch, toU64 (getCurrentEpoch u.abs + 1), u.finalized_checkpoint, leak, total, churnA, f.forkName⟩
  obtain ⟨sum, summed, sumVal, sumFits⟩ := slashingsSum_ok readyU
  obtain ⟨slashings, slashRun, slashReady⟩ := SlashingsContext.new_ok setting u (ctx := ctx) rfl readyU.epochEarly sumVal sumFits
    (by show 10 ^ 9 ≤ total.val; rw [totalVal]; exact Nat.le_max_left _ _)
  obtain ⟨cache, cacheRun, cacheKey, cacheOk⟩ := PreEpochCache.new_for_next_epoch_ok setting u
  obtain ⟨members, membersRun, ordered, membersOk⟩ := get_validators_in_consolidations_ok setting u
  obtain ⟨back, borrow, written⟩ := mutable_validator_fields_state u
  obtain ⟨inner, prog, progEpoch⟩ := prepared.progressive
  have innerNow : u64 inner.current_epoch = getCurrentEpoch u.abs := by rw [progEpoch, prepared.abs]
  have flagTotals := (prepared.caches.progressive inner (by rw [prog])).2 (.inl (by rw [innerNow]))
  rw [innerNow, epochBefore_current] at flagTotals
  obtain ⟨rewards, rewardsRun, rewardsReady⟩ := RewardsAndPenaltiesContext.new_ok setting u (inner := inner) (ctx := ctx) flagTotals.1
  rw [← prog] at rewardsRun
  have ctxEq : ctx = ⟨u.currentEpoch, toU64 (getCurrentEpoch u.abs + 1), u.finalized_checkpoint, leak, total, churnA, f.forkName⟩ := rfl
  rw [ctxEq] at slashRun rewardsRun
  obtain ⟨band, bandRun, bandOk⟩ := EffectiveBalancesContext.new_ok setting
  obtain ⟨s1, s2, inactivity, rewardsPass⟩ := votes_total constants readyU
  obtain ⟨r, refRun⟩ := mut_as_ref (U := ValidatorUpdates) u.validators
  obtain ⟨o1, ownRun1⟩ := ref_to_owned r
  obtain ⟨o2, ownRun2⟩ := ref_to_owned (refOf1099511627776 (U := FlagUpdates) u.previous_epoch_participation)
  obtain ⟨o3, ownRun3⟩ := ref_to_owned (refOf1099511627776 (U := FlagUpdates) u.current_epoch_participation)
  have issued := issued_le readyU inactivity rewardsPass
  have flags : allOn.pending_deposits = true := rfl
  rcases PendingDepositsContext.new_corr setting u prepared.caches prepared.total prepared.keys readyU.keys allOn rfl
    (by omega) (by
      have := UInt64.le_iff_toNat_le.mp (UInt64.le_trans readyU.finalized (getPreviousEpoch_le _))
      rw [abs_finalized_checkpoint] at this
      exact this) with
    ⟨res, available, planRun, specRun, deposits, rfl, churn, slot, churnEq, slotEq, sumEq, planOk⟩ | ⟨res, err, planRun, specRun, e, rfl⟩
  · refine .inl ⟨⟨u, s1, s2, u.previousEpoch, ctx, slashings, deposits, members, rewards, band, sum,
        earlyPlan config u.abs f.electra' churn slot⟩, u.validators.len,
      ⟨back, refOf1099511627776 u.previous_epoch_participation, refOf1099511627776 u.current_epoch_participation,
        fun it => mutOf1099511627776 (u.validators.iterCow.2 it), fun it => mutOf1099511627776 (u.balances.iterCow.2 it),
        fun it => mutOf1099511627776 (u.inactivity_scores.iterCow.2 it)⟩, cache,
      ⟨o1, o2, o3, u.previousEpoch, u.currentEpoch⟩, prepared, ?_, ?_⟩
    · have paid : s2.balances.data.size = u.validators.vals.length := by
        have := ((processRewardsAndPenalties_sameSizes rewardsPass).2.trans (processInactivityUpdates_sizes inactivity).1.2).trans
          readyU.balances
        simpa using this
      constructor
      · constructor
        · exact prepared.caches
        · exact readyU
        · exact prepared.cached
        · exact ⟨rfl, rfl, rfl, nextVal, by rw [abs_finalized_checkpoint]; rfl, totalSpec, leakSpec⟩
        · exact inactivity
        · exact rewardsPass
        · exact rewardsReady
        · exact slashReady
        · exact ⟨_, planOk⟩
        · exact membersOk
        · exact bandOk
        · have := Env.reach_le (config := config) ⟨u, s1, s2, u.previousEpoch, ctx, slashings, deposits, members, rewards, band, sum,
            earlyPlan config u.abs f.electra' churn slot⟩ paid (churn := churn) (slot := slot) rfl
          dsimp only at this ⊢
          omega
      · refine ⟨churn, slot, churnEq, slotEq, ?_, rfl, by rw [← sumEq]; exact planOk⟩
        rw [← sumEq]; exact available.toNat_lt
      · exact len_val u.validators
      · exact ⟨written, rfl, rfl, rfl⟩
      · exact cacheOk
      · exact cacheKey
      · refine ⟨inner, by rw [prog], innerNow, ?_⟩
        simpa using flagTotals.2
      · exact prepared.keys
      · exact ordered
      · exact summed
    · unfold beforeLoop
      simp only [run1, run2, run3, run4, run5, run6, branch_ok, bind_ok, uncurry_apply_pair, current_epoch_eq, previous_epoch_eq,
        nextRun, leakRun, totalRun, runA, runB, finalized_checkpoint_state, EpochRest.fork_name_unchecked_eq,
        EpochRest.electra_enabled_live, slashRun, cacheRun, flags, ↓reduceIte, planRun, earliest_exit_epoch_state,
        exit_balance_to_consume_state, core.result.Result.ok, membersRun, borrow, mut_len, refRun, ownRun1, ownRun2, ownRun3,
        state_processing.per_epoch_processing.epoch_processing_summary.ParticipationEpochSummary.new, rewardsRun, bandRun,
        mut_iter_cow, ref_iter1099511627776, core.iter.traits.iterator.Iterator.zip.trait_default,
        core.iter.traits.iterator.Iterator.zip.default, core.iter.traits.collect.IntoIterator.Blanket.into_iter,
        core.iter.traits.iterator.Iterator.map,
        process_epoch_single_pass_loop0]
      rfl
  · refine .inr ⟨⟨e, u.state, ?_⟩, ?_⟩
    · unfold beforeLoop
      simp only [run1, run2, run3, run4, run5, run6, branch_ok, branch_err, bind_ok, uncurry_apply_pair, current_epoch_eq,
        previous_epoch_eq, nextRun, leakRun, totalRun, runA, runB, finalized_checkpoint_state, EpochRest.fork_name_unchecked_eq,
        EpochRest.electra_enabled_live, slashRun, cacheRun, flags, ↓reduceIte, planRun,
        core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual, core.convert.FromSame, core.convert.FromSame.from, bind_tc_ok]
    · rw [← prepared.abs]
      exact stages_error constants readyU specRun

end LeanLh.Refines.SinglePass
