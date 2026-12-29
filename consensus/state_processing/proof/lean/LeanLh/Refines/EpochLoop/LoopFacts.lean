module

public import LeanLh.Refines.EpochLoop.LoopVotes
public import LeanLh.Refines.EpochLoop.RegistryUpdate
public import LeanLh.Refines.EpochQueues.Update
public import LeanLh.Refines.EpochQueues.Credits

/-!
# The invariant of the loop

The code does all passes for one validator, then goes to the next one. The registry update is the only pass that
passes something on from one validator to the next (the exit queue), and the only one that can fail. So the loop
follows the walk over the registry (`Walked`): after the first `k` validators, the walk gives the validators after the
registry pass, and the lists of the code hold what the later passes make of them.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs View
open lean_entry.state_processing.per_epoch_processing.single_pass

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config} {budget scoreBound : Nat}

/-- What the loop reads and does not change: the state before the loop, the states of the spec after the votes, and the
contexts. -/
structure Env (f : Live) where
  v : View f
  s1 : BeaconState Preset.mainnet f.fork
  s2 : BeaconState Preset.mainnet f.fork
  previous : types.core.slot_epoch.Epoch
  ctx : StateContext
  slashings : SlashingsContext
  deposits : PendingDepositsContext
  members : alloc.collections.btree.set.BTreeSet Usize alloc.alloc.Global
  rewards : RewardsAndPenaltiesContext
  band : EffectiveBalancesContext
  sum : Gwei
  plan : DepositPlan

namespace Env

variable (env : Env f)

/-- The validators of the state, as the code has them. -/
abbrev list : List types.validator.validator.Validator := env.v.validators.vals
abbrev now : Epoch := getCurrentEpoch env.v.abs
abbrev total : Gwei := u64 env.ctx.total_active_balance

/-- The balance of a validator after the rewards. -/
def rewarded (j : Nat) : Nat := (env.s2.balances.data.toList.getD j 0).toNat

/-- The balance after the slashings and the deposits, from the validator after the registry pass. -/
def balance (j : Nat) (w : Validator) : Nat :=
  afterSlashing f.fork env.now env.sum env.total w (env.rewarded j) + env.plan.credits j

/-- The validator at the end of the loop. One in a pending consolidation gets its effective balance later. -/
def finish (j : Nat) (w : Validator) : Validator :=
  if inConsolidation env.v.abs f.electra' j then w
  else refresh Preset.mainnet f.fork w (env.balance j w).toUInt64

/-- One validator of the walk. -/
def step (config : Config) (w : Walked) (x : types.validator.validator.Validator) : Except ArithError Walked :=
  walkStep config f.fork env.now env.v.abs.finalizedCheckpoint.epoch env.total w (validator x)

/-- The most that the first `k` validators can have. -/
def reach (k : Nat) : Nat := ((List.range k).map fun j => env.rewarded j + env.plan.credits j).sum

/-- What is known of these values. -/
structure Ok (spec : types.core.chain_spec.ChainSpec) (config : Config) (budget scoreBound : Nat) : Prop where
  caches : CachesOk env.v
  ready : Ready config budget scoreBound env.v.abs
  cached : CacheReady env.v
  entry : Entry config env.v env.previous env.ctx
  inactivity : processInactivityUpdates config env.v.abs (late_altair f) = .ok env.s1
  rewardsPass : processRewardsAndPenalties config env.s1 = .ok env.s2
  rewards : RewardsReady env.v env.total env.rewards
  slashings : SlashingsReady f env.now env.sum env.total env.slashings
  deposits : ∃ available, ContextPlan env.plan available env.deposits
  members : ∀ i : Usize, i ∈ env.members.vals ↔ inConsolidation env.v.abs f.electra' i.val = true
  band : BandOk env.band
  supply : env.reach env.list.length + effectiveBalanceSum env.v.abs < 2 ^ 62

theorem reach_succ (k : Nat) : env.reach (k + 1) = env.reach k + (env.rewarded k + env.plan.credits k) := by
  simp [reach, List.range_succ]

theorem reach_mono {j k : Nat} (le : j ≤ k) : env.reach j ≤ env.reach k := by
  induction le with
  | refl => exact Nat.le_refl _
  | step _ ih => rw [reach_succ]; omega

theorem balance_le (j : Nat) (w : Validator) : env.balance j w ≤ env.rewarded j + env.plan.credits j := by
  have := slashedBalance_le w.slashed w.withdrawableEpoch.toNat (env.now.toNat + 4096) w.effectiveBalance.toNat (10 ^ 9)
    (slashingRate f.fork env.sum env.total) (env.rewarded j)
  unfold balance afterSlashing
  omega

end Env

theorem refresh_effective (preset : Preset) (fork : Base.Fork) (v : Validator) (balance : Gwei) :
    (refresh preset fork v balance).effectiveBalance = newEffective preset fork v balance := rfl

/-- The sum of the effective balances. -/
abbrev effectiveSum (vs : List Validator) : Nat := (vs.map (·.effectiveBalance.toNat)).sum

/-- The state of the loop after the validators of the walk `w`. The lists hold the values that came back. -/
structure Facts (env : Env f) (w : Walked) (done : List types.validator.validator.Validator) (paid scores : List U64)
    (cache : state_processing.epoch_cache.PreEpochCache) (earliest : types.core.slot_epoch.Epoch) (left : U64)
    (progressive : types.state.progressive_balances_cache.ProgressiveBalancesCache)
    (exits : types.state.exit_cache.ExitCache) (key : types.state.epoch_cache.EpochCacheKey) : Prop where
  inside : w.done.length ≤ env.list.length
  kept : WalkKept env.now ((env.list.take w.done.length).map validator) w.done
  validators : done.map validator = w.done.mapIdx env.finish
  balances : paid.map (·.val) = w.done.mapIdx env.balance
  scores : scores.map u64 = (env.s1.inactivityScores (late_altair f)).data.toList.take w.done.length
  next : NextCacheOk (done.map validator) (env.now + 1) cache
  key : cache.epoch_key = key
  totals : CurrentTotalsOk (done.map validator ++ (env.list.drop w.done.length).map validator)
    (env.v.current_epoch_participation.vals.map participation) env.now progressive
  built : exits.initialized = true
  count : exits.max_exit_epoch_churn.val ≤
    (w.done.map exiting).sum + ((env.list.drop w.done.length).map fun x => exiting (validator x)).sum
  earliest : u64 earliest = w.earliest
  left : u64 left = w.left
  supply : effectiveSum (done.map validator) + effectiveSum ((env.list.drop w.done.length).map validator) ≤
    effectiveBalanceSum env.v.abs + env.reach w.done.length

/-- What one turn gives, for the validator `x` at the start and `u` after the registry pass. -/
structure Turn (env : Env f) (w : Walked) (x : types.validator.validator.Validator) (u : Validator)
    (done : List types.validator.validator.Validator) (y : types.validator.validator.Validator) (balance score : U64)
    (cache : state_processing.epoch_cache.PreEpochCache)
    (progressive : types.state.progressive_balances_cache.ProgressiveBalancesCache)
    (key : types.state.epoch_cache.EpochCacheKey) : Prop where
  validator : validator y = env.finish w.done.length u
  balance : balance.val = env.balance w.done.length u
  score : (env.s1.inactivityScores (late_altair f)).data[w.done.length]? = some (u64 score)
  next : NextCacheOk (done.map StateAbs.validator ++ [StateAbs.validator y]) (env.now + 1) cache
  key : cache.epoch_key = key
  totals : CurrentTotalsOk (done.map StateAbs.validator ++ [StateAbs.validator y] ++
      (env.list.drop (w.done.length + 1)).map StateAbs.validator)
    (env.v.current_epoch_participation.vals.map participation) env.now progressive

namespace Facts

variable {env : Env f} {w : Walked} {done : List types.validator.validator.Validator} {paid scores : List U64}
  {cache cache' : state_processing.epoch_cache.PreEpochCache} {earliest earliest' : types.core.slot_epoch.Epoch} {left left' : U64}
  {progressive progressive' : types.state.progressive_balances_cache.ProgressiveBalancesCache}
  {exits exits' : types.state.exit_cache.ExitCache} {key : types.state.epoch_cache.EpochCacheKey}

theorem size (facts : Facts env w done paid scores cache earliest left progressive exits key) :
    done.length = w.done.length := by
  have := congrArg List.length facts.validators
  simpa using this

theorem size_paid (facts : Facts env w done paid scores cache earliest left progressive exits key) :
    paid.length = w.done.length := by
  have := congrArg List.length facts.balances
  simpa using this

/-- The new effective balance is at most the old one with the new balance. -/
theorem _root_.LeanLh.Refines.SinglePass.Env.finish_effective (env : Env f) {j : Nat} {u : Validator}
    (small : env.balance j u < 2 ^ 63) (old : u.effectiveBalance.toNat < 2 ^ 63) :
    (env.finish j u).effectiveBalance.toNat ≤ u.effectiveBalance.toNat + env.balance j u := by
  unfold Env.finish
  split
  · omega
  · have value : (env.balance j u).toUInt64.toNat = env.balance j u := by
      rw [Nat.toUInt64_eq, UInt64.toNat_ofNat_of_lt' (by show _ < 2 ^ 64; omega)]
    generalize (env.balance j u).toUInt64 = balance at value
    have := newEffective_le f.fork u balance (by omega) (by omega)
    rw [refresh_effective]
    omega

/-- The next validator. -/
theorem push (facts : Facts env w done paid scores cache earliest left progressive exits key)
    {x : types.validator.validator.Validator} (more : w.done.length < env.list.length) (here : env.list[w.done.length] = x)
    {u : Validator} (entry : EntryKept env.now (validator x) u)
    {y : types.validator.validator.Validator} {balance score : U64}
    (turn : Turn env w x u done y balance score cache' progressive' key)
    (small : env.balance w.done.length u < 2 ^ 63) (old : u.effectiveBalance.toNat < 2 ^ 63)
    (exit : CacheStep (validator x) u exits exits') :
    Facts env ⟨w.done ++ [u], u64 earliest', u64 left'⟩ (done ++ [y]) (paid ++ [balance]) (scores ++ [score]) cache' earliest'
      left' progressive' exits' key := by
  have front : env.list.take (w.done.length + 1) = env.list.take w.done.length ++ [x] := by
    rw [List.take_add_one, List.getElem?_eq_getElem more, here]; rfl
  have back : env.list.drop w.done.length = x :: env.list.drop (w.done.length + 1) := by
    rw [List.drop_eq_getElem_cons more, here]
  have length : (w.done ++ [u]).length = w.done.length + 1 := by simp
  have effective := env.finish_effective small old
  have low := env.balance_le w.done.length u
  constructor
  · rw [length]; exact more
  · rw [length, front, List.map_append]
    refine ⟨by simpa using facts.kept.size, fun j a at_ => ?_⟩
    have front_size : ((env.list.take w.done.length).map validator).length = w.done.length := by
      simp; omega
    by_cases last : j < w.done.length
    · rw [List.getElem?_append_left (by omega)] at at_
      obtain ⟨b, atB, same⟩ := facts.kept.each j a at_
      exact ⟨b, by rw [List.getElem?_append_left last, atB], same⟩
    · rw [List.getElem?_append_right (by omega)] at at_
      have inside := (List.getElem?_eq_some_iff.mp at_).1
      simp only [List.map_cons, List.map_nil, List.length_singleton] at inside
      obtain rfl : j = w.done.length := by omega
      rw [front_size, Nat.sub_self] at at_
      obtain rfl : validator x = a := by simpa using at_
      exact ⟨u, by simp, entry⟩
  · simp only [List.map_append, List.map_cons, List.map_nil, facts.validators, turn.validator, List.mapIdx_concat]
  · simp only [List.map_append, List.map_cons, List.map_nil, facts.balances, turn.balance, List.mapIdx_concat]
  · rw [length, List.take_add_one, List.map_append, facts.scores, Array.getElem?_toList, turn.score]
    rfl
  · rw [List.map_append]; exact turn.next
  · exact turn.key
  · rw [length, List.map_append]; exact turn.totals
  · exact exit.initialized
  · have count := facts.count
    have := exit.count
    rw [back, List.map_cons, List.sum_cons] at count
    rw [length, List.map_append, List.sum_append]
    simp only [List.map_cons, List.map_nil, List.sum_cons, List.sum_nil]
    omega
  · rfl
  · rfl
  · have supply := facts.supply
    rw [back] at supply
    rw [length, env.reach_succ]
    have same : (validator x).effectiveBalance = u.effectiveBalance := entry.effective.symm
    simp only [effectiveSum, List.map_append, List.map_cons, List.map_nil, List.sum_append, List.sum_cons, List.sum_nil,
      turn.validator, same] at supply ⊢
    omega

end Facts

end LeanLh.Refines.SinglePass
