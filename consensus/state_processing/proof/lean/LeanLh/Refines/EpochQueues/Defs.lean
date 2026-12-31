module

public import LeanLh.Refines.Balances
public import LeanLh.Refines.Epochs
public import LeanLh.Refines.EpochQueues.PlanEarly
public import EthLib.Consensus.Proofs.Transition.Totality.Shape

/-!
# What the queues of the single pass hold

The spec takes the pending deposits, then the pending consolidations, then the payments of the builders, then it
updates all effective balances. Lighthouse makes the plan of the deposits before its loop over the validators.
The loop adds the credits of the plan and updates the effective balances, except those of the validators in a
pending consolidation. The rest of the work comes after the loop.

`refreshed done t` is the state in between: `t` is the state of the spec before its update of the effective
balances, and `done` tells the validators that Lighthouse has already updated.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open state_processing.per_epoch_processing.single_pass state_processing.epoch_cache

variable {preset : Preset} {fork : Base.Fork} {f : Live}

/-! ## The effective balances -/

/-- The effective balance that the update of the epoch gives a validator with a balance. -/
def newEffective (preset : Preset) (fork : Base.Fork) (v : Validator) (balance : Gwei) : Gwei :=
  match updatedEffectiveBalance preset (maxEffectiveBalanceAtFork preset fork v) balance v.effectiveBalance with
  | .ok e => e
  | .error _ => v.effectiveBalance

/-- A validator after the update. -/
def refresh (preset : Preset) (fork : Base.Fork) (v : Validator) (balance : Gwei) : Validator :=
  { v with effectiveBalance := newEffective preset fork v balance }

/-- The registry after the update of the validators in `done`, each from its balance. -/
def refreshedList (preset : Preset) (fork : Base.Fork) (done : Nat → Bool) (validators : Array Validator)
    (balances : Array Gwei) : Array Validator :=
  validators.mapIdx fun i v => if done i then refresh preset fork v (balances.getD i 0) else v

/-- The state after the update of the effective balances of the validators in `done`. -/
def refreshed (done : Nat → Bool) (t : BeaconState preset fork) : BeaconState preset fork :=
  { t with validators := .ofForkList ⟨refreshedList preset fork done t.validators.data t.balances.data,
      fun before => by simpa [refreshedList] using t.validators.bound before⟩ }

/-! ## The caches that the single pass keeps -/

/-- The cache for the next epoch covers these validators: it has their effective balances, and the sum over
those active in the next epoch. -/
structure NextCacheOk (validators : List Validator) (epoch : Epoch) (cache : PreEpochCache) : Prop where
  balances : cache.effective_balances.val.map u64 = validators.map (·.effectiveBalance)
  total : cache.total_active_balance.val = activeSum validators epoch

/-- The totals of the current epoch in the progressive balances agree with the effective balances. The totals of
the previous epoch do not: nothing reads them after the loop, and the end of the epoch drops them. -/
def CurrentTotalsOk (validators : List Validator) (flags : List ParticipationFlags) (epoch : Epoch)
    (cache : types.state.progressive_balances_cache.ProgressiveBalancesCache) : Prop :=
  ∃ inner, cache.inner = some inner ∧ u64 inner.current_epoch = epoch ∧
    FlagTotalsOk validators flags epoch inner.current_epoch_cache

/-- `StateContext` holds values of the state before the loop. -/
structure StateContextOk (v : View f) (ctxt : StateContext) : Prop where
  current : u64 ctxt.current_epoch = getCurrentEpoch v.abs
  next : ctxt.next_epoch.val = (getCurrentEpoch v.abs).toNat + 1
  fork : ctxt.fork_name = f.forkName

/-- The thresholds of the hysteresis: a quarter of an increment below, and five quarters above. -/
structure BandOk (ctxt : EffectiveBalancesContext) : Prop where
  downward : ctxt.downward_threshold.val = 250000000
  upward : ctxt.upward_threshold.val = 1250000000

/-! ## The plan of the deposits -/

/-- The amount of an index in the map of the credits. No entry means no credit. -/
def creditAt (map : std.collections.hash.map.HashMap Usize U64 std.hash.random.RandomState alloc.alloc.Global)
    (i : Nat) : Nat :=
  ((map.entries.find? fun entry => entry.1.val == i).map (·.2.val)).getD 0

/-- `PendingDepositsContext` holds a plan. -/
structure ContextPlan (plan : DepositPlan) (available : Nat) (ctxt : PendingDepositsContext) : Prop where
  next : ctxt.next_deposit_index.val = plan.next
  consume : ctxt.deposit_balance_to_consume.val = plan.carried available
  credits : ∀ i, creditAt ctxt.validator_deposits_to_process i = plan.credits i
  postponed : ctxt.deposits_to_postpone.val.map pendingDeposit = plan.postponed
  created : ctxt.new_validator_deposits.val.map pendingDeposit = plan.created

/-- The churn available to the deposits of an epoch. -/
def depositAvailable (config : Config) (state : BeaconState preset fork) (electra : .pectra ≤ fork) :
    Except AccessorError Gwei := do
  let churn ← depositChurnLimitAtFork config state
  liftArith (addChecked (state.depositBalanceToConsume electra) churn)

/-! ## The consolidations -/

/-- A validator is the source or the target of a pending consolidation. -/
def inConsolidation (state : BeaconState preset fork) (electra : .pectra ≤ fork) (i : Nat) : Bool :=
  (state.pendingConsolidations electra).data.any fun c => c.sourceIndex.toNat == i || c.targetIndex.toNat == i

/-! ## The passes of the spec -/

/-- From Gloas: the payments of the builders. Fulu has none. -/
def builderPayments (state : BeaconState preset fork) : Except TransitionError (BeaconState preset fork) :=
  if gloas : .glamsterdam ≤ fork then liftAccessor (processBuilderPendingPayments state gloas) else pure state

/-- The passes of the spec's epoch that Lighthouse splits between its loop and the code after it: the pending
deposits, the pending consolidations, the payments of the builders and the effective balances. -/
def queuePasses (config : Config) (checks : SignatureChecks) (state : BeaconState preset fork) :
    Except TransitionError (BeaconState preset fork) := do
  processEffectiveBalanceUpdates (← builderPayments (← processPendingBalances config checks state))

/-- What the queues need of the state before `queuePasses`. Each part holds of every state that a chain reaches.

`supply` counts all the ether twice, and `2 ^ 62` Gwei is more than thirty times the supply of mainnet. -/
structure QueuesReady {fork : Base.Fork} (s : BeaconState Preset.mainnet fork) (altair : .altair ≤ fork)
    (electra : .pectra ≤ fork) : Prop where
  balances : BalancesMatch s
  participation : ParticipationMatches s
  scores : InactivityScoresMatch s
  distinct : PubkeysDistinct s
  flags : FlagsActive s altair
  inside : ConsolidationsInside s
  supply : balanceSum s + effectiveBalanceSum s + pendingDepositSum s < 2 ^ 62
  room : s.validators.data.size + (s.pendingDeposits electra).data.size < 2 ^ 40
  /-- The spec has no limit for this list. The code counts it with 64 bits. -/
  payments : ∀ gloas : .glamsterdam ≤ fork, (s.builderPendingWithdrawals gloas).data.size + 32 < 2 ^ 64

/-- What the code after the loop keeps. The caches of the total active balance and of the epoch are for the
effective balances before the update: the end of the single pass writes new ones. -/
structure QueuesKeep (v w : View f) : Prop where
  fields : ∃ validators balances previous current scores pending_deposits deposit_balance_to_consume
      pending_consolidations progressive_balances_cache pubkey_cache extra,
    w = { v with
      validators, balances, previous_epoch_participation := previous, current_epoch_participation := current,
      inactivity_scores := scores, pending_deposits, deposit_balance_to_consume, pending_consolidations,
      progressive_balances_cache, pubkey_cache, extra }
  pubkeys : PubkeysOk w.abs w.pubkey_cache
  committees : ∀ cache, CommitteesOk v.abs cache → CommitteesOk w.abs cache
  exits : ∀ cache, ExitsOk v.abs cache → ExitsOk w.abs cache
  slashed : ∀ cache, SlashedOk v.abs cache → SlashedOk w.abs cache

end LeanLh.Refines
