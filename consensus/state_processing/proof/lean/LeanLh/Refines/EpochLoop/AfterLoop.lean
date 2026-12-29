module

public import LeanLh.Refines.EpochLoop.AfterState
public import LeanLh.Refines.EpochLoop.Head
public import LeanLh.Refines.EpochLoop.QueuesShape

/-!
# From the loop to the end of the queues

`queues_ok` puts the state after the loop into `afterLoop_ok` of the area `EpochQueues`, which does the pending deposits,
the pending consolidations, the payments of the builders and the last effective balances.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs View
open lean_entry.state_processing.per_epoch_processing.single_pass

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config} {budget scoreBound : Nat}

/-! ## The text -/

/-- After a loop that ends well, the code writes the queue of the exits, then does the queues. -/
theorem loopRest_ok (spec : types.core.chain_spec.ChainSpec) (summary : Summary) (deposits : PendingDepositsContext) (members : IndexSet)
    (band : EffectiveBalancesContext) (ctx : StateContext) (named : ctx.fork_name = f.forkName) (x : View f)
    (cache : state_processing.epoch_cache.PreEpochCache) (e : types.core.slot_epoch.Epoch) (l : U64) :
    loopRest spec summary (some deposits) members band ctx (x.state, allOn, cache, some e, some l, none, none) =
      afterLoop (fun spec => closing spec allOn summary f.forkName ctx.next_epoch none) (settle x e l).state spec allOn deposits ctx.fork_name
        ctx.current_epoch ctx.next_epoch ctx.finalized_checkpoint ctx.is_in_inactivity_leak ctx.total_active_balance ctx.churn_limit
        cache band members := by
  obtain ⟨current, next, finalized, leak, total, churn, fork⟩ := ctx
  obtain rfl : fork = f.forkName := named
  unfold loopRest
  simp only [allOn, ↓reduceIte, EpochRest.electra_enabled_live, lh, earliest_exit_epoch_mut_state, exit_balance_to_consume_mut_state,
    okOr_ok]

/-- After a loop that stops, the function returns the error. -/
theorem loopRest_stop (spec : types.core.chain_spec.ChainSpec) (summary : Summary) (deposits : Option PendingDepositsContext)
    (members : IndexSet) (band : EffectiveBalancesContext) (ctx : StateContext) {b : LoopOut} {err}
    (stops : b.2.2.2.2.2.2 = some (.Err err)) :
    loopRest spec summary deposits members band ctx b = ok (.Err err, b.1) := by
  obtain ⟨s, conf, cache, e, l, queues, ret⟩ := b
  obtain rfl : ret = some (.Err err) := stops
  rfl

/-! ## What the loop keeps of a validator -/

variable {env : Env f} {key : types.state.epoch_cache.EpochCacheKey} {w : Walked} {x : View f}
  {cache : state_processing.epoch_cache.PreEpochCache} {e : types.core.slot_epoch.Epoch} {l : U64}
  {s4 : BeaconState Preset.mainnet f.fork}

theorem settle_validators (x : View f) (e : types.core.slot_epoch.Epoch) (l : U64) :
    (settle x e l).abs.validators = x.abs.validators := by cases f <;> rfl

/-! For any preset: the kernel must not see the large numbers of mainnet. -/

theorem refresh_pubkey (preset : Preset) (fork : Base.Fork) (u : Validator) (b : Gwei) :
    (refresh preset fork u b).pubkey = u.pubkey := rfl

theorem refresh_slashed (preset : Preset) (fork : Base.Fork) (u : Validator) (b : Gwei) :
    (refresh preset fork u b).slashed = u.slashed := rfl

theorem refresh_exiting (preset : Preset) (fork : Base.Fork) (u : Validator) (b : Gwei) :
    exiting (refresh preset fork u b) = exiting u := rfl

/-- The effective balance is the only field that the loop changes after the walk. -/
theorem Looped.walked_map (looped : Looped env key w x cache e l) {α : Type} (g : Validator → α)
    (refreshes : ∀ (u : Validator) (b : Gwei), g (refresh Preset.mainnet f.fork u b) = g u) (i : Nat) :
    (x.abs.validators.data[i]?).map g = (w.done[i]?).map g := by
  rw [abs_validators_data, looped.facts.validators, List.getElem?_toArray, List.getElem?_mapIdx, Option.map_map]
  refine congrArg (fun h => Option.map h _) (funext fun u => ?_)
  simp only [Function.comp_apply, Env.finish]
  split
  · rfl
  · exact refreshes _ _

/-- What the walk and the new effective balances keep is as at the start. -/
theorem Looped.start_map (looped : Looped env key w x cache e l) {α : Type} (g : Validator → α)
    (refreshes : ∀ (u : Validator) (b : Gwei), g (refresh Preset.mainnet f.fork u b) = g u)
    (keeps : ∀ a u, EntryKept env.now a u → g u = g a) (i : Nat) :
    (x.abs.validators.data[i]?).map g = (env.v.abs.validators.data[i]?).map g := by
  rw [looped.walked_map g refreshes]
  have kept := looped.facts.kept
  rw [List.take_of_length_le (Nat.le_of_eq looped.length.symm)] at kept
  rw [abs_validators_data, List.getElem?_toArray]
  cases here : (env.list.map validator)[i]? with
  | some a =>
    obtain ⟨u, found, entry⟩ := kept.each i a here
    rw [found, Option.map_some, Option.map_some, keeps a u entry]
  | none =>
    rw [List.getElem?_eq_none (by rw [kept.size]; exact List.getElem?_eq_none_iff.mp here), Option.map_none]

theorem Looped.size (looped : Looped env key w x cache e l) : x.abs.validators.data.size = env.v.abs.validators.data.size := by
  have := looped.facts.size
  simp only [abs_validators_data, List.size_toArray, List.length_map]
  rw [this, looped.length]

theorem Looped.pubkeys (looped : Looped env key w x cache e l) (known : env.Ok spec config budget scoreBound) :
    PubkeysOk (settle x e l).abs (settle x e l).pubkey_cache := by
  obtain ⟨_, _, _, _, _, fields⟩ := looped.fields
  have same : (settle x e l).pubkey_cache = env.v.pubkey_cache := by rw [fields]
  obtain ⟨fits, entries⟩ := known.caches.pubkeys
  rw [same]
  refine ⟨by rw [settle_validators, looped.size]; exact fits, fun k i => ?_⟩
  rw [settle_validators, looped.start_map (·.pubkey) (refresh_pubkey _ _) (fun _ _ kept => kept.pubkey)]
  exact entries k i

theorem Looped.slashed (looped : Looped env key w x cache e l) (known : env.Ok spec config budget scoreBound) :
    SlashedOk (settle x e l).abs env.v.slashings_cache := by
  obtain ⟨_, _, _, _, _, fields⟩ := looped.fields
  have header : (settle x e l).abs.latestBlockHeader = env.v.abs.latestBlockHeader := by rw [settle_abs fields]
  intro slot built same i
  rw [settle_validators, looped.start_map (·.slashed) (refresh_slashed _ _) (fun _ _ kept => kept.slashed)]
  exact known.caches.slashed slot built (by rw [← header]; exact same) i

theorem Looped.exits (looped : Looped env key w x cache e l) : ExitsOk (settle x e l).abs (settle x e l).exit_cache := by
  intro _
  have count := looped.facts.count
  rw [List.drop_eq_nil_of_le (Nat.le_of_eq looped.length.symm)] at count
  have same : x.abs.validators.data.toList.map exiting = w.done.map exiting := by
    apply List.ext_getElem?
    intro i
    have := looped.walked_map exiting (refresh_exiting _ _) i
    simpa using this
  rw [settle_validators, exited_count, same]
  simpa using count

/-- The queues after the loop. -/
theorem queues_ok (setting : Setting spec config) (constants : ConfigReady config budget scoreBound) {n : Usize} {backs : Backs}
    {first : state_processing.epoch_cache.PreEpochCache} (started : Started config budget scoreBound spec env n backs first)
    (looped : Looped env key w x cache e l) (slashed : Slashed config env.v.abs env.s1 env.s2 env.total env.sum w s4) :
    ∃ (y : View f) (cache' : state_processing.epoch_cache.PreEpochCache), queuePasses config .bls s4 = .ok y.abs ∧
      (∀ k, afterLoop k (settle x e l).state spec allOn env.deposits env.ctx.fork_name env.ctx.current_epoch env.ctx.next_epoch
        env.ctx.finalized_checkpoint env.ctx.is_in_inactivity_leak env.ctx.total_active_balance env.ctx.churn_limit
        cache env.band env.members = k spec y.state cache') ∧
      QueuesKeep (settle x e l) y ∧ (AvailabilityShaped (settle x e l) → AvailabilityShaped y) ∧ cache'.epoch_key = key ∧
      NextCacheOk y.abs.validators.data.toList (env.now + 1) cache' ∧
      CurrentTotalsOk y.abs.validators.data.toList (y.abs.currentEpochParticipation f.altair').data.toList env.now
        y.progressive_balances_cache := by
  have known := started.known
  obtain ⟨churn, slot, planned⟩ := started.planned
  obtain ⟨plans, churns, finals, consumes, -⟩ := slashed.plan constants known.ready known.inactivity known.rewardsPass churn slot
  obtain ⟨_, _, _, _, _, fields⟩ := looped.fields
  have epoch : getCurrentEpoch (settle x e l).abs = env.now := by rw [settle_abs fields]; rfl
  have participation : (settle x e l).abs.currentEpochParticipation = env.v.abs.currentEpochParticipation := by rw [settle_abs fields]
  have list : (settle x e l).abs.validators.data.toList = x.validators.vals.map validator := by rw [settle_validators]; simp
  have total : getTotalActiveBalance s4 = .ok (u64 env.ctx.total_active_balance) := by
    have count := slashed.count
    rw [← known.entry.active, total_eq _ known.ready.within, total_eq _ (limit_of_count (by rw [count]; exact known.ready.count)),
      slashed.epoch, slashed.validators, slashed.kept.activeSum (Nat.le_add_right _ _)]
  have ready := slashed.queuesReady constants known.ready known.inactivity known.rewardsPass
  have limit := churns.trans planned.limit
  have finality : computeStartSlotAtEpoch Preset.mainnet s4.finalizedCheckpoint.epoch = .ok slot := by
    rw [finals]; exact planned.first
  have available : (s4.depositBalanceToConsume f.electra').toNat + churn.toNat < 2 ^ 64 := by
    rw [consumes]; exact planned.available
  have holds : ContextPlan (specPlan s4 f.electra' churn slot) ((s4.depositBalanceToConsume f.electra').toNat + churn.toNat)
      env.deposits := by rw [plans, consumes, ← planned.plan]; exact planned.holds
  have start : (settle x e l).abs = refreshed (fun i => decide (i < s4.validators.data.size) && !inConsolidation s4 f.electra' i)
      (creditAll (specPlan s4 f.electra' churn slot).credits s4) := by
    rw [plans, ← planned.plan]; exact loop_state known looped slashed
  have whole : (settle x e l).pubkey_cache.len.val = (settle x e l).validators.vals.length := by
    have : (settle x e l).pubkey_cache = env.v.pubkey_cache := by rw [fields]
    rw [this, started.whole]
    show _ = x.validators.vals.length
    rw [looped.facts.size, looped.length]
  have context : StateContextOk (settle x e l) env.ctx :=
    ⟨by rw [epoch]; exact known.entry.current, by rw [epoch]; exact known.entry.next, known.entry.named⟩
  have members : ∀ i : Usize, i ∈ env.members.vals ↔ inConsolidation s4 f.electra' i.val = true := fun i => by
    rw [known.members i, loop_members known looped slashed]
  have next : NextCacheOk (settle x e l).abs.validators.data.toList (getCurrentEpoch (settle x e l).abs + 1) cache := by
    rw [list, epoch]; exact looped.facts.next
  have current : CurrentTotalsOk (settle x e l).abs.validators.data.toList
      ((settle x e l).abs.currentEpochParticipation f.altair').data.toList (getCurrentEpoch (settle x e l).abs)
      (settle x e l).progressive_balances_cache := by
    have totals := looped.facts.totals
    rw [List.drop_eq_nil_of_le (Nat.le_of_eq looped.length.symm)] at totals
    rw [list, epoch, participation]
    simpa using totals
  obtain ⟨y, cache', passes, run, keep, keyed, next', totals⟩ := afterLoop_ok setting ready limit finality available holds start
    (looped.pubkeys known) whole context total known.band started.ordered members next current (conf := allOn) rfl rfl rfl
  have shaped := afterLoop_shaped setting ready limit finality available holds start (looped.pubkeys known) whole context total
    known.band started.ordered members next current (conf := allOn) rfl rfl rfl run
  rw [epoch] at next' totals
  exact ⟨y, cache', passes, run, keep, shaped, keyed.trans looped.facts.key, next', totals⟩

end LeanLh.Refines.SinglePass
