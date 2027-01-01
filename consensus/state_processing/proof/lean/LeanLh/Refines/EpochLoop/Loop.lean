module

public import LeanLh.Refines.EpochLoop.LoopTurn

/-!
# The loop over the validators

The loop against the walk over the registry.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs View
open lean_entry.state_processing.per_epoch_processing.single_pass

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config} {budget scoreBound : Nat}

/-! ## The state of the loop -/

abbrev ValidatorUpdates := alloc.collections.btree.map.BTreeMap Usize types.validator.validator.Validator alloc.alloc.Global
abbrev NumberUpdates := milhouse.update_map.MaxMap (vec_map.VecMap U64)
abbrev FlagUpdates := milhouse.update_map.MaxMap (vec_map.VecMap Flags)

abbrev LoopState :=
  core.iter.adapters.map.Map (core.iter.adapters.zip.Zip (core.iter.adapters.zip.Zip (core.ops.range.Range Usize)
    (milhouse.any_list.AnyListIter Flags FlagUpdates)) (milhouse.any_list.AnyListIter Flags FlagUpdates))
      process_epoch_single_pass.closure_3 ×
  SinglePassConfig × state_processing.epoch_cache.PreEpochCache × Option types.core.slot_epoch.Epoch × Option U64 ×
  types.state.progressive_balances_cache.ProgressiveBalancesCache × types.state.exit_cache.ExitCache ×
  Option (alloc.collections.btree.set.BTreeSet Usize alloc.alloc.Global × types.state.activation_queue.ActivationQueue) ×
  milhouse.any_list.AnyListIterCow types.validator.validator.Validator ValidatorUpdates ×
  milhouse.any_list.AnyListIterCow U64 NumberUpdates × milhouse.any_list.AnyListIterCow U64 NumberUpdates

/-- The loop state after the walk `w`, with the validators `rest` to go. -/
def LoopRel (env : Env f) (n : Usize) (key : types.state.epoch_cache.EpochCacheKey)
    (rest : List types.validator.validator.Validator) (s : LoopState) (w : Walked) : Prop :=
  ∃ i itV itB itS cache e l progressive exits done paid scores,
    s = (itemsFrom f i n (env.v.previous_epoch_participation.vals.drop w.done.length)
        (env.v.current_epoch_participation.vals.drop w.done.length),
      allOn, cache, some e, some l, progressive, exits, none, itV, itB, itS) ∧
    i.val = w.done.length ∧ rest = env.list.drop w.done.length ∧ CowAt itV done rest ∧
    CowAt itB paid (env.v.balances.vals.drop w.done.length) ∧
    CowAt itS scores (env.v.inactivity_scores.vals.drop w.done.length) ∧
    Facts env w done paid scores cache e l progressive exits key

theorem sum_exiting_le (vs : List Validator) : (vs.map exiting).sum ≤ vs.length := by
  induction vs with
  | nil => simp
  | cons v vs ih =>
    have : exiting v ≤ 1 := by unfold exiting; split <;> omega
    simp only [List.map_cons, List.sum_cons, List.length_cons]
    omega

theorem exited_count (vs : List Validator) :
    (vs.filter fun v => v.exitEpoch != FAR_FUTURE_EPOCH).length = (vs.map exiting).sum := by
  induction vs with
  | nil => rfl
  | cons v vs ih =>
    rw [List.map_cons, List.sum_cons, ← ih, exiting, List.filter_cons]
    by_cases h : (v.exitEpoch != FAR_FUTURE_EPOCH) = true
    · simp only [h, ↓reduceIte, List.length_cons]; omega
    · simp only [h, Bool.false_eq_true, ↓reduceIte]; omega

namespace Env.Ok

variable {env : Env f}

theorem sizes (known : env.Ok spec config budget scoreBound) :
    env.v.balances.vals.length = env.list.length ∧ env.v.inactivity_scores.vals.length = env.list.length ∧
      env.v.previous_epoch_participation.vals.length = env.list.length ∧
      env.v.current_epoch_participation.vals.length = env.list.length := by
  have balances := known.ready.balances
  have scores := known.ready.scores (late_altair f)
  have flags := known.ready.participation (late_altair f)
  unfold BalancesMatch at balances
  simp only [abs_balances_data, abs_validators_data, abs_inactivity_scores_data, abs_previous_epoch_participation_data,
    abs_current_epoch_participation_data, List.size_toArray, List.length_map] at balances scores flags
  exact ⟨balances, scores, flags.1, flags.2⟩

theorem branch (known : env.Ok spec config budget scoreBound) (constants : ConfigReady config budget scoreBound) :
    BranchFacts config (u64 env.ctx.current_epoch) (u64 env.ctx.finalized_checkpoint.epoch) where
  finality := by
    rw [known.entry.current, known.entry.finalized]
    exact UInt64.le_trans known.ready.finalized (getPreviousEpoch_le _)
  delay := constants.delay

theorem previous_fits (known : env.Ok spec config budget scoreBound) : env.previous.val + 1 < 2 ^ 64 := by
  have le := UInt64.le_iff_toNat_le.mp (getPreviousEpoch_le env.v.abs)
  rw [← known.entry.previous, u64_toNat] at le
  have := known.ready.epochEarly
  omega

end Env.Ok

abbrev ValidatorsMut := milhouse.any_list.AnyListMut.U1099511627776 types.validator.validator.Validator ValidatorUpdates
abbrev NumbersMut := milhouse.any_list.AnyListMut.U1099511627776 U64 NumberUpdates
abbrev FlagsRef := milhouse.any_list.AnyListRef.U1099511627776 Flags FlagUpdates

/-- How the borrowed fields go back into the state. -/
structure Backs where
  state : core.result.Result (ValidatorsMut × NumbersMut × FlagsRef × FlagsRef × NumbersMut ×
    types.state.progressive_balances_cache.ProgressiveBalancesCache × types.state.exit_cache.ExitCache ×
    types.state.epoch_cache.EpochCache) types.state.beacon_state.BeaconStateError → types.state.beacon_state.BeaconState
  previous : FlagsRef
  current : FlagsRef
  validators : milhouse.any_list.AnyListIterCow types.validator.validator.Validator ValidatorUpdates → ValidatorsMut
  balances : milhouse.any_list.AnyListIterCow U64 NumberUpdates → NumbersMut
  scores : milhouse.any_list.AnyListIterCow U64 NumberUpdates → NumbersMut

/-- The body of the loop, with all that does not change. -/
abbrev loopBody (env : Env f) (spec : types.core.chain_spec.ChainSpec) (backs : Backs) :=
  fun ((iter, conf, cache, e, l, progressive, exits, queues, itV, itB, itS) : LoopState) =>
    process_epoch_single_pass_loop0.body backs.state backs.previous backs.current backs.validators backs.balances backs.scores
      (fun u => u) (fun u => u) (fun u => u) spec env.previous
      env.ctx.current_epoch env.ctx.current_epoch env.ctx.next_epoch env.ctx.finalized_checkpoint
      env.ctx.is_in_inactivity_leak env.ctx.total_active_balance env.ctx.churn_limit env.ctx.fork_name env.slashings
      (some env.deposits) env.members env.v.epoch_cache env.rewards env.band iter conf cache e l progressive exits
      queues itV itB itS

theorem loop_step (setting : Setting spec config) (constants : ConfigReady config budget scoreBound) {env : Env f}
    (known : env.Ok spec config budget scoreBound) {n : Usize} (length : n.val = env.list.length)
    {key : types.state.epoch_cache.EpochCacheKey} (backs : Backs) (x : types.validator.validator.Validator)
    (rest : List types.validator.validator.Validator) (s : LoopState) (w : Walked) (rel : LoopRel env n key (x :: rest) s w) :
    Corr (loopBody env spec backs s) (env.step config w x)
      (fun c w' => ∃ s', c = .cont s' ∧ LoopRel env n key rest s' w')
      (fun c => ∃ b, c = .done b ∧ ∃ err, b.2.2.2.2.2.2 = some (.Err err)) := by
  obtain ⟨i, itV, itB, itS, cache, e, l, progressive, exits, done, paid, scores, rfl, position, list, atV, atB, atS, facts⟩ := rel
  obtain ⟨sizeB, sizeS, sizeP, sizeC⟩ := known.sizes
  have more : w.done.length < env.list.length := by
    by_contra over
    rw [List.drop_eq_nil_of_le (by omega)] at list
    cases list
  have split : ∀ {T : Type} (xs : List T) (h : xs.length = env.list.length),
      ∃ a, xs[w.done.length]? = some a ∧ xs.drop w.done.length = a :: xs.drop (w.done.length + 1) := fun xs h =>
    ⟨xs[w.done.length], List.getElem?_eq_getElem (by omega), List.drop_eq_getElem_cons (by omega)⟩
  obtain ⟨x0, here, frontV⟩ := split env.list rfl
  rw [frontV] at list
  obtain ⟨rfl, tail⟩ := List.cons.inj list
  obtain ⟨balance, holds, frontB⟩ := split _ sizeB
  obtain ⟨score, scored, frontS⟩ := split _ sizeS
  obtain ⟨p, flagP, frontP⟩ := split _ sizeP
  obtain ⟨c, flagC, frontC⟩ := split _ sizeC
  rw [frontB] at atB
  rw [frontS] at atS
  -- the items
  obtain ⟨iV, backV', nextV, stepV⟩ := atV.next
  obtain ⟨iB, backB', nextB, stepB⟩ := atB.next
  obtain ⟨iS, backS', nextS, stepS⟩ := atS.next
  obtain ⟨i', position', item⟩ := items_next (f := f) (U := FlagUpdates) (i := i) (n := n) (by omega) p c
    (env.v.previous_epoch_participation.vals.drop (w.done.length + 1))
    (env.v.current_epoch_participation.vals.drop (w.done.length + 1))
  rw [← frontP, ← frontC] at item
  -- the votes
  obtain ⟨base, score', balance1, votes, scoreAt, balanceAt⟩ := votes_run setting constants known.caches known.ready known.cached
    known.entry known.rewards known.inactivity known.rewardsPass (i := i) c (x := x) (p := p) (balance := balance) (score := score)
    (by rw [position]; exact here) (by rw [position]; exact flagP) (by rw [position]; exact scored)
    (by rw [position]; exact holds)
  rw [position] at scoreAt balanceAt
  -- the registry
  have count := facts.count
  have countDone := sum_exiting_le w.done
  have countRest := sum_exiting_le ((env.list.drop w.done.length).map validator)
  have small := known.count
  rw [List.map_map] at countRest
  have countRest : ((env.list.drop w.done.length).map fun x => exiting (validator x)).sum ≤ env.list.length - w.done.length := by
    simpa [Function.comp_def] using countRest
  have early := known.ready.epochEarly
  have queued := known.queued here
  have rule := process_single_registry_update_corr setting known.entry.named (known.branch constants) x
    (infoAt env.previous env.ctx.current_epoch i x p c base) queued facts.built (by omega) e l
  rw [known.entry.current, known.entry.finalized, facts.earliest, facts.left] at rule
  rcases rule with ⟨r, after, run, ruled, x', exits', e', l', rfl, rfl, counted⟩ | ⟨r, failure, run, ruled, failed, stopped⟩
  · have entry := registryRule_kept (by omega) ruled
    obtain ⟨balance2, balance3, y, cache', progressive', runs, turn, low⟩ := turn_run setting known facts position here p flagC
      balance score base scoreAt balanceAt entry
    refine .inl ⟨_, ⟨w.done ++ [validator x'], u64 e', u64 l'⟩,
      loop_body_ok known.previous_fits item nextV nextB nextS votes run runs, ?_, _, rfl, ?_⟩
    · show walkStep _ _ _ _ _ _ _ = _
      rw [walkStep, ruled]; rfl
    · have cap := known.effective here
      have size : (w.done ++ [validator x']).length = w.done.length + 1 := by simp
      refine ⟨i', backV' (some (iV, ⟨y⟩)), backB' (some (iB, ⟨balance3⟩)), backS' (some (iS, ⟨score'⟩)), cache', e', l',
        progressive', exits', done ++ [y], paid ++ [balance3], scores ++ [score'], ?_, ?_, ?_, stepV y, ?_, ?_, ?_⟩
      · rw [size]
      · rw [size]; omega
      · rw [size]; exact tail
      · rw [size]; exact stepB balance3
      · rw [size]; exact stepS score'
      · refine facts.push more (List.getElem?_eq_some_iff.mp here).2 entry turn (Nat.lt_trans low (by decide)) ?_ counted
        rw [entry.effective]
        exact Nat.lt_of_le_of_lt cap (by decide)
  · obtain ⟨r1, x1, exits1, queues1, e1, l1⟩ := r
    obtain rfl : r1 = .Err failed := stopped
    obtain ⟨b, err, body, last⟩ := loop_body_err (back := backs.state) (previous_flags := backs.previous)
      (current_flags := backs.current) (backV := backs.validators) (backB := backs.balances) (backS := backs.scores)
      (idV := fun u => u) (idB := fun u => u) (idS := fun u => u) (cache := cache)
      (progressive := progressive) (slashings := env.slashings) (deposits := env.deposits) (members := env.members)
      (band := env.band) known.previous_fits item nextV nextB nextS votes run
    refine .inr ⟨_, failure, body, ?_, b, rfl, err, last⟩
    show walkStep _ _ _ _ _ _ _ = _
    rw [walkStep, ruled]; rfl

/-! ## The whole loop -/

/-- The borrows of the single pass from the state `v`. -/
structure Backs.Of (backs : Backs) (v : View f) : Prop where
  state : ∀ validators balances scores previous current progressive exits epochs,
    backs.state (.Ok (mutOf1099511627776 validators, mutOf1099511627776 balances, previous, current,
        mutOf1099511627776 scores, progressive, exits, epochs)) =
      View.state { v with
        validators, balances, inactivity_scores := scores, progressive_balances_cache := progressive,
        exit_cache := exits, epoch_cache := epochs }
  validators : backs.validators = fun it => mutOf1099511627776 (v.validators.iterCow.2 it)
  balances : backs.balances = fun it => mutOf1099511627776 (v.balances.iterCow.2 it)
  scores : backs.scores = fun it => mutOf1099511627776 (v.inactivity_scores.iterCow.2 it)

/-- The state `x` after the loop, with the values that the loop passes on. -/
structure Looped (env : Env f) (key : types.state.epoch_cache.EpochCacheKey) (w : Walked) (x : View f)
    (cache : state_processing.epoch_cache.PreEpochCache) (e : types.core.slot_epoch.Epoch) (l : U64) : Prop where
  fields : ∃ validators balances scores progressive exits, x = { env.v with
    validators, balances, inactivity_scores := scores, progressive_balances_cache := progressive, exit_cache := exits }
  length : w.done.length = env.list.length
  facts : Facts env w x.validators.vals x.balances.vals x.inactivity_scores.vals cache e l x.progressive_balances_cache
    x.exit_cache key

theorem loop_done_ok {env : Env f} (known : env.Ok spec config budget scoreBound) {n : Usize} (length : n.val = env.list.length)
    {key : types.state.epoch_cache.EpochCacheKey} {backs : Backs} (of : backs.Of env.v) (s : LoopState) (w : Walked)
    (rel : LoopRel env n key [] s w) :
    ∃ b, loopBody env spec backs s = ok (.done b) ∧ ∃ x cache e l, b = (View.state x, allOn, cache, some e, some l, none, none) ∧
      Looped env key w x cache e l := by
  obtain ⟨i, itV, itB, itS, cache, e, l, progressive, exits, done, paid, scores, rfl, position, list, atV, atB, atS, facts⟩ := rel
  obtain ⟨sizeB, sizeS, -, -⟩ := known.sizes
  have ended : w.done.length = env.list.length := by
    have := congrArg List.length list
    simp only [List.length_nil, List.length_drop] at this
    have := facts.inside
    omega
  rw [List.drop_eq_nil_of_le (by omega)] at atB atS
  have size := facts.size
  have sizePaid := facts.size_paid
  have sizeScores : scores.length = w.done.length := by
    have := congrArg List.length facts.scores
    have scored := known.ready.scores (late_altair f)
    have kept := (processInactivityUpdates_sizes known.inactivity).2
    simp only [List.length_map, List.length_take, Array.length_toList] at this
    rw [kept, scored] at this
    have count : env.v.abs.validators.data.size = env.list.length := by simp
    omega
  have valuesV := iterCow_end env.v.validators atV (by rw [size, ended])
  have valuesB := iterCow_end env.v.balances atB (by rw [sizePaid, ended, sizeB])
  have valuesS := iterCow_end env.v.inactivity_scores atS (by rw [sizeScores, ended, sizeS])
  have item := items_end (f := f) (U := FlagUpdates) (i := i) (n := n) (by omega)
    (env.v.previous_epoch_participation.vals.drop w.done.length) (env.v.current_epoch_participation.vals.drop w.done.length)
  refine ⟨_, by simp only [loopBody, process_epoch_single_pass_loop0.body, item, bind_ok, uncurry_apply_pair]; rfl, ?_⟩
  refine ⟨{ env.v with
    validators := env.v.validators.iterCow.2 itV, balances := env.v.balances.iterCow.2 itB
    inactivity_scores := env.v.inactivity_scores.iterCow.2 itS, progressive_balances_cache := progressive
    exit_cache := exits }, cache, e, l, ?_, ⟨⟨_, _, _, _, _, rfl⟩, ended, ?_⟩⟩
  · rw [of.validators, of.balances, of.scores, of.state]
  · simp only [valuesV, valuesB, valuesS]
    exact facts

/-- The loop is the walk over the registry. It stops with an error where the walk stops. -/
theorem loop_corr (setting : Setting spec config) (constants : ConfigReady config budget scoreBound) {env : Env f}
    (known : env.Ok spec config budget scoreBound) {n : Usize} (length : n.val = env.list.length)
    {key : types.state.epoch_cache.EpochCacheKey} {backs : Backs} (of : backs.Of env.v)
    {cache : state_processing.epoch_cache.PreEpochCache} (next : NextCacheOk [] (env.now + 1) cache) (keyed : cache.epoch_key = key)
    (totals : CurrentTotalsOk (env.list.map validator) (env.v.current_epoch_participation.vals.map participation) env.now
      env.v.progressive_balances_cache)
    (built : env.v.exit_cache.initialized = true) (e : types.core.slot_epoch.Epoch) (l : U64) :
    Corr (loop (loopBody env spec backs)
        (itemsFrom f 0#usize n env.v.previous_epoch_participation.vals env.v.current_epoch_participation.vals, allOn, cache,
          some e, some l, env.v.progressive_balances_cache, env.v.exit_cache, none, env.v.validators.iterCow.1,
          env.v.balances.iterCow.1, env.v.inactivity_scores.iterCow.1))
      (env.list.foldlM (env.step config) ⟨[], u64 e, u64 l⟩)
      (fun b w => ∃ x cache e l, b = (View.state x, allOn, cache, some e, some l, none, none) ∧ Looped env key w x cache e l)
      (fun b => ∃ err, b.2.2.2.2.2.2 = some (.Err err)) := by
  refine Corr.loop_foldlM (Rel := LoopRel env n key) (loop_done_ok known length of)
    (fun x xs s w rel => loop_step setting constants known length backs x xs s w rel) env.list _ _ ?_
  have exits := known.caches.exits built
  refine ⟨0#usize, _, _, _, cache, e, l, _, _, [], [], [], rfl, by simp, rfl, iterCow_start _, iterCow_start _, iterCow_start _, ?_⟩
  constructor
  · simp
  · exact ⟨by simp, fun j v at_ => by simp at at_⟩
  · simp
  · simp
  · simp
  · exact next
  · exact keyed
  · simpa using totals
  · exact built
  · rw [exited_count] at exits
    simpa [Function.comp_def] using exits
  · rfl
  · rfl
  · have : effectiveBalanceSum env.v.abs = effectiveSum (env.list.map validator) := by simp [effectiveBalanceSum, effectiveSum]
    simp [effectiveSum, Env.reach, this]

end LeanLh.Refines.SinglePass
