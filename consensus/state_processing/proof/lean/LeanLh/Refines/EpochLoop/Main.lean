module

public import LeanLh.Refines.EpochLoop.AfterLoop
public import LeanLh.Refines.EpochLoop.Closing
public import LeanLh.Refines.EpochLoop.Kept

/-!
# The single pass of the epoch transition

`process_epoch_single_pass_corr`: with all flags on, Lighthouse's `process_epoch_single_pass` gives the state of the
spec's passes one after the other, and rejects when they reject.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs View
open lean_entry.state_processing.per_epoch_processing.single_pass

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config} {budget scoreBound : Nat}

/-! ## The caches read few fields -/

/-- The fields of the state that the caches read, but for the mixes. -/
structure Alike {fork : Base.Fork} (t t' : BeaconState Preset.mainnet fork) : Prop where
  validators : t'.validators = t.validators
  slot : t'.slot = t.slot
  header : t'.latestBlockHeader = t.latestBlockHeader
  current : t'.currentEpochParticipation = t.currentEpochParticipation

namespace Alike

variable {fork : Base.Fork} {t t' : BeaconState Preset.mainnet fork} (h : Alike t t')
include h

theorem epoch : getCurrentEpoch t' = getCurrentEpoch t := by simp only [getCurrentEpoch, h.slot]

theorem pubkeys {cache} (ok : PubkeysOk t cache) : PubkeysOk t' cache := by
  unfold PubkeysOk at ok ⊢; rw [h.validators]; exact ok

theorem exits {cache} (ok : ExitsOk t cache) : ExitsOk t' cache := by
  unfold ExitsOk at ok ⊢; rw [h.validators]; exact ok

theorem slashed {cache} (ok : SlashedOk t cache) : SlashedOk t' cache := by
  unfold SlashedOk at ok ⊢; rw [h.validators, h.header]; exact ok

theorem epochCache {cache} (ok : EpochCacheOk t cache) : EpochCacheOk t' cache := by
  unfold EpochCacheOk NotAhead CacheEpoch at ok ⊢; rw [h.validators, h.epoch]; exact ok

end Alike

/-! ## The state at the end -/

section
variable {v : View f} {env : Env f} {key : types.state.epoch_cache.EpochCacheKey} {w : Walked} {x y z : View f}
  {cache : state_processing.epoch_cache.PreEpochCache} {e : types.core.slot_epoch.Epoch} {l : U64} {r : SinglePassEpochResult}

/-- The new caches and what the loop writes are fields of both forks. -/
theorem same_shape (prepared : Prepared v env.v) (looped : Looped env key w x cache e l) (shaped : GloasShaped v) :
    GloasShaped (settle x e l) := by
  have one : GloasShaped env.v := by
    obtain ⟨_, _, _, _, _, _, first⟩ := prepared.fields
    rw [first]; cases f <;> exact shaped
  obtain ⟨_, _, _, _, _, second⟩ := looped.fields
  rw [second]; cases f <;> exact one

/-- What the function never writes. -/
theorem same_fields (prepared : Prepared v env.v) (looped : Looped env key w x cache e l) (keep : QueuesKeep (settle x e l) y) :
    y.slot = v.slot ∧ y.latest_block_header = v.latest_block_header ∧ y.justification_bits = v.justification_bits ∧
      y.slashings_cache = v.slashings_cache ∧ y.randao_mixes = env.v.randao_mixes ∧ y.committee_caches = env.v.committee_caches ∧
      y.exit_cache = x.exit_cache := by
  obtain ⟨_, _, _, _, _, _, first⟩ := prepared.fields
  obtain ⟨_, _, _, _, _, second⟩ := looped.fields
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, third⟩ := keep.fields
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · rw [third]; show x.slot = _; rw [second]; show env.v.slot = _; rw [first]
  · rw [third]; show x.latest_block_header = _; rw [second]; show env.v.latest_block_header = _; rw [first]
  · rw [third]; show x.justification_bits = _; rw [second]; show env.v.justification_bits = _; rw [first]
  · rw [third]; show x.slashings_cache = _; rw [second]; show env.v.slashings_cache = _; rw [first]
  · rw [third]; show x.randao_mixes = _; rw [second]
  · rw [third]; show x.committee_caches = _; rw [second]
  · rw [third]

theorem closed_alike {next : types.core.slot_epoch.Epoch} (closed : Closed y next r z) : Alike y.abs z.abs := by
  obtain ⟨_, _, _, _, rfl, -⟩ := closed.fields
  constructor <;> cases f <;> rfl

theorem done_of (prepared : Prepared v env.v) (known : env.Ok spec config budget scoreBound) (looped : Looped env key w x cache e l)
    (keep : QueuesKeep (settle x e l) y) (available : GloasShaped (settle x e l) → GloasShaped y)
    (totals : CurrentTotalsOk y.abs.validators.data.toList (y.abs.currentEpochParticipation f.altair').data.toList env.now
      y.progressive_balances_cache)
    (closed : Closed y env.ctx.next_epoch r z) : Done v r z := by
  obtain ⟨slot, header, bits, slashings, -, committees, exits⟩ := same_fields prepared looped keep
  have alike := closed_alike closed
  have now : getCurrentEpoch y.abs = getCurrentEpoch v.abs := by simp only [getCurrentEpoch, abs_slot, slot]
  have start : env.now = getCurrentEpoch v.abs := by simp only [Env.now, prepared.abs]
  have next : u64 env.ctx.next_epoch = getCurrentEpoch v.abs + 1 := by
    apply UInt64.toNat_inj.mp
    rw [u64_toNat, known.entry.next, prepared.abs, next_toNat]
  have oldSlashings : env.v.slashings_cache = v.slashings_cache := by
    obtain ⟨_, _, _, _, _, _, first⟩ := prepared.fields
    rw [first]
  obtain ⟨total, epochs, lookahead, extra, fields, value, epochOk, inner, there, keyed⟩ := closed.fields
  have zTotal : z.total_active_balance = some (env.ctx.next_epoch, total) := by rw [fields]
  have zEpochs : z.epoch_cache = epochs := by rw [fields]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · rw [← slot, fields]
  · rw [← header, fields]
  · intro shaped
    have same : z.justification_bits = v.justification_bits := by rw [← bits, fields]
    exact ⟨by rw [same]; exact shaped.justification, closed.shaped (available (same_shape prepared looped shaped.availability))⟩
  · intro epoch balance built
    rw [zTotal] at built
    obtain ⟨rfl, rfl⟩ := Prod.mk.inj (Option.some.inj built)
    refine ⟨?_, fun _ => ?_⟩
    · rw [NotAhead, next, alike.epoch, now, next_toNat]
    · rw [value, next, alike.validators, now]
  · exact ⟨_, _, zTotal, next⟩
  · obtain ⟨v', built, previous, current, same⟩ := prepared.committees
    refine ⟨v', built, previous, current, ?_⟩
    rw [← same, ← committees, fields]
  · rw [alike.validators, alike.current, alike.epoch, now, ← start]
    have : z.progressive_balances_cache = y.progressive_balances_cache := by rw [fields]
    rw [this]; exact totals
  · have : z.pubkey_cache = y.pubkey_cache := by rw [fields]
    rw [this]; exact alike.pubkeys keep.pubkeys
  · have : z.exit_cache = (settle x e l).exit_cache := by
      rw [fields]; exact exits
    rw [this]; exact alike.exits (keep.exits _ looped.exits)
  · have same : z.slashings_cache = v.slashings_cache := by rw [← slashings, fields]
    refine ⟨same, ?_⟩
    rw [same, ← oldSlashings]
    exact alike.slashed (keep.slashed _ (looped.slashed known))
  · rw [zEpochs]; exact alike.epochCache epochOk
  · exact ⟨inner, by rw [zEpochs]; exact there, by rw [keyed, now]⟩
  · have ahead := closed.lookahead
    cases f <;> exact ahead

end

/-! ## The function -/

theorem process_epoch_single_pass_corr (setting : Setting spec config) (constants : ConfigReady config budget scoreBound) (v : View f)
    (caches : CachesOk v) (ready : Ready config budget scoreBound v.abs) (draw : DrawReady config v) :
    StepCorr (process_epoch_single_pass v.state spec allOn) (runStages config stages v.abs) (Done v) := by
  rw [process_epoch_single_pass_eq]
  rcases beforeLoop_run setting constants v caches ready draw (loopRest spec) with
    ⟨env, n, backs, first, summary, prepared, started, run⟩ | ⟨⟨err, s, run⟩, failure, stops⟩
  swap
  · exact .inr ⟨_, failure, run, stops, err, rfl⟩
  rw [run, ← prepared.abs]
  have known := started.known
  have split : stages = loopStages ++ (queueStages ++ [.proposerLookahead, .ptcWindow]) := rfl
  have walk := loopStages_run constants known.ready known.inactivity known.rewardsPass known.entry.active started.summed
  have fold : env.v.abs.validators.data.toList.foldlM
        (walkStep config f.fork (getCurrentEpoch env.v.abs) env.v.abs.finalizedCheckpoint.epoch env.total)
        ⟨[], env.v.abs.earliestExitEpoch (late_electra f), env.v.abs.exitBalanceToConsume (late_electra f)⟩ =
      env.list.foldlM (env.step config) ⟨[], u64 env.v.earliest_exit_epoch, u64 env.v.exit_balance_to_consume⟩ := by
    rw [abs_validators_data, List.toList_toArray, List.foldlM_map, abs_earliest_exit_epoch, abs_exit_balance_to_consume]
    rfl
  rw [fold] at walk
  rcases loop_corr setting constants known started.length started.of started.next rfl started.totals prepared.exits
      env.v.earliest_exit_epoch env.v.exit_balance_to_consume with
    ⟨b, w, loopRun, walked, x, cache, e, l, rfl, looped⟩ | ⟨b, error, loopRun, walked, err, stops⟩
  swap
  · rw [walked] at walk
    obtain ⟨failure, passes⟩ := walk
    refine .inr ⟨(.Err err, b.1), failure, ?_, by rw [split]; exact passes _, err, rfl⟩
    rw [wholeLoop, loopRun, bind_tc_ok, loopRest_stop spec summary _ _ _ _ stops]
  rw [walked] at walk
  obtain ⟨s4, slashed, passes⟩ := walk
  obtain ⟨y, cache', queue, ran, keep, available, keyed, next, totals⟩ := queues_ok setting constants started looped slashed
  have specEq : runStages config stages env.v.abs = runStages config [.proposerLookahead, .ptcWindow] y.abs := by
    rw [split, passes, queueStages_run, queue]; rfl
  have codeEq : (wholeLoop env spec n backs first >>= loopRest spec summary (some env.deposits) env.members env.band env.ctx) =
      closing spec allOn summary f.forkName env.ctx.next_epoch none y.state cache' := by
    rw [wholeLoop, loopRun, bind_tc_ok, loopRest_ok spec summary _ _ _ _ known.entry.named, ran]
  rw [codeEq, specEq]
  obtain ⟨step, load⟩ := stages_kept (config := config) (a := env.v.abs) (b := y.abs) (by
    have := queueStages_run (config := config) s4 []
    rw [List.append_nil] at this
    rw [passes, this, queue]; rfl)
  obtain ⟨slot, header, -, slashings, -, -, -⟩ := same_fields prepared looped keep
  have now : getCurrentEpoch y.abs = env.now := step_epoch step
  have start : env.now = getCurrentEpoch v.abs := by simp only [Env.now, prepared.abs]
  have slots : y.abs.slot = v.abs.slot := by rw [abs_slot, abs_slot, slot]
  have few := step_few step (by rw [prepared.abs]; exact draw.few)
  have oldSlashings : env.v.slashings_cache = v.slashings_cache := by
    obtain ⟨_, _, _, _, _, _, fields⟩ := prepared.fields
    rw [fields]
  have ahead : LookaheadReady config y := by
    refine ⟨by rw [now, start]; exact draw.started, by rw [slots]; exact draw.lastSlot, ?_, few, fun gloas => ⟨?_, ?_⟩⟩
    · have := ready.early
      rw [slots]; omega
    · rw [slashings, ← oldSlashings]; exact keep.slashed _ (looped.slashed known)
    · rw [slashings, header]; exact draw.slashings gloas
  have within : y.abs.RegistryWithinLimit := by
    refine limit_of_count ?_
    have := known.ready.load
    unfold registryLoad at this load
    omega
  have early : y.slot.val + 8192 < 2 ^ 64 := by
    have := ready.early
    rw [← slots, abs_slot, u64_toNat] at this
    omega
  refine (closing_corr setting y cache' env.ctx.next_epoch summary ahead within early (by rw [keyed, started.key, now])
    (by rw [now]; exact next)).mono ?_ fun _ stop => stop
  rintro _ _ ⟨r, z, rfl, rfl, closed⟩
  exact ⟨r, z, rfl, rfl, done_of prepared known looped keep available totals closed⟩

end LeanLh.Refines.SinglePass
