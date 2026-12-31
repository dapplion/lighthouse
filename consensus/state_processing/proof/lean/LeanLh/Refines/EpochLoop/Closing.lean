module

public import LeanLh.Refines.Committees.Totals
public import LeanLh.Refines.EpochLoop.Ready
public import LeanLh.Refines.EpochLoop.Text
public import LeanLh.Refines.EpochRest.EpochCache
public import LeanLh.Refines.EpochRest.Forks
public import LeanLh.Refines.Selection.ForkNames
public import LeanLh.Refines.Selection.Lookahead
public import LeanLh.Refines.Selection.PtcWindow
public import EthLib.Consensus.Proofs.Proposers

/-!
# The end of the single pass

`closing_corr`: the total and the epoch cache of the next epoch, then the last two passes of the spec, the lookahead of
the proposers and the window of the payload committees.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs View
open lean_entry.state_processing.per_epoch_processing.single_pass

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- What the end of the function changes. -/
structure Closed (w : View f) (next : types.core.slot_epoch.Epoch) (r : SinglePassEpochResult) (x : View f) : Prop where
  fields : ∃ total epochs lookahead extra, x = { w with
    total_active_balance := some (next, total), epoch_cache := epochs, proposer_lookahead := lookahead, extra := extra } ∧
    total.val = max (10 ^ 9) (activeSum w.abs.validators.data.toList (getCurrentEpoch w.abs + 1)) ∧
    EpochCacheOk w.abs epochs ∧ ∃ inner, epochs.inner = some inner ∧ u64 inner.value.key.epoch = getCurrentEpoch w.abs + 1
  shaped : GloasShaped w → GloasShaped x
  lookahead : match f with
    | .fulu => r.lookahead_committee_cache = none
    | .gloas => ∃ cache, r.lookahead_committee_cache = some cache ∧ CacheFor x.abs (getCurrentEpoch x.abs + 2) cache.value

/-- A step inside a step, in one line. -/
theorem bind_flat {α β γ : Type} {p : Result α} {k : α → Result β} {l : β → Result γ} {m : α → Result γ}
    (same : ∀ a, (k a >>= l) = m a) : ((p >>= k) >>= l) = (p >>= m) := by
  rw [bind_assoc_eq]; exact congrArg _ (funext same)

/-- What the spec accepts, next to what is kept. -/
theorem StepCorr.and_accepted {R E ε : Type} {run : Result (core.result.Result R E × types.state.beacon_state.BeaconState)}
    {spec : Except ε (BeaconState Preset.mainnet f.fork)} {Keep : R → View f → Prop} (h : StepCorr run spec Keep) :
    StepCorr run spec fun r w => Keep r w ∧ spec = .ok w.abs := by
  rcases h with ⟨a, _, ran, accepted, r, w, one, rfl, kept⟩ | stopped
  · exact .inl ⟨a, _, ran, accepted, r, w, one, rfl, kept, accepted⟩
  · exact .inr stopped

/-- The lookahead of the proposers needs an active validator in two epochs: the spec rejects without one. -/
theorem active_of_lookahead {fork : Fork} {s t : BeaconState Preset.mainnet fork} (fulu : .fusaka ≤ fork)
    (computed : processProposerLookahead s fulu = .ok t) :
    0 < (getActiveValidatorIndices s (getCurrentEpoch s + 2)).length := by
  unfold processProposerLookahead at computed
  obtain ⟨epoch, added, computed⟩ := bind_ok_iff.mp computed
  obtain ⟨proposers, drawn, -⟩ := bind_ok_iff.mp computed
  have low := getCurrentEpoch_lt s
  have one : addChecked (getCurrentEpoch s) Preset.mainnet.MIN_SEED_LOOKAHEAD = .ok (getCurrentEpoch s + 1) :=
    ite_eq_left (by show _ + 1 < 2 ^ 64; omega)
  have next := next_toNat s
  have two : addChecked (getCurrentEpoch s + 1) 1 = .ok (getCurrentEpoch s + 1 + 1) :=
    ite_eq_left (by rw [next]; show _ + 1 + 1 < 2 ^ 64; omega)
  have sum : getCurrentEpoch s + 1 + 1 = epoch := by
    rw [one, show ((Except.ok (getCurrentEpoch s + 1) : Except ArithError UInt64) >>= fun e => addChecked e 1) =
      addChecked (getCurrentEpoch s + 1) 1 from rfl, two] at added
    exact Except.ok.inj added
  have same : epoch = getCurrentEpoch s + 2 := by
    rw [← sum, UInt64.add_assoc]; rfl
  obtain ⟨validator, found, active⟩ := getBeaconProposerIndices_active drawn _ (List.getElem_mem (n := 0) (by rw [Vector.length_toList]; decide))
  rw [same] at active
  exact List.length_pos_of_mem (mem_getActiveValidatorIndices_of_isActiveAt (isActiveAt_eq_true_iff.mpr ⟨validator, found, active⟩))

theorem closing_corr (setting : Setting spec config) (w : View f) (cache : state_processing.epoch_cache.PreEpochCache)
    (next : types.core.slot_epoch.Epoch) (summary : Summary) (ready : LookaheadReady config w)
    (registry : w.abs.RegistryWithinLimit) (early : w.slot.val + 8192 < 2 ^ 64)
    (key : u64 cache.epoch_key.epoch = getCurrentEpoch w.abs + 1)
    (full : NextCacheOk w.abs.validators.data.toList (getCurrentEpoch w.abs + 1) cache) :
    StepCorr (closing spec allOn summary f.forkName next none w.state cache)
      (runStages config [.proposerLookahead, .ptcWindow] w.abs) (Closed w next) := by
  obtain ⟨total, totalRun, totalVal⟩ := set_total_active_balance_ok setting w next cache.total_active_balance
  obtain ⟨queue, queueRun⟩ : ∃ queue, types.state.activation_queue.ActivationQueue.Insts.CoreDefaultDefault.default = ok queue := by
    refine ⟨⟨⟨[]⟩⟩, ?_⟩
    simp only [types.state.activation_queue.ActivationQueue.Insts.CoreDefaultDefault.default,
      alloc.collections.btree.set.BTreeSetTGlobal.Insts.CoreDefaultDefault.default, bind_ok, bind_tc_ok]
  obtain ⟨epochs, inner, intoRun, epochsOk, there, keyed⟩ :=
    PreEpochCache.into_epoch_cache_ok setting w cache queue ready.started key full
  rw [full.total] at totalVal
  let x : View f := { w with total_active_balance := some (next, total), epoch_cache := epochs }
  have same : x.abs = w.abs := by cases f <;> rfl
  have ready' : LookaheadReady config x := by
    obtain ⟨a, b, c, d, e⟩ := ready
    exact ⟨by rw [same]; exact a, by rw [same]; exact b, by rw [same]; exact c, by rw [same]; exact d,
      fun gloas => by rw [same]; exact e gloas⟩
  have firstPart : closing spec allOn summary f.forkName next none w.state cache =
      (do
        let (r, s) ← process_proposer_lookahead x.state spec
        match r with
        | .Ok _ =>
          if f = .gloas then
            let (r, s) ← process_ptc_window s spec
            match r with
            | .Ok c => ok (.Ok ⟨summary, some c⟩, s)
            | .Err e => ok (.Err e, s)
          else ok (.Ok ⟨summary, none⟩, s)
        | .Err e => ok (.Err e, s)) := by
    unfold closing
    simp only [EpochRest.gloas_enabled_live, bind_ok, allOn, ↓reduceIte, state_processing.epoch_cache.PreEpochCache.get_total_active_balance,
      totalRun, core.option.Option.map_or_else, types.state.activation_queue.ActivationQueue.default.as_FnOnce,
      types.state.activation_queue.ActivationQueue.default.as_FnOnce.call_once, queueRun, intoRun, branch_ok, epoch_cache_mut_state,
      uncurry_apply_pair, Selection.fulu_enabled_eq]
    refine bind_flat fun ⟨r, s⟩ => ?_
    cases r with
    | Err e => simp only [lh]
    | Ok u =>
      by_cases gloas : f = .gloas
      · simp only [gloas, decide_true, ↓reduceIte, lh]
        refine bind_flat fun ⟨r, s⟩ => ?_
        cases r <;> simp only [lh]
      · simp only [gloas, decide_false, Bool.false_eq_true, ↓reduceIte, lh]
  rw [firstPart]
  have ahead := StepCorr.and_accepted (process_proposer_lookahead_corr setting x ready' (late_fulu f))
  have specEq : runStages config [.proposerLookahead, .ptcWindow] w.abs =
      liftAccessor (processProposerLookahead x.abs (late_fulu f)) >>= fun t =>
        (EpochStage.action config SignatureChecks.bls .ptcWindow t >>= pure) := by
    rw [same]
    show (EpochStage.action config SignatureChecks.bls .proposerLookahead w.abs >>= _) = _
    rw [EpochStage.action, dif_pos (late_fulu f)]
    rfl
  rw [specEq]
  refine Corr.step (Corr.lifted ahead) ?_ fun e s => ⟨_, rfl, e, rfl⟩
  intro u y ⟨⟨lookahead, isY⟩, accepted⟩
  -- When the lookahead succeeds, some validator is active in two epochs.
  have fits : ActiveFits w.abs (getCurrentEpoch w.abs + 2) := ⟨by
    have some := active_of_lookahead (late_fulu f) accepted
    rwa [same] at some, ready.few⟩
  cases f with
  | fulu =>
    show Corr (if Live.fulu = Live.gloas then _ else _) _ _ _
    rw [if_neg (by decide)]
    have : EpochStage.action config SignatureChecks.bls .ptcWindow y.abs = .ok y.abs := by
      rw [EpochStage.action, dif_neg (by decide)]; rfl
    rw [this]
    refine StepCorr.ok ⟨⟨total, epochs, lookahead, w.extra, isY, totalVal, epochsOk, inner, there, by rw [keyed, key]⟩, fun _ => trivial, rfl⟩
  | gloas =>
    show Corr (if Live.gloas = Live.gloas then _ else _) _ _ _
    rw [if_pos rfl]
    subst isY
    have registry' : ({ x with proposer_lookahead := lookahead } : View .gloas).abs.RegistryWithinLimit := registry
    have fits' : ActiveFits ({ x with proposer_lookahead := lookahead } : View .gloas).abs
        (getCurrentEpoch ({ x with proposer_lookahead := lookahead } : View .gloas).abs + 2) := by
      obtain ⟨a, b⟩ := fits; exact ⟨a, b⟩
    have window := process_ptc_window_corr setting { x with proposer_lookahead := lookahead } registry' fits' (by decide) early
    have specEq : EpochStage.action config SignatureChecks.bls .ptcWindow ({ x with proposer_lookahead := lookahead } : View .gloas).abs =
        liftAccessor (processPtcWindow ({ x with proposer_lookahead := lookahead } : View .gloas).abs (by decide)) := by
      rw [EpochStage.action, dif_pos (by decide)]
    rw [specEq]
    refine Corr.step (Corr.lifted window) ?_ fun e s => ⟨_, rfl, e, rfl⟩
    intro c z ⟨⟨moved, isZ⟩, holds⟩
    subst isZ
    refine StepCorr.ok ⟨⟨total, epochs, lookahead, _, rfl, totalVal, epochsOk, inner, there, by rw [keyed, key]⟩, fun shaped => shaped, c, rfl, ?_⟩
    exact ⟨holds.key, holds.slots, holds.count, holds.shuffle⟩

end LeanLh.Refines.SinglePass
