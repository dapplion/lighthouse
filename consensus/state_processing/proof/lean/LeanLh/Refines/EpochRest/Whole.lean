module

public import LeanLh.Refines.EpochRest.Prepare
public import LeanLh.Refines.EpochRest.Turn

/-!
# The code of the epoch transition, as one run

Each step has its theorem. This file puts the results of the steps into the code of `altair::process_epoch`.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open lean_entry.types.state.beacon_state
open lean_entry.state_processing.epoch_cache
open lean_entry.state_processing.common.update_progressive_balances_cache
open lean_entry.state_processing.per_epoch_processing
open lean_entry.state_processing.per_epoch_processing.resets
open lean_entry.state_processing.per_epoch_processing.single_pass
open lean_entry.state_processing.per_epoch_processing.altair.justification_and_finalization
open lean_entry.state_processing.per_epoch_processing.altair.participation_flag_updates
open lean_entry.state_processing.per_epoch_processing.altair.sync_committee_updates
open lean_entry.state_processing.per_epoch_processing.capella.historical_summaries_update
open lean_entry.state_processing.per_epoch_processing.justification_and_finalization_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config} {budget scoreBound : Nat}

namespace EpochRest

@[local congr] theorem bind_first' {α β : Type} {x y : Result α} {k : α → Result β} (h : x = y) :
    Bind.bind x k = Bind.bind y k := by rw [h]

@[local congr] theorem std_bind_first' {α β : Type} {x y : Result α} {k : α → Result β} (h : x = y) :
    Std.bind x k = Std.bind y k := by rw [h]

/-- The copy of the balances for the summary. It never fails, and nothing here reads it. -/
theorem clone_progressive (cache : types.state.progressive_balances_cache.ProgressiveBalancesCache) :
    ∃ copy, types.state.progressive_balances_cache.ProgressiveBalancesCache.Insts.CoreCloneClone.clone cache = ok copy := by
  have flags (x : types.state.progressive_balances_cache.EpochTotalBalances) :
      types.state.progressive_balances_cache.EpochTotalBalances.Insts.CoreCloneClone.clone x = ok x := by
    have spec := core.array.CloneArray.clone_spec types.state.balance.Balance.Insts.CoreCloneClone x.total_flag_balances
      (fun _ _ => rfl)
    obtain ⟨y, run, same⟩ := Hashing.spec_imp_exists spec
    rw [types.state.progressive_balances_cache.EpochTotalBalances.Insts.CoreCloneClone.clone, run, ← same]
    simp only [lh]
  obtain ⟨inner⟩ := cache
  cases inner with
  | none =>
    refine ⟨⟨none⟩, ?_⟩
    simp only [types.state.progressive_balances_cache.ProgressiveBalancesCache.Insts.CoreCloneClone.clone,
      core.option.Option.Insts.CoreCloneClone.clone, lh]
  | some inner =>
    refine ⟨⟨some inner⟩, ?_⟩
    simp only [types.state.progressive_balances_cache.ProgressiveBalancesCache.Insts.CoreCloneClone.clone,
      core.option.Option.Insts.CoreCloneClone.clone,
      types.state.progressive_balances_cache.Inner.Insts.CoreCloneClone.clone,
      types.core.slot_epoch.Epoch.Insts.CoreCloneClone.clone, flags, lh]

theorem clone_committee (x : alloc.rcs.arc.Arc types.sync_committee.sync_committee.SyncCommittee) :
    alloc.rcs.arc.Arc.Insts.CoreCloneClone.clone alloc.alloc.Global.Insts.CoreAllocAllocatorClone x = ok x := rfl

theorem default_config : SinglePassConfig.Insts.CoreDefaultDefault.default = ok SinglePass.allOn := rfl

/-- The caches are built: the code goes from `v` to `u`. -/
structure Built (spec : types.core.chain_spec.ChainSpec) (v u : View f) : Prop where
  runs : ∃ a b c d e : View f,
    BeaconState.build_committee_cache v.state .Previous spec = ok (.Ok (), a.state) ∧
    BeaconState.build_committee_cache a.state .Current spec = ok (.Ok (), b.state) ∧
    BeaconState.build_committee_cache b.state .Next spec = ok (.Ok (), c.state) ∧
    BeaconState.build_total_active_balance_cache c.state spec = ok (.Ok (), d.state) ∧
    initialize_epoch_cache d.state spec = ok (.Ok (), e.state) ∧
    initialize_progressive_balances_cache e.state spec = ok (.Ok (), u.state)

/-- Justification fails: the epoch fails. -/
theorem code_justification {v u : View f} (built : Built spec v u) {err}
    (stop : process_justification_and_finalization u.state = ok (.Err err)) :
    ∃ e t, altair.process_epoch v.state spec = ok (.Err e, t) := by
  obtain ⟨a, b, c, d, e, runA, runB, runC, runD, runE, runU⟩ := built.runs
  simp only [altair.process_epoch, runA, runB, runC, runD, runE, runU, clone_committee, stop, lh]
  exact ⟨_, _, rfl⟩

/-- The code after justification, up to the end of the single pass. -/
structure Passed (spec : types.core.chain_spec.ChainSpec) (v p : View f) : Prop where
  runs : ∃ (u : View f) (s : JustificationAndFinalizationState) (balance : U64), Built spec v u ∧
    process_justification_and_finalization u.state = ok (.Ok s) ∧ p = written s u ∧
    BeaconState.get_total_active_balance p.state = ok (.Ok balance)

theorem code_pass {v p : View f} (passed : Passed spec v p) {err t}
    (stop : process_epoch_single_pass p.state spec SinglePass.allOn = ok (.Err err, t)) :
    ∃ e t, altair.process_epoch v.state spec = ok (.Err e, t) := by
  obtain ⟨u, s, balance, built, justified, rfl, total⟩ := passed.runs
  obtain ⟨a, b, c, d, e, runA, runB, runC, runD, runE, runU⟩ := built.runs
  obtain ⟨copy, cloned⟩ := clone_progressive (written s u).progressive_balances_cache
  simp only [altair.process_epoch, runA, runB, runC, runD, runE, runU, clone_committee, justified, apply_changes_to_state_eq,
    total, cloned, default_config, stop, lh]
  exact ⟨_, _, rfl⟩

/-- The code from the end of the single pass to the sync committees. -/
structure Cleared (w y : View f) : Prop where
  runs : ∃ a b c d : View f,
    process_eth1_data_reset w.state = ok (.Ok (), a.state) ∧
    process_slashings_reset a.state = ok (.Ok (), b.state) ∧
    process_randao_mixes_reset b.state = ok (.Ok (), c.state) ∧
    process_historical_summaries_update c.state = ok (.Ok (), d.state) ∧
    process_participation_flag_updates d.state = ok (.Ok (), y.state)

theorem code_sync {v p w y : View f} (passed : Passed spec v p) {result}
    (pass : process_epoch_single_pass p.state spec SinglePass.allOn = ok (.Ok result, w.state)) (cleared : Cleared w y) {err t}
    (stop : process_sync_committee_updates y.state spec = ok (.Err err, t)) :
    ∃ e t, altair.process_epoch v.state spec = ok (.Err e, t) := by
  obtain ⟨u, s, balance, built, justified, rfl, total⟩ := passed.runs
  obtain ⟨a, b, c, d, e, runA, runB, runC, runD, runE, runU⟩ := built.runs
  obtain ⟨copy, cloned⟩ := clone_progressive (written s u).progressive_balances_cache
  obtain ⟨a', b', c', d', runA', runB', runC', runD', runE'⟩ := cleared.runs
  simp only [altair.process_epoch, runA, runB, runC, runD, runE, runU, clone_committee, justified, apply_changes_to_state_eq,
    total, cloned, default_config, pass, runA', runB', runC', core.result.Result.is_ok, ↓reduceIte, runD', runE', stop, lh]
  exact ⟨_, _, rfl⟩

/-- The code after the sync committees. -/
theorem code_end {v p w y z : View f} (passed : Passed spec v p) {result}
    (pass : process_epoch_single_pass p.state spec SinglePass.allOn = ok (.Ok result, w.state)) (cleared : Cleared w y)
    (sync : process_sync_committee_updates y.state spec = ok (.Ok (), z.state)) {n x : View f}
    (advance : BeaconState.advance_caches z.state = ok (.Ok (), n.state))
    (rest : match result.lookahead_committee_cache with
      | none => update_progressive_balances_on_epoch_transition n.state spec = ok (.Ok (), x.state)
      | some cache => ∃ m : View f, BeaconState.set_committee_cache n.state .Next cache = ok (.Ok (), m.state) ∧
          update_progressive_balances_on_epoch_transition m.state spec = ok (.Ok (), x.state)) :
    ∃ summary, altair.process_epoch v.state spec = ok (.Ok summary, x.state) := by
  obtain ⟨u, s, balance, built, justified, rfl, total⟩ := passed.runs
  obtain ⟨a, b, c, d, e, runA, runB, runC, runD, runE, runU⟩ := built.runs
  obtain ⟨copy, cloned⟩ := clone_progressive (written s u).progressive_balances_cache
  obtain ⟨a', b', c', d', runA', runB', runC', runD', runE'⟩ := cleared.runs
  obtain ⟨summary, look⟩ := result
  cases look with
  | none =>
    replace rest : update_progressive_balances_on_epoch_transition n.state spec = ok (.Ok (), x.state) := rest
    simp only [altair.process_epoch, runA, runB, runC, runD, runE, runU, clone_committee, justified, apply_changes_to_state_eq,
      total, cloned, default_config, pass, runA', runB', runC', core.result.Result.is_ok, ↓reduceIte, runD', runE', sync,
      advance, rest, core.convert.IntoFrom.into, Box.Insts.CoreConvertFrom.from, lh]
    exact ⟨_, rfl⟩
  | some cache =>
    obtain ⟨m, set_, rest⟩ := rest
    simp only [altair.process_epoch, runA, runB, runC, runD, runE, runU, clone_committee, justified, apply_changes_to_state_eq,
      total, cloned, default_config, pass, runA', runB', runC', core.result.Result.is_ok, ↓reduceIte, runD', runE', sync,
      advance, set_, rest, core.convert.IntoFrom.into, Box.Insts.CoreConvertFrom.from, lh]
    exact ⟨_, rfl⟩

end EpochRest

end LeanLh.Refines
