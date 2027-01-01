module

public import LeanLh.Refines.EpochRest.AfterJustification
public import LeanLh.Refines.EpochRest.EpochCacheInit
public import LeanLh.Refines.EpochRest.ProgressiveInit
public import LeanLh.Refines.Committees.AllCaches
public import LeanLh.Refines.Committees.Totals

/-!
# The caches at the start of the epoch transition

`process_epoch` builds the three committee caches, the total active balance, the epoch cache and the progressive
balances. The spec state stays as it is.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open lean_entry.types.state.beacon_state
open lean_entry.state_processing.epoch_cache
open lean_entry.state_processing.common.update_progressive_balances_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config} {budget scoreBound : Nat}

namespace EpochRest

/-- `u` is `v` with other caches. -/
def Prepared (v u : View f) : Prop :=
  ∃ caches total cache progressive, u = { v with
    committee_caches := caches, total_active_balance := total, epoch_cache := cache, progressive_balances_cache := progressive }

theorem Prepared.abs {v u : View f} (h : Prepared v u) : u.abs = v.abs := by
  obtain ⟨_, _, _, _, rfl⟩ := h
  cases f <;> rfl

theorem Prepared.trans {v u w : View f} (one : Prepared v u) (two : Prepared u w) : Prepared v w := by
  obtain ⟨_, _, _, _, rfl⟩ := one
  obtain ⟨_, _, _, _, rfl⟩ := two
  exact ⟨_, _, _, _, rfl⟩

theorem Prepared.of_builds {v w : View f} (h : BuildsFrom v w) : Prepared v w := by
  obtain ⟨_, _, rfl⟩ := h.same
  exact ⟨_, _, _, _, rfl⟩

theorem Prepared.bits {v u : View f} (h : Prepared v u) (bits : BitsShaped v) : BitsShaped u := by
  obtain ⟨_, _, _, _, rfl⟩ := h
  cases f <;> exact ⟨bits.justification, bits.availability⟩

/-- The conditions hold with the new caches too. -/
theorem Prepared.ready {v u : View f} (h : Prepared v u) (ready : EpochReady config budget scoreBound v)
    (current : ProgressiveCurrent u) : EpochReady config budget scoreBound u := by
  have abs := h.abs
  obtain ⟨_, _, _, _, rfl⟩ := h
  exact {
    start := abs ▸ ready.start
    constants := ready.constants
    registry := abs ▸ ready.registry
    ahead := abs ▸ ready.ahead
    flags := abs ▸ ready.flags
    scheduled := abs ▸ ready.scheduled
    lastSlot := abs ▸ ready.lastSlot
    early := abs ▸ ready.early
    slashings := ready.slashings
    progressive := current
    slashedStarted := abs ▸ ready.slashedStarted
    queued := abs ▸ ready.queued
    payments := abs ▸ ready.payments }

/-- What the transition gives from the state with the caches built, it gives from the state before. -/
theorem Prepared.keep {v u w : View f} (h : Prepared v u) (keep : EpochKeep u w) : EpochKeep v w := by
  have abs := h.abs
  obtain ⟨_, _, _, _, rfl⟩ := h
  exact ⟨keep.caches, keep.bits, keep.slot, keep.header, keep.slashings, abs ▸ keep.progressive, abs ▸ keep.total,
    abs ▸ keep.epoch⟩

end EpochRest

theorem EpochReady.slot_room {v : View f} (ready : EpochReady config budget scoreBound v) : v.slot.val + 2 ^ 32 < 2 ^ 64 := by
  have := ready.early
  rwa [View.abs_slot, u64_toNat] at this

theorem EpochReady.sum {v : View f} (ready : EpochReady config budget scoreBound v) : effectiveBalanceSum v.abs < 2 ^ 64 := by
  obtain ⟨_, start⟩ := ready.start
  obtain ⟨_, _, cap⟩ := start.supplied
  omega

theorem EpochReady.cache {v : View f} (ready : EpochReady config budget scoreBound v) : EpochCacheReady config v :=
  ⟨SinglePass.started_of_scheduled ready.scheduled, by have := ready.slot_room; omega, ready.registry.total⟩

/-- The caches that the code builds first. -/
theorem EpochRest.prepare_ok (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (ready : EpochReady config budget scoreBound v) :
    ∃ a b c d e u : View f,
      BeaconState.build_committee_cache v.state .Previous spec = ok (.Ok (), a.state) ∧
      BeaconState.build_committee_cache a.state .Current spec = ok (.Ok (), b.state) ∧
      BeaconState.build_committee_cache b.state .Next spec = ok (.Ok (), c.state) ∧
      BeaconState.build_total_active_balance_cache c.state spec = ok (.Ok (), d.state) ∧
      initialize_epoch_cache d.state spec = ok (.Ok (), e.state) ∧
      initialize_progressive_balances_cache e.state spec = ok (.Ok (), u.state) ∧
      EpochRest.Prepared v u ∧ CachesOk u ∧ TotalBuilt u ∧
      ∃ inner, u.progressive_balances_cache.inner = some inner ∧ inner.current_epoch = u.currentEpoch := by
  obtain ⟨a, runA, fromV, -⟩ := build_committee_cache_ok setting v ready.registry .Previous
  have absA := (Prepared.of_builds fromV).abs
  obtain ⟨b, runB, fromA, -⟩ := build_committee_cache_ok setting a (absA ▸ ready.registry) .Current
  have absB := (Prepared.of_builds fromA).abs.trans absA
  obtain ⟨c, runC, fromB, -⟩ := build_committee_cache_ok setting b (absB ▸ ready.registry) .Next
  have absC := (Prepared.of_builds fromB).abs.trans absB
  obtain ⟨d, runD, fromC, total⟩ := build_total_active_balance_cache_ok setting c (by rw [absC]; exact ready.registry.total)
  have toD : Prepared v d := (((Prepared.of_builds fromV).trans (.of_builds fromA)).trans (.of_builds fromB)).trans (.of_builds fromC)
  have cachesD := fromC.caches (fromB.caches (fromA.caches (fromV.caches caches)))
  have currentD : ProgressiveCurrent d := by
    have := ready.progressive
    have abs := toD.abs
    obtain ⟨_, _, rfl⟩ := fromV.same
    obtain ⟨_, _, rfl⟩ := fromA.same
    obtain ⟨_, _, rfl⟩ := fromB.same
    obtain ⟨_, _, rfl⟩ := fromC.same
    intro inner built
    rw [View.currentEpoch, abs]
    exact this inner built
  have cacheD : EpochCacheReady config d := by
    have e := (toD.ready ready currentD).cache
    exact e
  obtain ⟨e, _, _, runE, sameE, cachesE, totalE, -⟩ := initialize_epoch_cache_ok setting d cachesD cacheD
  have fromD : Prepared d e := by subst sameE; exact ⟨_, _, _, _, rfl⟩
  have toE := toD.trans fromD
  have currentE : ProgressiveCurrent e := by
    have abs := fromD.abs
    subst sameE
    intro inner built
    rw [View.currentEpoch, abs]
    exact currentD inner built
  obtain ⟨_, start⟩ := ready.start
  obtain ⟨u, _, runU, sameU, cachesU, inner, built, epoch⟩ := initialize_progressive_balances_cache_ok setting e cachesE currentE
    (toE.abs ▸ start.shaped.participationMatches) (by rw [toE.abs]; exact ready.sum)
  have fromE : Prepared e u := by subst sameU; exact ⟨_, _, _, _, rfl⟩
  refine ⟨a, b, c, d, e, u, runA, runB, runC, runD, runE, runU, toE.trans fromE, cachesU, ?_, inner, built,
    u64_injective (by rw [epoch, u64_currentEpoch, fromE.abs])⟩
  obtain ⟨balance, held⟩ := totalE total
  exact ⟨balance, by rw [View.currentEpoch, fromE.abs, ← View.currentEpoch, ← held]; subst sameU; rfl⟩

end LeanLh.Refines
