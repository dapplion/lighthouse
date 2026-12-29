module

public import LeanLh.Refines.EpochLoop.LoopVotes
public import LeanLh.Refines.EpochRest.EpochCacheInit
public import LeanLh.Refines.EpochRest.ProgressiveInit
public import LeanLh.Refines.Registry.ExitCache
public import LeanLh.Refines.Registry.PubkeyCache
public import LeanLh.Refines.Committees.BuildCaches

/-!
# The caches that the single pass builds first
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs View

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config} {budget scoreBound : Nat}

/-- The state `u` is `v` with all its caches built. -/
structure Prepared (v u : View f) : Prop where
  fields : ∃ total epochs progressive exits caches keys, u = { v with
    total_active_balance := total, epoch_cache := epochs, progressive_balances_cache := progressive, exit_cache := exits,
    committee_caches := caches, pubkey_cache := keys }
  caches : CachesOk u
  committees : ∃ v', BuildsFrom v v' ∧ CommitteesBuilt v' .Previous ∧ CommitteesBuilt v' .Current ∧
    u.committee_caches = v'.committee_caches
  current : CommitteesBuilt u .Current
  total : TotalBuilt u
  cached : CacheReady u
  progressive : ∃ inner, u.progressive_balances_cache = ⟨some inner⟩ ∧ u64 inner.current_epoch = getCurrentEpoch v.abs
  exits : u.exit_cache.initialized = true
  keys : u.pubkey_cache.len.val = u.validators.vals.length

theorem Prepared.abs {v u : View f} (h : Prepared v u) : u.abs = v.abs := by
  obtain ⟨_, _, _, _, _, _, rfl⟩ := h.fields
  cases f <;> rfl

/-- The six calls at the start of the function. None of them fails. -/
theorem prepare_ok (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (ready : Ready config budget scoreBound v.abs) (draw : DrawReady config v) :
    ∃ v1 v2 v3 v4 v5 u : View f, state_processing.epoch_cache.initialize_epoch_cache v.state spec = ok (.Ok (), v1.state) ∧
      state_processing.common.update_progressive_balances_cache.initialize_progressive_balances_cache v1.state spec =
        ok (.Ok (), v2.state) ∧
      types.state.beacon_state.BeaconState.build_exit_cache v2.state spec = ok (.Ok (), v3.state) ∧
      types.state.beacon_state.BeaconState.build_committee_cache v3.state .Previous spec = ok (.Ok (), v4.state) ∧
      types.state.beacon_state.BeaconState.build_committee_cache v4.state .Current spec = ok (.Ok (), v5.state) ∧
      types.state.beacon_state.BeaconState.update_pubkey_cache v5.state = ok (.Ok (), u.state) ∧ Prepared v u := by
  have early : v.slot.val + 8192 < 2 ^ 64 := by
    have := ready.early
    rw [abs_slot, u64_toNat] at this
    omega
  obtain ⟨v1, total1, epochs, run1, same1, ok1, keep1, fresh1, inner, there, key⟩ :=
    initialize_epoch_cache_ok setting v caches ⟨draw.started, early, ready.registry.total⟩
  have abs1 : v1.abs = v.abs := by rw [same1]; cases f <;> rfl
  have total1 : TotalFresh v1 := by
    rcases draw.fresh with none_ | built
    · exact fresh1 none_
    · exact .inr (keep1 built)
  have now1 : v1.currentEpoch = v.currentEpoch := by simp only [View.currentEpoch, abs1]
  have current1 : ProgressiveCurrent v1 := by
    intro inner at_
    rw [now1]
    exact draw.progressive inner (by rw [same1] at at_; exact at_)
  have sum : effectiveBalanceSum v1.abs < 2 ^ 64 := by
    obtain ⟨_, _, small⟩ := ready.supplied
    rw [abs1]
    omega
  obtain ⟨v2, prog, run2, same2, ok2, innerP, thereP, epochP⟩ := initialize_progressive_balances_cache_ok setting v1 ok1 current1
    (by rw [abs1]; exact ready.participation) sum
  have abs2 : v2.abs = v.abs := by rw [← abs1, same2]; cases f <;> rfl
  obtain ⟨exits, run3, built3, ok3⟩ := build_exit_cache_ok setting v2 ok2
  have abs3 : ({ v2 with exit_cache := exits } : View f).abs = v.abs := by rw [← abs2]; cases f <;> rfl
  obtain ⟨v4, run4, from4, built4, -, -, kept4⟩ := Committees.build_committee_cache_total setting { v2 with exit_cache := exits }
    (by rw [abs3]; exact ready.registry) .Previous
  have abs4 : v4.abs = v.abs := from4.abs.trans abs3
  obtain ⟨v5, run5, from5, built5, total5, -, -⟩ := Committees.build_committee_cache_total setting v4
    (by rw [abs4]; exact ready.registry) .Current
  have abs5 : v5.abs = v.abs := from5.abs.trans abs4
  have ok5 := from5.caches (from4.caches ok3)
  obtain ⟨keys, run6, whole, ok6⟩ := update_pubkey_cache_ok setting v5 ok5 (by rw [abs5]; exact ready.keys)
  have total5 : TotalBuilt v5 := total5 rfl (by
    have same : v4.total_active_balance = v1.total_active_balance := (kept4 (by simp)).trans (by rw [same2])
    have now4 : v4.currentEpoch = v1.currentEpoch := by simp only [View.currentEpoch, abs4, abs1]
    rcases total1 with none_ | ⟨balance, built⟩
    · exact .inl (same.trans none_)
    · exact .inr ⟨balance, by rw [same, now4]; exact built⟩)
  have both := from4.trans from5
  obtain ⟨caches5, balance5, same5⟩ := both.same
  have fields : ({ v5 with pubkey_cache := keys } : View f) = { v with
      total_active_balance := balance5, epoch_cache := epochs, progressive_balances_cache := prog, exit_cache := exits,
      committee_caches := caches5, pubkey_cache := keys } := by
    rw [same5, same2, same1]
  have built : ∀ relative, CommitteesBuilt v relative → CommitteesBuilt v5 relative := by
    intro relative h
    refine both.built relative ?_
    obtain ⟨cache, at_, epoch⟩ := h
    refine ⟨cache, ?_, by rw [abs3]; exact epoch⟩
    rw [same2, same1]
    exact at_
  have epochs5 : v5.epoch_cache = v1.epoch_cache := by rw [same5, same2]
  have exits5 : v5.exit_cache = exits := by rw [same5]
  have prog5 : v5.progressive_balances_cache = v2.progressive_balances_cache := by rw [same5]
  have caches5' : v5.committee_caches = caches5 := by rw [same5]
  have total5' : v5.total_active_balance = balance5 := by rw [same5]
  have now5 : v5.currentEpoch = v.currentEpoch := by simp only [View.currentEpoch, abs5]
  have abs6 : ({ v5 with pubkey_cache := keys } : View f).abs = v5.abs := by cases f <;> rfl
  have now6 : ({ v5 with pubkey_cache := keys } : View f).currentEpoch = v.currentEpoch := by
    simp only [View.currentEpoch, abs6, abs5]
  have middle : ∀ relative, CommitteesBuilt v5 relative →
      CommitteesBuilt ({ v with committee_caches := caches5, total_active_balance := balance5 } : View f) relative := by
    intro relative ⟨cache, at_, epoch⟩
    exact ⟨cache, by rw [caches5'] at at_; exact at_, by rw [abs_with_caches, ← abs5]; exact epoch⟩
  have previous5 : CommitteesBuilt v5 .Previous := from5.built _ built4
  refine ⟨v1, v2, _, v4, v5, _, run1, run2, run3, run4, run5, run6, ?_⟩
  constructor
  · exact ⟨_, _, _, _, _, _, fields⟩
  · exact ok6
  · refine ⟨{ v with committee_caches := caches5, total_active_balance := balance5 }, ⟨⟨_, _, rfl⟩, fun good => ?_,
      fun relative h => middle relative (built relative h), fun _ => ?_⟩, middle _ previous5, middle _ built5, caches5'⟩
    · refine good.with_committees ?_ ?_
      · have := ok5.committees
        rw [caches5', abs5] at this
        exact this
      · have := ok5.total
        rw [total5', abs5] at this
        exact this
    · obtain ⟨balance, at_⟩ := total5
      refine ⟨balance, ?_⟩
      rw [total5', now5] at at_
      rw [show ({ v with committee_caches := caches5, total_active_balance := balance5 } : View f).currentEpoch = v.currentEpoch by
        simp only [View.currentEpoch, abs_with_caches]]
      exact at_
  · obtain ⟨cache, at_, epoch⟩ := built5
    exact ⟨cache, at_, by rw [abs6]; exact epoch⟩
  · obtain ⟨balance, at_⟩ := total5
    refine ⟨balance, ?_⟩
    rw [now6, ← now5]
    exact at_
  · refine ⟨inner.value, ?_, ?_⟩
    · show v5.epoch_cache.inner = _
      rw [epochs5]; exact there
    · rw [now6]
      exact u64_injective (by rw [key, u64_currentEpoch])
  · refine ⟨innerP, ?_, by rw [epochP, abs1]⟩
    show v5.progressive_balances_cache = _
    rw [prog5, ← thereP]
  · show v5.exit_cache.initialized = true
    rw [exits5]; exact built3
  · exact whole

end LeanLh.Refines.SinglePass
