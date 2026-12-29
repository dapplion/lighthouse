module

public import LeanLh.Refines.Slots.Moved
public import LeanLh.Refines.Committees.AllCaches
public import LeanLh.Refines.Registry.PubkeyCache
public import LeanLh.Refines.Registry.Slashings
public import LeanLh.Refines.Slots.Defs

/-!
# `build_caches`

It builds the committees of three epochs, the total active balance, the keys, the exits and the slashings.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs lean_entry
open types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- `build_caches` on a state with any caches that are right, also empty ones.

`total` is needed: a total active balance of an old epoch stays, and then each read of it fails. -/
theorem build_caches_ok (setting : Setting spec config) (v : View f) (caches : CachesOk v) (total : TotalFresh v)
    (fits : RegistryFits v.abs) (keys : (v.abs.validators.data.toList.map (·.pubkey)).Nodup) :
    ∃ w, BeaconState.build_caches v.state spec = ok (.Ok (), View.state w) ∧
      w.abs = v.abs ∧ CachesOk w ∧ (∀ relative, CommitteesBuilt w relative) ∧ TotalBuilt w ∧ SlashingsBuilt w ∧
      w.pubkey_cache.len.val = w.validators.vals.length ∧
      ∃ caches total keys exits slashings, w = { v with
        committee_caches := caches, total_active_balance := total, pubkey_cache := keys, exit_cache := exits,
        slashings_cache := slashings } := by
  obtain ⟨w, committees, built, all, sum⟩ := build_all_committee_caches_ok setting v fits
  obtain ⟨committeeCaches, balance, rfl⟩ := built.same
  have abs := built.abs
  have caches₁ := built.caches caches
  generalize same : ({ v with committee_caches := committeeCaches, total_active_balance := balance } : View f) = w at *
  obtain ⟨pubkeys, indexed, length, caches₂⟩ := update_pubkey_cache_ok setting w caches₁ (by rw [abs]; exact keys)
  obtain ⟨exits, counted, -, caches₃⟩ := build_exit_cache_ok setting _ caches₂
  obtain ⟨slashings, slashed, latest, caches₄⟩ := build_slashings_cache_ok setting _ caches₃
  refine ⟨_, ?_, ?_, caches₄, by cases f <;> exact all, by cases f <;> exact sum total, latest, length, ?_⟩
  · simp only [BeaconState.build_caches, committees, indexed, counted, slashed, lh]
  · rw [← abs]; cases f <;> rfl
  · subst same; exact ⟨_, _, _, _, _, rfl⟩

end LeanLh.Refines
