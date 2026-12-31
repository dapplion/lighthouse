module

public import LeanLh.Refines.Balances
public import LeanLh.Refines.Epochs
public import LeanLh.Refines.Committees.Basics

/-!
# What a step of a block needs, and gives back

`RegistryReady v` says that the caches agree with the state, that the total active balance is built, and that
the registry has its shape. The requests of a payload need no more. At Gloas they run before the block builds
the progressive balances and the slashings cache.

`BlockReady v` adds these two caches: they are for the current epoch and the last block. `slash_validator` and
the attestations read them.

`RegistryReady.with_*` and `BlockReady.with_*` keep these facts for the writes that no cache sees.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs

variable {f : Live}

theorem Live.altair (f : Live) : Fork.altair ≤ f.fork := by cases f <;> decide
theorem Live.electra (f : Live) : Fork.pectra ≤ f.fork := by cases f <;> decide

/-- The registry of a state that a chain reaches: one balance, one flag for each epoch and one score for each
validator, no key twice, and flags of active validators only. -/
structure RegistryShaped {fork : Fork} (t : BeaconState Preset.mainnet fork) (altair : .altair ≤ fork) : Prop where
  balances : t.balances.data.size = t.validators.data.size
  previous : (t.previousEpochParticipation altair).data.size = t.validators.data.size
  current : (t.currentEpochParticipation altair).data.size = t.validators.data.size
  scores : (t.inactivityScores altair).data.size = t.validators.data.size
  keys : (t.validators.data.toList.map (·.pubkey)).Nodup
  flags : FlagsActive t altair

/-- The caches that the operations of a block read are built. The start of `per_block_processing` builds them,
and `process_block_header` moves the cache of the slashed validators to the new header. -/
structure CachesReady (v : View f) : Prop where
  total : TotalBuilt v
  progressive : ∃ inner, v.progressive_balances_cache.inner = some inner ∧ inner.current_epoch = v.currentEpoch
  slashings : v.slashings_cache.latest_block_slot = some v.latest_block_header.slot

/-- What a step that changes validators needs, and gives back, if it slashes nobody. -/
structure RegistryReady (v : View f) : Prop where
  caches : CachesOk v
  total : TotalBuilt v
  shaped : RegistryShaped v.abs f.altair

/-- What each operation of a block needs, and gives back. -/
structure BlockReady (v : View f) : Prop where
  caches : CachesOk v
  ready : CachesReady v
  shaped : RegistryShaped v.abs f.altair

theorem BlockReady.registry {v : View f} (h : BlockReady v) : RegistryReady v := ⟨h.caches, h.ready.total, h.shaped⟩

theorem BlockReady.of_registry {w : View f} (h : RegistryReady w) (ready : CachesReady w) : BlockReady w :=
  ⟨h.caches, ready, h.shaped⟩

/-- The current epoch depends on the slot only. -/
theorem View.currentEpoch_congr {v w : View f} (h : w.slot = v.slot) : w.currentEpoch = v.currentEpoch := by
  simp only [View.currentEpoch, getCurrentEpoch, View.abs_slot, h]

theorem Registry.total_congr {v w : View f} (h : TotalBuilt v) (slot : w.slot = v.slot)
    (total : w.total_active_balance = v.total_active_balance) : TotalBuilt w := by
  obtain ⟨balance, e⟩ := h
  exact ⟨balance, by rw [total, e, View.currentEpoch_congr slot]⟩

theorem CachesReady.congr {v w : View f} (h : CachesReady v) (slot : w.slot = v.slot)
    (total : w.total_active_balance = v.total_active_balance)
    (progressive : w.progressive_balances_cache = v.progressive_balances_cache)
    (slashings : w.slashings_cache = v.slashings_cache)
    (header : w.latest_block_header = v.latest_block_header) : CachesReady w := by
  refine ⟨Registry.total_congr h.total slot total, ?_, ?_⟩
  · obtain ⟨inner, e, epoch⟩ := h.progressive
    exact ⟨inner, by rw [progressive, e], by rw [epoch, View.currentEpoch_congr slot]⟩
  · rw [slashings, header, h.slashings]

theorem RegistryReady.with_balances {v : View f} (h : RegistryReady v) (x)
    (size : x.vals.length = v.balances.vals.length) : RegistryReady { v with balances := x } := by
  refine ⟨h.caches.with_balances _, Registry.total_congr h.total rfl rfl, ?_⟩
  have shaped := h.shaped
  have balances : (View.abs { v with balances := x }).balances.data.size = v.abs.validators.data.size := by
    rw [← shaped.balances]; simp [size]
  cases f <;> exact ⟨balances, shaped.previous, shaped.current, shaped.scores, shaped.keys,
    ⟨shaped.flags.current, shaped.flags.previous⟩⟩

theorem RegistryReady.with_inactivity_scores {v : View f} (h : RegistryReady v) (x)
    (size : x.vals.length = v.inactivity_scores.vals.length) : RegistryReady { v with inactivity_scores := x } := by
  refine ⟨h.caches.with_inactivity_scores _, Registry.total_congr h.total rfl rfl, ?_⟩
  have shaped := h.shaped
  have scores : ((View.abs { v with inactivity_scores := x }).inactivityScores f.altair).data.size =
      v.abs.validators.data.size := by
    rw [← shaped.scores]; simp [size]
  cases f <;> exact ⟨shaped.balances, shaped.previous, shaped.current, scores, shaped.keys,
    ⟨shaped.flags.current, shaped.flags.previous⟩⟩

theorem BlockReady.with_balances {v : View f} (h : BlockReady v) (x)
    (size : x.vals.length = v.balances.vals.length) : BlockReady { v with balances := x } :=
  .of_registry (h.registry.with_balances _ size) (h.ready.congr rfl rfl rfl rfl rfl)

theorem BlockReady.with_inactivity_scores {v : View f} (h : BlockReady v) (x)
    (size : x.vals.length = v.inactivity_scores.vals.length) : BlockReady { v with inactivity_scores := x } :=
  .of_registry (h.registry.with_inactivity_scores _ size) (h.ready.congr rfl rfl rfl rfl rfl)

/-! ## Writes that neither the caches nor the shape of the registry see -/

namespace RegistryReady

variable {v : View f}

theorem with_genesis_time (h : RegistryReady v) (x) : RegistryReady { v with genesis_time := x } :=
  ⟨h.caches.with_genesis_time _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_genesis_validators_root (h : RegistryReady v) (x) : RegistryReady { v with genesis_validators_root := x } :=
  ⟨h.caches.with_genesis_validators_root _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_fork (h : RegistryReady v) (x) : RegistryReady { v with fork := x } :=
  ⟨h.caches.with_fork _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_block_roots (h : RegistryReady v) (x) : RegistryReady { v with block_roots := x } :=
  ⟨h.caches.with_block_roots _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_state_roots (h : RegistryReady v) (x) : RegistryReady { v with state_roots := x } :=
  ⟨h.caches.with_state_roots _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_historical_roots (h : RegistryReady v) (x) : RegistryReady { v with historical_roots := x } :=
  ⟨h.caches.with_historical_roots _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_eth1_data (h : RegistryReady v) (x) : RegistryReady { v with eth1_data := x } :=
  ⟨h.caches.with_eth1_data _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_eth1_data_votes (h : RegistryReady v) (x) : RegistryReady { v with eth1_data_votes := x } :=
  ⟨h.caches.with_eth1_data_votes _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_eth1_deposit_index (h : RegistryReady v) (x) : RegistryReady { v with eth1_deposit_index := x } :=
  ⟨h.caches.with_eth1_deposit_index _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_slashings (h : RegistryReady v) (x) : RegistryReady { v with slashings := x } :=
  ⟨h.caches.with_slashings _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_justification_bits (h : RegistryReady v) (x) : RegistryReady { v with justification_bits := x } :=
  ⟨h.caches.with_justification_bits _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_previous_justified_checkpoint (h : RegistryReady v) (x) : RegistryReady { v with previous_justified_checkpoint := x } :=
  ⟨h.caches.with_previous_justified_checkpoint _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_current_justified_checkpoint (h : RegistryReady v) (x) : RegistryReady { v with current_justified_checkpoint := x } :=
  ⟨h.caches.with_current_justified_checkpoint _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_finalized_checkpoint (h : RegistryReady v) (x) : RegistryReady { v with finalized_checkpoint := x } :=
  ⟨h.caches.with_finalized_checkpoint _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_current_sync_committee (h : RegistryReady v) (x) : RegistryReady { v with current_sync_committee := x } :=
  ⟨h.caches.with_current_sync_committee _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_next_sync_committee (h : RegistryReady v) (x) : RegistryReady { v with next_sync_committee := x } :=
  ⟨h.caches.with_next_sync_committee _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_next_withdrawal_index (h : RegistryReady v) (x) : RegistryReady { v with next_withdrawal_index := x } :=
  ⟨h.caches.with_next_withdrawal_index _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_next_withdrawal_validator_index (h : RegistryReady v) (x) : RegistryReady { v with next_withdrawal_validator_index := x } :=
  ⟨h.caches.with_next_withdrawal_validator_index _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_historical_summaries (h : RegistryReady v) (x) : RegistryReady { v with historical_summaries := x } :=
  ⟨h.caches.with_historical_summaries _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_deposit_requests_start_index (h : RegistryReady v) (x) : RegistryReady { v with deposit_requests_start_index := x } :=
  ⟨h.caches.with_deposit_requests_start_index _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_deposit_balance_to_consume (h : RegistryReady v) (x) : RegistryReady { v with deposit_balance_to_consume := x } :=
  ⟨h.caches.with_deposit_balance_to_consume _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_exit_balance_to_consume (h : RegistryReady v) (x) : RegistryReady { v with exit_balance_to_consume := x } :=
  ⟨h.caches.with_exit_balance_to_consume _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_earliest_exit_epoch (h : RegistryReady v) (x) : RegistryReady { v with earliest_exit_epoch := x } :=
  ⟨h.caches.with_earliest_exit_epoch _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_consolidation_balance_to_consume (h : RegistryReady v) (x) : RegistryReady { v with consolidation_balance_to_consume := x } :=
  ⟨h.caches.with_consolidation_balance_to_consume _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_earliest_consolidation_epoch (h : RegistryReady v) (x) : RegistryReady { v with earliest_consolidation_epoch := x } :=
  ⟨h.caches.with_earliest_consolidation_epoch _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_pending_deposits (h : RegistryReady v) (x) : RegistryReady { v with pending_deposits := x } :=
  ⟨h.caches.with_pending_deposits _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_pending_partial_withdrawals (h : RegistryReady v) (x) : RegistryReady { v with pending_partial_withdrawals := x } :=
  ⟨h.caches.with_pending_partial_withdrawals _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_pending_consolidations (h : RegistryReady v) (x) : RegistryReady { v with pending_consolidations := x } :=
  ⟨h.caches.with_pending_consolidations _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_proposer_lookahead (h : RegistryReady v) (x) : RegistryReady { v with proposer_lookahead := x } :=
  ⟨h.caches.with_proposer_lookahead _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

theorem with_extra (h : RegistryReady v) (x) : RegistryReady { v with extra := x } :=
  ⟨h.caches.with_extra _, Registry.total_congr h.total rfl rfl, by cases f <;> exact ⟨h.shaped.balances,
    h.shaped.previous, h.shaped.current, h.shaped.scores, h.shaped.keys, ⟨h.shaped.flags.current, h.shaped.flags.previous⟩⟩⟩

end RegistryReady

namespace BlockReady

variable {v : View f}

theorem with_genesis_time (h : BlockReady v) (x) : BlockReady { v with genesis_time := x } :=
  .of_registry (h.registry.with_genesis_time _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_genesis_validators_root (h : BlockReady v) (x) : BlockReady { v with genesis_validators_root := x } :=
  .of_registry (h.registry.with_genesis_validators_root _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_fork (h : BlockReady v) (x) : BlockReady { v with fork := x } :=
  .of_registry (h.registry.with_fork _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_block_roots (h : BlockReady v) (x) : BlockReady { v with block_roots := x } :=
  .of_registry (h.registry.with_block_roots _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_state_roots (h : BlockReady v) (x) : BlockReady { v with state_roots := x } :=
  .of_registry (h.registry.with_state_roots _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_historical_roots (h : BlockReady v) (x) : BlockReady { v with historical_roots := x } :=
  .of_registry (h.registry.with_historical_roots _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_eth1_data (h : BlockReady v) (x) : BlockReady { v with eth1_data := x } :=
  .of_registry (h.registry.with_eth1_data _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_eth1_data_votes (h : BlockReady v) (x) : BlockReady { v with eth1_data_votes := x } :=
  .of_registry (h.registry.with_eth1_data_votes _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_eth1_deposit_index (h : BlockReady v) (x) : BlockReady { v with eth1_deposit_index := x } :=
  .of_registry (h.registry.with_eth1_deposit_index _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_slashings (h : BlockReady v) (x) : BlockReady { v with slashings := x } :=
  .of_registry (h.registry.with_slashings _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_justification_bits (h : BlockReady v) (x) : BlockReady { v with justification_bits := x } :=
  .of_registry (h.registry.with_justification_bits _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_previous_justified_checkpoint (h : BlockReady v) (x) : BlockReady { v with previous_justified_checkpoint := x } :=
  .of_registry (h.registry.with_previous_justified_checkpoint _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_current_justified_checkpoint (h : BlockReady v) (x) : BlockReady { v with current_justified_checkpoint := x } :=
  .of_registry (h.registry.with_current_justified_checkpoint _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_finalized_checkpoint (h : BlockReady v) (x) : BlockReady { v with finalized_checkpoint := x } :=
  .of_registry (h.registry.with_finalized_checkpoint _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_current_sync_committee (h : BlockReady v) (x) : BlockReady { v with current_sync_committee := x } :=
  .of_registry (h.registry.with_current_sync_committee _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_next_sync_committee (h : BlockReady v) (x) : BlockReady { v with next_sync_committee := x } :=
  .of_registry (h.registry.with_next_sync_committee _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_next_withdrawal_index (h : BlockReady v) (x) : BlockReady { v with next_withdrawal_index := x } :=
  .of_registry (h.registry.with_next_withdrawal_index _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_next_withdrawal_validator_index (h : BlockReady v) (x) : BlockReady { v with next_withdrawal_validator_index := x } :=
  .of_registry (h.registry.with_next_withdrawal_validator_index _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_historical_summaries (h : BlockReady v) (x) : BlockReady { v with historical_summaries := x } :=
  .of_registry (h.registry.with_historical_summaries _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_deposit_requests_start_index (h : BlockReady v) (x) : BlockReady { v with deposit_requests_start_index := x } :=
  .of_registry (h.registry.with_deposit_requests_start_index _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_deposit_balance_to_consume (h : BlockReady v) (x) : BlockReady { v with deposit_balance_to_consume := x } :=
  .of_registry (h.registry.with_deposit_balance_to_consume _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_exit_balance_to_consume (h : BlockReady v) (x) : BlockReady { v with exit_balance_to_consume := x } :=
  .of_registry (h.registry.with_exit_balance_to_consume _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_earliest_exit_epoch (h : BlockReady v) (x) : BlockReady { v with earliest_exit_epoch := x } :=
  .of_registry (h.registry.with_earliest_exit_epoch _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_consolidation_balance_to_consume (h : BlockReady v) (x) : BlockReady { v with consolidation_balance_to_consume := x } :=
  .of_registry (h.registry.with_consolidation_balance_to_consume _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_earliest_consolidation_epoch (h : BlockReady v) (x) : BlockReady { v with earliest_consolidation_epoch := x } :=
  .of_registry (h.registry.with_earliest_consolidation_epoch _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_pending_deposits (h : BlockReady v) (x) : BlockReady { v with pending_deposits := x } :=
  .of_registry (h.registry.with_pending_deposits _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_pending_partial_withdrawals (h : BlockReady v) (x) : BlockReady { v with pending_partial_withdrawals := x } :=
  .of_registry (h.registry.with_pending_partial_withdrawals _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_pending_consolidations (h : BlockReady v) (x) : BlockReady { v with pending_consolidations := x } :=
  .of_registry (h.registry.with_pending_consolidations _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_proposer_lookahead (h : BlockReady v) (x) : BlockReady { v with proposer_lookahead := x } :=
  .of_registry (h.registry.with_proposer_lookahead _) (h.ready.congr rfl rfl rfl rfl rfl)

theorem with_extra (h : BlockReady v) (x) : BlockReady { v with extra := x } :=
  .of_registry (h.registry.with_extra _) (h.ready.congr rfl rfl rfl rfl rfl)

end BlockReady

end LeanLh.Refines
