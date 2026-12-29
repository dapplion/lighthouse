module

public import LeanLh.Refines.SpecFits
public import LeanLh.Refines.Final.Mainnet

/-!
# `ChainSpec::mainnet()` has the constants of the spec

`gen/mainnet_spec.py` made this file from the output of Lighthouse: see the example `mainnet_spec` of the entry crate.
It has each constant that the proof reads. The others, such as those of the network, are in `rest`.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs lean_entry

/-- `ChainSpec::mainnet()`, with any value in the fields that the state transition does not read. -/
def mainnetSpec (rest : types.core.chain_spec.ChainSpec) : types.core.chain_spec.ChainSpec := { rest with
  altair_fork_epoch := some 74240#u64
  altair_fork_version := Array.make 4#usize [1#u8, 0#u8, 0#u8, 0#u8]
  base_reward_factor := 64#u64
  base_rewards_per_epoch := 4#u64
  bellatrix_fork_epoch := some 144896#u64
  bellatrix_fork_version := Array.make 4#usize [2#u8, 0#u8, 0#u8, 0#u8]
  blob_schedule := { rest.blob_schedule with schedule := .from [⟨419072#u64, 21#u64⟩, ⟨412672#u64, 15#u64⟩] (by scalar_tac) }
  bls_withdrawal_prefix_byte := 0#u8
  builder_payment_threshold_denominator := 10#u64
  builder_payment_threshold_numerator := 6#u64
  builder_withdrawal_prefix_byte := 176#u8
  capella_fork_epoch := some 194048#u64
  capella_fork_version := Array.make 4#usize [3#u8, 0#u8, 0#u8, 0#u8]
  churn_limit_quotient := 65536#u64
  churn_limit_quotient_gloas := 32768#u64
  compounding_withdrawal_prefix_byte := 2#u8
  consolidation_churn_limit_quotient := 65536#u64
  deneb_fork_epoch := some 269568#u64
  deneb_fork_version := Array.make 4#usize [4#u8, 0#u8, 0#u8, 0#u8]
  deposit_contract_tree_depth := 32#u64
  domain_application_mask := 16777216#u32
  domain_beacon_attester := 1#u32
  domain_beacon_builder := 11#u32
  domain_beacon_proposer := 0#u32
  domain_bls_to_execution_change := 10#u32
  domain_builder_deposit := 14#u32
  domain_deposit := 3#u32
  domain_ptc_attester := 12#u32
  domain_randao := 2#u32
  domain_sync_committee := 7#u32
  domain_voluntary_exit := 4#u32
  effective_balance_increment := 1000000000#u64
  ejection_balance := 16000000000#u64
  electra_fork_epoch := some 364032#u64
  electra_fork_version := Array.make 4#usize [5#u8, 0#u8, 0#u8, 0#u8]
  epochs_per_sync_committee_period := 256#u64
  eth1_address_withdrawal_prefix_byte := 1#u8
  far_future_epoch := 18446744073709551615#u64
  full_exit_request_amount := 0#u64
  fulu_fork_epoch := some 411392#u64
  fulu_fork_version := Array.make 4#usize [6#u8, 0#u8, 0#u8, 0#u8]
  genesis_fork_version := Array.make 4#usize [0#u8, 0#u8, 0#u8, 0#u8]
  genesis_slot := 0#u64
  gloas_fork_epoch := some 505600#u64
  gloas_fork_version := Array.make 4#usize [7#u8, 0#u8, 0#u8, 0#u8]
  heze_fork_epoch := none
  heze_fork_version := Array.make 4#usize [8#u8, 0#u8, 0#u8, 0#u8]
  hysteresis_downward_multiplier := 1#u64
  hysteresis_quotient := 4#u64
  hysteresis_upward_multiplier := 5#u64
  inactivity_penalty_quotient := 67108864#u64
  inactivity_penalty_quotient_altair := 50331648#u64
  inactivity_penalty_quotient_bellatrix := 16777216#u64
  inactivity_score_bias := 4#u64
  inactivity_score_recovery_rate := 16#u64
  izar_fork_epoch := none
  max_blobs_per_block := 6#u64
  max_blobs_per_block_electra := 9#u64
  max_committees_per_slot := 64#usize
  max_effective_balance := 32000000000#u64
  max_effective_balance_electra := 2048000000000#u64
  max_pending_partials_per_withdrawals_sweep := 8#u64
  max_per_epoch_activation_churn_limit := 8#u64
  max_per_epoch_activation_churn_limit_gloas := 256000000000#u64
  max_per_epoch_activation_exit_churn_limit := 256000000000#u64
  max_seed_lookahead := 4#u64
  max_validators_per_withdrawals_sweep := 16384#u64
  min_activation_balance := 32000000000#u64
  min_attestation_inclusion_delay := 1#u64
  min_builder_withdrawability_delay := 64#u64
  min_deposit_amount := 1000000000#u64
  min_epochs_to_inactivity_penalty := 4#u64
  min_per_epoch_churn_limit := 4#u64
  min_per_epoch_churn_limit_electra := 128000000000#u64
  min_seed_lookahead := 1#u64
  min_slashing_penalty_quotient := 128#u64
  min_slashing_penalty_quotient_altair := 64#u64
  min_slashing_penalty_quotient_bellatrix := 32#u64
  min_slashing_penalty_quotient_electra := 4096#u64
  min_sync_committee_participants := 1#u64
  min_validator_withdrawability_delay := 256#u64
  proportional_slashing_multiplier := 1#u64
  proportional_slashing_multiplier_altair := 2#u64
  proportional_slashing_multiplier_bellatrix := 3#u64
  proposer_reward_quotient := 8#u64
  shard_committee_period := 256#u64
  shuffle_round_count := 90#u8
  slot_duration_ms := 12000#u64
  target_committee_size := 128#usize
  unset_deposit_requests_start_index := 18446744073709551615#u64
  whistleblower_reward_quotient := 512#u64
  whistleblower_reward_quotient_electra := 4096#u64 }

/-- This version of Lighthouse has a date for Gloas on mainnet, and the version of EthLib does not. -/
theorem specFits_mainnet (rest : types.core.chain_spec.ChainSpec) :
    SpecFits (mainnetSpec rest) (mainnetWithGloas 505600) := by
  constructor <;> first
    | rfl
    | (dsimp only [mainnetSpec]; decide)

end LeanLh.Refines
