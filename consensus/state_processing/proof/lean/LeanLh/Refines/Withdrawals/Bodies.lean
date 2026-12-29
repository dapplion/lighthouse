module

public import LeanLh.Refines.Withdrawals.Queue

/-!
# Withdrawals: the two loops that read the constants

Generated from the translation. The translation passes each field of `ChainSpec` to these loops as an argument of its
own. Here the loops take the constants as one value. `partials_loop_eq` and `sweep_loop_eq` say that they are the same.
-/

@[expose] public section

namespace LeanLh.Refines.Withdrawals

open Aeneas Aeneas.Std Result ControlFlow
open lean_entry

/-- One step of the loop over the queued partial withdrawals. -/
def partialsBody (state : types.state.beacon_state.BeaconState) (spec : types.core.chain_spec.ChainSpec)
    (epoch : types.core.slot_epoch.Epoch) (withdrawals_limit : Std.Usize)
    (iter : milhouse.any_list.AnyListIter types.withdrawal.pending_partial_withdrawal.PendingPartialWithdrawal (milhouse.update_map.MaxMap (vec_map.VecMap types.withdrawal.pending_partial_withdrawal.PendingPartialWithdrawal)))
    (withdrawal_index : Std.U64) (withdrawals : alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal) (processed_count : Std.U64) :
    Result (ControlFlow ((milhouse.any_list.AnyListIter types.withdrawal.pending_partial_withdrawal.PendingPartialWithdrawal (milhouse.update_map.MaxMap (vec_map.VecMap types.withdrawal.pending_partial_withdrawal.PendingPartialWithdrawal))) × Std.U64 ×
        (alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal) × Std.U64)
      ((core.result.Result (Option Std.U64) state_processing.per_block_processing.errors.BlockProcessingError) × Std.U64 ×
        (alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal))) := do
  let (o10, iter1) ← milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator.next iter
  match o10 with
  | none => ok (done (core.result.Result.Ok (some processed_count), withdrawal_index, withdrawals))
  | some withdrawal =>
    let is_withdrawable ← core.cmp.PartialOrd.le.trait_default types.core.slot_epoch.Epoch.Insts.CoreCmpPartialOrdEpoch withdrawal.withdrawable_epoch epoch
    let i133 := alloc.vec.Vec.len withdrawals
    if is_withdrawable
    then
      if i133 >= withdrawals_limit
      then ok (done (core.result.Result.Ok (some processed_count), withdrawal_index, withdrawals))
      else
        let i134 ← lift (UScalar.cast .Usize withdrawal.validator_index)
        let r ← types.state.beacon_state.BeaconState.get_validator state i134
        let cf ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r
        match cf with
        | core.ops.control_flow.ControlFlow.Continue val =>
          let s1 := alloc.vec.Vec.deref withdrawals
          let r1 ← state_processing.per_block_processing.withdrawals.get_balance_after_withdrawals state withdrawal.validator_index s1
          let cf1 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r1
          match cf1 with
          | core.ops.control_flow.ControlFlow.Continue val1 =>
            let b ←
              state_processing.per_block_processing.withdrawals.is_eligible_for_partial_withdrawals val val1
                 spec
            if b
            then
              let r2 ← U64.Insts.Safe_arithSafeArithU64.safe_sub val1 spec.min_activation_balance
              let cf2 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r2
              match cf2 with
              | core.ops.control_flow.ControlFlow.Continue val2 =>
                let withdrawal_amount ← core.cmp.min core.cmp.OrdU64 val2 withdrawal.amount
                let o11 ←
                  types.validator.validator.Validator.get_execution_withdrawal_address val
                     spec
                let r3 ← core.option.Option.ok_or o11 types.state.beacon_state.BeaconStateError.NonExecutionAddressWithdrawalCredential
                let cf3 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r3
                match cf3 with
                | core.ops.control_flow.ControlFlow.Continue val3 =>
                  let withdrawals1 ←
                    alloc.vec.Vec.push withdrawals ({ index := withdrawal_index, validator_index := withdrawal.validator_index, address := val3, amount := withdrawal_amount } : types.withdrawal.withdrawal.Withdrawal)
                  let (r4, withdrawal_index1) ← safe_arith.SafeArith.safe_add_assign U64.Insts.Safe_arithSafeArithU64 withdrawal_index 1#u64
                  let cf4 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r4
                  match cf4 with
                  | core.ops.control_flow.ControlFlow.Continue _ =>
                    let (r5, processed_count1) ← safe_arith.SafeArith.safe_add_assign U64.Insts.Safe_arithSafeArithU64 processed_count 1#u64
                    let cf5 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r5
                    match cf5 with
                    | core.ops.control_flow.ControlFlow.Continue _ => ok (cont (iter1, withdrawal_index1, withdrawals1, processed_count1))
                    | core.ops.control_flow.ControlFlow.Break residual =>
                      let r6 ←
                        core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual (Option Std.U64) state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromArithError
                          residual
                      ok (done (r6, withdrawal_index1, withdrawals1))
                  | core.ops.control_flow.ControlFlow.Break residual =>
                    let r5 ←
                      core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual (Option Std.U64) state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromArithError residual
                    ok (done (r5, withdrawal_index1, withdrawals1))
                | core.ops.control_flow.ControlFlow.Break residual =>
                  let r4 ←
                    core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual (Option Std.U64) state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromBeaconStateError
                      residual
                  ok (done (r4, withdrawal_index, withdrawals))
              | core.ops.control_flow.ControlFlow.Break residual =>
                let r3 ←
                  core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual (Option Std.U64) state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromArithError residual
                ok (done (r3, withdrawal_index, withdrawals))
            else
              let (r2, processed_count1) ← safe_arith.SafeArith.safe_add_assign U64.Insts.Safe_arithSafeArithU64 processed_count 1#u64
              let cf2 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r2
              match cf2 with
              | core.ops.control_flow.ControlFlow.Continue _ => ok (cont (iter1, withdrawal_index, withdrawals, processed_count1))
              | core.ops.control_flow.ControlFlow.Break residual =>
                let r3 ←
                  core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual (Option Std.U64) state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromArithError residual
                ok (done (r3, withdrawal_index, withdrawals))
          | core.ops.control_flow.ControlFlow.Break residual =>
            let r2 ←
              core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual (Option Std.U64) state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromBeaconStateError residual
            ok (done (r2, withdrawal_index, withdrawals))
        | core.ops.control_flow.ControlFlow.Break residual =>
          let r1 ←
            core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual (Option Std.U64) state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromBeaconStateError residual
          ok (done (r1, withdrawal_index, withdrawals))
    else ok (done (core.result.Result.Ok (some processed_count), withdrawal_index, withdrawals))

def partialsLoop (state : types.state.beacon_state.BeaconState) (spec : types.core.chain_spec.ChainSpec)
    (epoch : types.core.slot_epoch.Epoch) (limit : Std.Usize)
    (iter : milhouse.any_list.AnyListIter types.withdrawal.pending_partial_withdrawal.PendingPartialWithdrawal (milhouse.update_map.MaxMap (vec_map.VecMap types.withdrawal.pending_partial_withdrawal.PendingPartialWithdrawal)))
    (index : Std.U64) (all : alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal) (count : Std.U64) :
    Result ((core.result.Result (Option Std.U64) state_processing.per_block_processing.errors.BlockProcessingError) × Std.U64 ×
      (alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal)) :=
  loop (fun (iter, index, all, count) => partialsBody state spec epoch limit iter index all count) (iter, index, all, count)

theorem partials_loop_eq (state : types.state.beacon_state.BeaconState) (spec : types.core.chain_spec.ChainSpec)
    (epoch : types.core.slot_epoch.Epoch) (limit : Std.Usize)
    (iter : milhouse.any_list.AnyListIter types.withdrawal.pending_partial_withdrawal.PendingPartialWithdrawal (milhouse.update_map.MaxMap (vec_map.VecMap types.withdrawal.pending_partial_withdrawal.PendingPartialWithdrawal)))
    (withdrawal_index : Std.U64) (withdrawals : alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal) (count : Std.U64) :
    state_processing.per_block_processing.withdrawals.get_pending_partial_withdrawals_loop iter state withdrawal_index withdrawals spec.config_name spec.genesis_slot spec.far_future_epoch
            spec.base_rewards_per_epoch spec.deposit_contract_tree_depth spec.max_committees_per_slot spec.target_committee_size spec.min_per_epoch_churn_limit spec.max_per_epoch_activation_churn_limit
            spec.churn_limit_quotient spec.shuffle_round_count spec.min_genesis_active_validator_count spec.min_genesis_time spec.hysteresis_quotient spec.hysteresis_downward_multiplier spec.hysteresis_upward_multiplier
            spec.proportional_slashing_multiplier spec.min_deposit_amount spec.max_effective_balance spec.ejection_balance spec.effective_balance_increment spec.genesis_fork_version spec.bls_withdrawal_prefix_byte
            spec.eth1_address_withdrawal_prefix_byte spec.compounding_withdrawal_prefix_byte spec.builder_withdrawal_prefix_byte spec.genesis_delay spec.seconds_per_slot spec.slot_duration_ms
            spec.min_attestation_inclusion_delay spec.min_seed_lookahead spec.max_seed_lookahead spec.min_epochs_to_inactivity_penalty spec.min_validator_withdrawability_delay spec.shard_committee_period
            spec.proposer_reorg_cutoff_bps spec.attestation_due_bps spec.attestation_due_bps_gloas spec.payload_due_bps spec.payload_attestation_due_bps spec.aggregate_due_bps spec.aggregate_due_bps_gloas
            spec.sync_message_due_bps spec.sync_message_due_bps_gloas spec.contribution_due_bps spec.contribution_due_bps_gloas spec.unaggregated_attestation_due spec.unaggregated_attestation_due_gloas
            spec.payload_due spec.payload_attestation_due spec.aggregate_attestation_due spec.aggregate_attestation_due_gloas spec.sync_message_due spec.sync_message_due_gloas spec.contribution_and_proof_due
            spec.contribution_and_proof_due_gloas spec.builder_bid_deadline spec.base_reward_factor spec.whistleblower_reward_quotient spec.proposer_reward_quotient spec.inactivity_penalty_quotient
            spec.min_slashing_penalty_quotient spec.domain_beacon_proposer spec.domain_beacon_attester spec.domain_randao spec.domain_deposit spec.domain_voluntary_exit spec.domain_selection_proof
            spec.domain_aggregate_and_proof spec.domain_beacon_builder spec.domain_ptc_attester spec.domain_proposer_preferences spec.domain_builder_deposit spec.domain_execution_proof spec.proposer_score_boost
            spec.reorg_head_weight_threshold spec.reorg_parent_weight_threshold spec.reorg_max_epochs_since_finalization spec.confirmation_byzantine_threshold spec.eth1_follow_distance spec.seconds_per_eth1_block
            spec.deposit_chain_id spec.deposit_network_id spec.deposit_contract_address spec.gas_limit_adjustment_factor spec.inactivity_penalty_quotient_altair spec.min_slashing_penalty_quotient_altair
            spec.proportional_slashing_multiplier_altair spec.epochs_per_sync_committee_period spec.inactivity_score_bias spec.inactivity_score_recovery_rate spec.min_sync_committee_participants
            spec.update_timeout spec.domain_sync_committee spec.domain_sync_committee_selection_proof spec.domain_contribution_and_proof spec.altair_fork_version spec.altair_fork_epoch
            spec.inactivity_penalty_quotient_bellatrix spec.min_slashing_penalty_quotient_bellatrix spec.proportional_slashing_multiplier_bellatrix spec.bellatrix_fork_version spec.bellatrix_fork_epoch
            spec.terminal_total_difficulty spec.terminal_block_hash spec.terminal_block_hash_activation_epoch spec.capella_fork_version spec.capella_fork_epoch spec.max_validators_per_withdrawals_sweep
            spec.deneb_fork_version spec.deneb_fork_epoch spec.electra_fork_version spec.electra_fork_epoch spec.unset_deposit_requests_start_index spec.full_exit_request_amount spec.min_activation_balance
            spec.max_effective_balance_electra spec.min_slashing_penalty_quotient_electra spec.whistleblower_reward_quotient_electra spec.max_pending_partials_per_withdrawals_sweep spec.min_per_epoch_churn_limit_electra
            spec.max_per_epoch_activation_exit_churn_limit spec.fulu_fork_version spec.fulu_fork_epoch spec.number_of_custody_groups spec.data_column_sidecar_subnet_count spec.samples_per_slot
            spec.custody_requirement spec.validator_custody_requirement spec.balance_per_additional_custody_group spec.gloas_fork_version spec.gloas_fork_epoch spec.builder_payment_threshold_numerator
            spec.builder_payment_threshold_denominator spec.min_builder_withdrawability_delay spec.churn_limit_quotient_gloas spec.consolidation_churn_limit_quotient spec.max_per_epoch_activation_churn_limit_gloas
            spec.gas_limit_schedule spec.heze_fork_version spec.heze_fork_epoch spec.izar_fork_version spec.izar_fork_epoch spec.attester_slashings_disabled_epoch spec.boot_nodes spec.network_id
            spec.target_aggregators_per_committee spec.max_payload_size spec.max_request_blocks spec.min_epochs_for_block_requests spec.ttfb_timeout spec.resp_timeout spec.attestation_propagation_slot_range
            spec.maximum_gossip_clock_disparity spec.message_domain_invalid_snappy spec.message_domain_valid_snappy spec.subnets_per_node spec.epochs_per_subnet_subscription spec.attestation_subnet_count
            spec.attestation_subnet_extra_bits spec.attestation_subnet_prefix_bits spec.max_request_blocks_deneb spec.max_request_blob_sidecars spec.max_request_data_column_sidecars
            spec.min_epochs_for_blob_sidecars_requests spec.blob_sidecar_subnet_count spec.max_blobs_per_block spec.max_blobs_per_block_electra spec.blob_sidecar_subnet_count_electra
            spec.max_request_blob_sidecars_electra spec.blob_schedule spec.min_epochs_for_data_column_sidecars_requests spec.max_request_payloads spec.min_transaction_gas spec.max_blocks_by_root_request
            spec.max_blocks_by_root_request_deneb spec.max_blobs_by_root_request spec.max_data_columns_by_root_request spec.max_payload_envelopes_by_root_request spec.domain_application_mask
            spec.domain_bls_to_execution_change epoch limit count =
      partialsLoop state spec epoch limit iter withdrawal_index withdrawals count := rfl

/-- One step of the sweep of the validators. -/
def sweepBody (state : types.state.beacon_state.BeaconState) (spec : types.core.chain_spec.ChainSpec)
    (epoch : types.core.slot_epoch.Epoch) (fork_name : types.fork.fork_name.ForkName) (withdrawals_limit : Std.Usize)
    (iter : core.ops.range.Range Std.U64) (withdrawal_index : Std.U64) (withdrawals : alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal)
    (validator_index : Std.U64) (processed_count : Std.U64) :
    Result (ControlFlow ((core.ops.range.Range Std.U64) × Std.U64 × (alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal) × Std.U64 × Std.U64)
      ((core.result.Result Std.U64 state_processing.per_block_processing.errors.BlockProcessingError) × Std.U64 ×
        (alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal))) := do
  let (o10, iter1) ← core.iter.range.IteratorRange.next core.iter.range.StepU64 iter
  match o10 with
  | none => ok (done (core.result.Result.Ok processed_count, withdrawal_index, withdrawals))
  | some _ =>
    let i133 := alloc.vec.Vec.len withdrawals
    if i133 >= withdrawals_limit
    then ok (done (core.result.Result.Ok processed_count, withdrawal_index, withdrawals))
    else
      let i134 ← lift (UScalar.cast .Usize validator_index)
      let r ← types.state.beacon_state.BeaconState.get_validator state i134
      let cf ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r
      match cf with
      | core.ops.control_flow.ControlFlow.Continue val =>
        let s1 := alloc.vec.Vec.deref withdrawals
        let r1 ← state_processing.per_block_processing.withdrawals.get_balance_after_withdrawals state validator_index s1
        let cf1 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r1
        match cf1 with
        | core.ops.control_flow.ControlFlow.Continue val1 =>
          let b ←
            types.validator.validator.Validator.is_fully_withdrawable_validator val val1 epoch
               spec fork_name
          if b
          then
            let o11 ←
              types.validator.validator.Validator.get_execution_withdrawal_address val
                 spec
            let r2 ← core.option.Option.ok_or o11 state_processing.per_block_processing.errors.BlockProcessingError.WithdrawalCredentialsInvalid
            let cf2 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r2
            match cf2 with
            | core.ops.control_flow.ControlFlow.Continue val2 =>
              let withdrawals1 ← alloc.vec.Vec.push withdrawals ({ index := withdrawal_index, validator_index, address := val2, amount := val1 } : types.withdrawal.withdrawal.Withdrawal)
              let (r3, withdrawal_index1) ← safe_arith.SafeArith.safe_add_assign U64.Insts.Safe_arithSafeArithU64 withdrawal_index 1#u64
              let cf3 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r3
              match cf3 with
              | core.ops.control_flow.ControlFlow.Continue _ =>
                let r4 ← U64.Insts.Safe_arithSafeArithU64.safe_add validator_index 1#u64
                let cf4 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r4
                match cf4 with
                | core.ops.control_flow.ControlFlow.Continue val3 =>
                  let u1 ← types.state.beacon_state.BeaconState.validators state
                  let i135 ← milhouse.any_list.AnyListRef.len.U1099511627776 u1
                  let i136 ← lift (UScalar.cast .U64 i135)
                  let r5 ← U64.Insts.Safe_arithSafeArithU64.safe_rem val3 i136
                  let cf5 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r5
                  match cf5 with
                  | core.ops.control_flow.ControlFlow.Continue val4 =>
                    let (r6, processed_count1) ← safe_arith.SafeArith.safe_add_assign U64.Insts.Safe_arithSafeArithU64 processed_count 1#u64
                    let cf6 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r6
                    match cf6 with
                    | core.ops.control_flow.ControlFlow.Continue _ => ok (cont (iter1, withdrawal_index1, withdrawals1, val4, processed_count1))
                    | core.ops.control_flow.ControlFlow.Break residual =>
                      let r7 ←
                        core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Std.U64 state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromArithError residual
                      ok (done (r7, withdrawal_index1, withdrawals1))
                  | core.ops.control_flow.ControlFlow.Break residual =>
                    let r6 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Std.U64 state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromArithError residual
                    ok (done (r6, withdrawal_index1, withdrawals1))
                | core.ops.control_flow.ControlFlow.Break residual =>
                  let r5 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Std.U64 state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromArithError residual
                  ok (done (r5, withdrawal_index1, withdrawals1))
              | core.ops.control_flow.ControlFlow.Break residual =>
                let r4 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Std.U64 state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromArithError residual
                ok (done (r4, withdrawal_index1, withdrawals1))
            | core.ops.control_flow.ControlFlow.Break residual =>
              let r3 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Std.U64 (core.convert.FromSame state_processing.per_block_processing.errors.BlockProcessingError) residual
              ok (done (r3, withdrawal_index, withdrawals))
          else
            let b1 ←
              types.validator.validator.Validator.is_partially_withdrawable_validator val val1
                 spec fork_name
            if b1
            then
              let o11 ←
                types.validator.validator.Validator.get_execution_withdrawal_address val
                   spec
              let r2 ← core.option.Option.ok_or o11 state_processing.per_block_processing.errors.BlockProcessingError.WithdrawalCredentialsInvalid
              let cf2 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r2
              match cf2 with
              | core.ops.control_flow.ControlFlow.Continue val2 =>
                let i135 ←
                  types.validator.validator.Validator.get_max_effective_balance val
                     spec fork_name
                let r3 ← U64.Insts.Safe_arithSafeArithU64.safe_sub val1 i135
                let cf3 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r3
                match cf3 with
                | core.ops.control_flow.ControlFlow.Continue val3 =>
                  let withdrawals1 ← alloc.vec.Vec.push withdrawals ({ index := withdrawal_index, validator_index, address := val2, amount := val3 } : types.withdrawal.withdrawal.Withdrawal)
                  let (r4, withdrawal_index1) ← safe_arith.SafeArith.safe_add_assign U64.Insts.Safe_arithSafeArithU64 withdrawal_index 1#u64
                  let cf4 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r4
                  match cf4 with
                  | core.ops.control_flow.ControlFlow.Continue _ =>
                    let r5 ← U64.Insts.Safe_arithSafeArithU64.safe_add validator_index 1#u64
                    let cf5 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r5
                    match cf5 with
                    | core.ops.control_flow.ControlFlow.Continue val4 =>
                      let u1 ← types.state.beacon_state.BeaconState.validators state
                      let i136 ← milhouse.any_list.AnyListRef.len.U1099511627776 u1
                      let i137 ← lift (UScalar.cast .U64 i136)
                      let r6 ← U64.Insts.Safe_arithSafeArithU64.safe_rem val4 i137
                      let cf6 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r6
                      match cf6 with
                      | core.ops.control_flow.ControlFlow.Continue val5 =>
                        let (r7, processed_count1) ← safe_arith.SafeArith.safe_add_assign U64.Insts.Safe_arithSafeArithU64 processed_count 1#u64
                        let cf7 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r7
                        match cf7 with
                        | core.ops.control_flow.ControlFlow.Continue _ => ok (cont (iter1, withdrawal_index1, withdrawals1, val5, processed_count1))
                        | core.ops.control_flow.ControlFlow.Break residual =>
                          let r8 ←
                            core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Std.U64 state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromArithError residual
                          ok (done (r8, withdrawal_index1, withdrawals1))
                      | core.ops.control_flow.ControlFlow.Break residual =>
                        let r7 ←
                          core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Std.U64 state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromArithError residual
                        ok (done (r7, withdrawal_index1, withdrawals1))
                    | core.ops.control_flow.ControlFlow.Break residual =>
                      let r6 ←
                        core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Std.U64 state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromArithError residual
                      ok (done (r6, withdrawal_index1, withdrawals1))
                  | core.ops.control_flow.ControlFlow.Break residual =>
                    let r5 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Std.U64 state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromArithError residual
                    ok (done (r5, withdrawal_index1, withdrawals1))
                | core.ops.control_flow.ControlFlow.Break residual =>
                  let r4 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Std.U64 state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromArithError residual
                  ok (done (r4, withdrawal_index, withdrawals))
              | core.ops.control_flow.ControlFlow.Break residual =>
                let r3 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Std.U64 (core.convert.FromSame state_processing.per_block_processing.errors.BlockProcessingError) residual
                ok (done (r3, withdrawal_index, withdrawals))
            else
              let r2 ← U64.Insts.Safe_arithSafeArithU64.safe_add validator_index 1#u64
              let cf2 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r2
              match cf2 with
              | core.ops.control_flow.ControlFlow.Continue val2 =>
                let u1 ← types.state.beacon_state.BeaconState.validators state
                let i135 ← milhouse.any_list.AnyListRef.len.U1099511627776 u1
                let i136 ← lift (UScalar.cast .U64 i135)
                let r3 ← U64.Insts.Safe_arithSafeArithU64.safe_rem val2 i136
                let cf3 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r3
                match cf3 with
                | core.ops.control_flow.ControlFlow.Continue val3 =>
                  let (r4, processed_count1) ← safe_arith.SafeArith.safe_add_assign U64.Insts.Safe_arithSafeArithU64 processed_count 1#u64
                  let cf4 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r4
                  match cf4 with
                  | core.ops.control_flow.ControlFlow.Continue _ => ok (cont (iter1, withdrawal_index, withdrawals, val3, processed_count1))
                  | core.ops.control_flow.ControlFlow.Break residual =>
                    let r5 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Std.U64 state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromArithError residual
                    ok (done (r5, withdrawal_index, withdrawals))
                | core.ops.control_flow.ControlFlow.Break residual =>
                  let r4 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Std.U64 state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromArithError residual
                  ok (done (r4, withdrawal_index, withdrawals))
              | core.ops.control_flow.ControlFlow.Break residual =>
                let r3 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Std.U64 state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromArithError residual
                ok (done (r3, withdrawal_index, withdrawals))
        | core.ops.control_flow.ControlFlow.Break residual =>
          let r2 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Std.U64 state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromBeaconStateError residual
          ok (done (r2, withdrawal_index, withdrawals))
      | core.ops.control_flow.ControlFlow.Break residual =>
        let r1 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Std.U64 state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromBeaconStateError residual
        ok (done (r1, withdrawal_index, withdrawals))

def sweepLoop (state : types.state.beacon_state.BeaconState) (spec : types.core.chain_spec.ChainSpec)
    (epoch : types.core.slot_epoch.Epoch) (forkName : types.fork.fork_name.ForkName) (limit : Std.Usize)
    (iter : core.ops.range.Range Std.U64) (index : Std.U64) (all : alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal)
    (validator count : Std.U64) :
    Result ((core.result.Result Std.U64 state_processing.per_block_processing.errors.BlockProcessingError) × Std.U64 ×
      (alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal)) :=
  loop (fun (iter, index, all, validator, count) => sweepBody state spec epoch forkName limit iter index all validator count)
    (iter, index, all, validator, count)

theorem sweep_loop_eq (state : types.state.beacon_state.BeaconState) (spec : types.core.chain_spec.ChainSpec)
    (epoch : types.core.slot_epoch.Epoch) (forkName : types.fork.fork_name.ForkName) (limit : Std.Usize)
    (iter : core.ops.range.Range Std.U64) (withdrawal_index : Std.U64) (withdrawals : alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal)
    (validator count : Std.U64) :
    state_processing.per_block_processing.withdrawals.get_validators_sweep_withdrawals_loop iter state withdrawal_index withdrawals spec.config_name
        spec.genesis_slot spec.far_future_epoch spec.base_rewards_per_epoch spec.deposit_contract_tree_depth spec.max_committees_per_slot spec.target_committee_size spec.min_per_epoch_churn_limit
        spec.max_per_epoch_activation_churn_limit spec.churn_limit_quotient spec.shuffle_round_count spec.min_genesis_active_validator_count spec.min_genesis_time spec.hysteresis_quotient
        spec.hysteresis_downward_multiplier spec.hysteresis_upward_multiplier spec.proportional_slashing_multiplier spec.min_deposit_amount spec.max_effective_balance spec.ejection_balance
        spec.effective_balance_increment spec.genesis_fork_version spec.bls_withdrawal_prefix_byte spec.eth1_address_withdrawal_prefix_byte spec.compounding_withdrawal_prefix_byte spec.builder_withdrawal_prefix_byte
        spec.genesis_delay spec.seconds_per_slot spec.slot_duration_ms spec.min_attestation_inclusion_delay spec.min_seed_lookahead spec.max_seed_lookahead spec.min_epochs_to_inactivity_penalty
        spec.min_validator_withdrawability_delay spec.shard_committee_period spec.proposer_reorg_cutoff_bps spec.attestation_due_bps spec.attestation_due_bps_gloas spec.payload_due_bps spec.payload_attestation_due_bps
        spec.aggregate_due_bps spec.aggregate_due_bps_gloas spec.sync_message_due_bps spec.sync_message_due_bps_gloas spec.contribution_due_bps spec.contribution_due_bps_gloas spec.unaggregated_attestation_due
        spec.unaggregated_attestation_due_gloas spec.payload_due spec.payload_attestation_due spec.aggregate_attestation_due spec.aggregate_attestation_due_gloas spec.sync_message_due spec.sync_message_due_gloas
        spec.contribution_and_proof_due spec.contribution_and_proof_due_gloas spec.builder_bid_deadline spec.base_reward_factor spec.whistleblower_reward_quotient spec.proposer_reward_quotient
        spec.inactivity_penalty_quotient spec.min_slashing_penalty_quotient spec.domain_beacon_proposer spec.domain_beacon_attester spec.domain_randao spec.domain_deposit spec.domain_voluntary_exit
        spec.domain_selection_proof spec.domain_aggregate_and_proof spec.domain_beacon_builder spec.domain_ptc_attester spec.domain_proposer_preferences spec.domain_builder_deposit spec.domain_execution_proof
        spec.proposer_score_boost spec.reorg_head_weight_threshold spec.reorg_parent_weight_threshold spec.reorg_max_epochs_since_finalization spec.confirmation_byzantine_threshold spec.eth1_follow_distance
        spec.seconds_per_eth1_block spec.deposit_chain_id spec.deposit_network_id spec.deposit_contract_address spec.gas_limit_adjustment_factor spec.inactivity_penalty_quotient_altair
        spec.min_slashing_penalty_quotient_altair spec.proportional_slashing_multiplier_altair spec.epochs_per_sync_committee_period spec.inactivity_score_bias spec.inactivity_score_recovery_rate
        spec.min_sync_committee_participants spec.update_timeout spec.domain_sync_committee spec.domain_sync_committee_selection_proof spec.domain_contribution_and_proof spec.altair_fork_version
        spec.altair_fork_epoch spec.inactivity_penalty_quotient_bellatrix spec.min_slashing_penalty_quotient_bellatrix spec.proportional_slashing_multiplier_bellatrix spec.bellatrix_fork_version
        spec.bellatrix_fork_epoch spec.terminal_total_difficulty spec.terminal_block_hash spec.terminal_block_hash_activation_epoch spec.capella_fork_version spec.capella_fork_epoch
        spec.max_validators_per_withdrawals_sweep spec.deneb_fork_version spec.deneb_fork_epoch spec.electra_fork_version spec.electra_fork_epoch spec.unset_deposit_requests_start_index spec.full_exit_request_amount
        spec.min_activation_balance spec.max_effective_balance_electra spec.min_slashing_penalty_quotient_electra spec.whistleblower_reward_quotient_electra spec.max_pending_partials_per_withdrawals_sweep
        spec.min_per_epoch_churn_limit_electra spec.max_per_epoch_activation_exit_churn_limit spec.fulu_fork_version spec.fulu_fork_epoch spec.number_of_custody_groups spec.data_column_sidecar_subnet_count
        spec.samples_per_slot spec.custody_requirement spec.validator_custody_requirement spec.balance_per_additional_custody_group spec.gloas_fork_version spec.gloas_fork_epoch spec.builder_payment_threshold_numerator
        spec.builder_payment_threshold_denominator spec.min_builder_withdrawability_delay spec.churn_limit_quotient_gloas spec.consolidation_churn_limit_quotient spec.max_per_epoch_activation_churn_limit_gloas
        spec.gas_limit_schedule spec.heze_fork_version spec.heze_fork_epoch spec.izar_fork_version spec.izar_fork_epoch spec.attester_slashings_disabled_epoch spec.boot_nodes spec.network_id
        spec.target_aggregators_per_committee spec.max_payload_size spec.max_request_blocks spec.min_epochs_for_block_requests spec.ttfb_timeout spec.resp_timeout spec.attestation_propagation_slot_range
        spec.maximum_gossip_clock_disparity spec.message_domain_invalid_snappy spec.message_domain_valid_snappy spec.subnets_per_node spec.epochs_per_subnet_subscription spec.attestation_subnet_count
        spec.attestation_subnet_extra_bits spec.attestation_subnet_prefix_bits spec.max_request_blocks_deneb spec.max_request_blob_sidecars spec.max_request_data_column_sidecars
        spec.min_epochs_for_blob_sidecars_requests spec.blob_sidecar_subnet_count spec.max_blobs_per_block spec.max_blobs_per_block_electra spec.blob_sidecar_subnet_count_electra spec.max_request_blob_sidecars_electra
        spec.blob_schedule spec.min_epochs_for_data_column_sidecars_requests spec.max_request_payloads spec.min_transaction_gas spec.max_blocks_by_root_request spec.max_blocks_by_root_request_deneb
        spec.max_blobs_by_root_request spec.max_data_columns_by_root_request spec.max_payload_envelopes_by_root_request spec.domain_application_mask spec.domain_bls_to_execution_change epoch forkName validator limit count =
      sweepLoop state spec epoch forkName limit iter withdrawal_index withdrawals validator count := rfl

end LeanLh.Refines.Withdrawals
