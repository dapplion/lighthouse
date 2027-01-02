use bls::PublicKeyBytes;
use milhouse::ProgressiveList;
use std::collections::{HashMap, HashSet};
use std::mem;
use types::{
    BeaconState, BeaconStateError as Error, BeaconStateHeze, BeaconStateIzar, BuilderIzar,
    ChainSpec, Epoch, EthSpec, Fork, compute_legacy_xmss_pubkey, core::Bytes40,
};

/// Transform a `Heze` state into an `Izar` state.
pub fn upgrade_to_izar<E: EthSpec>(
    pre_state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), Error> {
    let post = upgrade_state_to_izar(pre_state, spec)?;

    *pre_state = post;

    Ok(())
}

pub fn upgrade_state_to_izar<E: EthSpec>(
    pre_state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<BeaconState<E>, Error> {
    let epoch = pre_state.current_epoch();
    let pre = pre_state.as_heze_mut()?;
    // Where possible, use something like `mem::take` to move fields from behind the &mut
    // reference. For other fields that don't have a good default value, use `clone`.
    //
    // Fixed size vectors get cloned because replacing them would require the same size
    // allocation as cloning.
    let post = BeaconState::Izar(BeaconStateIzar {
        // Versioning
        genesis_time: pre.genesis_time,
        genesis_validators_root: pre.genesis_validators_root,
        slot: pre.slot,
        fork: Fork {
            previous_version: pre.fork.current_version,
            current_version: spec.izar_fork_version,
            epoch,
        },
        // History
        latest_block_header: pre.latest_block_header.clone(),
        block_roots: pre.block_roots.clone(),
        state_roots: pre.state_roots.clone(),
        historical_roots: mem::take(&mut pre.historical_roots),
        // Registry
        validators: mem::take(&mut pre.validators),
        balances: mem::take(&mut pre.balances),
        // Randomness
        randao_mixes: pre.randao_mixes.clone(),
        // Slashings
        slashings: pre.slashings.clone(),
        // Participation
        previous_epoch_participation: mem::take(&mut pre.previous_epoch_participation),
        current_epoch_participation: mem::take(&mut pre.current_epoch_participation),
        // Finality
        justification_bits: pre.justification_bits.clone(),
        previous_justified_checkpoint: pre.previous_justified_checkpoint,
        current_justified_checkpoint: pre.current_justified_checkpoint,
        finalized_checkpoint: pre.finalized_checkpoint,
        // Inactivity
        inactivity_scores: mem::take(&mut pre.inactivity_scores),
        // Sync committees
        current_sync_committee: pre.current_sync_committee.clone(),
        next_sync_committee: pre.next_sync_committee.clone(),
        // Execution Bid
        latest_execution_payload_bid: pre.latest_execution_payload_bid.clone(),
        // Capella
        next_withdrawal_index: pre.next_withdrawal_index,
        next_withdrawal_validator_index: pre.next_withdrawal_validator_index,
        historical_summaries: pre.historical_summaries.clone(),
        // Electra
        deposit_balance_to_consume: pre.deposit_balance_to_consume,
        exit_balance_to_consume: pre.exit_balance_to_consume,
        earliest_exit_epoch: pre.earliest_exit_epoch,
        consolidation_balance_to_consume: pre.consolidation_balance_to_consume,
        earliest_consolidation_epoch: pre.earliest_consolidation_epoch,
        pending_deposits: pre.pending_deposits.clone(),
        pending_partial_withdrawals: pre.pending_partial_withdrawals.clone(),
        pending_consolidations: pre.pending_consolidations.clone(),
        proposer_lookahead: mem::take(&mut pre.proposer_lookahead),
        // Gloas
        builders: upgrade_builders_to_izar(pre, epoch, spec)?,
        next_withdrawal_builder_index: pre.next_withdrawal_builder_index,
        execution_payload_availability: pre.execution_payload_availability.clone(),
        // TODO(izar): settle the payments of unregistered builders (`process_builder_payments`).
        builder_pending_payments: pre.builder_pending_payments.clone(),
        builder_pending_withdrawals: mem::take(&mut pre.builder_pending_withdrawals),
        latest_block_hash: pre.latest_block_hash,
        payload_expected_withdrawals: mem::take(&mut pre.payload_expected_withdrawals),
        ptc_window: pre.ptc_window.clone(),
        // Izar removes `validator_pq_registrations` and `builder_pq_registrations` (EIP-8530)
        // Caches
        total_active_balance: pre.total_active_balance,
        progressive_balances_cache: mem::take(&mut pre.progressive_balances_cache),
        committee_caches: mem::take(&mut pre.committee_caches),
        pubkey_cache: mem::take(&mut pre.pubkey_cache),
        exit_cache: mem::take(&mut pre.exit_cache),
        slashings_cache: mem::take(&mut pre.slashings_cache),
        epoch_cache: mem::take(&mut pre.epoch_cache),
    });

    Ok(post)
}

/// Return the registrations of builders that have not initiated an exit, by builder public key.
fn get_eligible_builder_pq_registrations<E: EthSpec>(
    pre: &BeaconStateHeze<E>,
    spec: &ChainSpec,
) -> HashMap<PublicKeyBytes, Bytes40> {
    let not_exiting_builder_pubkeys: HashSet<PublicKeyBytes> = pre
        .builders
        .iter()
        .filter(|builder| builder.withdrawable_epoch == spec.far_future_epoch)
        .map(|builder| builder.pubkey)
        .collect();
    pre.builder_pq_registrations
        .iter()
        .filter(|registration| not_exiting_builder_pubkeys.contains(&registration.builder_pubkey))
        .map(|registration| (registration.builder_pubkey, registration.pq_data))
        .collect()
}

/// Return the builders with their XMSS public keys. An unregistered builder gets a key derived from
/// its BLS public key and is exited.
fn upgrade_builders_to_izar<E: EthSpec>(
    pre: &BeaconStateHeze<E>,
    epoch: Epoch,
    spec: &ChainSpec,
) -> Result<ProgressiveList<BuilderIzar>, Error> {
    let registered = get_eligible_builder_pq_registrations(pre, spec);
    let builders = pre.builders.iter().map(|builder| {
        let (pubkey, withdrawable_epoch) = match registered.get(&builder.pubkey) {
            Some(pq_data) => (pq_data.0.into(), builder.withdrawable_epoch),
            None => (
                compute_legacy_xmss_pubkey(&builder.pubkey),
                builder.withdrawable_epoch.min(epoch),
            ),
        };
        BuilderIzar {
            pubkey,
            version: builder.version,
            execution_address: builder.execution_address,
            balance: builder.balance,
            deposit_epoch: builder.deposit_epoch,
            withdrawable_epoch,
        }
    });
    Ok(ProgressiveList::try_from_iter(builders)?)
}
