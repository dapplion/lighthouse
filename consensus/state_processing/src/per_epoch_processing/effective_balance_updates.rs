use super::errors::EpochProcessingError;
use crate::per_epoch_processing::single_pass::{SinglePassConfig, process_epoch_single_pass};
use safe_arith::SafeArith;
use types::core::ChainSpec;
use types::state::BeaconState;
use types::{BeaconStateError, EthSpec};

/// This implementation is now only used in phase0. Later hard forks use single-pass.
pub fn process_effective_balance_updates<E: EthSpec>(
    state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), EpochProcessingError> {
    // Compute new total active balance for the next epoch as a side-effect of iterating the
    // effective balances.
    let next_epoch = state.next_epoch()?;
    let mut new_total_active_balance = 0;

    let hysteresis_increment = spec
        .effective_balance_increment
        .safe_div(spec.hysteresis_quotient)?;
    let downward_threshold = hysteresis_increment.safe_mul(spec.hysteresis_downward_multiplier)?;
    let upward_threshold = hysteresis_increment.safe_mul(spec.hysteresis_upward_multiplier)?;
    let balances = state.balances();
    let mut new_effective_balances = vec![];

    for (index, validator) in state.validators().iter().enumerate() {
        let balance = balances
            .get(index)
            .copied()
            .ok_or(BeaconStateError::BalancesOutOfBounds(index))?;

        let new_effective_balance = if balance.safe_add(downward_threshold)?
            < validator.effective_balance()
            || validator.effective_balance().safe_add(upward_threshold)? < balance
        {
            std::cmp::min(
                balance.safe_sub(balance.safe_rem(spec.effective_balance_increment)?)?,
                spec.max_effective_balance,
            )
        } else {
            validator.effective_balance()
        };

        if validator.is_active_at(next_epoch) {
            new_total_active_balance.safe_add_assign(new_effective_balance)?;
        }

        if new_effective_balance != validator.effective_balance() {
            new_effective_balances.push((index, new_effective_balance));
        }
    }

    for (index, new_effective_balance) in new_effective_balances {
        *state.get_validator_mut(index)?.effective_balance_mut() = new_effective_balance;
    }

    state.set_total_active_balance(next_epoch, new_total_active_balance, spec);

    Ok(())
}

/// Only used to test the effective balance part of single-pass in isolation.
pub fn process_effective_balance_updates_slow<E: EthSpec>(
    state: &mut BeaconState<E>,
    spec: &ChainSpec,
) -> Result<(), EpochProcessingError> {
    process_epoch_single_pass(
        state,
        spec,
        SinglePassConfig {
            effective_balance_updates: true,
            ..SinglePassConfig::disable_all()
        },
    )?;
    Ok(())
}
