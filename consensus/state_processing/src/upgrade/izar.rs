use types::{BeaconState, BeaconStateError as Error, ChainSpec, EthSpec};

/// Transform a `Heze` state into an `Izar` state.
///
/// TODO(izar): implement the registry and builder key migration and the initial attesting sets.
/// Until then no state can reach Izar.
pub fn upgrade_to_izar<E: EthSpec>(
    _pre_state: &mut BeaconState<E>,
    _spec: &ChainSpec,
) -> Result<(), Error> {
    Err(Error::IncorrectStateVariant)
}
