//! Entry points for the Lean extraction: the functions under proof, at the mainnet preset.
use state_processing::per_epoch_processing::{
    EpochProcessingSummary, JustificationAndFinalizationState, errors::EpochProcessingError,
    process_epoch, weigh_justification_and_finalization::weigh_justification_and_finalization,
};
use state_processing::state_advance::{self, complete_state_advance, partial_state_advance};
use state_processing::{
    BlockProcessingError, BlockSignatureStrategy, ConsensusContext, GloasVerificationContext,
    SlotProcessingError, VerifyBlockRoot, per_block_processing, per_slot_processing,
};
use types::{
    BeaconState, BeaconStateError, ChainSpec, EthSpec, FullPayload, Hash256, MainnetEthSpec,
    RelativeEpoch, SignedBeaconBlock, Slot,
};

pub fn weigh_mainnet(
    state: JustificationAndFinalizationState<MainnetEthSpec>,
    total_active_balance: u64,
    previous_target_balance: u64,
    current_target_balance: u64,
) -> Result<JustificationAndFinalizationState<MainnetEthSpec>, EpochProcessingError> {
    weigh_justification_and_finalization(
        state,
        total_active_balance,
        previous_target_balance,
        current_target_balance,
    )
}

pub fn epoch_mainnet(
    state: &mut BeaconState<MainnetEthSpec>,
    spec: &ChainSpec,
) -> Result<EpochProcessingSummary<MainnetEthSpec>, EpochProcessingError> {
    process_epoch(state, spec)
}

pub fn slot_mainnet(
    state: &mut BeaconState<MainnetEthSpec>,
    state_root: Option<Hash256>,
    gloas_context: GloasVerificationContext<'_>,
    spec: &ChainSpec,
) -> Result<Option<EpochProcessingSummary<MainnetEthSpec>>, SlotProcessingError> {
    per_slot_processing(state, state_root, gloas_context, spec)
}

pub fn block_mainnet(
    state: &mut BeaconState<MainnetEthSpec>,
    signed_block: &SignedBeaconBlock<MainnetEthSpec, FullPayload<MainnetEthSpec>>,
    signatures: BlockSignatureStrategy,
    verify_block_root: VerifyBlockRoot,
    ctxt: &mut ConsensusContext<MainnetEthSpec>,
    spec: &ChainSpec,
) -> Result<(), BlockProcessingError> {
    per_block_processing(
        state,
        signed_block,
        signatures,
        verify_block_root,
        ctxt,
        spec,
    )
}

pub enum StateTransitionError {
    BlockNotAfterState,
    Advance(state_advance::Error),
    Caches(BeaconStateError),
    Block(BlockProcessingError),
    StateRoot(BeaconStateError),
    StateRootMismatch,
}

/// The whole state transition. Lighthouse has no function for it: block import, the replayer and the
/// tests each call these functions in this order.
pub fn state_transition_mainnet(
    state: &mut BeaconState<MainnetEthSpec>,
    signed_block: &SignedBeaconBlock<MainnetEthSpec, FullPayload<MainnetEthSpec>>,
    spec: &ChainSpec,
) -> Result<(), StateTransitionError> {
    let slot = signed_block.message().slot();
    if state.slot() >= slot {
        return Err(StateTransitionError::BlockNotAfterState);
    }
    complete_state_advance(state, None, slot, None, spec).map_err(StateTransitionError::Advance)?;
    state
        .build_caches(spec)
        .map_err(StateTransitionError::Caches)?;
    per_block_processing(
        state,
        signed_block,
        BlockSignatureStrategy::VerifyIndividual,
        VerifyBlockRoot::True,
        &mut ConsensusContext::new(slot),
        spec,
    )
    .map_err(StateTransitionError::Block)?;
    let state_root = state
        .canonical_root()
        .map_err(StateTransitionError::StateRoot)?;
    if signed_block.message().state_root() != state_root {
        return Err(StateTransitionError::StateRootMismatch);
    }
    Ok(())
}

/// The state on which block import checks all the signatures of a block at once: a state of the epoch
/// of the block. This is a copy of `cheap_state_advance_to_obtain_committees` in
/// `beacon_chain/src/block_verification.rs`, which the translation does not cover.
pub fn signature_state_mainnet(
    state: &mut BeaconState<MainnetEthSpec>,
    state_root: Option<Hash256>,
    block_slot: Slot,
    spec: &ChainSpec,
) -> Result<BeaconState<MainnetEthSpec>, StateTransitionError> {
    let block_epoch = block_slot.epoch(MainnetEthSpec::slots_per_epoch());
    if state.current_epoch() == block_epoch {
        state
            .build_committee_cache(RelativeEpoch::Previous, spec)
            .map_err(StateTransitionError::Caches)?;
        state
            .build_committee_cache(RelativeEpoch::Current, spec)
            .map_err(StateTransitionError::Caches)?;
        Ok(state.clone())
    } else if state.slot() > block_slot {
        Err(StateTransitionError::BlockNotAfterState)
    } else {
        let mut state = state.clone();
        let target_slot = block_epoch.start_slot(MainnetEthSpec::slots_per_epoch());
        partial_state_advance(&mut state, state_root, target_slot, None, spec)
            .map_err(StateTransitionError::Advance)?;
        state
            .build_committee_cache(RelativeEpoch::Previous, spec)
            .map_err(StateTransitionError::Caches)?;
        state
            .build_committee_cache(RelativeEpoch::Current, spec)
            .map_err(StateTransitionError::Caches)?;
        Ok(state)
    }
}
