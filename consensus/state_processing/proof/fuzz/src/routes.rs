//! The two ways in which Lighthouse runs a block.
use lean_entry::{signature_state_mainnet, state_transition_mainnet};
use ssz::Encode;
use state_processing::per_block_processing::signature_sets::get_pubkey_from_state;
use state_processing::state_advance::complete_state_advance;
use state_processing::{
    AllCaches, BlockSignatureStrategy, BlockSignatureVerifier, ConsensusContext, VerifyBlockRoot,
    per_block_processing,
};
use std::borrow::Cow;
use types::{BeaconState, ChainSpec, MainnetEthSpec, SignedBeaconBlock};

type E = MainnetEthSpec;

fn text(name: &'static str) -> impl Fn(String) -> String {
    move |error| format!("{name}: {error}")
}

/// `state_transition_mainnet`, the function under proof.
pub fn plain(
    mut state: BeaconState<E>,
    block: &SignedBeaconBlock<E>,
    spec: &ChainSpec,
) -> Result<Vec<u8>, String> {
    use lean_entry::StateTransitionError as Error;
    // A condition of the theorem at Gloas. Block import fulfils it, because the store builds all caches of a state that it loads.
    if state.fork_name_unchecked().gloas_enabled() {
        state
            .build_slashings_cache()
            .map_err(|e| format!("slashings cache: {e:?}"))?;
    }
    state_transition_mainnet(&mut state, block, spec).map_err(|e| match e {
        Error::BlockNotAfterState => "block not after state".to_string(),
        Error::Advance(e) => format!("advance: {e:?}"),
        Error::Caches(e) => format!("caches: {e:?}"),
        Error::Block(e) => format!("block: {e:?}"),
        Error::StateRoot(e) => format!("root: {e:?}"),
        Error::StateRootMismatch => "state root mismatch".to_string(),
    })?;
    Ok(state.as_ssz_bytes())
}

/// The route of `beacon_chain/src/block_verification.rs`: all the signatures at once on a cheap state of the epoch, then the
/// block with no check of signatures. The rule that refuses attester slashings from an epoch on (EIP-8560) is left out: EthLib
/// has it in `on_block`, and `fuzz.py` calls the state transition.
pub fn import(
    mut state: BeaconState<E>,
    block: &SignedBeaconBlock<E>,
    spec: &ChainSpec,
) -> Result<Vec<u8>, String> {
    let slot = block.slot();
    if state.slot() >= slot {
        return Err("block not after state".into());
    }
    // The store builds all caches of a state that it loads.
    state
        .build_all_caches(spec)
        .map_err(|e| text("caches")(format!("{e:?}")))?;
    let state_root = state.canonical_root().map_err(|e| format!("{e:?}"))?;
    let signing = signature_state_mainnet(&mut state, Some(state_root), slot, spec)
        .map_err(|_| "signature state".to_string())?;
    let mut ctxt = ConsensusContext::new(slot).set_current_block_root(block.canonical_root());
    BlockSignatureVerifier::verify_entire_block(
        &signing,
        |i| get_pubkey_from_state(&signing, i),
        |key| key.decompress().ok().map(Cow::Owned),
        block,
        &mut ctxt,
        spec,
    )
    .map_err(|e| text("signatures")(format!("{e:?}")))?;
    complete_state_advance(&mut state, Some(state_root), slot, None, spec)
        .map_err(|e| text("advance")(format!("{e:?}")))?;
    state
        .build_all_committee_caches(spec)
        .map_err(|e| text("caches")(format!("{e:?}")))?;
    per_block_processing(
        &mut state,
        block,
        BlockSignatureStrategy::NoVerification,
        VerifyBlockRoot::True,
        &mut ctxt,
        spec,
    )
    .map_err(|e| text("block")(format!("{e:?}")))?;
    if state.canonical_root().map_err(|e| format!("{e:?}"))? != block.message().state_root() {
        return Err("state root mismatch".into());
    }
    Ok(state.as_ssz_bytes())
}
