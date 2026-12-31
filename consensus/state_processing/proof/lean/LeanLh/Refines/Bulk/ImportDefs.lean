module

public import LeanLh.Refines.Bulk.ImportCache

/-!
# The route of block import

Lighthouse imports a block in another order than the spec. It first checks all the signatures of the block at once, on a
cheap state of the epoch of the block, then it advances the state of the parent to the block and runs the block with no
check of signatures. The Rust is in `beacon_node/beacon_chain/src/block_verification.rs`:

1. `check_block_attester_slashings` (EIP-8560), called by `check_block_relevancy`. It runs before the signatures, and again in step 3.
2. `SignatureVerifiedBlock::new`, or `from_gossip_verified_block` for a block from gossip: the fork of the block,
   `cheap_state_advance_to_obtain_committees`, then `BlockSignatureVerifier`.
3. `ExecutionPendingBlock::from_signature_verified_components`: a first check of the payload (`PayloadNotifier::new`), the slot of
   the block against the ones of the parent and of the state, the slots, the committee caches, `per_block_processing` with
   `NoVerification`, and the root of the state. Here it is `importVerified`.

That crate is not translated: it also has the database, the fork choice and the network. `importBlock` calls the translated
functions of `state_processing` in the same order. The definitions here, and
`signature_state_cached`, are written by hand after the Rust, line by line.

The first check is EIP-8560: from the epoch `attester_slashings_disabled_epoch` (501248 on mainnet) until the fork Izar, Lighthouse
refuses each block with an attester slashing. The spec has this rule in `on_block` of the fork choice, and not in the state transition. So
the theorems compare `importBlock` with `specImport`, which has the two.

## What is different here

- For a block from gossip the check of the attester slashings is after the fork of the block and the signature of the proposer, in
  `GossipVerifiedBlock::new`. It is still before the steps here, and it runs again in step 3.
- The import takes the keys of the validators from its own cache, and here they come from the state.
- When the signatures are not all good, the Rust checks the one of the proposer again, to say which one is bad. Here it is one error.
- The answers of `builder_onboarding_cache` are not modelled: `is_valid_deposit_signature_cached` of `FunsExternal.lean` gives the
  answer of the check itself for any cache. That is right as long as the cache only holds right answers. See `ImportCache.lean`.

## What is not here

Each of these can only stop the import with an error, or has no effect on the state. So `importBlock` can accept a block that the import
of a node does not accept at that moment, but it never gives another state.

- The rest of `check_block_relevancy`: a block from the future, the block at slot 0, a slot from 2^32, a block that is not after the
  finalized slot, and one that is known already.
- `check_invalid_block_roots`, and the parent: it must be in the fork choice and in the database, and its payload must not be invalid
  (`get_parent_import_status`, `load_parent`).
- `observe_slashable` and `observe_proposal`, which write down who proposed. They fail for a proposer index from 2^40 on, and for a
  slot that is not after the finalized one.
- The execution engine (`notify_new_payload`) and the checks for optimistic sync. The spec side has an engine that accepts.
- The availability of blobs and data columns.
- The writes to the database in the slot loop, the debug files of `write_state` and `write_block`, the metrics, the validator monitor,
  and the task executor.
- The fork choice after the root of the state: `on_attester_slashing`, `on_attestation` and `on_payload_attestation`. Before
  each vote the import reads the indexed attestation of the context again, which the block has computed.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open lean_entry

/-- Why `importBlock` rejects a block. -/
inductive ImportError where
  /-- The block has an attester slashing, and they are disabled in its epoch: EIP-8560. This is a rule of the import, not of the
  spec. -/
  | attesterSlashingsDisabled
  /-- The block is not of the fork of its slot. -/
  | fork
  /-- The payload of a Fulu block does not fit the loaded state. -/
  | payload (e : state_processing.per_block_processing.errors.BlockProcessingError)
  /-- The block is not after its parent. -/
  | early
  /-- The state is not between the parent and the block. The database does not give such a state. -/
  | preState
  /-- No state for the check of the signatures. A block that is not after the state of its parent stops here, if it is in an older
  epoch: the Rust gives it the same error as `early`. -/
  | signatureState (e : StateTransitionError)
  | signatures (e : state_processing.per_block_processing.block_signature_verifier.Error)
  | slots (e : state_processing.per_slot_processing.Error)
  | caches (e : types.state.beacon_state.BeaconStateError)
  | block (e : state_processing.per_block_processing.errors.BlockProcessingError)
  | stateRoot (e : types.state.beacon_state.BeaconStateError)
  | stateRootMismatch

/-- How the block comes to the import. -/
inductive Route where
  /-- From sync or from the API: `SignatureVerifiedBlock::new` checks every signature. -/
  | whole
  /-- From gossip: `from_gossip_verified_block`. The proposer and the signature of the block were checked before. -/
  | gossip

/-- The context that the route starts with. -/
def Route.context (route : Route) (block_root : alloy_primitives.bits.fixed.FixedBytes 32#usize) (proposer : U64)
    (ctxt : state_processing.consensus_context.ConsensusContext) : state_processing.consensus_context.ConsensusContext :=
  match route with
  | .whole => { ctxt with current_block_root := some block_root }
  | .gossip => { ctxt with current_block_root := some block_root, proposer_index := some proposer }

/-- The bulk check of the route, with the keys of the state. -/
noncomputable def Route.check (route : Route) (state : types.state.beacon_state.BeaconState)
    (block : types.block.signed_beacon_block.SignedBeaconBlock) (ctxt : state_processing.consensus_context.ConsensusContext)
    (spec : types.core.chain_spec.ChainSpec) :
    Result (core.result.Result Unit state_processing.per_block_processing.block_signature_verifier.Error ×
      state_processing.consensus_context.ConsensusContext) :=
  match route with
  | .whole =>
    state_processing.per_block_processing.block_signature_verifier.BlockSignatureVerifier.verify_entire_block
      state_processing.per_block_processing.per_block_processing.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
      (BuiltinClone state_processing.per_block_processing.per_block_processing.closure)
      state_processing.per_block_processing.per_block_processing.closure_1.Insts.CoreOpsFunctionFnTupleGenericPublicKeyBytesPublicKeyOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
      state state () block ctxt spec
  | .gossip => do
    let verifier ← state_processing.per_block_processing.block_signature_verifier.BlockSignatureVerifier.new
      state_processing.per_block_processing.per_block_processing.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
      (BuiltinClone state_processing.per_block_processing.per_block_processing.closure)
      state_processing.per_block_processing.per_block_processing.closure_1.Insts.CoreOpsFunctionFnTupleGenericPublicKeyBytesPublicKeyOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
      state state () spec
    let (r, verifier, ctxt) ←
      state_processing.per_block_processing.block_signature_verifier.BlockSignatureVerifier.include_all_signatures_except_proposal
        state_processing.per_block_processing.per_block_processing.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
        (BuiltinClone state_processing.per_block_processing.per_block_processing.closure)
        state_processing.per_block_processing.per_block_processing.closure_1.Insts.CoreOpsFunctionFnTupleGenericPublicKeyBytesPublicKeyOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
        verifier block ctxt
    match r with
    | .Ok () => do
      let r ← state_processing.per_block_processing.block_signature_verifier.BlockSignatureVerifier.verify
        state_processing.per_block_processing.per_block_processing.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
        (BuiltinClone state_processing.per_block_processing.per_block_processing.closure)
        state_processing.per_block_processing.per_block_processing.closure_1.Insts.CoreOpsFunctionFnTupleGenericPublicKeyBytesPublicKeyOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
        verifier
      ok (r, ctxt)
    | .Err e => ok (.Err e, ctxt)

/-- The root that the import has for the state: only the one from the block of the parent. -/
def knownRoot (parentSlot here : types.core.slot_epoch.Slot) (stateRoot : alloy_primitives.bits.fixed.FixedBytes 32#usize) :
    Option (alloy_primitives.bits.fixed.FixedBytes 32#usize) :=
  if here.val = parentSlot.val then some stateRoot else none

/-- `ForkName::izar_enabled`. -/
def izarEnabled : types.fork.fork_name.ForkName → Bool
  | .Base | .Altair | .Bellatrix | .Capella | .Deneb | .Electra | .Fulu | .Gloas | .Heze => false
  | .Izar => true

/-- `ChainConfig::attester_slashings_disabled`. `disabled_epoch` is the epoch of the config, or else the one of the `ChainSpec`. -/
noncomputable def attesterSlashingsDisabled (disabled_epoch epoch : types.core.slot_epoch.Epoch)
    (spec : types.core.chain_spec.ChainSpec) : Result Bool :=
  if disabled_epoch.val ≤ epoch.val then do
    let fork ← types.core.chain_spec.ChainSpec.fork_name_at_epoch spec epoch
    ok (!izarEnabled fork)
  else ok false

/-- `check_block_attester_slashings`: is the block refused? -/
noncomputable def refusesSlashings (disabled_epoch : types.core.slot_epoch.Epoch)
    (message : types.block.beacon_block.BeaconBlockRef) (spec : types.core.chain_spec.ChainSpec) : Result Bool := do
  let body ← types.block.beacon_block.BeaconBlockRef.body message
  let count ← types.block.beacon_block_body.BeaconBlockBodyRef.attester_slashings_len body
  if count.val = 0 then ok false else do
  let slot ← types.block.beacon_block.BeaconBlockRef.slot message
  let epoch ← types.core.slot_epoch.Slot.epoch slot 32#u64
  attesterSlashingsDisabled disabled_epoch epoch spec

/-- The checks of `PayloadNotifier::new`: before Gloas, the payload against the state that the import loaded, before the slots. The
execution engine is not asked here. -/
noncomputable def earlyPayload (state : types.state.beacon_state.BeaconState) (message : types.block.beacon_block.BeaconBlockRef)
    (spec : types.core.chain_spec.ChainSpec) :
    Result (core.result.Result Unit state_processing.per_block_processing.errors.BlockProcessingError) := do
  let fork ← types.block.beacon_block.BeaconBlockRef.fork_name_unchecked message
  let gloas ← types.fork.fork_name.ForkName.gloas_enabled fork
  if gloas then ok (.Ok ()) else do
  let body ← types.block.beacon_block.BeaconBlockRef.body message
  let enabled ← state_processing.per_block_processing.is_execution_enabled state body
  if enabled then do
    let slot ← types.block.beacon_block.BeaconBlockRef.slot message
    state_processing.per_block_processing.partially_verify_execution_payload state slot body spec
  else ok (.Ok ())

/-- The slot loop of the import. Each slot gets the root of the state before it: the one from the block of the parent when the state is
at the slot of the parent, or else the import computes it, as it stores the state under this root. -/
noncomputable def importSlots (cache : Option BuildersCache) (parent_slot : types.core.slot_epoch.Slot)
    (state_root : alloy_primitives.bits.fixed.FixedBytes 32#usize) (spec : types.core.chain_spec.ChainSpec) :
    Nat → types.state.beacon_state.BeaconState → Result (core.result.Result Unit ImportError × types.state.beacon_state.BeaconState)
  | 0, state => ok (.Ok (), state)
  | count + 1, state => do
    let here ← types.state.beacon_state.BeaconState.slot state
    let (rooted, state1) ←
      if here.val = parent_slot.val then ok (.Ok state_root, state) else types.state.beacon_state.BeaconState.canonical_root state
    match rooted with
    | .Err e => ok (.Err (.stateRoot e), state1)
    | .Ok r =>
      let context ← state_processing.upgrade.gloas.GloasVerificationContext.from_cache cache
      let (advanced, state2) ← state_processing.per_slot_processing.per_slot_processing state1 (some r) context spec
      match advanced with
      | .Err e => ok (.Err (.slots e), state2)
      | .Ok _ => importSlots cache parent_slot state_root spec count state2

/-- `ExecutionPendingBlock::from_signature_verified_components`: the import after the signatures. `state` is the loaded state, and `ctxt`
the context after the check of the signatures. -/
noncomputable def importVerified (cache : Option BuildersCache) (state : types.state.beacon_state.BeaconState)
    (parent_slot : types.core.slot_epoch.Slot) (state_root : alloy_primitives.bits.fixed.FixedBytes 32#usize)
    (block : types.block.signed_beacon_block.SignedBeaconBlock) (ctxt : state_processing.consensus_context.ConsensusContext)
    (spec : types.core.chain_spec.ChainSpec) :
    Result (core.result.Result Unit ImportError × types.state.beacon_state.BeaconState) := do
  let message ← types.block.signed_beacon_block.SignedBeaconBlock.message block
  let paid ← earlyPayload state message spec
  match paid with
  | .Err e => ok (.Err (.payload e), state)
  | .Ok _ =>
    let slot ← types.block.beacon_block.BeaconBlockRef.slot message
    if slot.val ≤ parent_slot.val then ok (.Err .early, state) else do
    let here ← types.state.beacon_state.BeaconState.slot state
    if here.val < parent_slot.val ∨ slot.val < here.val then ok (.Err .preState, state) else do
    let (advanced, state1) ← importSlots cache parent_slot state_root spec (slot.val - here.val) state
    match advanced with
    | .Err e => ok (.Err e, state1)
    | .Ok _ =>
      let (built, state2) ← types.state.beacon_state.BeaconState.build_all_committee_caches state1 spec
      match built with
      | .Err e => ok (.Err (.caches e), state2)
      | .Ok _ =>
        -- The block, with no check of signatures.
        let (applied, state3, _) ←
          state_processing.per_block_processing.per_block_processing state2 block .NoVerification .True ctxt spec
        match applied with
        | .Err e => ok (.Err (.block e), state3)
        | .Ok _ =>
          let (rooted, state4) ← types.state.beacon_state.BeaconState.canonical_root state3
          match rooted with
          | .Err e => ok (.Err (.stateRoot e), state4)
          | .Ok computed =>
            let committed ← types.block.beacon_block.BeaconBlockRef.state_root message
            if committed.val = computed.val then ok (.Ok (), state4) else ok (.Err .stateRootMismatch, state4)

/-- The import of a block. `disabled_epoch` is the epoch from which the import refuses attester slashings, and `cache` the one of the
checked deposit signatures of builders. `state` is the state of the parent, or that state after some slots with no block. `parent_slot`
and `state_root` are from the block of the parent. The result has the new state. -/
noncomputable def importBlock (disabled_epoch : types.core.slot_epoch.Epoch) (cache : Option BuildersCache) (route : Route)
    (state : types.state.beacon_state.BeaconState)
    (parent_slot : types.core.slot_epoch.Slot) (state_root block_root : alloy_primitives.bits.fixed.FixedBytes 32#usize)
    (block : types.block.signed_beacon_block.SignedBeaconBlock) (spec : types.core.chain_spec.ChainSpec) :
    Result (core.result.Result Unit ImportError × types.state.beacon_state.BeaconState) := do
  let message ← types.block.signed_beacon_block.SignedBeaconBlock.message block
  let refused ← refusesSlashings disabled_epoch message spec
  if refused then ok (.Err .attesterSlashingsDisabled, state) else do
  let slot ← types.block.beacon_block.BeaconBlockRef.slot message
  let named ← types.block.signed_beacon_block.SignedBeaconBlock.fork_name block spec
  match named with
  | .Err _ => ok (.Err .fork, state)
  | .Ok _ =>
    let here ← types.state.beacon_state.BeaconState.slot state
    -- All the signatures at once.
    let (made, state1) ← signature_state_cached cache state (knownRoot parent_slot here state_root) slot spec
    match made with
    | .Err e => ok (.Err (.signatureState e), state1)
    | .Ok signing =>
      let fresh ← state_processing.consensus_context.ConsensusContext.new slot
      let proposer ← types.block.beacon_block.BeaconBlockRef.proposer_index message
      let (checked, ctxt) ← route.check signing block (route.context block_root proposer fresh) spec
      match checked with
      | .Err e => ok (.Err (.signatures e), state1)
      | .Ok _ => importVerified cache state1 parent_slot state_root block ctxt spec

end LeanLh.Refines
