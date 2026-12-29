module

public import LeanLh.Refines.Final.ImportChain

/-!
# The route of range sync

Range sync imports many blocks at once. The Rust is in `beacon_node/beacon_chain/src/beacon_chain.rs` and
`block_verification.rs`:

1. `filter_chain_segment`: each block has the fork of its slot, names the root of the block before it, and is after it. EIP-8560 does
   not refuse it. One bad block fails the whole segment. A block that the fork choice has already is dropped.
2. `process_chain_segment` takes the blocks of one epoch, a run, and calls `signature_verify_chain_segment` on them. That
   loads the state of the parent of the first block, advances it with `cheap_state_advance_to_obtain_committees` to the epoch,
   and puts the signatures of all the blocks of the run in one batch. No block of the run is in that state.
3. It imports the blocks one after the other, each with `ExecutionPendingBlock::from_signature_verified_components`, which is
   `importVerified`. It loads the state of the parent of each block but the first. It stops at the first error, and the blocks before
   stay imported. A block that the fork choice has by then is passed over.
4. Then the next epoch.

`importSegment` is 1 to 3 for a segment of one epoch, and `importEpochs` is 1 to 4. The definitions are written by hand after the Rust.
`Bulk/ImportDefs.lean` says what is different in the import of one block. For the rest:

- Another route can import a block of the segment while range sync works on it. `Seen` says for each block if range sync finds that, and
  where. The state of such a block is in the store, and `Seen` has it.
- The filter also drops the genesis block and a block that is not after the finalized slot, and it stops at a block of the future. Here the
  segment is what is left after that.
- The filter gives the list of the blocks that are left. Here the list stays, with the dropped blocks marked, as the spec runs them too.
- The import looks for attester slashings again in step 3. The filter has done it, and the answer is the same.
- The keys of the validators come from the state, and not from the cache of the import.

Not here, and each can only stop the import: `check_invalid_block_roots`, the data columns, the checks of the parent in the fork choice, and the
execution engine. The checkpoint block, which has no state of a parent, and the envelopes of the payloads are not here either.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open lean_entry
open state_processing.per_block_processing.block_signature_verifier (BlockSignatureVerifier)
open state_processing.consensus_context (ConsensusContext)
open types.block.signed_beacon_block types.block.beacon_block types.state.beacon_state

/-- Does range sync find that the node has the block already? Then another route has imported it, and `stored` is its state. -/
inductive Seen where
  | no
  /-- The import finds it: `DuplicateFullyImported` from `check_block_relevancy`. Its signatures are in the batch. -/
  | atImport (stored : BeaconState)
  /-- The filter finds it, and leaves the block: its envelope is not imported yet. Its signatures are in the batch. -/
  | forEnvelope (stored : BeaconState)
  /-- The filter finds it, and drops the block. -/
  | atFilter (stored : BeaconState)

def Seen.stored : Seen → Option BeaconState
  | .no => none
  | .atImport stored => some stored
  | .forEnvelope stored => some stored
  | .atFilter stored => some stored

def Seen.dropped : Seen → Bool
  | .no => false
  | .atImport _ => false
  | .forEnvelope _ => false
  | .atFilter _ => true

/-- Does the filter look for attester slashings in the block? `check_block_relevancy` returns before that for a block that it knows. -/
def Seen.asked : Seen → Bool
  | .no => true
  | .atImport _ => true
  | .forEnvelope _ => false
  | .atFilter _ => false

/-- Why range sync rejects a segment. -/
inductive SegmentError where
  /-- `InconsistentFork`: a block is not of the fork of its slot. -/
  | fork
  /-- `NonLinearParentRoots`: a block does not name the block before it. -/
  | parentRoot
  /-- `NonLinearSlots`: a block is not after the block before it. -/
  | slotOrder
  /-- A block has an attester slashing, and they are disabled in its epoch: EIP-8560. This is a rule of the import, not of the spec. -/
  | attesterSlashingsDisabled
  | signatureState (e : StateTransitionError)
  /-- The batch of all the signatures of a run. No block of the run is imported. -/
  | signatures (e : state_processing.per_block_processing.block_signature_verifier.Error)
  /-- The import of one block. The `imported` blocks before it stay imported. -/
  | block (imported : Nat) (e : ImportError)

/-- The key lookup of `per_block_processing`: the key of the validator in the state. -/
abbrev StateKeys := state_processing.per_block_processing.per_block_processing.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey

abbrev StateKeysCopy := BuiltinClone state_processing.per_block_processing.per_block_processing.closure

abbrev StateKeysDecode := state_processing.per_block_processing.per_block_processing.closure_1.Insts.CoreOpsFunctionFnTupleGenericPublicKeyBytesPublicKeyOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey

/-- A block with its root. -/
abbrev RootedBlock := alloy_primitives.bits.fixed.FixedBytes 32#usize × SignedBeaconBlock

/-- `load_parent`: from the block of the parent, the slot of the child, and the state right after the parent, to the state that the store
gives. -/
abbrev Loader := Parent → types.core.slot_epoch.Slot → BeaconState → Result BeaconState

noncomputable def blockSlotOf (block : SignedBeaconBlock) : Result types.core.slot_epoch.Slot := do
  let message ← SignedBeaconBlock.message block
  BeaconBlockRef.slot message

/-- What the import of a child reads of the block. -/
noncomputable def parentOf (block : SignedBeaconBlock) : Result Parent := do
  let message ← SignedBeaconBlock.message block
  let slot ← BeaconBlockRef.slot message
  let root ← BeaconBlockRef.state_root message
  ok ⟨slot, root⟩

/-! ## The filter -/

/-- The checks of a block against the next one of the segment. -/
noncomputable def linkedTo (block_root : alloy_primitives.bits.fixed.FixedBytes 32#usize) (block : SignedBeaconBlock) :
    Option SignedBeaconBlock → Result (core.result.Result Unit SegmentError)
  | none => ok (.Ok ())
  | some child => do
    let message ← SignedBeaconBlock.message child
    let parent_root ← BeaconBlockRef.parent_root message
    if parent_root.val ≠ block_root.val then ok (.Err .parentRoot) else do
    let slot ← blockSlotOf block
    let child_slot ← blockSlotOf child
    if child_slot.val ≤ slot.val then ok (.Err .slotOrder) else ok (.Ok ())

/-- `filter_chain_segment`. -/
noncomputable def filterBlocks (disabled_epoch : types.core.slot_epoch.Epoch) (spec : types.core.chain_spec.ChainSpec) :
    List (RootedBlock × Seen) → Result (core.result.Result Unit SegmentError)
  | [] => ok (.Ok ())
  | ((block_root, block), seen) :: rest => do
    let named ← SignedBeaconBlock.fork_name block spec
    match named with
    | .Err _ => ok (.Err .fork)
    | .Ok _ => do
      let linked ← linkedTo block_root block (rest.head?.map (·.1.2))
      match linked with
      | .Err e => ok (.Err e)
      | .Ok _ => do
        let message ← SignedBeaconBlock.message block
        let refused ← if seen.asked then refusesSlashings disabled_epoch message spec else ok false
        if refused then ok (.Err .attesterSlashingsDisabled) else filterBlocks disabled_epoch spec rest

/-- The blocks that the filter leaves. -/
def leftOf (blocks : List (RootedBlock × Seen)) : List RootedBlock := (blocks.filter fun b => !b.2.dropped).map (·.1)

/-! ## The batch of the signatures -/

/-- All the signatures of each block, in one verifier. Each block has its own new context, with its root. -/
noncomputable def includeBlocks : List RootedBlock → BlockSignatureVerifier →
    Result (core.result.Result (List ConsensusContext) state_processing.per_block_processing.block_signature_verifier.Error ×
      BlockSignatureVerifier)
  | [], verifier => ok (.Ok [], verifier)
  | (block_root, block) :: rest, verifier => do
    let slot ← blockSlotOf block
    let fresh ← ConsensusContext.new slot
    let (r, verifier, ctxt) ← BlockSignatureVerifier.include_all_signatures StateKeys StateKeysCopy StateKeysDecode verifier
      block { fresh with current_block_root := some block_root }
    match r with
    | .Err e => ok (.Err e, verifier)
    | .Ok _ => do
      let (r, verifier) ← includeBlocks rest verifier
      match r with
      | .Err e => ok (.Err e, verifier)
      | .Ok ctxts => ok (.Ok (ctxt :: ctxts), verifier)

/-- The batch of the run, on the one state. It gives the context of each block. -/
noncomputable def checkBlocks (state : BeaconState) (blocks : List RootedBlock) (spec : types.core.chain_spec.ChainSpec) :
    Result (core.result.Result (List ConsensusContext) state_processing.per_block_processing.block_signature_verifier.Error) := do
  let verifier ← BlockSignatureVerifier.new StateKeys StateKeysCopy StateKeysDecode state state () spec
  let (r, verifier) ← includeBlocks blocks verifier
  match r with
  | .Err e => ok (.Err e)
  | .Ok ctxts => do
    let r ← BlockSignatureVerifier.verify StateKeys StateKeysCopy StateKeysDecode verifier
    match r with
    | .Err e => ok (.Err e)
    | .Ok _ => ok (.Ok ctxts)

/-! ## The blocks one after the other -/

/-- A block of the run after the batch. -/
inductive Later where
  /-- To import, with the context of the batch. -/
  | fresh (block : SignedBeaconBlock) (ctxt : ConsensusContext)
  /-- The node has it already, with this state. -/
  | known (block : SignedBeaconBlock) (stored : BeaconState)

/-- Each block that the filter has left gets its context. -/
def withContexts : List (RootedBlock × Seen) → List ConsensusContext → List Later
  | [], _ => []
  | (b, .atFilter stored) :: rest, ctxts => .known b.2 stored :: withContexts rest ctxts
  | (b, .atImport stored) :: rest, ctxts => .known b.2 stored :: withContexts rest ctxts.tail
  | (b, .forEnvelope stored) :: rest, ctxts => .known b.2 stored :: withContexts rest ctxts.tail
  | (b, .no) :: rest, ctxt :: ctxts => .fresh b.2 ctxt :: withContexts rest ctxts
  | (_, .no) :: _, [] => [] -- Not reached: the batch gives one context for each block.

/-- `into_execution_pending_block_slashable`: only the first block of a run comes with the state of its parent. -/
def takeLoaded (load : Loader) (loaded : Option BeaconState) (parent : Parent) (slot : types.core.slot_epoch.Slot) (state : BeaconState) :
    Result BeaconState :=
  match loaded with
  | some loaded => ok loaded
  | none => load parent slot state

/-- The import of the blocks after the batch. `state` is the state after the block before, `parent` is from that block, and `imported`
counts the blocks of the segment that are done. -/
noncomputable def importLater (cache : Option BuildersCache) (load : Loader) (spec : types.core.chain_spec.ChainSpec) :
    Option BeaconState → Nat → BeaconState → Parent → List Later → Result (core.result.Result Unit SegmentError × BeaconState)
  | _, _, state, _, [] => ok (.Ok (), state)
  | _, imported, _, _, .known block stored :: rest => do
    let next ← parentOf block
    importLater cache load spec none (imported + 1) stored next rest
  | loaded, imported, state, parent, .fresh block ctxt :: rest => do
    let slot ← blockSlotOf block
    let loaded ← takeLoaded load loaded parent slot state
    let (r, after) ← importVerified cache loaded parent.slot parent.root block ctxt spec
    match r with
    | .Err e => ok (.Err (.block imported e), after)
    | .Ok _ => do
      let next ← parentOf block
      importLater cache load spec none (imported + 1) after next rest

/-- A run of blocks of one epoch, after the filter. `state` is the loaded state of the parent of the first block, which is not dropped: the
state right after the parent, or that state after some slots with no block. `parent` is of the block of that parent. The result has the
state after the last block. `imported` counts the blocks of the segment before the run. -/
noncomputable def importLoaded (cache : Option BuildersCache) (load : Loader) (spec : types.core.chain_spec.ChainSpec)
    (imported : Nat) (state : BeaconState) (parent : Parent) (blocks : List (RootedBlock × Seen)) :
    Result (core.result.Result Unit SegmentError × BeaconState) :=
  match leftOf blocks with
  | [] => ok (.Ok (), state)
  | (first_root, first) :: rest => do
    -- One state for the signatures of all the blocks, for the slot of the last one.
    let highest_slot ← blockSlotOf ((rest.map (·.2)).getLastD first)
    let here ← BeaconState.slot state
    let (made, state1) ← signature_state_cached cache state (knownRoot parent.slot here parent.root) highest_slot spec
    match made with
    | .Err e => ok (.Err (.signatureState e), state1)
    | .Ok signing => do
      let checked ← checkBlocks signing ((first_root, first) :: rest) spec
      match checked with
      | .Err e => ok (.Err (.signatures e), state1)
      | .Ok ctxts => importLater cache load spec (some state1) imported state1 parent (withContexts blocks ctxts)

/-- **The import of a segment that is in one epoch.** `disabled_epoch` is the epoch from which the import refuses attester slashings, and
`cache` the one of the checked deposit signatures of builders. -/
noncomputable def importSegment (disabled_epoch : types.core.slot_epoch.Epoch) (cache : Option BuildersCache) (load : Loader)
    (spec : types.core.chain_spec.ChainSpec) (state : BeaconState) (parent : Parent) (blocks : List (RootedBlock × Seen)) :
    Result (core.result.Result Unit SegmentError × BeaconState) := do
  let filtered ← filterBlocks disabled_epoch spec blocks
  match filtered with
  | .Err e => ok (.Err e, state)
  | .Ok _ => importLoaded cache load spec 0 state parent blocks

/-! ## The loop over the epochs -/

/-- A run from the store. `state` is the state right after the block `parent`. The dropped blocks before the first one that is left
only move the parent. -/
noncomputable def importRun (cache : Option BuildersCache) (load : Loader) (spec : types.core.chain_spec.ChainSpec) :
    Nat → BeaconState → Parent → List (RootedBlock × Seen) → Result (core.result.Result Unit SegmentError × BeaconState)
  | _, state, _, [] => ok (.Ok (), state)
  | imported, state, parent, (b, seen) :: rest =>
    let run : Result (core.result.Result Unit SegmentError × BeaconState) := do
      let slot ← blockSlotOf b.2
      let loaded ← load parent slot state
      importLoaded cache load spec imported loaded parent ((b, seen) :: rest)
    match seen with
    | .no => run
    | .atImport _ => run
    | .forEnvelope _ => run
    | .atFilter stored => do
      let next ← parentOf b.2
      importRun cache load spec (imported + 1) stored next rest

noncomputable def blockEpochOf (block : SignedBeaconBlock) : Result types.core.slot_epoch.Epoch := do
  let slot ← blockSlotOf block
  types.core.slot_epoch.Slot.epoch slot 32#u64

/-- A block in front of the first run. -/
def joinFirst (b : RootedBlock × Seen) : List (List (RootedBlock × Seen)) → List (List (RootedBlock × Seen))
  | [] => [[b]]
  | run :: runs => (b :: run) :: runs

/-- The segment in runs. The loop of `process_chain_segment` cuts it before the first block whose epoch is after the one of the first
block of the run. The slots go up after the filter, so this is a cut between two blocks when the epoch goes up. -/
noncomputable def splitEpochs : List (RootedBlock × Seen) → Result (List (List (RootedBlock × Seen)))
  | [] => ok []
  | b :: rest => do
    let runs ← splitEpochs rest
    match rest with
    | [] => ok [[b]]
    | c :: _ => do
      let here ← blockEpochOf b.1.2
      let next ← blockEpochOf c.1.2
      if next.val > here.val then ok ([b] :: runs) else ok (joinFirst b runs)

/-- The parent of the first block after the run. -/
noncomputable def nextParent (parent : Parent) (run : List (RootedBlock × Seen)) : Result Parent :=
  match run.getLast? with
  | none => ok parent
  | some last => parentOf last.1.2

/-- The runs one after the other. `state` is the state right after the block `parent`. -/
noncomputable def importRuns (cache : Option BuildersCache) (load : Loader) (spec : types.core.chain_spec.ChainSpec) :
    Nat → BeaconState → Parent → List (List (RootedBlock × Seen)) → Result (core.result.Result Unit SegmentError × BeaconState)
  | _, state, _, [] => ok (.Ok (), state)
  | imported, state, parent, run :: runs => do
    let (r, after) ← importRun cache load spec imported state parent run
    match r with
    | .Err e => ok (.Err e, after)
    | .Ok _ => do
      let next ← nextParent parent run
      importRuns cache load spec (imported + run.length) after next runs

/-- **`process_chain_segment`**: the filter for the whole segment, and then each epoch. `state` is the state right after the block
`parent`, as the store has it. -/
noncomputable def importEpochs (disabled_epoch : types.core.slot_epoch.Epoch) (cache : Option BuildersCache) (load : Loader)
    (spec : types.core.chain_spec.ChainSpec) (state : BeaconState) (parent : Parent) (blocks : List (RootedBlock × Seen)) :
    Result (core.result.Result Unit SegmentError × BeaconState) := do
  let filtered ← filterBlocks disabled_epoch spec blocks
  match filtered with
  | .Err e => ok (.Err e, state)
  | .Ok _ => do
    let runs ← splitEpochs blocks
    importRuns cache load spec 0 state parent runs

end LeanLh.Refines
