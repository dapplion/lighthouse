module

public import LeanLh.Refines.Slots.BlockState
public import LeanLh.Refines.Attestations.Defs

/-!
# The signatures of a block, all at once

Lighthouse checks the signatures of a block in two ways. With `VerifyIndividual` each operation checks its own signature on
the state that it finds. When it imports a block, it first builds all the sets from the state before the block and checks
them in one go (`BlockSignatureVerifier`), and then runs the block with no check (`NoVerification`).

`BlockSigned` says what the second way checks, in the words of the spec.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls EthLib.Serialization.Ssz EthLib.Serialization.Ssz.SszType
open LeanLh.StateAbs lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The validators at `indices` signed `object` in the domain `kind` of `epoch` (`none`: the current one). -/
def SignedBy {α : Type} [SszType α] (config : Config) (t : BeaconState Preset.mainnet f.fork) (kind : DomainType)
    (epoch : Option Epoch) (indices : List ValidatorIndex) (object : α) (signature : BLSSignature) : Prop :=
  ∃ keys domain r,
    indices.mapM (fun i => (·.pubkey) <$> getValidator t i) = .ok keys ∧
    getDomain config t kind epoch = .ok domain ∧
    computeSigningRoot object domain = .ok r ∧
    SignatureChecks.bls.fastAggregateVerify keys.toArray (bytesOfVector r) signature = true

/-- The attestation is for the previous or the current epoch, and has one bit for each member of its committees. The spec asks
this in `processAttestation`. Lighthouse needs it to find the attesters, so its bulk check fails without it. -/
def Countable (t : BeaconState Preset.mainnet f.fork) (a : Attestation Preset.mainnet f.fork) : Prop :=
  (a.data.target.epoch = getPreviousEpoch t ∨ a.data.target.epoch = getCurrentEpoch t) ∧
    a.data.target.epoch = computeEpochAtSlot Preset.mainnet a.data.slot ∧
    checkAttestationCommittees t a = .ok ()

/-- The domain `kind` with the fork version of the schedule at the epoch of `slot`. Lighthouse takes it for the bid and for the
payload attestations. The spec takes the version from the state. The two are equal for the slots that the spec allows there:
`scheduledDomain_eq`. -/
def scheduledDomain (config : Config) (t : BeaconState Preset.mainnet f.fork) (kind : DomainType) (slot : Consensus.Slot) :
    Except AccessorError Domain :=
  (computeDomain config kind (config.computeForkVersion (computeEpochAtSlot Preset.mainnet slot))
    t.genesisValidatorsRoot).mapError .ssz

theorem scheduledDomain_eq {t : BeaconState Preset.mainnet f.fork} (versionsOk : Signatures.VersionsOk config t)
    {slot : Consensus.Slot} (after : getPreviousEpoch t ≤ computeEpochAtSlot Preset.mainnet slot)
    (before : computeEpochAtSlot Preset.mainnet slot ≤ getCurrentEpoch t) (kind : DomainType) :
    scheduledDomain config t kind slot = getDomain config t kind (some (computeEpochAtSlot Preset.mainnet slot)) := by
  simp only [scheduledDomain, getDomain, Option.getD_some, versionsOk _ after before]

/-- The check of the spec for a bid of the current slot, with the domain of the schedule. -/
theorem bidSignature_iff {t : BeaconState Preset.mainnet f.fork} (versionsOk : Signatures.VersionsOk config t)
    {gloas : .glamsterdam ≤ f.fork} {signed : SignedExecutionPayloadBid Preset.mainnet f.fork} (slot : signed.message.slot = t.slot) :
    verifyExecutionPayloadBidSignature config .bls t gloas signed = .ok true ↔ ∃ builder domain r,
      getBuilder t gloas signed.message.builderIndex = .ok builder ∧
      scheduledDomain config t DOMAIN_BEACON_BUILDER signed.message.slot = .ok domain ∧
      computeSigningRoot signed.message domain = .ok r ∧
      SignatureChecks.bls.verify builder.pubkey (bytesOfVector r) signed.signature = true := by
  have now : computeEpochAtSlot Preset.mainnet signed.message.slot = getCurrentEpoch t := by rw [slot]; rfl
  rw [scheduledDomain_eq versionsOk (by rw [now]; exact getPreviousEpoch_le t) (by rw [now]; exact UInt64.le_refl _), now]
  have same : getDomain config t DOMAIN_BEACON_BUILDER (some (getCurrentEpoch t)) = getDomain config t DOMAIN_BEACON_BUILDER := rfl
  rw [same]
  simp only [verifyExecutionPayloadBidSignature, builderSigningRoot]
  cases getBuilder t gloas signed.message.builderIndex with
  | error e => simp [liftAccessor, Bind.bind, Except.bind, Except.mapError]
  | ok builder =>
    cases getDomain config t DOMAIN_BEACON_BUILDER with
    | error e => simp [liftAccessor, Bind.bind, Except.bind, Except.mapError]
    | ok domain =>
      cases signs : computeSigningRoot signed.message domain with
      | error e => simp [liftAccessor, liftSsz, signs, Bind.bind, Except.bind, Except.mapError]
      | ok r => simp [liftAccessor, liftSsz, signs, Bind.bind, Except.bind, Except.mapError, pure, Except.pure]

/-- Each signature of the block but the one of the block itself is good, on one state `t`. The signatures of deposits are not
here: a bad one does not make the block invalid. -/
structure BodySigned (config : Config) (t : BeaconState Preset.mainnet f.fork)
    (signed : SignedBeaconBlock Preset.mainnet f.fork) : Prop where
  /-- The proposer of the slot signed the epoch. -/
  randao : ∃ i, getBeaconProposerIndex t = .ok i ∧
    SignedBy config t DOMAIN_RANDAO none [i] (getCurrentEpoch t) signed.message.body.randaoReveal
  /-- Lighthouse takes the key for both headers from the first one. -/
  proposerSlashings : ∀ s ∈ signed.message.body.proposerSlashings.data.toList, ∃ proposer,
    getValidator t s.signedHeader1.message.proposerIndex = .ok proposer ∧
    checkHeaderSignature config .bls t proposer.pubkey s.signedHeader1 = .ok () ∧
    checkHeaderSignature config .bls t proposer.pubkey s.signedHeader2 = .ok ()
  /-- Only the signature: the order of the indices is checked with the slashing. -/
  attesterSlashings : ∀ s ∈ signed.message.body.attesterSlashings.data.toList, ∀ a ∈ [s.attestation1, s.attestation2],
    SignedBy config t DOMAIN_BEACON_ATTESTER (some a.data.target.epoch) a.attestingIndices.data.toList a.data a.signature
  /-- From Gloas the type of the spec has no limit for the attesters, and the spec checks their number with the signature.
  Lighthouse cannot build the list of more. -/
  attestations : ∀ a ∈ signed.message.body.attestations.data.toList, Countable t a → ∃ indexed,
    getIndexedAttestation t a = .ok indexed ∧
    indexed.attestingIndices.data.toList.length ≤ maxAttesters Preset.mainnet f.fork ∧
    SignedBy config t DOMAIN_BEACON_ATTESTER (some indexed.data.target.epoch) indexed.attestingIndices.data.toList
      indexed.data indexed.signature
  exits : ∀ e ∈ signed.message.body.voluntaryExits.data.toList, ∃ validator domain r,
    getValidator t e.message.validatorIndex = .ok validator ∧
    voluntaryExitDomain config t e.message.epoch = .ok domain ∧
    computeSigningRoot e.message domain = .ok r ∧
    SignatureChecks.bls.verify validator.pubkey (bytesOfVector r) e.signature = true
  changes : ∀ capella, ∀ c ∈ (signed.message.body.blsToExecutionChanges capella).data.toList, ∃ domain r,
    computeDomain config DOMAIN_BLS_TO_EXECUTION_CHANGE (genesisValidatorsRoot := t.genesisValidatorsRoot) = .ok domain ∧
    computeSigningRoot c.message domain = .ok r ∧
    SignatureChecks.bls.verify c.message.fromBlsPubkey (bytesOfVector r) c.signature = true
  /-- The bulk check takes the root of the parent from the block. The header check says that it is the one of the state. -/
  sync : ∃ keys domain r,
    syncParticipantPubkeys (t.currentSyncCommittee f.altair).value (signed.message.body.syncAggregate f.altair).syncCommitteeBits =
      .ok keys ∧
    getDomain config t DOMAIN_SYNC_COMMITTEE (some (computeEpochAtSlot Preset.mainnet (saturatingSub t.slot 1))) =
      .ok domain ∧
    computeSigningRoot signed.message.parentRoot domain = .ok r ∧
    syncAggregateVerify .bls keys (bytesOfVector r) (signed.message.body.syncAggregate f.altair).syncCommitteeSignature = true
  /-- A proposer that builds its own payload does not sign the bid. The bid can be for another slot: the block is then not
  valid, but the bulk check does not see it. -/
  bid : ∀ gloas, (signed.message.body.signedExecutionPayloadBid gloas).message.builderIndex ≠ BUILDER_INDEX_SELF_BUILD →
    ∃ builder domain r,
      getBuilder t gloas (signed.message.body.signedExecutionPayloadBid gloas).message.builderIndex = .ok builder ∧
      scheduledDomain config t DOMAIN_BEACON_BUILDER (signed.message.body.signedExecutionPayloadBid gloas).message.slot = .ok domain ∧
      computeSigningRoot (signed.message.body.signedExecutionPayloadBid gloas).message domain = .ok r ∧
      SignatureChecks.bls.verify builder.pubkey (bytesOfVector r) (signed.message.body.signedExecutionPayloadBid gloas).signature = true
  payloadAttestations : ∀ gloas, ∀ a ∈ (signed.message.body.payloadAttestations gloas).data.toList, ∃ indexed keys domain r,
    getIndexedPayloadAttestation config t gloas a = .ok indexed ∧
    indexed.attestingIndices.data.toList.mapM (fun i => (·.pubkey) <$> getValidator t i) = .ok keys ∧
    scheduledDomain config t DOMAIN_PTC_ATTESTER indexed.data.slot = .ok domain ∧
    computeSigningRoot indexed.data domain = .ok r ∧
    SignatureChecks.bls.fastAggregateVerify keys.toArray (bytesOfVector r) indexed.signature = true

/-- Each signature of the block is good, and the block names the proposer of the slot. -/
structure BlockSigned (config : Config) (t : BeaconState Preset.mainnet f.fork)
    (signed : SignedBeaconBlock Preset.mainnet f.fork) : Prop extends BodySigned config t signed where
  proposer : getBeaconProposerIndex t = .ok signed.message.proposerIndex
  block : checkBlockSignature true config .bls t signed = .ok ()

/-- The block root of the slot before is the root of the latest header. `process_slots` writes it there. -/
def ParentRooted (t : BeaconState Preset.mainnet f.fork) : Prop :=
  ∀ r, hashTreeRoot t.latestBlockHeader = .ok r → t.latestBlockHeader.slot < t.slot →
    getBlockRootAtSlot t (saturatingSub t.slot 1) = .ok r

/-- Two states with the same answer to each question of `BlockSigned`, for the operations after the parent payload.
The keys can only grow in number; in a block they stay the same, as the deposits wait in a queue. -/
structure SameSigners (config : Config) (s t : BeaconState Preset.mainnet f.fork) : Prop where
  slot : t.slot = s.slot
  genesis : t.genesisValidatorsRoot = s.genesisValidatorsRoot
  versions : t.forkVersions = s.forkVersions
  keys : t.validators.data.map (·.pubkey) = s.validators.data.map (·.pubkey)
  proposer : getBeaconProposerIndex t = getBeaconProposerIndex s
  committee : t.currentSyncCommittee f.altair = s.currentSyncCommittee f.altair
  root : getBlockRootAtSlot t (saturatingSub t.slot 1) = getBlockRootAtSlot s (saturatingSub s.slot 1)
  /-- A builder of `s` has the same key in `t`. -/
  builders : ∀ gloas i b, getBuilder s gloas i = .ok b → ∃ b', getBuilder t gloas i = .ok b' ∧ b'.pubkey = b.pubkey
  countable : ∀ a, Countable t a ↔ Countable s a
  indexed : ∀ a, Countable s a → getIndexedAttestation t a = getIndexedAttestation s a
  payloadIndexed : ∀ gloas a, getIndexedPayloadAttestation config t gloas a = getIndexedPayloadAttestation config s gloas a

/-- The bulk check, as `per_block_processing` calls it. -/
noncomputable abbrev verifyAll (v : View f) (block : BlockOf f) (ctxt : state_processing.consensus_context.ConsensusContext)
    (spec : types.core.chain_spec.ChainSpec) :=
  state_processing.per_block_processing.block_signature_verifier.BlockSignatureVerifier.verify_entire_block
    state_processing.per_block_processing.per_block_processing.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
    (BuiltinClone state_processing.per_block_processing.per_block_processing.closure)
    state_processing.per_block_processing.per_block_processing.closure_1.Insts.CoreOpsFunctionFnTupleGenericPublicKeyBytesPublicKeyOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
    v.state v.state () block.signed ctxt spec

/-- The bulk check without the signature of the block, for a block from gossip, where that one is checked before. The import
calls the two parts itself. -/
noncomputable def verifyBody (v : View f) (block : BlockOf f) (ctxt : state_processing.consensus_context.ConsensusContext)
    (spec : types.core.chain_spec.ChainSpec) := do
  let verifier ← state_processing.per_block_processing.block_signature_verifier.BlockSignatureVerifier.new
    state_processing.per_block_processing.per_block_processing.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
    (BuiltinClone state_processing.per_block_processing.per_block_processing.closure)
    state_processing.per_block_processing.per_block_processing.closure_1.Insts.CoreOpsFunctionFnTupleGenericPublicKeyBytesPublicKeyOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
    v.state v.state () spec
  let (r, verifier, ctxt) ←
    state_processing.per_block_processing.block_signature_verifier.BlockSignatureVerifier.include_all_signatures_except_proposal
      state_processing.per_block_processing.per_block_processing.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
      (BuiltinClone state_processing.per_block_processing.per_block_processing.closure)
      state_processing.per_block_processing.per_block_processing.closure_1.Insts.CoreOpsFunctionFnTupleGenericPublicKeyBytesPublicKeyOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
      verifier block.signed ctxt
  match r with
  | .Ok () => do
    let r ← state_processing.per_block_processing.block_signature_verifier.BlockSignatureVerifier.verify
      state_processing.per_block_processing.per_block_processing.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
      (BuiltinClone state_processing.per_block_processing.per_block_processing.closure)
      state_processing.per_block_processing.per_block_processing.closure_1.Insts.CoreOpsFunctionFnTupleGenericPublicKeyBytesPublicKeyOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
      verifier
    ok (r, ctxt)
  | .Err e => ok (.Err e, ctxt)

/-- What the bulk check needs of the state of Lighthouse. It is less than `BlockReadyStart`: the import runs the check on a
state that is not ready for the block. There the key cache can lag behind the registry, and the total balance can be missing. -/
structure SignReady (v : View f) : Prop where
  caches : CachesOk v
  /-- With no committees Lighthouse returns an error for a good attestation. `BlockReadyStart` does not give them. -/
  previous : CommitteesBuilt v .Previous
  current : CommitteesBuilt v .Current

/-- What the bulk check needs of the state of the spec, the block and the configuration: a small part of `BlockNeeds`. -/
structure SignNeeds (config : Config) (t : BeaconState Preset.mainnet f.fork) (block : BlockOf f) : Prop where
  body : BodyShaped block.message.body
  /-- Lighthouse reads the schedule for the type of the block. -/
  schedule : config.consensusForkAtEpoch (getCurrentEpoch t) = f.fork
  versionsOk : Signatures.VersionsOk config t
  syncKeys : Signatures.SyncKeysOk (t.currentSyncCommittee f.altair).value
  roots : RootsDiffer (block.message.body.attestations.map AttestationOf.abs)
  payloadRoots : RootsDiffer (block.message.body.payloadVotes.map payloadAttestation)

theorem _root_.LeanLh.Refines.BlockReadyStart.sign {v : View f} (start : BlockReadyStart v)
    (previous : CommitteesBuilt v .Previous) (current : CommitteesBuilt v .Current) : SignReady v :=
  ⟨start.caches, previous, current⟩

/-- The state after the payload of the parent has a `BlockState` too. -/
theorem _root_.LeanLh.Refines.BlockState.sign {t : BeaconState Preset.mainnet f.fork} (state : BlockState config t)
    {block : BlockOf f} (body : BodyShaped block.message.body)
    (roots : RootsDiffer (block.message.body.attestations.map AttestationOf.abs))
    (payloadRoots : RootsDiffer (block.message.body.payloadVotes.map payloadAttestation)) : SignNeeds config t block :=
  ⟨body, state.votes.schedule, state.versions, state.syncKeys, roots, payloadRoots⟩

theorem _root_.LeanLh.Refines.BlockNeeds.sign {v : View f} {block : BlockOf f} (needs : BlockNeeds config v block) :
    SignNeeds config v.abs block :=
  needs.state.sign needs.body needs.roots needs.payloadRoots

/-- What a context knows after the bulk check, or before it: each fact is about the state `v` and the block. -/
structure KnownContext (spec : types.core.chain_spec.ChainSpec) (v : View f) (block : BlockOf f)
    (ctxt : state_processing.consensus_context.ConsensusContext) : Prop where
  context : ContextOk v ctxt
  root : ∀ r, ctxt.current_block_root = some r → treeRoot block.message.abs = ok r
  attestations : IndexedOk v ctxt block.message.body.attestations
  payloadAttestations : PayloadIndexedOk spec v ctxt block.message.body.payloadVotes

end LeanLh.Refines.Bulk
