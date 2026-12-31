module

public import LeanLh.Refines.Slots.Keep
public import LeanLh.Refines.Payload.Defs
public import LeanLh.Refines.Attestations.Defs
public import LeanLh.Refines.Withdrawals.Defs
public import LeanLh.Refines.Signatures.SyncKeys
public import LeanLh.Spec.DepositsEnded
public import LeanLh.Refines.Signatures.ForkAt
public import LeanLh.Spec.PendingSum

/-!
# One block: the conditions, and what it keeps

`BlockReadyStart v` is about the caches of Lighthouse, and `build_caches` gives it. `BlockNeeds` is about the state of
the spec, the block and the configuration. `BodyShaped` is what the spec's types of a decoded body say and the model of a
bitfield does not.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {f : Live}

theorem GloasShaped.sized {v : View f} (shaped : GloasShaped v) : AvailabilitySized v := by
  cases f with
  | fulu => trivial
  | gloas => exact shaped.1

namespace BodyOf

def sync : {f : Live} → BodyOf f → types.sync_committee.sync_aggregate.SyncAggregate
  | .fulu, b => types.block.beacon_block_body.BeaconBlockBodyFulu.sync_aggregate b
  | .gloas, b => types.block.beacon_block_body.BeaconBlockBodyGloas.sync_aggregate b

/-- The payload attestations. Fulu has none. -/
def payloadVotes : {f : Live} → BodyOf f → List types.attestation.payload_attestation.PayloadAttestation
  | .fulu, _ => []
  | .gloas, b => b.payload_attestations.vec.val

end BodyOf

/-- The bitfields of a decoded body have the lengths of the spec's types. An attestation has at most 131072 aggregation bits. -/
structure BodyShaped (body : BodyOf f) : Prop where
  attestations : ∀ a ∈ body.attestations, a.Sized
  /-- One bit for each member of the sync committee. -/
  sync : body.sync.sync_committee_bits.bits.length = 512
  /-- One bit for each member of the committee for the payloads. -/
  payloadVotes : ∀ a ∈ body.payloadVotes, a.aggregation_bits.bits.length = 512

/-- What only the payload of the block needs at Fulu. -/
structure FuluNeeds (config : Config) (v : View .fulu) (body : BodyOf .fulu) : Prop where
  /-- Lighthouse counts the time of a slot in seconds, and the spec in milliseconds. -/
  time : SlotTimeFits config v.abs.genesisTime v.abs.slot
  /-- Lighthouse compares the roots of two lists of withdrawals, and the spec compares the lists. -/
  withdrawals : WithdrawalsBound v.abs (StateAbs.withdrawals body.execution_payload.execution_payload.withdrawals)

/-- What only the payloads of Gloas need. -/
structure GloasNeeds (config : Config) (v : View .gloas) (body : BodyOf .gloas) : Prop where
  /-- Lighthouse reads the slot of the parent block from the latest bid, and the spec from the latest header. -/
  parent : BidOfLatestBlock v.abs (by decide)
  /-- The queue of payments to builders has no limit in the spec. Lighthouse stops at `usize::MAX`. -/
  room : BuilderQueueRoom v.abs (by decide)
  /-- The pending deposits and the builders have no limit in the spec. Lighthouse stops at `usize::MAX`. -/
  requests : RequestsFit config v body.parent_execution_requests

/-- What the block needs of one fork. -/
def ForkNeeds (config : Config) : {f : Live} → View f → BodyOf f → Prop
  | .fulu, v, body => FuluNeeds config v body
  | .gloas, v, body => GloasNeeds config v body

/-- What one block needs of the state of the spec, the block and the configuration. -/
structure BlockNeeds (config : Config) (v : View f) (block : BlockOf f) : Prop where
  /-- The lengths of the bitfields that the spec's types give. The model of a bitfield keeps no length. -/
  body : BodyShaped block.message.body
  /-- The slot is far from `2^64`, the fork is the one of the schedule, no effective balance is above 2048 ETH, and their
  sum is less than `2^64` Gwei. Lighthouse reads the schedule for the fork, has a table of rewards up to 2048 ETH, and
  adds the balances in 64 bits. -/
  votes : VotesFit config v.abs
  /-- Each epoch around the slot has an active validator, and at most `2^24`. Lighthouse returns an error for others. -/
  registry : RegistryFits v.abs
  /-- One balance, flag and score for each validator, and no key twice. Lighthouse finds a validator by its key. -/
  shaped : RegistryShaped v.abs f.altair
  /-- The state has the fork versions of the schedule for the current and the previous epoch. Lighthouse takes the version
  for some signatures from the schedule, and the spec from the state. -/
  versionsOk : Signatures.VersionsOk config v.abs
  /-- Two entries of the blob schedule with one epoch would make the limit depend on their order. -/
  blobs : BlobsFit config (getCurrentEpoch v.abs)
  /-- The pending partial withdrawals and consolidations are within their limits. At Fulu the types give it. At Gloas the
  lists have no limit in the type. -/
  queues : ∀ electra, QueuesFit v.abs electra
  /-- Lighthouse rejects a partial withdrawal for a validator without an address, and the spec does not. -/
  partials : PartialsHaveAddress v.abs
  /-- The pending partial withdrawals of one validator sum to less than `2^64`. If that sum overflows, Lighthouse accepts
  a voluntary exit and the spec does not. -/
  pending : PendingFits v.abs f.electra
  /-- 256 on mainnet. With 0 an exit epoch could be `FAR_FUTURE_EPOCH`, which means that the validator does not exit. -/
  delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0
  /-- The deposits of the eth1 chain have ended, as on mainnet. -/
  deposits : LeanLh.Spec.DepositsEnded v.abs
  /-- Lighthouse always adds the keys of the signers. The spec uses the aggregate key when most of them sign. -/
  syncKeys : Signatures.SyncKeysOk (v.abs.currentSyncCommittee f.altair).value
  /-- Lighthouse finds an indexed attestation by its root. Two attestations with one root are a collision of SHA-256. -/
  roots : RootsDiffer (block.message.body.attestations.map AttestationOf.abs)
  payloadRoots : RootsDiffer (block.message.body.payloadVotes.map payloadAttestation)
  fork : ForkNeeds config v block.message.body

/-- What the caches of Lighthouse need to be before a block. `build_caches` gives it. -/
structure BlockReadyStart (v : View f) : Prop where
  caches : CachesOk v
  bits : BitsShaped v
  total : TotalBuilt v
  /-- If the totals of the progressive balances are built, they are for the current epoch. -/
  progressive : ProgressiveCurrent v
  /-- At Gloas the key cache has every validator. The requests of the parent payload read it before the block fills it, and they
  skip a key that it does not have: see `pubkey_cache_needed`. At Fulu the block fills it before it reads it. -/
  cached : f = .gloas → PubkeysBuilt v

/-- The context that `ConsensusContext::new` makes for the slot of the state: nothing is known yet. -/
structure FreshContext (v : View f) (ctxt : state_processing.consensus_context.ConsensusContext) : Prop where
  context : ContextOk v ctxt
  proposer : ctxt.proposer_index = none
  root : ctxt.current_block_root = none
  attestations : ctxt.indexed_attestations.entries = []
  payloadAttestations : ctxt.indexed_payload_attestations.entries = []

/-- What a block gives back: the state is again a good first state. -/
structure BlockKeep (w : View f) : Prop where
  caches : CachesOk w
  bits : BitsShaped w
  total : TotalFresh w
  slashings : SlashingsBuilt w
  progressive : ProgressiveCurrent w
  pubkeys : PubkeysBuilt w

/-- What the caches of a state need, for a block after any slots. It is `SlotsKeep` for every limit. A block gives it, and a state
with empty caches has it, but for the slashings cache at Gloas. -/
structure StateKeep (w : View f) : Prop where
  caches : CachesOk w
  bits : BitsShaped w
  total : TotalFresh w
  progressive : ProgressiveCurrent w
  slashings : f = .gloas → SlashingsBuilt w

theorem BlockKeep.state {w : View f} (h : BlockKeep w) : StateKeep w :=
  ⟨h.caches, h.bits, h.total, h.progressive, fun _ => h.slashings⟩

theorem StateKeep.before {w : View f} (h : StateKeep w) (limit : Nat) : SlotsKeep limit w :=
  ⟨h.caches, h.bits, h.total, h.progressive, fun gloas _ => h.slashings gloas⟩

/-- The block of the spec on a state at its slot: the signature of the proposer, then the block.

The engine accepts each payload. Lighthouse asks its engine outside of this function: see `processExecutionPayload_iff`.
The root of the state after the block is compared by the caller. -/
def blockOnState (config : Config) (t : BeaconState Preset.mainnet f.fork) (block : BlockOf f) :
    Except TransitionError (BeaconState Preset.mainnet f.fork) := do
  checkBlockSignature true config .bls t block.abs
  processBlock config .bls (.constant true) t block.abs.message

/-- With the state root, it is the spec's `applySignedBlock`. -/
theorem applySignedBlock_eq (config : Config) (t : BeaconState Preset.mainnet f.fork) (block : BlockOf f) :
    applySignedBlock config .bls (.constant true) t block.abs true = (do
      let after ← blockOnState config t block
      checkStateRoot true after block.abs.message
      return after) := by
  simp only [applySignedBlock, blockOnState, bind_assoc]

end LeanLh.Refines
