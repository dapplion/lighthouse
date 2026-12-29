module

public import LeanLh.Refines.Balances
public import LeanLh.Refines.Epochs
public import LeanLh.Refines.Compare
public import LeanLh.Refines.Block
public import LeanLh.Refines.Registry.Ready
public import LeanLh.Refines.Operations.Defs
public import LeanLh.Refines.Slots.Defs
public import EthLib.Consensus.Proofs.ForkSchedule

/-!
# The payload of a block: conditions, and what a step keeps
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry

variable {fork : Base.Fork}

/-! ## Conditions on the configuration -/

/-- The time of a slot fits in 64 bits in milliseconds, and a slot is a whole number of seconds.

The spec computes in milliseconds and Lighthouse in seconds. A slot of mainnet has 12000 milliseconds. -/
structure SlotTimeFits (config : Config) (genesisTime : UInt64) (slot : Consensus.Slot) : Prop where
  seconds : 1000 ∣ config.SLOT_DURATION_MS.toNat
  fits : 1000 * genesisTime.toNat + slot.toNat * config.SLOT_DURATION_MS.toNat < 2 ^ 64

/-- The blob schedule is valid, and Fulu has started.

Two entries with the same epoch would make the limit depend on their order. Lighthouse reads the schedule
only from the fork epoch of Fulu, and the spec for each state of Fulu. -/
structure BlobsFit (config : Config) (epoch : Epoch) : Prop where
  valid : config.blobScheduleValid Preset.mainnet = true
  started : config.FULU_FORK_EPOCH ≤ epoch

/-! ## Conditions on the state -/

/-- The queue of the withdrawals of builders has a place for one more.

The queue of the spec has no limit. The one of Lighthouse holds as many entries as a `usize` can count. -/
def BuilderQueueRoom (t : BeaconState Preset.mainnet fork) (gloas : .glamsterdam ≤ fork) : Prop :=
  (t.builderPendingWithdrawals gloas).data.size + 1 < 2 ^ 64

/-- The latest bid is the bid of the latest block.

Lighthouse takes the slot of the parent from the bid, and the spec from the header. Each block of Gloas
writes its slot to both, and so does the upgrade to Gloas: `BidAtHeader` in `Spec/BidOfLatestBlock.lean`. -/
def BidOfLatestBlock (t : BeaconState Preset.mainnet fork) (gloas : .glamsterdam ≤ fork) : Prop :=
  (t.latestExecutionPayloadBid gloas).slot = t.latestBlockHeader.slot

/-! ## Signatures -/

/-- The checks of the spec for the choice of Lighthouse to verify signatures, or to leave them to the caller. -/
def checksOf : state_processing.per_block_processing.VerifySignatures → SignatureChecks
  | .True => .bls
  | .False => .acceptAll

/-- The fork version of a state is the one of the schedule at its epoch.

Lighthouse takes the version for the signature of a bid from the schedule, and the spec from the state. The
upgrade to a fork writes the version of the schedule to the state. The area `Signatures` has the same condition. -/
def VersionsFit (config : Config) (t : BeaconState Preset.mainnet fork) : Prop :=
  t.forkVersions.versionAt (getCurrentEpoch t) = config.computeForkVersion (getCurrentEpoch t)

/-! ## Parts of functions of the spec -/

/-- `processExecutionPayload` before the call of the execution engine. -/
def checkExecutionPayload (config : Config) (t : BeaconState Preset.mainnet fork)
    (body : BeaconBlockBody Preset.mainnet fork) (bellatrix : .bellatrix ≤ fork ∧ fork < .glamsterdam) :
    Except TransitionError Unit := do
  let payload := body.executionPayload bellatrix
  let latest := t.latestExecutionPayloadHeader bellatrix
  ensure ((.shapella ≤ fork ∨ isMergeTransitionComplete t bellatrix = true) → payload.parentHash = latest.blockHash)
    (.wrongPayloadParentHash payload.parentHash latest.blockHash)
  let mix ← liftAccessor (getRandaoMix t (getCurrentEpoch t))
  ensure (payload.prevRandao = mix) (.wrongPayloadRandao payload.prevRandao mix)
  let time ← liftAccessor (liftArith (computeTimeAtSlot config t.genesisTime t.slot))
  ensure (payload.timestamp = time) (.wrongPayloadTimestamp payload.timestamp time)
  ensure ((body.blobCommitments bellatrix).size ≤ (maxBlobsPerBlock config t).toNat)
    (.tooManyBlobCommitments (body.blobCommitments bellatrix).size (maxBlobsPerBlock config t).toNat)

/-- The answer of the execution engine to the payload of a block.

Lighthouse asks the engine outside of the state transition. The answer reads the state only for the parent
root of the latest header: see `engineAccepts_congr`. -/
def EngineAccepts (engine : ExecutionEngine Preset.mainnet fork) (t : BeaconState Preset.mainnet fork)
    (body : BeaconBlockBody Preset.mainnet fork) (bellatrix : .bellatrix ≤ fork ∧ fork < .glamsterdam) : Prop :=
  engine.verifyAndNotifyNewPayload (body.newPayloadRequest t bellatrix) = .ok true

/-- The limits of `applyParentExecutionPayload` on the lists of requests. -/
def checkRequestCounts (requests : ExecutionRequests Preset.mainnet fork) (gloas : .glamsterdam ≤ fork) :
    Except TransitionError Unit := do
  checkCount requests.withdrawals.data.size Preset.mainnet.MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD
  checkCount requests.consolidations.data.size Preset.mainnet.MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD
  checkCount (requests.builderDeposits gloas).data.size Preset.mainnet.MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD
  checkCount (requests.builderExits gloas).data.size Preset.mainnet.MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD

/-! ## The requests of the parent -/

/-- What the requests of the payload of the parent need, besides `RequestsReady`.

The pending deposits and the builders have no limit in the spec, and Lighthouse stops at `usize::MAX`. A
request to consolidate can add one pending deposit. -/
structure RequestsFit (config : Config) (v : View .gloas)
    (requests : types.execution.execution_requests.ExecutionRequestsGloas) : Prop where
  delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0
  deposits : v.pending_deposits.vals.length + requests.deposits.vec.val.length +
    requests.consolidations.vec.val.length < 2 ^ 63
  builders : v.extra.builders.vals.length + requests.builder_deposits.vec.val.length < 2 ^ 63

/-! ## What a step keeps -/

/-- What `process_execution_payload` leaves as it was: every field but the header. -/
def PayloadKeep (v w : View .fulu) : Prop := ∃ header, w = { v with extra := header }

/-- What `process_execution_payload_bid` leaves as it was. The new bid has the slot of the state. -/
structure BidKeep (v w : View .gloas) (bid : types.execution.execution_payload_bid.ExecutionPayloadBid) : Prop where
  same : ∃ payments, w = { v with
    extra := { v.extra with builder_pending_payments := payments, latest_execution_payload_bid := bid } }
  slot : bid.slot = v.slot

/-- What the payment of a builder leaves as it was. -/
def SettleKeep (v w : View .gloas) : Prop := ∃ payments queue, w = { v with
  extra := { v.extra with builder_pending_payments := payments, builder_pending_withdrawals := queue } }

/-- What the payload of the parent leaves as it was: every field that is not named here. The slot, the
latest header, the latest bid, the mixes and the lookahead stay. The requests can run again after it. -/
structure ParentKeep (v w : View .gloas) : Prop where
  same : ∃ validators balances exitBalance exitEpoch consolidationBalance consolidationEpoch deposits partials
      consolidations exitCache builders payments queue availability hash,
    w = { v with
      validators := validators, balances := balances, exit_balance_to_consume := exitBalance,
      earliest_exit_epoch := exitEpoch, consolidation_balance_to_consume := consolidationBalance,
      earliest_consolidation_epoch := consolidationEpoch, pending_deposits := deposits,
      pending_partial_withdrawals := partials, pending_consolidations := consolidations,
      exit_cache := exitCache,
      extra := { v.extra with
        builders := builders, builder_pending_payments := payments, builder_pending_withdrawals := queue,
        execution_payload_availability := availability, latest_block_hash := hash } }
  ready : RequestsReady w
  bits : AvailabilityShaped w

/-- A write to a field of Gloas alone keeps what the requests need. -/
theorem requestsReady_with_extra {v : View .gloas} (h : RequestsReady v) (x) :
    RequestsReady { v with extra := x } :=
  ⟨h.registry.with_extra _, h.cached, h.queues⟩

theorem PayloadKeep.caches {v w : View .fulu} (h : PayloadKeep v w) (caches : CachesOk v) : CachesOk w := by
  obtain ⟨_, rfl⟩ := h; exact caches.with_extra _

theorem PayloadKeep.ready {v w : View .fulu} (h : PayloadKeep v w) (ready : BlockReady v) : BlockReady w := by
  obtain ⟨_, rfl⟩ := h; exact ready.with_extra _

theorem BidKeep.caches {v w : View .gloas} {bid} (h : BidKeep v w bid) (caches : CachesOk v) : CachesOk w := by
  obtain ⟨⟨_, rfl⟩, _⟩ := h; exact caches.with_extra _

theorem BidKeep.ready {v w : View .gloas} {bid} (h : BidKeep v w bid) (ready : BlockReady v) : BlockReady w := by
  obtain ⟨⟨_, rfl⟩, _⟩ := h; exact ready.with_extra _

theorem SettleKeep.caches {v w : View .gloas} (h : SettleKeep v w) (caches : CachesOk v) : CachesOk w := by
  obtain ⟨_, _, rfl⟩ := h; exact caches.with_extra _

theorem SettleKeep.ready {v w : View .gloas} (h : SettleKeep v w) (ready : BlockReady v) : BlockReady w := by
  obtain ⟨_, _, rfl⟩ := h; exact ready.with_extra _

theorem SettleKeep.requests {v w : View .gloas} (h : SettleKeep v w) (ready : RequestsReady v) :
    RequestsReady w := by
  obtain ⟨_, _, rfl⟩ := h; exact requestsReady_with_extra ready _

theorem ParentKeep.refl {v : View .gloas} (ready : RequestsReady v) (bits : AvailabilityShaped v) : ParentKeep v v :=
  ⟨⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, rfl⟩, ready, bits⟩

/-- The requests do not write the progressive balances or the slashings cache. -/
theorem ParentKeep.cachesReady {v w : View .gloas} (h : ParentKeep v w) (ready : CachesReady v) : CachesReady w := by
  obtain ⟨⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, rfl⟩, _, _⟩ := h
  exact ready.congr rfl rfl rfl rfl rfl

/-- When all caches of a block are there before the payload of the parent, they are there after it. -/
theorem ParentKeep.blockReady {v w : View .gloas} (h : ParentKeep v w) (ready : BlockReady v) : BlockReady w :=
  .of_registry h.ready.registry (h.cachesReady ready.ready)

end LeanLh.Refines
