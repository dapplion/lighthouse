module

public import LeanLh.Spec.DepositsEnded
public import LeanLh.Refines.Slots.BlockDefs
public import LeanLh.Refines.Final.Registry
public import LeanLh.Refines.Final.Schedule
public import LeanLh.Spec.TransitionKeeps
public import LeanLh.Spec.NotGloasWalk
public import LeanLh.Spec.CarriedFacts

/-!
# The state transition: what a chain keeps, and what one transition assumes

`ChainState` is what one state of a chain hands to the next: the caches of Lighthouse agree with the state, and the
facts about the spec state that the proof of each step uses. The final theorem takes it for the state before a block,
and gives it back for the state after.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs LeanLh.Spec lean_entry

/-- The conditions on the configuration. The one of mainnet has them.

`budget` bounds the stake, and `scoreBound` the inactivity scores. -/
structure ConfigReady (config : Config) (budget scoreBound : Nat) : Prop where
  /-- The constants of rewards, ejections and exits. -/
  constants : SinglePass.ConfigReady config budget scoreBound
  ordered : config.ForkEpochsOrdered
  /-- With two forks in one epoch, the epoch before an upgrade would have an older version than the state says. -/
  electra : config.ELECTRA_FORK_EPOCH < config.FULU_FORK_EPOCH
  apart : config.FULU_FORK_EPOCH < config.GLOAS_FORK_EPOCH
  schedule : config.blobScheduleValid Preset.mainnet = true
  electraBlobs : config.MAX_BLOBS_PER_BLOCK_ELECTRA ≤ Preset.mainnet.MAX_BLOB_COMMITMENTS_PER_BLOCK
  /-- Lighthouse counts the time of a slot in seconds. -/
  seconds : 1000 ∣ config.SLOT_DURATION_MS.toNat

/-- The facts about the spec state that one state of a chain hands to the next. -/
structure ChainSpecState (config : Config) (s : ForkedBeaconState Preset.mainnet) : Prop where
  /-- Fulu has started. -/
  started : config.FULU_FORK_EPOCH.toNat ≤ (getCurrentEpoch s.state).toNat
  previous : PreviousActive s.state
  carried : Carried s
  tracks : ForkTracks config s
  facts : CarriedFacts config s
  /-- The deposits of the eth1 chain have ended, as on mainnet. Each later state keeps it. -/
  deposits : DepositsEnded s.state

/-- What one state of a chain hands to the next.

`keep`: the caches of Lighthouse are right where they are built. A Fulu state with empty caches has it. A Gloas state also needs the
cache of the slashed validators: the epoch transition of Gloas returns an error without it, and the latest block builds it. -/
structure ChainState (config : Config) (x : AnyView) : Prop where
  keep : StateKeep x.view
  spec : ChainSpecState config x.forked

/-- The same for the slots up to `limit` only. -/
structure SlotsState (config : Config) (limit : Nat) (x : AnyView) : Prop where
  keep : SlotsKeep limit x.view
  spec : ChainSpecState config x.forked

theorem ChainState.before {config : Config} {x : AnyView} (state : ChainState config x) (limit : Nat) : SlotsState config limit x :=
  ⟨state.keep.before limit, state.spec⟩

/-- What each epoch end on the way to the slot `limit` assumes of the spec state, as in the theorem for Silver.

`c` is the state at the end of an epoch. Nothing is assumed about who votes, or that some validator is active: with no
validator to draw, the code and the spec both reject. -/
def Supplies (config : Config) (budget scoreBound : Nat) (s : ForkedBeaconState Preset.mainnet) (limit : Nat) : Prop :=
  ∀ m f w (c : BeaconState Preset.mainnet f) (altair : .altair ≤ f),
    advanceSlotsAcross config .bls m s = .ok ⟨f, w⟩ → processSlot w = .ok c →
    (c.slot.toNat + 1) % 32 = 0 → c.slot.toNat < limit →
    ∃ bound, EpochSupply config budget scoreBound bound c altair

/-- What the slots up to `slot` assume of the state `s` before them. -/
structure SlotsNeeds (config : Config) (budget scoreBound : Nat) (s : ForkedBeaconState Preset.mainnet) (slot : Consensus.Slot) :
    Prop where
  /-- The time does not reach the end of 64 bits. -/
  early : slot.toNat < 2 ^ 61
  time : 1000 * s.state.genesisTime.toNat + slot.toNat * config.SLOT_DURATION_MS.toNat < 2 ^ 64
  /-- The proof stops before Heze. -/
  heze : slot.toNat < config.HEZE_FORK_EPOCH.toNat * 32
  /-- Lighthouse shuffles at most `2^24` validators. -/
  few : registryLoad s.state ≤ 2 ^ 24
  supplies : Supplies config budget scoreBound s slot.toNat

/-- What a decoded block says of itself: lengths that the Rust types give, and no collision of SHA-256.

`t` is the state after the slots before the block. -/
structure BlockWellFormed (config : Config) {f : Live} (t : BeaconState Preset.mainnet f.fork) (block : BlockOf f) : Prop where
  body : BodyShaped block.message.body
  /-- Lighthouse finds an indexed attestation by its root. -/
  roots : RootsDiffer (block.message.body.attestations.map AttestationOf.abs)
  payloadRoots : RootsDiffer (block.message.body.payloadVotes.map payloadAttestation)
  /-- At Fulu Lighthouse compares the roots of two lists of withdrawals, and the spec compares the lists. At Gloas the
  lists of requests are short. -/
  fork : match f, t, block with
    | .fulu, t, block => WithdrawalsBound t
        (StateAbs.withdrawals block.message.body.execution_payload.execution_payload.withdrawals)
    | .gloas, t, block => (t.builders (by decide)).data.size ≤ 2 ^ 40 ∧
        block.message.body.parent_execution_requests.deposits.vec.val.length < 2 ^ 60 ∧
        block.message.body.parent_execution_requests.consolidations.vec.val.length < 2 ^ 60 ∧
        block.message.body.parent_execution_requests.builder_deposits.vec.val.length < 2 ^ 60

/-- The spec's transition for a block, with an execution engine that accepts the payload.

Lighthouse asks the engine outside of the state transition: see `processExecutionPayload_iff`. -/
def specTransition (config : Config) (x : AnyView) {f : Live} (block : BlockOf f) :
    Except TransitionError (BeaconState Preset.mainnet f.fork) :=
  stateTransitionAcross config .bls (.constant true) x.forked block.abs true

end LeanLh.Refines
