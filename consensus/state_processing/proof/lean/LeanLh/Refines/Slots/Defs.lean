module

public import LeanLh.Refines.Committees.Basics
public import LeanLh.Refines.Run
public import EthLib.Consensus.Transition.ForkBoundary
public import EthLib.Consensus.Proofs.ForkSchedule

/-!
# Slots: the definitions

- `AnyView` is a view of either fork, as one slot can change the fork.
- `cacheSlot` is the spec's `processSlot` without the availability of the next payload.
- `OnSchedule` says that the fork of the state is the one of the schedule, and that Heze is not reached.
- `UpgradeNeeds` and `SlotNeeds` are the conditions of the theorems.
- `SlotKeep` is what one slot gives to the next step.
- `advanceStates` is the loop of `complete_state_advance`.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry

variable {fork : Base.Fork} {f : Live}

/-- A view of a state of either fork. -/
structure AnyView where
  live : Live
  view : View live

/-- The Rust state. -/
def AnyView.state (x : AnyView) : types.state.beacon_state.BeaconState := x.view.state

/-- The spec state with its fork. -/
def AnyView.forked (x : AnyView) : ForkedBeaconState Preset.mainnet := ⟨x.live.fork, x.view.abs⟩

/-- The spec's `processSlot` without the availability of the next payload, which Lighthouse writes later. -/
def cacheSlot (state : BeaconState Preset.mainnet fork) : Except TransitionError (BeaconState Preset.mainnet fork) := do
  let stateRoot ← liftSsz (SszType.hashTreeRoot state)
  let stateRoots ← liftAccessor (writeCircularRooted state.stateRoots state.slot stateRoot)
  let state := { state with stateRoots }
  let header := state.latestBlockHeader
  let header := if header.stateRoot = Vector.replicate 32 0 then { header with stateRoot } else header
  let state := { state with latestBlockHeader := header }
  let blockRoot ← liftSsz (SszType.hashTreeRoot header)
  let blockRoots ← liftAccessor (writeCircularRooted state.blockRoots state.slot blockRoot)
  return { state with blockRoots }

theorem processSlot_eq (state : BeaconState Preset.mainnet fork) :
    processSlot state = cacheSlot state >>= processNextPayloadAvailability := by
  unfold processSlot cacheSlot
  simp only [bind_assoc, pure_bind]

/-- The state root that a caller gives is the one of the state before the slot. -/
def RootGiven (v : View f) (passed : Option (alloy_primitives.bits.fixed.FixedBytes 32#usize)) : Prop :=
  ∀ r, passed = some r → SszType.hashTreeRoot v.abs = .ok (root r)

/-- The slashings cache is for the latest block. Block processing builds it, and `build_caches` too. -/
def SlashingsBuilt (v : View f) : Prop := v.slashings_cache.latest_block_slot = some v.latest_block_header.slot

/-- The key cache has every validator. `build_caches` and the sync aggregate of a block fill it. -/
def PubkeysBuilt (v : View f) : Prop := v.pubkey_cache.len.val = v.validators.vals.length

/-- The fork of the state is the one of the schedule at its slot.

The transition covers Fulu and Gloas, so the first slot of Heze is not reached. -/
structure OnSchedule (config : Config) (t : BeaconState Preset.mainnet fork) : Prop where
  ordered : config.ForkEpochsOrdered
  now : config.consensusForkAtEpoch (getCurrentEpoch t) = fork
  heze : t.slot.toNat + 1 < config.HEZE_FORK_EPOCH.toNat * 32

/-- The slot of the state is the last one of its epoch. -/
def LastSlot (t : BeaconState Preset.mainnet fork) : Prop := (t.slot.toNat + 1) % 32 = 0

/-- The bit vectors have their length. The Rust type `BitVector<N>` gives it, and the model of the type does not. -/
def AvailabilityShaped : {f : Live} → View f → Prop
  | .fulu, _ => True
  | .gloas, v => v.extra.execution_payload_availability.bits.length = 8192

structure BitsShaped (v : View f) : Prop where
  justification : v.justification_bits.bits.length = 4
  availability : AvailabilityShaped v

/-- The total active balance is not the one of an old epoch. `build_caches` builds an empty one, but it keeps an
old one, and then each read of it fails. -/
def TotalFresh (v : View f) : Prop := v.total_active_balance = none ∨ TotalBuilt v

/-- The epoch transition leaves the total active balance of the next epoch. -/
def TotalNext (v : View f) : Prop :=
  v.total_active_balance = none ∨ ∃ epoch balance, v.total_active_balance = some (epoch, balance) ∧
    epoch.val = v.slot.val / 32 + 1

/-- What the epoch transition of Lighthouse must do at the end of an epoch. The area `EpochRest` proves it. -/
def EpochStep (spec : types.core.chain_spec.ChainSpec) (config : Config) (v : View f) : Prop :=
  StepCorr (state_processing.per_epoch_processing.process_epoch v.state spec) (processEpoch config .bls v.abs)
    (fun _ w => CachesOk w ∧ TotalNext w ∧ (SlashingsBuilt v → SlashingsBuilt w))

end LeanLh.Refines
