module

public import LeanLh.Refines.Committees.Basics
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.SyncCommittee

/-!
# Selections: the conditions of the theorems

The conditions are about the spec state, but for the set of slashed validators, which earlier steps give.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs lean_entry

/-- The first epoch of a fork. -/
def Live.start (config : Config) : Live → Epoch
  | .fulu => config.FULU_FORK_EPOCH
  | .gloas => config.GLOAS_FORK_EPOCH

/-- What `process_proposer_lookahead` needs of the state. -/
structure LookaheadReady {f : Live} (config : Config) (v : View f) : Prop where
  /-- The state is not older than its fork. The code reads the fork of an epoch from the schedule. -/
  started : f.start config ≤ getCurrentEpoch v.abs
  /-- The epoch transition runs in the last slot of an epoch. The code rejects any other slot. -/
  lastSlot : v.abs.slot.toNat % 32 = 31
  /-- The first slot of the epoch after the next one fits in 64 bits. Else the code saturates, writes one
  proposer and accepts, where the spec rejects. -/
  slotSmall : v.abs.slot.toNat + 33 < 2 ^ 64
  /-- Lighthouse does not shuffle more than `2^24` validators, and the spec goes up to `2^40`. An active
  validator has 16 ETH or more, so `2^24` of them would hold more than twice the supply of ETH. -/
  few : (getActiveValidatorIndices v.abs (getCurrentEpoch v.abs + 2)).length ≤ 2 ^ 24
  /-- From Gloas the code reads the slashed validators from their cache, and rejects a state without it. The
  processing of the latest block builds it, and nothing slashes a validator after that. -/
  slashed : f = .gloas → SlashedOk v.abs v.slashings_cache ∧
    v.slashings_cache.latest_block_slot = some v.latest_block_header.slot

/-- The effective balance of each validator, in order. -/
def BalancesFor {fork : Fork} (t : BeaconState Preset.mainnet fork) (balances : List U64) : Prop :=
  balances.map u64 = t.validators.data.toList.map (·.effectiveBalance)

/-- A payload timeliness committee, as the code returns it. -/
def ptcOf (committee : types.attestation.ptc.PTC) : PayloadTimelinessCommittee Preset.mainnet :=
  fixedVec index committee

end LeanLh.Refines
