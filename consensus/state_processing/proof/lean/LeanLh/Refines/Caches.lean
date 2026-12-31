module

public import LeanLh.Refines.View
public import EthLib.Consensus.Participation

/-!
# What the caches of a Lighthouse state must hold

The spec state has no caches. A step of Lighthouse that reads one is right only when the cache agrees
with the state. Each definition here says what one cache must hold for a spec state `t`. `CachesOk` puts
them together: every step of the state transition keeps it.

A cache that is not built holds nothing, and the code builds it before it reads it. A cache of an older
epoch can hold anything: the code compares the epoch and builds the cache again. The epoch transition
fills some caches for the next epoch before it increments the slot, so a cache can be one epoch ahead.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open lean_entry LeanLh.StateAbs

variable {fork : Base.Fork}

/-- The epochs that a cache in use can be for: the current one, or the next one. -/
def CacheEpoch (t : BeaconState Preset.mainnet fork) (epoch : Epoch) : Prop :=
  epoch.toNat = (getCurrentEpoch t).toNat ∨ epoch.toNat = (getCurrentEpoch t).toNat + 1

/-- The epoch of a cache is not later than the next epoch. -/
def NotAhead (t : BeaconState Preset.mainnet fork) (epoch : Epoch) : Prop :=
  epoch.toNat ≤ (getCurrentEpoch t).toNat + 1

/-- The epoch before an epoch. The genesis epoch counts as its own previous epoch. -/
def epochBefore (epoch : Epoch) : Epoch := if epoch = 0 then 0 else epoch - 1

/-- The sum of the effective balances of the validators active in an epoch. -/
def activeSum (validators : List Validator) (epoch : Epoch) : Nat :=
  (validators.map fun v => if isActiveValidator v epoch then v.effectiveBalance.toNat else 0).sum

/-- The sum of the effective balances of the validators active in an epoch, not slashed, with a flag. -/
def flagSum (validators : List Validator) (flags : List ParticipationFlags) (epoch : Epoch)
    (flag : UInt64) : Nat :=
  ((validators.zip flags).map fun (v, p) =>
    if isActiveValidator v epoch && !v.slashed && hasFlag p flag then v.effectiveBalance.toNat else 0).sum

/-- The total active balance of an epoch. -/
def TotalOk (t : BeaconState Preset.mainnet fork)
    (total : Option (types.core.slot_epoch.Epoch × U64)) : Prop :=
  ∀ epoch balance, total = some (epoch, balance) →
    NotAhead t (u64 epoch) ∧
    (CacheEpoch t (u64 epoch) →
      balance.val = max (10 ^ 9) (activeSum t.validators.data.toList (u64 epoch)))

/-- A committee cache holds the spec's shuffle of its epoch.

`shuffling` lists the active validators in their shuffled order. The spec keeps the active validators
and the shuffled positions apart. -/
def CommitteesOk (t : BeaconState Preset.mainnet fork)
    (cache : types.state.committee_cache.CommitteeCache) : Prop :=
  ∀ epoch, cache.initialized_epoch = some epoch →
    NotAhead t (u64 epoch) ∧
    ((getPreviousEpoch t).toNat ≤ epoch.val →
      cache.slots_per_epoch.val = 32 ∧
      u64 cache.committees_per_slot = getCommitteeCountPerSlot t (u64 epoch) ∧
      ∃ active positions, attesterShuffle t (u64 epoch) = .ok (active, positions) ∧
        cache.shuffling.val.map (·.val) =
          positions.toList.map (fun position => (active.getD position.toNat 0).toNat))

/-- The key cache gives the index of each of the first `len` validators, and of no other key. -/
def PubkeysOk (t : BeaconState Preset.mainnet fork) (cache : types.state.pubkey_cache.PubkeyCache) : Prop :=
  cache.len.val ≤ t.validators.data.size ∧
  ∀ key index, (key, index) ∈ cache.map.entries ↔
    index.val < cache.len.val ∧ (t.validators.data[index.val]?).map (·.pubkey) = some (StateAbs.pubkey key)

/-- The set of slashed validators, when it is for the slot of the latest block. -/
def SlashedOk (t : BeaconState Preset.mainnet fork) (cache : types.state.slashings_cache.SlashingsCache) : Prop :=
  ∀ slot, cache.latest_block_slot = some slot → u64 slot = t.latestBlockHeader.slot →
    ∀ index : Usize, index ∈ cache.slashed_validators.vals ↔
      (t.validators.data[index.val]?).map (·.slashed) = some true

/-- The exit cache counts no more exits than there are. So its counter does not overflow.

From Electra nothing else reads this cache: the churn is a field of the state. -/
def ExitsOk (t : BeaconState Preset.mainnet fork) (cache : types.state.exit_cache.ExitCache) : Prop :=
  cache.initialized = true →
    cache.max_exit_epoch_churn.val ≤
      (t.validators.data.toList.filter fun v => v.exitEpoch != FAR_FUTURE_EPOCH).length

/-- The totals of one epoch, one for each flag. -/
def FlagTotalsOk (validators : List Validator) (flags : List ParticipationFlags) (epoch : Epoch)
    (totals : types.state.progressive_balances_cache.EpochTotalBalances) : Prop :=
  ∀ (flag : Nat) (inside : flag < 3), ∃ balance, totals.total_flag_balances.val[flag]? = some balance ∧
    balance.minimum.val = 10 ^ 9 ∧ balance.raw.val = flagSum validators flags epoch flag.toUInt64

/-- The balances that attested, by epoch and flag. -/
def ProgressiveOk (t : BeaconState Preset.mainnet fork) (altair : .altair ≤ fork)
    (cache : types.state.progressive_balances_cache.ProgressiveBalancesCache) : Prop :=
  ∀ inner, cache.inner = some inner →
    NotAhead t (u64 inner.current_epoch) ∧
    (CacheEpoch t (u64 inner.current_epoch) →
      FlagTotalsOk t.validators.data.toList (t.previousEpochParticipation altair).data.toList
        (epochBefore (u64 inner.current_epoch)) inner.previous_epoch_cache ∧
      FlagTotalsOk t.validators.data.toList (t.currentEpochParticipation altair).data.toList
        (u64 inner.current_epoch) inner.current_epoch_cache)

/-- The effective balances at the start of the epoch, and the base reward for each whole number of
increments. A validator that joined the registry later is not active yet, so nothing reads its entry. -/
def EpochCacheOk (t : BeaconState Preset.mainnet fork) (cache : types.state.epoch_cache.EpochCache) : Prop :=
  ∀ inner, cache.inner = some inner →
    NotAhead t (u64 inner.value.key.epoch) ∧
    (CacheEpoch t (u64 inner.value.key.epoch) →
      inner.value.effective_balance_increment.val = 10 ^ 9 ∧
      inner.value.effective_balances.val.length ≤ t.validators.data.size ∧
      (∀ (i : Nat) v, t.validators.data[i]? = some v →
        (inner.value.effective_balances.val[i]?).map (·.val) = some v.effectiveBalance.toNat ∨
          (inner.value.effective_balances.val.length ≤ i ∧ u64 inner.value.key.epoch < v.activationEpoch)) ∧
      ∃ perIncrement,
        getBaseRewardPerIncrement Preset.mainnet
            (max (10 ^ 9) (activeSum t.validators.data.toList (u64 inner.value.key.epoch))).toUInt64 =
          .ok perIncrement ∧
        ∀ increments ≤ 2048, ∃ reward, inner.value.base_rewards.val[increments]? = some reward ∧
          reward.val = increments * perIncrement.toNat)

/-- All the caches of a state. -/
structure CachesOk {f : Live} (v : View f) : Prop where
  total : TotalOk v.abs v.total_active_balance
  committees : ∀ cache ∈ v.committee_caches.val, CommitteesOk v.abs cache.value
  progressive : ProgressiveOk v.abs (by cases f <;> decide) v.progressive_balances_cache
  pubkeys : PubkeysOk v.abs v.pubkey_cache
  exits : ExitsOk v.abs v.exit_cache
  slashed : SlashedOk v.abs v.slashings_cache
  epoch : EpochCacheOk v.abs v.epoch_cache

end LeanLh.Refines
