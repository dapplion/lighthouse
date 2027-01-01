module

public import LeanLh.Refines.EpochLoop.Basics
public import LeanLh.Refines.Selection.Defs
public import LeanLh.Refines.Slots.Defs
public import LeanLh.Spec.ActivatedWereQueued
public import LeanLh.Spec.Issuance
public import LeanLh.Spec.Rewards

/-!
# What the single pass assumes, and what it gives

`Ready` holds the conditions on the spec state after justification and finalization. They are the conditions
of the Silver proof (`Shaped`, `EpochSupply` in `TransitionKeeps.lean`, `BaseRewardsFunded` in `Rewards.lean`)
and of EthLib's proof that an epoch succeeds (`processEpoch_total_of_electra`).

`Done` is what holds after the function: the caches for the next epoch.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open lean_entry.state_processing.per_epoch_processing.single_pass

variable {fork : Base.Fork} {f : Live}

/-- What the constants of the network must satisfy. Mainnet does, with a budget of `2^57` Gwei and scores up
to `2^23`. -/
structure ConfigReady (config : Config) (budget scoreBound : Nat) : Prop where
  divisors : config.DivisorsPositive
  rewards : RewardsFit Preset.mainnet config budget scoreBound
  /-- The exit epoch that an ejection writes is not the far future. -/
  delay : 0 < config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY.toNat

/-- A slashed validator was active when it was slashed. The spec slashes only a validator that is active or not yet
withdrawable, and nothing changes the activation epoch of a validator that has one. -/
def SlashedStarted (t : BeaconState Preset.mainnet fork) : Prop :=
  ∀ v ∈ t.validators.data, v.slashed = true → v.activationEpoch ≤ getCurrentEpoch t

/-- What the single pass assumes of the state it starts from. -/
structure Ready (config : Config) (budget scoreBound : Nat) (t : BeaconState Preset.mainnet f.fork) : Prop where
  /-- The caches of the committees can be built. -/
  registry : RegistryFits t
  /-- The registry with the pending deposits stays small. -/
  load : registryLoad t < 2 ^ 32
  balances : BalancesMatch t
  participation : ParticipationMatches t
  scores : InactivityScoresMatch t
  keys : (validatorKeys t).Nodup
  flags : FlagsActive t (late_altair f)
  /-- No validator is withdrawable before it exits. -/
  ordered : ExitsOrdered t
  /-- Justification and finalization give it. -/
  finalized : FinalizedSettled t
  /-- The epoch does not reach the end of 64 bits, with the longest delay that the passes add to it. -/
  early : t.slot.toNat + 2 ^ 32 < 2 ^ 64
  capped : EffectiveBalancesCapped t
  summed : effectiveBalanceSum t ≤ budget
  funded : ∀ b ∈ t.balances.data, b.toNat ≤ budget
  /-- The base reward of a validator is at most its balance. The code adds the rewards and the penalties of a
  validator and subtracts at the end, where the spec stops at 0 after each flag. -/
  based : LeanLh.Spec.BaseRewardsFunded t
  scored : ∀ score ∈ (t.inactivityScores (late_altair f)).data, score.toNat + config.INACTIVITY_SCORE_BIAS.toNat ≤ scoreBound
  scoreBound : scoreBound < 2 ^ 64
  /-- The epoch cache can miss a validator that joined in this epoch. The code reads the base reward of each slashed
  validator there, so it must have been in the registry before. -/
  slashedStarted : SlashedStarted t
  /-- The code has three separate `if`s for the registry where the spec has `else if`. A validator that can join the
  activation queue has no eligibility epoch. With this it has no activation epoch, so it is not active and the code
  does not eject it at once. -/
  queued : LeanLh.Spec.ActivatedWereQueued t
  slashed : slashedBalanceSum t * (parameters Preset.mainnet f.fork).PROPORTIONAL_SLASHING_MULTIPLIER.toNat < 2 ^ 64
  /-- Each pending consolidation names two validators. The code looks up all of them, the spec only those it
  reaches. -/
  consolidations : ConsolidationsInside t
  /-- The spec has no limit for this list. The code counts it with 64 bits and adds at most 32 in an epoch. -/
  payments : ∀ gloas : .glamsterdam ≤ f.fork, (t.builderPendingWithdrawals gloas).data.size + 32 < 2 ^ 64
  /-- The supply of the chain is small, with what the epoch issues. -/
  supplied : ∃ total, getTotalActiveBalance t = .ok total ∧
    balanceSum t + effectiveBalanceSum t + 2 * pendingDepositSum t +
      LeanLh.Spec.issuanceBound (effectiveBalanceSum t) total.toNat < 2 ^ 62

/-- What the function assumes besides `CachesOk` and `Ready`: for the caches, and for its last two parts, the lookahead
of the proposers and the window of the payload committees. See `LookaheadReady` of the area `Selection`. -/
structure DrawReady (config : Config) (v : View f) : Prop where
  /-- The fork of the state has started. The code takes the maximum effective balance of the epoch cache, and the seed
  of the proposers, from the fork of the schedule. -/
  started : f.start config ≤ getCurrentEpoch v.abs
  lastSlot : v.abs.slot.toNat % 32 = 31
  /-- The number of validators active in two epochs. With none, the code and the spec both reject. -/
  few : (getActiveValidatorIndices v.abs (getCurrentEpoch v.abs + 2)).length ≤ 2 ^ 24
  /-- From Gloas the code needs the cache of slashed validators. The latest block builds it. -/
  slashings : f = .gloas → v.slashings_cache.latest_block_slot = some v.latest_block_header.slot
  /-- A progressive balances cache that is built is for the current epoch. This is `ProgressiveCurrent v` of the area
  `EpochRest`. The code does not check the epoch of the cache, and `CachesOk` allows an older one. -/
  progressive : ∀ inner, v.progressive_balances_cache.inner = some inner → inner.current_epoch = v.currentEpoch
  /-- The total active balance is not the one of an older epoch. The function does not replace such a one, and then
  returns an error. `process_epoch` builds the total before it calls the function. -/
  fresh : TotalFresh v

/-- What holds after the function. `CachesOk` holds again but for two caches. The totals of the previous
epoch are old, and the step after the next one drops them. The committee caches are those of the state before
the passes: the passes do not change who is active up to the next epoch. -/
structure Done (v : View f) (r : SinglePassEpochResult) (w : View f) : Prop where
  slot : w.slot = v.slot
  header : w.latest_block_header = v.latest_block_header
  bits : BitsShaped v → BitsShaped w
  total : TotalOk w.abs w.total_active_balance
  totalNext : ∃ epoch balance, w.total_active_balance = some (epoch, balance) ∧ u64 epoch = getCurrentEpoch v.abs + 1
  committees : ∃ v', BuildsFrom v v' ∧ CommitteesBuilt v' .Previous ∧ CommitteesBuilt v' .Current ∧
    w.committee_caches = v'.committee_caches
  totals : CurrentTotalsOk w.abs.validators.data.toList (w.abs.currentEpochParticipation (late_altair f)).data.toList
    (getCurrentEpoch w.abs) w.progressive_balances_cache
  pubkeys : PubkeysOk w.abs w.pubkey_cache
  exits : ExitsOk w.abs w.exit_cache
  slashed : w.slashings_cache = v.slashings_cache ∧ SlashedOk w.abs w.slashings_cache
  epoch : EpochCacheOk w.abs w.epoch_cache
  epochNext : ∃ inner, w.epoch_cache.inner = some inner ∧ u64 inner.value.key.epoch = getCurrentEpoch v.abs + 1
  /-- From Gloas the function returns the committees of the epoch after the next one. -/
  lookahead : match f with
    | .fulu => r.lookahead_committee_cache = none
    | .gloas => ∃ cache, r.lookahead_committee_cache = some cache ∧ CacheFor w.abs (getCurrentEpoch w.abs + 2) cache.value

end LeanLh.Refines.SinglePass
