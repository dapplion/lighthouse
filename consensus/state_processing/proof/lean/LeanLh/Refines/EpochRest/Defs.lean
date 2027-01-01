module

public import LeanLh.Refines.EpochLoop.Ready
public import LeanLh.Refines.Selection.Defs
public import LeanLh.Refines.Slots.Defs
public import LeanLh.Spec.EpochTargetBefore

/-!
# The epoch transition: conditions, and what it gives to the next step

`EpochReady` holds all that `process_epoch` needs of the state before it, but for `CachesOk`. `EpochKeep` is what
the state after it satisfies.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs

variable {f : Live}

/-- A progressive balances cache that is built is for the current epoch.

The function that builds the cache does not check the epoch: an old cache would stay in use, and justification
would count the attesting balances of another epoch. `CachesOk` allows an old cache, so it does not give this.
A state from the disk has no cache, `initialize_progressive_balances_cache` builds one for the current epoch, and
each epoch transition moves it to the next epoch, just before the slot goes there. -/
def ProgressiveCurrent (v : View f) : Prop :=
  ∀ inner, v.progressive_balances_cache.inner = some inner → inner.current_epoch = v.currentEpoch

/-- What the epoch cache needs of the state. -/
structure EpochCacheReady (config : Config) (v : View f) : Prop where
  /-- The fork of the state has started. The code takes the maximum effective balance from the fork of the
  schedule: before Electra the table of base rewards would stop at 32 increments. -/
  started : f.start config ≤ getCurrentEpoch v.abs
  /-- The code adds the length of the buffer of roots to a slot, and rejects an overflow. -/
  early : v.slot.val + 8192 < 2 ^ 64
  total : activeSum v.abs.validators.data.toList (getCurrentEpoch v.abs) < 2 ^ 64

/-- The cache is for the current epoch, and `x` is an active validator of the state. -/
structure CachedValidator (v : View f) (inner : types.state.epoch_cache.Inner) (i : Nat) (x : Validator) : Prop where
  built : v.epoch_cache.inner = some ⟨inner⟩
  epoch : inner.key.epoch = v.currentEpoch
  here : v.abs.validators.data[i]? = some x
  active : isActiveValidator x (getCurrentEpoch v.abs) = true

/-- What the epoch transition needs of the state before it, besides `CachesOk` and `BitsShaped`. -/
structure EpochReady (config : Config) (budget scoreBound : Nat) (v : View f) : Prop where
  /-- The conditions of the Silver proof: `EpochSupply`, and what each state of the chain satisfies. -/
  start : ∃ bound, Spec.EpochStart config budget scoreBound bound v.abs
  constants : SinglePass.ConfigReady config budget scoreBound
  /-- The committees of the previous, the current and the next epoch can be shuffled. -/
  registry : RegistryFits v.abs
  /-- Not too many validators are active in the epoch after the next one, for the lookahead and the payload committees.
  With none, the code and the spec both reject. -/
  ahead : (getActiveValidatorIndices v.abs (getCurrentEpoch v.abs + 2)).length ≤ 2 ^ 24
  /-- Only active validators have participation flags. -/
  flags : Consensus.FlagsActive v.abs
  /-- The schedule has the fork of the state at this epoch. Else the code returns `InconsistentStateFork`. -/
  scheduled : config.consensusForkAtEpoch (getCurrentEpoch v.abs) = f.fork
  lastSlot : LastSlot v.abs
  /-- The epoch does not reach the end of 64 bits. -/
  early : v.abs.slot.toNat + 2 ^ 32 < 2 ^ 64
  /-- From Gloas the lookahead reads the slashed validators from their cache. -/
  slashings : f = .gloas → SlashingsBuilt v
  progressive : ProgressiveCurrent v
  /-- A slashed validator was active when it was slashed. The code looks up its base reward in a cache that can miss a
  validator that joined in this epoch. -/
  slashedStarted : SinglePass.SlashedStarted v.abs
  /-- A validator with an activation epoch has an eligibility epoch. So a validator that joins the activation queue is
  not active, and the code, with its three separate `if`s for the registry, does not eject it at once. -/
  queued : Spec.ActivatedWereQueued v.abs
  /-- The spec has no limit for this list. The code counts it with 64 bits. -/
  payments : ∀ gloas : .glamsterdam ≤ f.fork, (v.abs.builderPendingWithdrawals gloas).data.size + 32 < 2 ^ 64

/-- What holds after the epoch transition. The slot is still the last one of the old epoch, and the caches are
for the next epoch. -/
structure EpochKeep (v w : View f) : Prop where
  /-- The caches are right when the slot has moved on. They are not all right before that: from Gloas the third
  committee cache is for the epoch after the next one, two epochs ahead of the slot, and `CachesOk` allows one. -/
  caches : ∀ slot : types.core.slot_epoch.Slot, slot.val = v.slot.val + 1 → CachesOk ({ w with slot := slot } : View f)
  bits : BitsShaped w
  slot : w.slot = v.slot
  header : w.latest_block_header = v.latest_block_header
  slashings : w.slashings_cache = v.slashings_cache
  /-- With the slot moved on, this is `ProgressiveCurrent`. -/
  progressive : ∃ inner, w.progressive_balances_cache.inner = some inner ∧
    u64 inner.current_epoch = getCurrentEpoch v.abs + 1
  total : ∃ epoch balance, w.total_active_balance = some (epoch, balance) ∧ u64 epoch = getCurrentEpoch v.abs + 1
  epoch : ∃ inner, w.epoch_cache.inner = some inner ∧ u64 inner.value.key.epoch = getCurrentEpoch v.abs + 1

theorem EpochKeep.slashingsBuilt {v w : View f} (h : EpochKeep v w) (built : SlashingsBuilt v) : SlashingsBuilt w := by
  rw [SlashingsBuilt, h.slashings, h.header]; exact built

theorem getCurrentEpoch_val (v : View f) : (getCurrentEpoch v.abs).toNat = v.slot.val / 32 := by
  rw [getCurrentEpoch, View.abs_slot]
  exact UInt64.toNat_div _ _

/-- The total active balance is the one of the next epoch, as the area `Slots` asks. -/
theorem EpochKeep.nextTotal {v w : View f} (h : EpochKeep v w) : TotalNext w := by
  obtain ⟨epoch, balance, built, next⟩ := h.total
  refine .inr ⟨epoch, balance, built, ?_⟩
  have e := congrArg UInt64.toNat next
  rw [next_toNat, u64_toNat] at e
  rw [e, h.slot, getCurrentEpoch_val]

/-- The cache is current again when the slot is the first one of the next epoch. -/
theorem EpochKeep.progressiveCurrent {v w x : View f} (h : EpochKeep v w)
    (same : x.progressive_balances_cache = w.progressive_balances_cache)
    (next : getCurrentEpoch x.abs = getCurrentEpoch v.abs + 1) : ProgressiveCurrent x := by
  obtain ⟨inner, built, epoch⟩ := h.progressive
  intro inner' built'
  rw [same, built] at built'
  obtain rfl := Option.some.inj built'
  exact u64_injective (by rw [epoch, u64_currentEpoch, next])

end LeanLh.Refines
