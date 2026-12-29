module

public import LeanLh.Refines.Slots.CacheState

/-!
# The caches of a later state

A slot, and the upgrade to Gloas, keep the fields that the caches read. A cache that is right for the old
state is then right for the new one, up to one epoch later or more.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry Hashing

variable {fork fork' : Base.Fork} {f g : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem live_altair (f : Live) : Fork.altair ≤ f.fork := by cases f <;> decide

/-- The fields that the caches read are the same, and the slot is not before. -/
structure SameInputs (t : BeaconState Preset.mainnet fork) (t' : BeaconState Preset.mainnet fork')
    (altair : .altair ≤ fork) (altair' : .altair ≤ fork') : Prop where
  validators : t'.validators.data = t.validators.data
  mixes : t'.randaoMixes = t.randaoMixes
  previous : (t'.previousEpochParticipation altair').data = (t.previousEpochParticipation altair).data
  current : (t'.currentEpochParticipation altair').data = (t.currentEpochParticipation altair).data
  header : t'.latestBlockHeader.slot = t.latestBlockHeader.slot
  later : (getCurrentEpoch t).toNat ≤ (getCurrentEpoch t').toNat

namespace SameInputs

variable {t : BeaconState Preset.mainnet fork} {t' : BeaconState Preset.mainnet fork'}
  {altair : .altair ≤ fork} {altair' : .altair ≤ fork'}

theorem active (h : SameInputs t t' altair altair') (epoch : Epoch) :
    getActiveValidatorIndicesChecked t' epoch = getActiveValidatorIndicesChecked t epoch := by
  simp only [getActiveValidatorIndicesChecked, h.validators]

theorem shuffle (h : SameInputs t t' altair altair') (epoch : Epoch) : attesterShuffle t' epoch = attesterShuffle t epoch := by
  simp only [attesterShuffle, h.active, getSeed, getRandaoMix, h.mixes]

theorem count (h : SameInputs t t' altair altair') (epoch : Epoch) :
    getCommitteeCountPerSlot t' epoch = getCommitteeCountPerSlot t epoch := by
  simp only [getCommitteeCountPerSlot, getActiveValidatorIndices, h.validators]

theorem notAhead (h : SameInputs t t' altair altair') {epoch : Epoch} (old : NotAhead t epoch) : NotAhead t' epoch :=
  Nat.le_trans old (Nat.succ_le_succ h.later)

theorem cacheEpoch (h : SameInputs t t' altair altair') {epoch : Epoch} (old : NotAhead t epoch)
    (now : CacheEpoch t' epoch) : CacheEpoch t epoch := by
  have later := h.later
  unfold NotAhead at old
  unfold CacheEpoch at now ⊢
  omega

theorem previousEpoch (h : SameInputs t t' altair altair') : (getPreviousEpoch t).toNat ≤ (getPreviousEpoch t').toNat := by
  have later := h.later
  rw [getPreviousEpoch_toNat, getPreviousEpoch_toNat]
  omega

end SameInputs

/-- The caches of `w` are those of `v`. -/
structure SameCaches (v : View f) (w : View g) : Prop where
  total : w.total_active_balance = v.total_active_balance
  committees : w.committee_caches = v.committee_caches
  progressive : w.progressive_balances_cache = v.progressive_balances_cache
  pubkeys : w.pubkey_cache = v.pubkey_cache
  exits : w.exit_cache = v.exit_cache
  slashed : w.slashings_cache = v.slashings_cache
  epoch : w.epoch_cache = v.epoch_cache

theorem CachesOk.moved {v : View f} {w : View g} (h : CachesOk v) (caches : SameCaches v w)
    (same : SameInputs v.abs w.abs (live_altair f) (live_altair g)) : CachesOk w where
  total := by
    rw [caches.total]
    intro epoch balance built
    obtain ⟨old, right⟩ := h.total epoch balance built
    exact ⟨same.notAhead old, fun now => same.validators ▸ right (same.cacheEpoch old now)⟩
  committees := by
    rw [caches.committees]
    intro cache mem epoch built
    obtain ⟨old, right⟩ := h.committees cache mem epoch built
    refine ⟨same.notAhead old, fun now => ?_⟩
    rw [same.count, same.shuffle]
    exact right (Nat.le_trans same.previousEpoch now)
  progressive := by
    rw [caches.progressive]
    intro inner built
    obtain ⟨old, right⟩ := h.progressive inner built
    refine ⟨same.notAhead old, fun now => ?_⟩
    simp only [same.validators, same.previous, same.current]
    exact right (same.cacheEpoch old now)
  pubkeys := by
    rw [caches.pubkeys, PubkeysOk, same.validators]
    exact h.pubkeys
  exits := by
    rw [caches.exits, ExitsOk, same.validators]
    exact h.exits
  slashed := by
    rw [caches.slashed, SlashedOk, same.validators, same.header]
    exact h.slashed
  epoch := by
    rw [caches.epoch]
    intro inner built
    obtain ⟨old, right⟩ := h.epoch inner built
    refine ⟨same.notAhead old, fun now => ?_⟩
    rw [same.validators]
    exact right (same.cacheEpoch old now)

/-- The caches of a state are right after a slot. -/
theorem CachesOk.with_slot {v : View f} (h : CachesOk v) {slot : types.core.slot_epoch.Slot} (later : v.slot.val ≤ slot.val) :
    CachesOk { v with slot := slot } := by
  refine h.moved ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩ ?_
  have epochs : (u64 v.slot / 32).toNat ≤ (u64 slot / 32).toNat := by
    rw [UInt64.toNat_div, UInt64.toNat_div]; exact Nat.div_le_div_right later
  cases f <;> exact ⟨rfl, rfl, rfl, rfl, rfl, epochs⟩

end LeanLh.Refines
