module

public import LeanLh.Refines.EpochRest.Progressive
public import LeanLh.Refines.EpochRest.Forks
public import LeanLh.Refines.EpochRest.Defs

/-!
# Building the progressive balances cache, and moving it to the next epoch
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open lean_entry.types.state.progressive_balances_cache
open lean_entry.state_processing.common.update_progressive_balances_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

attribute [lh] core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair.next
  core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair
  core.iter.traits.iterator.Iterator.zip.trait_default core.iter.traits.iterator.Iterator.zip.default
  milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator
  milhouse.any_list.AnyListRef.U1099511627776.Insts.CoreIterTraitsCollectIntoIteratorT0AnyListIter

namespace EpochRest

theorem is_active_at_run (x : types.validator.validator.Validator) (e : types.core.slot_epoch.Epoch) :
    types.validator.validator.Validator.is_active_at x e = ok (isActiveValidator (validator x) (u64 e)) := by
  simp only [types.validator.validator.Validator.is_active_at, lh, isActiveValidator, validator]
  by_cases a : u64 x.activation_epoch ≤ u64 e
  · simp only [a, ↓reduceIte, decide_true, Bool.true_and]; rfl
  · simp only [a, ↓reduceIte, decide_false, Bool.false_and]

/-- One turn of the loop at a validator. -/
theorem init_turn {x : types.validator.validator.Validator} {xs : List types.validator.validator.Validator}
    {c p : types.attestation.participation_flags.ParticipationFlags}
    {cs ps : List types.attestation.participation_flags.ParticipationFlags}
    {current previous : types.core.slot_epoch.Epoch} {one two : EpochTotalBalances} {n m : Nat → Nat}
    (held : TotalsAre one n) (held' : TotalsAre two m)
    (fits : ∀ flag < 3, n flag + flagWeight (u64 previous) flag.toUInt64 (validator x) (participation p) < 2 ^ 64)
    (fits' : ∀ flag < 3, m flag + flagWeight (u64 current) flag.toUInt64 (validator x) (participation c) < 2 ^ 64) :
    ∃ one' two', initialize_progressive_balances_cache_loop.body current previous
        ⟨⟨View.iterOf f (x :: xs), View.iterOf f (c :: cs)⟩, View.iterOf f (p :: ps)⟩ one two =
        ok (.cont (⟨⟨View.iterOf f xs, View.iterOf f cs⟩, View.iterOf f ps⟩, one', two')) ∧
      TotalsAre one' (fun flag => n flag + flagWeight (u64 previous) flag.toUInt64 (validator x) (participation p)) ∧
      TotalsAre two' (fun flag => m flag + flagWeight (u64 current) flag.toUInt64 (validator x) (participation c)) := by
  by_cases slashed : x.slashed = true
  · have zero : ∀ e flag q, flagWeight e flag (validator x) q = 0 := fun e flag q => by
      simp [flagWeight, validator, slashed]
    refine ⟨one, two, ?_, held.congr fun j _ => by rw [zero, Nat.add_zero], held'.congr fun j _ => by rw [zero, Nat.add_zero]⟩
    simp only [initialize_progressive_balances_cache_loop.body, lh, slashed, ↓reduceIte]
  have alive : (validator x).slashed = false := by simpa [validator] using slashed
  have weight : ∀ e flag q, isActiveValidator (validator x) e = true →
      flagWeight e flag (validator x) q = if hasFlag q flag then x.effective_balance.val else 0 := fun e flag q active => by
    simp only [flagWeight, active, alive, Bool.not_false, Bool.true_and]; rfl
  have idle : ∀ e flag q, isActiveValidator (validator x) e = false → flagWeight e flag (validator x) q = 0 :=
    fun e flag q active => by simp [flagWeight, active]
  have update : ∀ {t : EpochTotalBalances} {k : Nat → Nat} {e q}, TotalsAre t k → isActiveValidator (validator x) e = true →
      (∀ flag < 3, k flag + flagWeight e flag.toUInt64 (validator x) (participation q) < 2 ^ 64) →
      ∃ t', update_flag_total_balances t q x = ok (.Ok (), t') ∧
        TotalsAre t' (fun flag => k flag + flagWeight e flag.toUInt64 (validator x) (participation q)) :=
    fun held active room => by
      obtain ⟨t', run, after⟩ := update_flag_total_balances_ok held _ x fun flag inside set => by
        have := room flag inside
        rwa [weight _ _ _ active, ite_eq_left set] at this
      refine ⟨t', run, after.congr fun j _ => ?_⟩
      rw [weight _ _ _ active]
      split <;> rfl
  cases active' : isActiveValidator (validator x) (u64 current) with
  | true =>
    obtain ⟨two', run', after'⟩ := update held' active' fits'
    cases active : isActiveValidator (validator x) (u64 previous) with
    | true =>
      obtain ⟨one', run, after⟩ := update held active fits
      exact ⟨one', two', by simp only [initialize_progressive_balances_cache_loop.body, lh, slashed, Bool.false_eq_true, ↓reduceIte,
        is_active_at_run, active, active', run, run'], after, after'⟩
    | false =>
      exact ⟨one, two', by simp only [initialize_progressive_balances_cache_loop.body, lh, slashed, Bool.false_eq_true, ↓reduceIte,
        is_active_at_run, active, active', run'], held.congr fun j _ => by rw [idle _ _ _ active, Nat.add_zero], after'⟩
  | false =>
    have after' := held'.congr (m := fun flag => m flag + flagWeight (u64 current) flag.toUInt64 (validator x) (participation c))
      fun j _ => by rw [idle _ _ _ active', Nat.add_zero]
    cases active : isActiveValidator (validator x) (u64 previous) with
    | true =>
      obtain ⟨one', run, after⟩ := update held active fits
      exact ⟨one', two, by simp only [initialize_progressive_balances_cache_loop.body, lh, slashed, Bool.false_eq_true, ↓reduceIte,
        is_active_at_run, active, active', run], after, after'⟩
    | false =>
      exact ⟨one, two, by simp only [initialize_progressive_balances_cache_loop.body, lh, slashed, Bool.false_eq_true, ↓reduceIte,
        is_active_at_run, active, active'], held.congr fun j _ => by rw [idle _ _ _ active, Nat.add_zero], after'⟩

/-- The whole loop. -/
theorem init_loop {current previous : types.core.slot_epoch.Epoch} (xs : List types.validator.validator.Validator)
    (cs ps : List types.attestation.participation_flags.ParticipationFlags) (size : cs.length = xs.length)
    (size' : ps.length = xs.length) (one two : EpochTotalBalances) (n m : Nat → Nat)
    (held : TotalsAre one n) (held' : TotalsAre two m)
    (fits : ∀ flag < 3, n flag + flagSum (xs.map validator) (ps.map participation) (u64 previous) flag.toUInt64 < 2 ^ 64)
    (fits' : ∀ flag < 3, m flag + flagSum (xs.map validator) (cs.map participation) (u64 current) flag.toUInt64 < 2 ^ 64) :
    ∃ one' two', initialize_progressive_balances_cache_loop
        ⟨⟨View.iterOf f xs, View.iterOf f cs⟩, View.iterOf f ps⟩ current previous one two = ok (one', two', none) ∧
      TotalsAre one' (fun flag => n flag + flagSum (xs.map validator) (ps.map participation) (u64 previous) flag.toUInt64) ∧
      TotalsAre two' (fun flag => m flag + flagSum (xs.map validator) (cs.map participation) (u64 current) flag.toUInt64) := by
  induction xs generalizing cs ps one two n m with
  | nil =>
    refine ⟨one, two, ?_, held.congr fun j _ => by simp [flagSum], held'.congr fun j _ => by simp [flagSum]⟩
    simp only [initialize_progressive_balances_cache_loop]
    rw [loop.eq_1]
    simp only [initialize_progressive_balances_cache_loop.body, lh]
  | cons x xs ih =>
    obtain ⟨c, cs, rfl⟩ := List.exists_cons_of_length_eq_add_one size
    obtain ⟨p, ps, rfl⟩ := List.exists_cons_of_length_eq_add_one size'
    have split : ∀ (qs : List types.attestation.participation_flags.ParticipationFlags) q e flag,
        flagSum ((x :: xs).map validator) ((q :: qs).map participation) e flag =
          flagWeight e flag (validator x) (participation q) + flagSum (xs.map validator) (qs.map participation) e flag :=
      fun _ _ _ _ => by simp [flagSum_eq]
    simp only [split] at fits fits' ⊢
    obtain ⟨one', two', run, mid, mid'⟩ := init_turn (f := f) (x := x) (c := c) (p := p) (xs := xs) (cs := cs)
      (ps := ps) (current := current) (previous := previous) held held'
      (fun flag inside => by have := fits flag inside; omega) (fun flag inside => by have := fits' flag inside; omega)
    obtain ⟨one'', two'', rest, after, after'⟩ := ih cs ps (by simpa using size) (by simpa using size') one' two' _ _ mid mid'
      (fun flag inside => by have := fits flag inside; omega) (fun flag inside => by have := fits' flag inside; omega)
    refine ⟨one'', two'', ?_, after.congr fun j _ => by omega, after'.congr fun j _ => by omega⟩
    simp only [initialize_progressive_balances_cache_loop] at rest ⊢
    rw [loop.eq_1]
    simp only [run, bind_ok]
    exact rest

end EpochRest

/-- The epoch before the current one. -/
theorem epochBefore_current {fork : Fork} (t : BeaconState Preset.mainnet fork) :
    epochBefore (getCurrentEpoch t) = getPreviousEpoch t := by
  have e := getPreviousEpoch_toNat t
  apply UInt64.toNat_inj.mp
  rw [e, epochBefore]
  split
  · rename_i zero; rw [zero]; rfl
  · rename_i pos
    have : (getCurrentEpoch t).toNat ≠ 0 := fun h => pos (UInt64.toNat_inj.mp h)
    rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by rw [UInt64.toNat_one]; omega)), UInt64.toNat_one]

theorem epochBefore_next {fork : Fork} (t : BeaconState Preset.mainnet fork) :
    epochBefore (getCurrentEpoch t + 1) = getCurrentEpoch t := by
  have next := next_toNat t
  have : getCurrentEpoch t + 1 ≠ 0 := fun h => by rw [h] at next; simp at next
  rw [epochBefore, ite_eq_right this, UInt64.add_sub_cancel]

/-- Another progressive cache that agrees with the state. -/
theorem CachesOk.with_progressive {v : View f} (h : CachesOk v) {cache : ProgressiveBalancesCache}
    (new : ProgressiveOk v.abs f.altair cache) : CachesOk { v with progressive_balances_cache := cache } := by
  cases f <;> exact ⟨h.total, h.committees, new, h.pubkeys, h.exits, h.slashed, h.epoch⟩

/-- A cache for the current epoch, from its totals. -/
theorem ProgressiveOk.of_current {v : View f} {inner : Inner} (epoch : inner.current_epoch = v.currentEpoch)
    (previous : FlagTotalsOk v.abs.validators.data.toList (v.abs.previousEpochParticipation f.altair).data.toList
      (getPreviousEpoch v.abs) inner.previous_epoch_cache)
    (current : FlagTotalsOk v.abs.validators.data.toList (v.abs.currentEpochParticipation f.altair).data.toList
      (getCurrentEpoch v.abs) inner.current_epoch_cache) : ProgressiveOk v.abs f.altair ⟨some inner⟩ := by
  rintro _ ⟨⟩
  rw [epoch, u64_currentEpoch, epochBefore_current]
  exact ⟨Nat.le_succ _, fun _ => ⟨previous, current⟩⟩

/-- The totals of a cache for the current epoch. -/
theorem ProgressiveOk.current {v : View f} {inner : Inner} (h : ProgressiveOk v.abs f.altair ⟨some inner⟩)
    (epoch : inner.current_epoch = v.currentEpoch) :
    FlagTotalsOk v.abs.validators.data.toList (v.abs.previousEpochParticipation f.altair).data.toList
      (getPreviousEpoch v.abs) inner.previous_epoch_cache ∧
    FlagTotalsOk v.abs.validators.data.toList (v.abs.currentEpochParticipation f.altair).data.toList
      (getCurrentEpoch v.abs) inner.current_epoch_cache := by
  have := (h _ rfl).2
  rw [epoch, u64_currentEpoch, epochBefore_current] at this
  exact this (.inl rfl)

theorem Setting.increment_val (setting : Setting spec config) : spec.effective_balance_increment.val = 10 ^ 9 :=
  (congrArg UInt64.toNat setting.fits.effective_balance_increment).trans (by decide)

theorem is_progressive_balances_enabled_eq (v : View f) :
    types.state.progressive_balances_cache.is_progressive_balances_enabled v.state = ok true := by
  simp only [types.state.progressive_balances_cache.is_progressive_balances_enabled, EpochRest.fork_name_unchecked_eq,
    bind_ok, bind_tc_ok, EpochRest.altair_enabled_live]

/-- After `initialize_progressive_balances_cache` the cache is built for the current epoch. -/
theorem EpochRest.progressive_built (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (current : ProgressiveCurrent v) (sized : ParticipationMatches v.abs) (fits : effectiveBalanceSum v.abs < 2 ^ 64) :
    ∃ inner, initialize_progressive_balances_cache v.state spec =
        ok (.Ok (), View.state { v with progressive_balances_cache := ⟨some inner⟩ }) ∧
      inner.current_epoch = v.currentEpoch ∧ CachesOk { v with progressive_balances_cache := ⟨some inner⟩ } := by
  cases built : v.progressive_balances_cache.inner with
  | some inner =>
    have same : v = { v with progressive_balances_cache := ⟨some inner⟩ } := by rw [← built]
    refine ⟨inner, ?_, current inner built, same ▸ caches⟩
    rw [← same]
    simp only [initialize_progressive_balances_cache, is_progressive_balances_enabled_eq, lh, ↓reduceIte,
      ProgressiveBalancesCache.is_initialized, built, core.option.Option.is_some, Option.isSome_some]
  | none =>
    obtain ⟨zero, new, empty⟩ := totals_new_ok (spec := spec) setting.increment_val
    obtain ⟨size, size'⟩ := sized f.altair
    simp only [View.abs_previous_epoch_participation_data, View.abs_current_epoch_participation_data,
      View.abs_validators_data, List.size_toArray, List.length_map] at size size'
    have validators : v.abs.validators.data.toList = v.validators.vals.map validator := by simp
    have previous : (v.abs.previousEpochParticipation f.altair).data.toList =
      v.previous_epoch_participation.vals.map participation := by simp
    have current : (v.abs.currentEpochParticipation f.altair).data.toList =
      v.current_epoch_participation.vals.map participation := by simp
    have low : ∀ flags e flag, 0 + flagSum (v.validators.vals.map validator) flags e flag < 2 ^ 64 := fun flags e flag => by
      have a := flagSum_le (v.validators.vals.map validator) flags e flag
      have b := activeSum_le (v.validators.vals.map validator) e
      have c : effectiveBalanceSum v.abs = ((v.validators.vals.map validator).map (·.effectiveBalance.toNat)).sum := by
        rw [effectiveBalanceSum, validators]
      omega
    obtain ⟨one, two, run, held, held'⟩ := EpochRest.init_loop (f := f) (current := v.currentEpoch) (previous := v.previousEpoch)
      v.validators.vals v.current_epoch_participation.vals v.previous_epoch_participation.vals size' size zero zero _ _
      empty empty (fun flag _ => low _ _ _) (fun flag _ => low _ _ _)
    have previousOk : FlagTotalsOk v.abs.validators.data.toList (v.abs.previousEpochParticipation f.altair).data.toList
        (getPreviousEpoch v.abs) one := by
      rw [validators, previous]
      exact flagTotalsOk_iff.mpr (held.congr fun _ _ => Nat.zero_add _)
    have currentOk : FlagTotalsOk v.abs.validators.data.toList (v.abs.currentEpochParticipation f.altair).data.toList
        (getCurrentEpoch v.abs) two := by
      rw [validators, current]
      exact flagTotalsOk_iff.mpr (held'.congr fun _ _ => Nat.zero_add _)
    refine ⟨⟨v.currentEpoch, one, two⟩, ?_, rfl, caches.with_progressive (ProgressiveOk.of_current rfl previousOk currentOk)⟩
    have metrics := update_progressive_balances_metrics_ok (inner := ⟨v.currentEpoch, one, two⟩) previousOk currentOk
    simp only [initialize_progressive_balances_cache, is_progressive_balances_enabled_eq, lh, ↓reduceIte,
      ProgressiveBalancesCache.is_initialized, built, core.option.Option.is_some, Option.isSome_none, Bool.false_eq_true,
      new, run, ProgressiveBalancesCache.initialize, metrics]

/-- The totals of the previous and the current epoch, built or already there. -/
theorem initialize_progressive_balances_cache_ok (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (current : ProgressiveCurrent v) (participation : ParticipationMatches v.abs)
    (sum : effectiveBalanceSum v.abs < 2 ^ 64) :
    ∃ w cache, initialize_progressive_balances_cache v.state spec = ok (.Ok (), View.state w) ∧
      w = { v with progressive_balances_cache := cache } ∧ CachesOk w ∧
      ∃ inner, w.progressive_balances_cache.inner = some inner ∧ u64 inner.current_epoch = getCurrentEpoch v.abs := by
  obtain ⟨inner, run, epoch, ok⟩ := EpochRest.progressive_built setting v caches current participation sum
  exact ⟨_, _, run, rfl, ok, inner, rfl, by rw [epoch, u64_currentEpoch]⟩

/-- `update_progressive_balances_on_epoch_transition` runs after the flags are rotated: the totals of the
current epoch are now the ones of the previous flags, and no current flag is set. The other caches do not matter. -/
theorem EpochRest.progressive_moved (setting : Setting spec config) (v : View f)
    {inner : Inner} (built : v.progressive_balances_cache.inner = some inner) (epoch : inner.current_epoch = v.currentEpoch)
    (rotated : FlagTotalsOk v.abs.validators.data.toList (v.abs.previousEpochParticipation f.altair).data.toList
      (getCurrentEpoch v.abs) inner.current_epoch_cache)
    (cleared : ∃ n, (v.abs.currentEpochParticipation f.altair).data.toList = List.replicate n 0) :
    ∃ inner', update_progressive_balances_on_epoch_transition v.state spec =
        ok (.Ok (), View.state { v with progressive_balances_cache := ⟨some inner'⟩ }) ∧
      u64 inner'.current_epoch = getCurrentEpoch v.abs + 1 ∧ ProgressiveOk v.abs f.altair ⟨some inner'⟩ := by
  obtain ⟨zero, new, empty⟩ := totals_new_ok (spec := spec) setting.increment_val
  have next : addChecked (getCurrentEpoch v.abs) 1 = .ok (getCurrentEpoch v.abs + 1) := by
    have := getCurrentEpoch_lt v.abs
    rw [addChecked, ite_eq_left (by rw [UInt64.toNat_one]; omega)]
  have currentOk : FlagTotalsOk v.abs.validators.data.toList (v.abs.currentEpochParticipation f.altair).data.toList
      (getCurrentEpoch v.abs + 1) zero := by
    obtain ⟨n, none_⟩ := cleared
    rw [none_]
    exact flagTotalsOk_iff.mpr (empty.congr fun flag inside => (flagSum_zero _ n _ inside).symm)
  refine ⟨⟨toU64 (getCurrentEpoch v.abs + 1), inner.current_epoch_cache, zero⟩, ?_, rfl, ?_⟩
  · have metrics := update_progressive_balances_metrics_ok
      (inner := ⟨toU64 (getCurrentEpoch v.abs + 1), inner.current_epoch_cache, zero⟩) rotated currentOk
    simp only [update_progressive_balances_on_epoch_transition, is_progressive_balances_enabled_eq, lh, ↓reduceIte,
      ProgressiveBalancesCache.on_epoch_transition, built, epoch, next, new, metrics]
  · rintro _ ⟨⟩
    rw [u64_toU64, epochBefore_next]
    exact ⟨Nat.le_of_eq (next_toNat _), fun _ => ⟨rotated, currentOk⟩⟩

/-- The same for a state whose caches are right. -/
theorem update_progressive_balances_on_epoch_transition_ok (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    {inner : Inner} (built : v.progressive_balances_cache.inner = some inner) (epoch : inner.current_epoch = v.currentEpoch)
    (rotated : FlagTotalsOk v.abs.validators.data.toList (v.abs.previousEpochParticipation f.altair).data.toList
      (getCurrentEpoch v.abs) inner.current_epoch_cache)
    (cleared : ∃ n, (v.abs.currentEpochParticipation f.altair).data.toList = List.replicate n 0) :
    ∃ inner', update_progressive_balances_on_epoch_transition v.state spec =
        ok (.Ok (), View.state { v with progressive_balances_cache := ⟨some inner'⟩ }) ∧
      u64 inner'.current_epoch = getCurrentEpoch v.abs + 1 ∧
      CachesOk { v with progressive_balances_cache := ⟨some inner'⟩ } := by
  obtain ⟨inner', run, moved, ok⟩ := EpochRest.progressive_moved setting v built epoch rotated cleared
  exact ⟨inner', run, moved, caches.with_progressive ok⟩

end LeanLh.Refines
