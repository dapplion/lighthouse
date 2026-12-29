module

public import LeanLh.Refines.EpochRest.Sums
public import LeanLh.Refines.Registry.Ready

/-!
# The progressive balances cache

The theorems about one validator are on lists: the registry `validators` and the flags of one epoch. A step
uses them on the lists of its state.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open lean_entry.types.state.progressive_balances_cache

attribute [lh] ProgressiveBalancesCache.get_inner ProgressiveBalancesCache.get_inner_mut core.option.Option.as_ref
  core.option.Option.as_mut core.mem.replace

variable {inner : Inner} {validators : List Validator} {flags : List ParticipationFlags} {epoch : Epoch}

/-! ## Reads -/

/-- The attesting balance of a flag, for the previous epoch. -/
theorem previous_epoch_flag_attesting_balance_ok (h : FlagTotalsOk validators flags epoch inner.previous_epoch_cache)
    {i : Usize} (inside : i.val < 3) :
    ∃ x, ProgressiveBalancesCache.previous_epoch_flag_attesting_balance ⟨some inner⟩ i = ok (.Ok x) ∧
      x.val = max (10 ^ 9) (flagSum validators flags epoch i.val.toUInt64) := by
  obtain ⟨x, run, value⟩ := total_flag_balance_ok (flagTotalsOk_iff.mp h) inside
  exact ⟨x, by simp only [ProgressiveBalancesCache.previous_epoch_flag_attesting_balance, lh, run], value⟩

/-- The attesting balance of a flag, for the current epoch. -/
theorem current_epoch_flag_attesting_balance_ok (h : FlagTotalsOk validators flags epoch inner.current_epoch_cache)
    {i : Usize} (inside : i.val < 3) :
    ∃ x, ProgressiveBalancesCache.current_epoch_flag_attesting_balance ⟨some inner⟩ i = ok (.Ok x) ∧
      x.val = max (10 ^ 9) (flagSum validators flags epoch i.val.toUInt64) := by
  obtain ⟨x, run, value⟩ := total_flag_balance_ok (flagTotalsOk_iff.mp h) inside
  exact ⟨x, by simp only [ProgressiveBalancesCache.current_epoch_flag_attesting_balance, lh, run], value⟩

theorem target_index : types.core.consts.altair.TIMELY_TARGET_FLAG_INDEX = 1#usize := by
  simp [types.core.consts.altair.TIMELY_TARGET_FLAG_INDEX]

theorem previous_epoch_target_attesting_balance_ok (h : FlagTotalsOk validators flags epoch inner.previous_epoch_cache) :
    ∃ x, ProgressiveBalancesCache.previous_epoch_target_attesting_balance ⟨some inner⟩ = ok (.Ok x) ∧
      x.val = max (10 ^ 9) (flagSum validators flags epoch TIMELY_TARGET_FLAG_INDEX) := by
  simp only [ProgressiveBalancesCache.previous_epoch_target_attesting_balance, target_index]
  exact previous_epoch_flag_attesting_balance_ok h (by decide)

theorem current_epoch_target_attesting_balance_ok (h : FlagTotalsOk validators flags epoch inner.current_epoch_cache) :
    ∃ x, ProgressiveBalancesCache.current_epoch_target_attesting_balance ⟨some inner⟩ = ok (.Ok x) ∧
      x.val = max (10 ^ 9) (flagSum validators flags epoch TIMELY_TARGET_FLAG_INDEX) := by
  simp only [ProgressiveBalancesCache.current_epoch_target_attesting_balance, target_index]
  exact current_epoch_flag_attesting_balance_ok h (by decide)

/-- The metrics only read the totals. -/
theorem update_progressive_balances_metrics_ok {validators' : List Validator} {flags' : List ParticipationFlags} {epoch' : Epoch}
    (previous : FlagTotalsOk validators flags epoch inner.previous_epoch_cache)
    (current : FlagTotalsOk validators' flags' epoch' inner.current_epoch_cache) :
    state_processing.common.update_progressive_balances_cache.update_progressive_balances_metrics ⟨some inner⟩ =
      ok (.Ok ()) := by
  obtain ⟨x, run, _⟩ := previous_epoch_target_attesting_balance_ok previous
  obtain ⟨y, run', _⟩ := current_epoch_target_attesting_balance_ok current
  simp only [state_processing.common.update_progressive_balances_cache.update_progressive_balances_metrics, lh, run, run']

/-! ## A change of one validator -/

/-- The totals of the current epoch when the effective balance of the validator at `i` changes. -/
theorem progressive_on_effective_balance_change_ok (h : FlagTotalsOk validators flags epoch inner.current_epoch_cache)
    {i : Nat} {v : Validator} {p : types.attestation.participation_flags.ParticipationFlags}
    (here : validators[i]? = some v) (flagged : flags[i]? = some (participation p))
    (active : participation p ≠ 0 → isActiveValidator v epoch = true)
    (old new : U64) (before : u64 old = v.effectiveBalance)
    (fits : activeSum validators epoch + new.val < 2 ^ 64) :
    ∃ totals, ProgressiveBalancesCache.on_effective_balance_change ⟨some inner⟩ v.slashed p old new =
        ok (.Ok (), ⟨some { inner with current_epoch_cache := totals }⟩) ∧
      FlagTotalsOk (validators.set i { v with effectiveBalance := u64 new }) flags epoch totals := by
  have old_val : old.val = v.effectiveBalance.toNat := by rw [← before, u64_toNat]
  have weight : ∀ flag < 3, v.slashed = false → hasFlag (participation p) flag.toUInt64 = true →
      flagWeight epoch flag.toUInt64 v (participation p) = old.val := fun flag inside alive set => by
    simp [flagWeight, active (ne_zero_of_hasFlag inside set), alive, set, old_val]
  obtain ⟨totals, run, held⟩ := on_effective_balance_change_ok (flagTotalsOk_iff.mp h) v.slashed p old new
    fun alive flag inside set => by
      have le := flagWeight_le_flagSum here flagged epoch flag.toUInt64
      rw [weight flag inside alive set] at le
      have := flagSum_le validators flags epoch flag.toUInt64
      exact ⟨le, by omega⟩
  refine ⟨totals, by simp only [ProgressiveBalancesCache.on_effective_balance_change, lh, run], ?_⟩
  refine flagTotalsOk_iff.mpr (held.congr fun flag inside => ?_)
  have change := flagSum_set here flagged epoch flag.toUInt64 { v with effectiveBalance := u64 new }
  have le := flagWeight_le_flagSum here flagged epoch flag.toUInt64
  by_cases counted : v.slashed = false ∧ hasFlag (participation p) flag.toUInt64 = true
  · obtain ⟨alive, set⟩ := counted
    have after : flagWeight epoch flag.toUInt64 { v with effectiveBalance := u64 new } (participation p) = new.val := by
      have act : isActiveValidator { v with effectiveBalance := u64 new } epoch = true :=
        active (ne_zero_of_hasFlag inside set)
      rw [flagWeight, act]; simp [alive, set]
    rw [weight flag inside alive set] at change le
    rw [after] at change
    rw [ite_eq_left (by simp [alive, set])]
    omega
  · have none_ : ∀ b, flagWeight epoch flag.toUInt64 { v with effectiveBalance := b } (participation p) = 0 := fun b => by
      cases s : v.slashed <;> cases q : hasFlag (participation p) flag.toUInt64 <;> simp_all [flagWeight]
    have before := none_ v.effectiveBalance
    have after := none_ (u64 new)
    change flagWeight epoch flag.toUInt64 v (participation p) = 0 at before
    rw [before, after] at change
    have off : (!v.slashed && hasFlag (participation p) flag.toUInt64) = false := by
      cases s : v.slashed <;> cases q : hasFlag (participation p) flag.toUInt64 <;> simp_all
    simp only [off, Bool.false_eq_true, ↓reduceIte]
    omega

/-- The totals when the validator at `i` becomes slashed. -/
theorem totals_on_slashing_ok {totals : EpochTotalBalances} (h : FlagTotalsOk validators flags epoch totals)
    {i : Nat} {v : Validator} {p : types.attestation.participation_flags.ParticipationFlags}
    (here : validators[i]? = some v) (flagged : flags[i]? = some (participation p)) (alive : v.slashed = false)
    (active : participation p ≠ 0 → isActiveValidator v epoch = true)
    (balance : U64) (value : u64 balance = v.effectiveBalance) (w : Validator) (slashed : w.slashed = true) :
    ∃ totals', EpochTotalBalances.on_slashing totals p balance = ok (.Ok (), totals') ∧
      FlagTotalsOk (validators.set i w) flags epoch totals' := by
  have val : balance.val = v.effectiveBalance.toNat := by rw [← value, u64_toNat]
  have weight : ∀ flag < 3, hasFlag (participation p) flag.toUInt64 = true →
      flagWeight epoch flag.toUInt64 v (participation p) = balance.val := fun flag inside set => by
    simp [flagWeight, active (ne_zero_of_hasFlag inside set), alive, set, val]
  obtain ⟨totals', run, held⟩ := on_slashing_ok (flagTotalsOk_iff.mp h) p balance fun flag inside set => by
    have le := flagWeight_le_flagSum here flagged epoch flag.toUInt64
    rwa [weight flag inside set] at le
  refine ⟨totals', run, flagTotalsOk_iff.mpr (held.congr fun flag inside => ?_)⟩
  have change := flagSum_set here flagged epoch flag.toUInt64 w
  have after : flagWeight epoch flag.toUInt64 w (participation p) = 0 := by simp [flagWeight, slashed]
  rw [after] at change
  by_cases set : hasFlag (participation p) flag.toUInt64 = true
  · rw [weight flag inside set] at change
    simp only [set, ↓reduceIte]; omega
  · have zero : flagWeight epoch flag.toUInt64 v (participation p) = 0 := by simp [flagWeight, set]
    rw [zero] at change
    simp only [set, Bool.false_eq_true, ↓reduceIte]; omega

/-- The totals of both epochs when the validator at `i` becomes slashed. -/
theorem progressive_on_slashing_ok {epoch' : Epoch} {flags' : List ParticipationFlags}
    (previous : FlagTotalsOk validators flags epoch inner.previous_epoch_cache)
    (current : FlagTotalsOk validators flags' epoch' inner.current_epoch_cache)
    {i : Nat} {v : Validator} {p q : types.attestation.participation_flags.ParticipationFlags}
    (here : validators[i]? = some v) (flagged : flags[i]? = some (participation p))
    (flagged' : flags'[i]? = some (participation q)) (alive : v.slashed = false)
    (active : participation p ≠ 0 → isActiveValidator v epoch = true)
    (active' : participation q ≠ 0 → isActiveValidator v epoch' = true)
    (balance : U64) (value : u64 balance = v.effectiveBalance) (w : Validator) (slashed : w.slashed = true) :
    ∃ one two, ProgressiveBalancesCache.on_slashing ⟨some inner⟩ p q balance =
        ok (.Ok (), ⟨some { inner with previous_epoch_cache := one, current_epoch_cache := two }⟩) ∧
      FlagTotalsOk (validators.set i w) flags epoch one ∧ FlagTotalsOk (validators.set i w) flags' epoch' two := by
  obtain ⟨one, run, held⟩ := totals_on_slashing_ok previous here flagged alive active balance value w slashed
  obtain ⟨two, run', held'⟩ := totals_on_slashing_ok current here flagged' alive active' balance value w slashed
  exact ⟨one, two, by simp only [ProgressiveBalancesCache.on_slashing, lh, run, run'], held, held'⟩

/-- The totals when the active validator at `i` gets one more flag. -/
theorem totals_on_new_attestation_ok {totals : EpochTotalBalances} (h : FlagTotalsOk validators flags epoch totals)
    {i : Nat} {v : Validator} {p : ParticipationFlags} (here : validators[i]? = some v) (flagged : flags[i]? = some p)
    (active : isActiveValidator v epoch = true) {flag : Usize} (inside : flag.val < 3)
    (fresh : hasFlag p flag.val.toUInt64 = false) (balance : U64) (value : u64 balance = v.effectiveBalance)
    (fits : activeSum validators epoch < 2 ^ 64) :
    ∃ totals', EpochTotalBalances.on_new_attestation totals v.slashed flag balance = ok (.Ok (), totals') ∧
      FlagTotalsOk validators (flags.set i (addFlag p flag.val.toUInt64)) epoch totals' := by
  have val : balance.val = v.effectiveBalance.toNat := by rw [← value, u64_toNat]
  have change := fun j => flagSum_set_flags here flagged epoch j (addFlag p flag.val.toUInt64)
  cases s : v.slashed with
  | true =>
    refine ⟨totals, by simp only [EpochTotalBalances.on_new_attestation, ↓reduceIte], ?_⟩
    refine flagTotalsOk_iff.mpr ((flagTotalsOk_iff.mp h).congr fun j _ => ?_)
    have := change j.toUInt64
    simp only [flagWeight, s, Bool.not_true, Bool.and_false, Bool.false_and, Bool.false_eq_true, ↓reduceIte] at this
    omega
  | false =>
    have zero : flagWeight epoch flag.val.toUInt64 v p = 0 := by simp [flagWeight, fresh]
    have more : flagWeight epoch flag.val.toUInt64 v (addFlag p flag.val.toUInt64) = balance.val := by
      simp [flagWeight, active, s, hasFlag_addFlag, val]
    have room : flagSum validators flags epoch flag.val.toUInt64 + balance.val < 2 ^ 64 := by
      have := change flag.val.toUInt64
      have := flagSum_le validators (flags.set i (addFlag p flag.val.toUInt64)) epoch flag.val.toUInt64
      omega
    obtain ⟨totals', run, held⟩ := on_new_attestation_ok (flagTotalsOk_iff.mp h) inside room
    refine ⟨totals', run, flagTotalsOk_iff.mpr (held.congr fun j low => ?_)⟩
    by_cases same : j = flag.val
    · subst same
      have := change flag.val.toUInt64
      simp only [↓reduceIte]; omega
    · have keep : hasFlag (addFlag p flag.val.toUInt64) j.toUInt64 = hasFlag p j.toUInt64 :=
        hasFlag_addFlag_of_ne p (added := ⟨flag.val, inside⟩) (other := ⟨j, low⟩) (by simpa [Fin.ext_iff] using same)
      have := change j.toUInt64
      simp only [flagWeight, keep] at this
      simp only [same, ↓reduceIte]; omega

/-- A new flag of the current epoch. -/
theorem progressive_on_new_attestation_current_ok (h : FlagTotalsOk validators flags (u64 inner.current_epoch) inner.current_epoch_cache)
    {i : Nat} {v : Validator} {p : ParticipationFlags} (here : validators[i]? = some v) (flagged : flags[i]? = some p)
    (active : isActiveValidator v (u64 inner.current_epoch) = true) {flag : Usize} (inside : flag.val < 3)
    (fresh : hasFlag p flag.val.toUInt64 = false) (balance : U64) (value : u64 balance = v.effectiveBalance)
    (fits : activeSum validators (u64 inner.current_epoch) < 2 ^ 64) :
    ∃ totals, ProgressiveBalancesCache.on_new_attestation ⟨some inner⟩ inner.current_epoch v.slashed flag balance =
        ok (.Ok (), ⟨some { inner with current_epoch_cache := totals }⟩) ∧
      FlagTotalsOk validators (flags.set i (addFlag p flag.val.toUInt64)) (u64 inner.current_epoch) totals := by
  obtain ⟨totals, run, held⟩ := totals_on_new_attestation_ok h here flagged active inside fresh balance value fits
  exact ⟨totals, by simp only [ProgressiveBalancesCache.on_new_attestation, lh, decide_true, ↓reduceIte, run], held⟩

/-- A new flag of the previous epoch. -/
theorem progressive_on_new_attestation_previous_ok (h : FlagTotalsOk validators flags epoch inner.previous_epoch_cache)
    (e : types.core.slot_epoch.Epoch) (named : u64 e = epoch) (before : e.val + 1 = inner.current_epoch.val)
    {i : Nat} {v : Validator} {p : ParticipationFlags} (here : validators[i]? = some v) (flagged : flags[i]? = some p)
    (active : isActiveValidator v epoch = true) {flag : Usize} (inside : flag.val < 3)
    (fresh : hasFlag p flag.val.toUInt64 = false) (balance : U64) (value : u64 balance = v.effectiveBalance)
    (fits : activeSum validators epoch < 2 ^ 64) :
    ∃ totals, ProgressiveBalancesCache.on_new_attestation ⟨some inner⟩ e v.slashed flag balance =
        ok (.Ok (), ⟨some { inner with previous_epoch_cache := totals }⟩) ∧
      FlagTotalsOk validators (flags.set i (addFlag p flag.val.toUInt64)) epoch totals := by
  obtain ⟨totals, run, held⟩ := totals_on_new_attestation_ok h here flagged active inside fresh balance value fits
  have other : u64 e ≠ u64 inner.current_epoch := fun same => by
    have := congrArg UInt64.toNat same; simp only [u64_toNat] at this; omega
  have small := inner.current_epoch.hBounds
  have sum : addChecked (u64 e) (u64 1#u64) = .ok (u64 inner.current_epoch) := by
    have one : (u64 1#u64).toNat = 1 := rfl
    rw [addChecked, ite_eq_left (by rw [u64_toNat, one]; simp at small; omega)]
    refine congrArg Except.ok (UInt64.toNat_inj.mp ?_)
    rw [UInt64.toNat_add, u64_toNat, one, u64_toNat, before]
    exact Nat.mod_eq_of_lt (by simpa using small)
  rw [u64_one] at sum
  exact ⟨totals, by simp only [ProgressiveBalancesCache.on_new_attestation, lh, other, decide_false, Bool.false_eq_true,
    ↓reduceIte, sum, u64_toU64, decide_true, run], held⟩

end LeanLh.Refines
