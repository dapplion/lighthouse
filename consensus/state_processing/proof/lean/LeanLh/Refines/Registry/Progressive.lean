module

public import LeanLh.Refines.Registry.Written
public import LeanLh.Refines.EpochLoop.Steps

/-!
# Registry: the progressive balances when a validator is slashed

The totals of the attesting balances count no slashed validator. So a slashing takes the effective balance of the
validator off the total of each flag that it has, in both epochs.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Registry
open types.state.progressive_balances_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Registry

/-- A total with the balance taken off, for a flag of the validator below a bound. -/
def lower (flags : types.attestation.participation_flags.ParticipationFlags) (amount : U64) (n k : Nat)
    (b : types.state.balance.Balance) : types.state.balance.Balance :=
  if k < n ∧ hasFlag (participation flags) k.toUInt64 = true then { b with raw := toU64 (u64 b.raw - u64 amount) } else b

/-- The totals with a balance taken off each flag of the validator below a bound. -/
def lowered (flags : types.attestation.participation_flags.ParticipationFlags) (amount : U64) (n : Nat)
    (totals : EpochTotalBalances) : EpochTotalBalances :=
  ⟨.make 3#usize (totals.total_flag_balances.val.mapIdx (lower flags amount n)) (by simp)⟩

@[simp] theorem lowered_get (flags amount n totals) (k : Nat) :
    (lowered flags amount n totals).total_flag_balances.val[k]? =
      (totals.total_flag_balances.val[k]?).map (lower flags amount n k) := by
  simp [lowered]

theorem totals_ext {a b : EpochTotalBalances}
    (same : ∀ k < 3, a.total_flag_balances.val[k]? = b.total_flag_balances.val[k]?) : a = b := by
  obtain ⟨xs⟩ := a; obtain ⟨ys⟩ := b
  refine congrArg _ (Aeneas.Std.Array.ext _ _ (List.ext_getElem? fun k => ?_))
  by_cases inside : k < 3
  · exact same k inside
  · rw [List.getElem?_eq_none (by simp; omega), List.getElem?_eq_none (by simp; omega)]

theorem lowered_zero (flags amount totals) : lowered flags amount 0 totals = totals :=
  totals_ext fun k _ => by
    rw [lowered_get, show lower flags amount 0 k = id from funext fun b => by simp [lower], Option.map_id]; rfl

theorem set_opt_some {α : Type} (l : List α) (i : Nat) (x : α) : l.set_opt i (some x) = l.set i x := by
  induction l generalizing i with
  | nil => simp
  | cons y l ih =>
    cases i with
    | zero => simp
    | succ i => simp [ih]

theorem on_slashing_step (flags : types.attestation.participation_flags.ParticipationFlags) (amount : U64) (n : Usize)
    (inside : n.val < 3) (totals : EpochTotalBalances)
    (enough : ∀ b, totals.total_flag_balances.val[n.val]? = some b → hasFlag (participation flags) n.val.toUInt64 = true →
      amount.val ≤ b.raw.val) :
    ∃ n' : Usize, n'.val = n.val + 1 ∧
      EpochTotalBalances.on_slashing_loop.body flags amount ⟨n, 3#usize⟩ (lowered flags amount n.val totals) =
        ok (.cont (⟨n', 3#usize⟩, lowered flags amount n'.val totals)) := by
  obtain ⟨n', value, next⟩ := SinglePass.next_lt (a := n) (b := 3#usize) inside
  refine ⟨n', value, ?_⟩
  obtain ⟨b, entry⟩ : ∃ b, totals.total_flag_balances.val[n.val]? = some b :=
    ⟨_, List.getElem?_eq_getElem (by rw [totals.total_flag_balances.property]; exact inside)⟩
  simp only [EpochTotalBalances.on_slashing_loop.body, next, SinglePass.has_flag_ok flags n inside, lh]
  cases set : hasFlag (participation flags) n.val.toUInt64 with
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte]
    refine congrArg (fun t => ok (ControlFlow.cont ((⟨n', 3#usize⟩ : core.ops.range.Range Usize), t))) (totals_ext fun k _ => ?_)
    rw [lowered_get, lowered_get, value]
    refine congrArg (Option.map · _) (funext fun b => ?_)
    by_cases here : k = n.val
    · subst here; simp [lower, set]
    · simp [lower, show k < n.val + 1 ↔ k < n.val by omega]
  | true =>
    have enough := enough b entry set
    simp only [lh, Array.to_slice_mut, lift, core.slice.Slice.get_mut, types.state.balance.Balance.safe_sub_assign,
      safe_arith.SafeArith.safe_sub_assign, core.result.Try.branch.branch_at_mut, ↓reduceIte,
      Slice.getElem?_Usize_eq, Array.val_to_slice, lowered_get, entry, Option.map_some]
    have same : (lower flags amount n.val n.val b).raw = b.raw := by simp [lower]
    have fits : subChecked (u64 b.raw) (u64 amount) = .ok (u64 b.raw - u64 amount) := by
      unfold subChecked; exact ite_eq_left (UInt64.le_iff_toNat_le.mpr (by simpa only [u64_toNat] using enough))
    simp only [same, fits, lh]
    refine congrArg (fun t => ok (ControlFlow.cont ((⟨n', 3#usize⟩ : core.ops.range.Range Usize), t))) (totals_ext fun k _ => ?_)
    rw [lowered_get, value, Array.from_slice_val _ _ (by simp [Slice.set_opt_val_eq]), Slice.set_opt_val_eq, Array.val_to_slice]
    rw [set_opt_some, List.getElem?_set]
    have long : n.val < (lowered flags amount n.val totals).total_flag_balances.val.length := by simpa using inside
    by_cases here : n.val = k
    · subst here
      simp only [↓reduceIte, long, entry, Option.map_some]
      simp [lower, set]
    · rw [ite_eq_right here, lowered_get]
      refine congrArg (Option.map · _) (funext fun b => ?_)
      simp [lower, show k < n.val + 1 ↔ k < n.val by omega]

theorem on_slashing_ok (flags : types.attestation.participation_flags.ParticipationFlags) (amount : U64)
    (totals : EpochTotalBalances)
    (enough : ∀ k < 3, ∀ b, totals.total_flag_balances.val[k]? = some b →
      hasFlag (participation flags) k.toUInt64 = true → amount.val ≤ b.raw.val) :
    EpochTotalBalances.on_slashing totals flags amount = ok (.Ok (), lowered flags amount 3 totals) := by
  obtain ⟨n1, v1, s1⟩ := on_slashing_step flags amount 0#usize (by decide) totals (enough 0 (by decide))
  obtain ⟨n2, v2, s2⟩ := on_slashing_step flags amount n1 (by rw [v1]; decide) totals (enough _ (by rw [v1]; decide))
  obtain ⟨n3, v3, s3⟩ := on_slashing_step flags amount n2 (by rw [v2, v1]; decide) totals (enough _ (by rw [v2, v1]; decide))
  have three : n3.val = 3 := by rw [v3, v2, v1]; rfl
  have last : EpochTotalBalances.on_slashing_loop.body flags amount ⟨n3, 3#usize⟩ (lowered flags amount n3.val totals) =
      ok (.done (.Ok (), lowered flags amount 3 totals)) := by
    rw [three]
    simp only [EpochTotalBalances.on_slashing_loop.body, SinglePass.next_ge (a := n3) (b := 3#usize) (by rw [three]; decide), lh]
  have zero := lowered_zero flags amount totals
  simp only [EpochTotalBalances.on_slashing, EpochTotalBalances.on_slashing_loop, types.core.consts.altair.NUM_FLAG_INDICES]
  rw [show (0#usize).val = 0 from rfl, zero] at s1
  rw [loop.eq_1]; simp only [s1, lh]
  rw [loop.eq_1]; simp only [s2, lh]
  rw [loop.eq_1]; simp only [s3, lh]
  rw [loop.eq_1]; simp only [last, lh]

/-! ## The sums -/

theorem sum_set {xs : List Nat} {i a : Nat} (b : Nat) (found : xs[i]? = some a) : (xs.set i b).sum + a = xs.sum + b := by
  induction xs generalizing i with
  | nil => simp at found
  | cons x xs ih =>
    cases i with
    | zero => simp at found; subst found; simp; omega
    | succ i => have := ih (by simpa using found); simp; omega

theorem hasFlag_zero : ∀ k < 3, hasFlag (0 : ParticipationFlags) k.toUInt64 = false := by decide

/-- One more slashed validator: its balance leaves the sum of each flag that it has. -/
theorem flagSum_slash {xs : List Validator} {flags : List ParticipationFlags} {i : Nat} {x y : Validator}
    {p : ParticipationFlags} (epoch : Epoch) (k : Nat) (inside : k < 3) (found : xs[i]? = some x) (flag : flags[i]? = some p)
    (before : x.slashed = false) (after : y.slashed = true) (active : p ≠ 0 → isActiveValidator x epoch = true) :
    flagSum (xs.set i y) flags epoch k.toUInt64 + (if hasFlag p k.toUInt64 then x.effectiveBalance.toNat else 0) =
      flagSum xs flags epoch k.toUInt64 := by
  have here : (xs.zip flags)[i]? = some (x, p) := List.getElem?_zip_eq_some.mpr ⟨found, flag⟩
  have zip : (xs.set i y).zip flags = (xs.zip flags).set i (y, p) := by
    refine List.ext_getElem? fun j => ?_
    by_cases same : j = i
    · subst same
      rw [List.getElem?_set_self (List.getElem?_eq_some_iff.mp here).1]
      exact List.getElem?_zip_eq_some.mpr ⟨by rw [List.getElem?_set_self (List.getElem?_eq_some_iff.mp found).1], flag⟩
    · rw [List.getElem?_set_ne (fun e => same e.symm)]
      simp only [List.zip, List.getElem?_zipWith]
      rw [List.getElem?_set_ne (fun e => same e.symm)]
  unfold flagSum
  rw [zip, List.map_set]
  have total := sum_set (xs := (xs.zip flags).map fun (v, p) =>
    if isActiveValidator v epoch && !v.slashed && hasFlag p k.toUInt64 then v.effectiveBalance.toNat else 0) (i := i) 0
    (by rw [List.getElem?_map, here]; rfl)
  have old : (if isActiveValidator x epoch && !x.slashed && hasFlag p k.toUInt64 then x.effectiveBalance.toNat else 0) =
      if hasFlag p k.toUInt64 then x.effectiveBalance.toNat else 0 := by
    cases set : hasFlag p k.toUInt64 with
    | false => simp
    | true =>
      have some : p ≠ 0 := fun e => by rw [e, hasFlag_zero k inside] at set; cases set
      simp [active some, before]
  simp only [after, Bool.not_true, Bool.and_false, Bool.false_and, Bool.false_eq_true, ↓reduceIte]
  simp only [old] at total
  exact total

theorem epochBefore_current (t : BeaconState Preset.mainnet f.fork) : epochBefore (getCurrentEpoch t) = getPreviousEpoch t := by
  apply UInt64.toNat_inj.mp
  have value := getPreviousEpoch_toNat t
  unfold epochBefore
  split
  · rename_i zero
    rw [zero] at value
    rw [value]; rfl
  · rename_i some
    have : 1 ≤ (getCurrentEpoch t).toNat := Nat.pos_of_ne_zero fun zero => some (UInt64.toNat_inj.mp zero)
    rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by rw [UInt64.toNat_one]; exact this)), value,
      UInt64.toNat_one]

/-- The totals of one epoch, before and after the slashing. -/
theorem totals_slash {xs : List Validator} {flags : List ParticipationFlags} {epoch : Epoch} {totals : EpochTotalBalances}
    (good : FlagTotalsOk xs flags epoch totals) {i : Nat} {x y : Validator}
    {p : types.attestation.participation_flags.ParticipationFlags} (amount : U64) (found : xs[i]? = some x)
    (flag : flags[i]? = some (participation p)) (before : x.slashed = false) (after : y.slashed = true)
    (active : participation p ≠ 0 → isActiveValidator x epoch = true) (same : x.effectiveBalance = u64 amount) :
    EpochTotalBalances.on_slashing totals p amount = ok (.Ok (), lowered p amount 3 totals) ∧
      FlagTotalsOk (xs.set i y) flags epoch (lowered p amount 3 totals) := by
  have sums := fun k inside => flagSum_slash (y := y) epoch k inside found flag before after active
  have value : x.effectiveBalance.toNat = amount.val := by rw [same, u64_toNat]
  refine ⟨on_slashing_ok p amount totals fun k inside b entry set => ?_, fun k inside => ?_⟩
  · obtain ⟨b', entry', _, raw⟩ := good k inside
    rw [entry] at entry'; cases entry'
    have := sums k inside
    rw [set, value] at this
    simp only [↓reduceIte] at this
    omega
  · obtain ⟨b, entry, minimum, raw⟩ := good k inside
    refine ⟨lower p amount 3 k b, by rw [lowered_get, entry]; rfl, ?_, ?_⟩
    · unfold lower; split <;> exact minimum
    · have := sums k inside
      rw [value] at this
      unfold lower
      cases set : hasFlag (participation p) k.toUInt64 with
      | false =>
        rw [set] at this
        simp only [Bool.false_eq_true, ↓reduceIte, and_false, Nat.add_zero] at this ⊢
        omega
      | true =>
        rw [set] at this
        simp only [↓reduceIte] at this
        simp only [inside, and_self, ↓reduceIte, toU64_val]
        rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by simp only [u64_toNat]; omega))]
        simp only [u64_toNat]
        omega

/-- The cache after a slashing. `t` is the state before the write of the validator, `t'` the state after it. -/
theorem progressive_slash {t t' : BeaconState Preset.mainnet f.fork} {cache : ProgressiveBalancesCache} {inner : Inner}
    (good : ProgressiveOk t f.altair cache) (cached : cache.inner = some inner)
    (now : u64 inner.current_epoch = getCurrentEpoch t) (flagsActive : FlagsActive t f.altair) {i : Nat} {x y : Validator}
    {p q : types.attestation.participation_flags.ParticipationFlags} (amount : U64)
    (found : t.validators.data.toList[i]? = some x)
    (previous : (t.previousEpochParticipation f.altair).data.toList[i]? = some (participation p))
    (current : (t.currentEpochParticipation f.altair).data.toList[i]? = some (participation q))
    (before : x.slashed = false) (after : y.slashed = true) (same : x.effectiveBalance = u64 amount)
    (validators : t'.validators.data.toList = t.validators.data.toList.set i y) (slot : t'.slot = t.slot)
    (previousSame : t'.previousEpochParticipation f.altair = t.previousEpochParticipation f.altair)
    (currentSame : t'.currentEpochParticipation f.altair = t.currentEpochParticipation f.altair) :
    ∃ inner', ProgressiveBalancesCache.on_slashing cache p q amount = ok (.Ok (), ⟨some inner'⟩) ∧
      inner'.current_epoch = inner.current_epoch ∧ ProgressiveOk t' f.altair ⟨some inner'⟩ := by
  obtain ⟨ahead, value⟩ := good inner cached
  obtain ⟨one, two⟩ := value (.inl (by rw [now]))
  have epoch : getCurrentEpoch t' = getCurrentEpoch t := by simp only [getCurrentEpoch, slot]
  have first := epochBefore_current t
  rw [now, first] at one
  rw [now] at two
  obtain ⟨run1, good1⟩ := totals_slash one (y := y) amount found previous before after
    (fun some => flagsActive.previous i x _ (by simpa using found) (by simpa using previous) some) same
  obtain ⟨run2, good2⟩ := totals_slash two (y := y) amount found current before after
    (fun some => flagsActive.current i x _ (by simpa using found) (by simpa using current) some) same
  refine ⟨⟨inner.current_epoch, lowered p amount 3 inner.previous_epoch_cache,
    lowered q amount 3 inner.current_epoch_cache⟩, ?_, rfl, ?_⟩
  · simp only [ProgressiveBalancesCache.on_slashing, ProgressiveBalancesCache.get_inner_mut, cached, core.option.Option.as_mut, lh, run1, run2]
  · intro inner' cached'
    cases cached'
    refine ⟨by simp only [NotAhead, epoch]; exact ahead, fun _ => ?_⟩
    simp only
    rw [now, first, validators, previousSame, currentSame]
    exact ⟨good1, good2⟩

end Registry

theorem update_progressive_balances_on_slashing_ok (v : View f) (i : Usize) (amount : U64)
    {p q : types.attestation.participation_flags.ParticipationFlags} {cache : ProgressiveBalancesCache}
    (previous : v.previous_epoch_participation.vals[i.val]? = some p)
    (current : v.current_epoch_participation.vals[i.val]? = some q)
    (run : ProgressiveBalancesCache.on_slashing v.progressive_balances_cache p q amount = ok (.Ok (), cache)) :
    state_processing.common.update_progressive_balances_cache.update_progressive_balances_on_slashing v.state i amount =
      ok (.Ok (), ({ v with progressive_balances_cache := cache } : View f).state) := by
  simp only [state_processing.common.update_progressive_balances_cache.update_progressive_balances_on_slashing,
    is_progressive_balances_enabled, lh, previous, current, run, ↓reduceIte]

end LeanLh.Refines
