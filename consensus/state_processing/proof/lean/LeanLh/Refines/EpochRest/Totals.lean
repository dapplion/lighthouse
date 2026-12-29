module

public import LeanLh.Refines.EpochRest.Flags

/-!
# The attesting totals of one epoch

`TotalsAre totals n` says that the three totals are `n 0`, `n 1` and `n 2`. Each function of
`EpochTotalBalances` adds to them or subtracts from them.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open lean_entry.types.state.progressive_balances_cache

/-- The totals of the three flags are `n 0`, `n 1` and `n 2`, and a read gives at least one increment. -/
def TotalsAre (totals : EpochTotalBalances) (n : Nat → Nat) : Prop :=
  ∀ (flag : Nat), flag < 3 → ∃ balance, totals.total_flag_balances.val[flag]? = some balance ∧
    balance.minimum.val = 10 ^ 9 ∧ balance.raw.val = n flag

theorem flagTotalsOk_iff {validators : List Validator} {flags : List ParticipationFlags} {epoch : Epoch}
    {totals : EpochTotalBalances} :
    FlagTotalsOk validators flags epoch totals ↔
      TotalsAre totals fun flag => flagSum validators flags epoch flag.toUInt64 := Iff.rfl

namespace TotalsAre

theorem congr {totals : EpochTotalBalances} {n m : Nat → Nat} (h : TotalsAre totals n)
    (same : ∀ flag < 3, n flag = m flag) : TotalsAre totals m := fun flag inside => by
  obtain ⟨b, at_, low, raw⟩ := h flag inside
  exact ⟨b, at_, low, raw.trans (same flag inside)⟩

/-- Another value for the total of one flag. -/
theorem set {totals : EpochTotalBalances} {n : Nat → Nat} (h : TotalsAre totals n) {i : Nat}
    {b : types.state.balance.Balance} {x : Nat} {a : Array types.state.balance.Balance 3#usize}
    (written : a.val = totals.total_flag_balances.val.set i b) (low : b.minimum.val = 10 ^ 9) (raw : b.raw.val = x) :
    TotalsAre ⟨a⟩ (fun j => if j = i then x else n j) := fun flag inside => by
  obtain ⟨b', at_, low', raw'⟩ := h flag inside
  have size : flag < totals.total_flag_balances.val.length := (List.getElem?_eq_some_iff.mp at_).1
  by_cases same : flag = i
  · subst same
    exact ⟨b, by rw [written, List.getElem?_set_self size], low, by simp only [↓reduceIte, raw]⟩
  · exact ⟨b', by rw [written, List.getElem?_set_ne (Ne.symm same), at_], low', by simp only [same, ↓reduceIte, raw']⟩

end TotalsAre

/-! ## Slots of an array -/

@[lh] theorem array_get {α : Type} {n : Usize} (a : Array α n) (i : Usize) :
    core.slice.Slice.get (core.slice.index.SliceIndexUsizeSlice α) (Array.to_slice a) i = ok a.val[i.val]? := by
  simp [core.slice.Slice.get]

@[lh] theorem array_get_mut {α : Type} {n : Usize} (a : Array α n) (i : Usize) :
    core.slice.Slice.get_mut (core.slice.index.SliceIndexUsizeSlice α) (Array.to_slice a) i =
      ok (a.val[i.val]?, (Array.to_slice a).set_opt i) := by
  simp [core.slice.Slice.get_mut]

theorem array_write_back {α : Type} {n : Usize} (a : Array α n) (i : Usize) (x : α) :
    (Array.from_slice a ((Array.to_slice a).set_opt i (some x))).val = a.val.set i.val x := by
  have set : ∀ (l : List α) (k : Nat), l.set_opt k (some x) = l.set k x := by
    intro l
    induction l with
    | nil => intro k; simp
    | cons y l ih => intro k; cases k with
      | zero => simp
      | succ k => simp [ih]
  rw [Array.from_slice_val _ _ (by simp [Slice.set_opt_val_eq]), Slice.set_opt_val_eq]
  simp [set]

/-- The larger of two numbers. -/
theorem u64_max_ok (a b : U64) : ∃ c, core.cmp.max core.cmp.OrdU64 a b = ok c ∧ c.val = max a.val b.val :=
  ⟨core.cmp.impls.OrdU64.max a b, by simp [liftFun2, core.cmp.max], by simp⟩

/-! ## The functions -/

section
variable {totals : EpochTotalBalances} {n : Nat → Nat} (h : TotalsAre totals n)
include h

theorem total_flag_balance_ok {i : Usize} (inside : i.val < 3) :
    ∃ x, EpochTotalBalances.total_flag_balance totals i = ok (.Ok x) ∧ x.val = max (10 ^ 9) (n i.val) := by
  obtain ⟨b, at_, low, raw⟩ := h i.val inside
  obtain ⟨x, run, value⟩ := u64_max_ok b.raw b.minimum
  refine ⟨x, ?_, by rw [value, low, raw, Nat.max_comm]⟩
  simp only [EpochTotalBalances.total_flag_balance, lh, at_, types.state.balance.Balance.get, run]

theorem on_new_attestation_ok {i : Usize} (inside : i.val < 3) {x : U64} (fits : n i.val + x.val < 2 ^ 64) :
    ∃ totals', EpochTotalBalances.on_new_attestation totals false i x = ok (.Ok (), totals') ∧
      TotalsAre totals' fun j => if j = i.val then n i.val + x.val else n j := by
  obtain ⟨b, at_, low, raw⟩ := h i.val inside
  have sum : addChecked (u64 b.raw) (u64 x) = .ok (u64 b.raw + u64 x) := by
    rw [addChecked, ite_eq_left (by rw [u64_toNat, u64_toNat, raw]; exact fits)]
  refine ⟨⟨Array.from_slice totals.total_flag_balances ((Array.to_slice totals.total_flag_balances).set_opt i
    (some { b with raw := toU64 (u64 b.raw + u64 x) }))⟩, ?_, ?_⟩
  · simp only [EpochTotalBalances.on_new_attestation, Bool.false_eq_true, ↓reduceIte, Array.to_slice_mut, lh, at_,
      types.state.balance.Balance.safe_add_assign, sum]
  · refine h.set (array_write_back _ _ _) low ?_
    rw [toU64_val, UInt64.toNat_add, u64_toNat, u64_toNat, raw, Nat.mod_eq_of_lt fits]

end

theorem usize3 : (3#usize).val = 3 := rfl
theorem usize0 : (0#usize).val = 0 := rfl

/-- A loop over the flags whose turn for flag `i` writes `g i` in place of `n i`. -/
theorem flags_loop {E : Type} {body : core.ops.range.Range Usize × EpochTotalBalances →
      Result (ControlFlow (core.ops.range.Range Usize × EpochTotalBalances) (core.result.Result Unit E × EpochTotalBalances))}
    {n g : Nat → Nat} {totals : EpochTotalBalances} (start : TotalsAre totals n)
    (finish : ∀ iter s, core.iter.range.IteratorRange.next core.iter.range.StepUsize iter = ok (none, iter) →
      body (iter, s) = ok (.done (.Ok (), s)))
    (turn : ∀ (i k : Usize) s m, i.val < 3 →
      core.iter.range.IteratorRange.next core.iter.range.StepUsize ⟨i, 3#usize⟩ = ok (some i, ⟨k, 3#usize⟩) →
      TotalsAre s m → m i.val = n i.val →
      ∃ s', body (⟨i, 3#usize⟩, s) = ok (.cont (⟨k, 3#usize⟩, s')) ∧
        TotalsAre s' fun j => if j = i.val then g i.val else m j) :
    ∃ totals', loop body (⟨0#usize, 3#usize⟩, totals) = ok (.Ok (), totals') ∧ TotalsAre totals' g := by
  obtain ⟨⟨r, totals'⟩, run, rfl, fin⟩ := range_loop (body := body) (n := 3#usize)
    (P := fun i s => TotalsAre s fun j => if j < i then g j else n j)
    (Fin := fun b => b.1 = .Ok () ∧ TotalsAre b.2 g)
    (fun i k s inside next run held => by
      obtain ⟨s', step, held'⟩ := turn i k s _ (usize3 ▸ inside) run held (by simp)
      refine ⟨s', step, held'.congr fun j _ => ?_⟩
      by_cases same : j = i.val
      · subst same; simp [next]
      · simp only [same, ↓reduceIte, next]
        by_cases less : j < i.val
        · simp only [less, ↓reduceIte, show j < i.val + 1 by omega]
        · simp only [less, ↓reduceIte, show ¬ j < i.val + 1 by omega])
    (fun i s _ run held => ⟨_, finish _ s run, rfl, held.congr fun j inside => by simp [usize3, inside]⟩)
    0#usize totals (by simp) (start.congr fun j _ => by simp)
  exact ⟨totals', run, fin⟩

/-- The totals when a validator with the flags `p` and the balance `x` comes in. -/
theorem update_flag_total_balances_ok {totals : EpochTotalBalances} {n : Nat → Nat} (h : TotalsAre totals n)
    (p : types.attestation.participation_flags.ParticipationFlags) (validator : types.validator.validator.Validator)
    (fits : ∀ flag < 3, hasFlag (participation p) flag.toUInt64 = true → n flag + validator.effective_balance.val < 2 ^ 64) :
    ∃ totals', state_processing.common.update_progressive_balances_cache.update_flag_total_balances totals p validator =
        ok (.Ok (), totals') ∧
      TotalsAre totals' fun flag =>
        if hasFlag (participation p) flag.toUInt64 then n flag + validator.effective_balance.val else n flag := by
  simp only [state_processing.common.update_progressive_balances_cache.update_flag_total_balances,
    state_processing.common.update_progressive_balances_cache.update_flag_total_balances_loop, num_flags]
  refine flags_loop h (fun iter s run => ?_) fun i k s m inside run held same => ?_
  · simp only [state_processing.common.update_progressive_balances_cache.update_flag_total_balances_loop.body, run, lh]
  · by_cases set : hasFlag (participation p) i.val.toUInt64 = true
    · obtain ⟨s', step, held'⟩ := on_new_attestation_ok held inside (same ▸ fits i.val inside set)
      refine ⟨s', ?_, held'.congr fun j _ => by simp only [set, ↓reduceIte, same]⟩
      simp only [state_processing.common.update_progressive_balances_cache.update_flag_total_balances_loop.body, run, lh,
        has_flag_eq p inside, set, ↓reduceIte, step]
    · refine ⟨s, ?_, held.congr fun j _ => ?_⟩
      · simp only [state_processing.common.update_progressive_balances_cache.update_flag_total_balances_loop.body, run, lh,
          has_flag_eq p inside, set, Bool.false_eq_true, ↓reduceIte]
      · by_cases e : j = i.val
        · subst e; simp only [set, Bool.false_eq_true, ↓reduceIte, same]
        · simp only [e, ↓reduceIte]

/-- The totals when a validator with the flags `p` and the balance `x` goes out. -/
theorem on_slashing_ok {totals : EpochTotalBalances} {n : Nat → Nat} (h : TotalsAre totals n)
    (p : types.attestation.participation_flags.ParticipationFlags) (x : U64)
    (inside : ∀ flag < 3, hasFlag (participation p) flag.toUInt64 = true → x.val ≤ n flag) :
    ∃ totals', EpochTotalBalances.on_slashing totals p x = ok (.Ok (), totals') ∧
      TotalsAre totals' fun flag => if hasFlag (participation p) flag.toUInt64 then n flag - x.val else n flag := by
  simp only [EpochTotalBalances.on_slashing, EpochTotalBalances.on_slashing_loop, num_flags]
  refine flags_loop h (fun iter s run => ?_) fun i k s m below run held same => ?_
  · simp only [EpochTotalBalances.on_slashing_loop.body, run, lh]
  · by_cases set : hasFlag (participation p) i.val.toUInt64 = true
    · obtain ⟨b, at_, low, raw⟩ := held i.val below
      have le : u64 x ≤ u64 b.raw := by
        rw [u64_le_iff, raw, same]; exact inside i.val below set
      have diff : subChecked (u64 b.raw) (u64 x) = .ok (u64 b.raw - u64 x) := by rw [subChecked, ite_eq_left le]
      refine ⟨⟨Array.from_slice s.total_flag_balances ((Array.to_slice s.total_flag_balances).set_opt i
        (some { b with raw := toU64 (u64 b.raw - u64 x) }))⟩, ?_, ?_⟩
      · simp only [EpochTotalBalances.on_slashing_loop.body, run, lh, has_flag_eq p below, set, ↓reduceIte,
          Array.to_slice_mut, at_, types.state.balance.Balance.safe_sub_assign, diff]
      · refine held.set (array_write_back _ _ _) low ?_
        rw [toU64_val, UInt64.toNat_sub_of_le _ _ le, u64_toNat, u64_toNat, raw, same]
        simp only [set, ↓reduceIte]
    · refine ⟨s, ?_, held.congr fun j _ => ?_⟩
      · simp only [EpochTotalBalances.on_slashing_loop.body, run, lh, has_flag_eq p below, set, Bool.false_eq_true,
          ↓reduceIte]
      · by_cases e : j = i.val
        · subst e; simp only [set, Bool.false_eq_true, ↓reduceIte, same]
        · simp only [e, ↓reduceIte]

/-- The totals when the effective balance of a validator with the flags `p` goes from `old` to `new`. -/
theorem on_effective_balance_change_ok {totals : EpochTotalBalances} {n : Nat → Nat} (h : TotalsAre totals n)
    (slashed : Bool) (p : types.attestation.participation_flags.ParticipationFlags) (old new : U64)
    (inside : slashed = false → ∀ flag < 3, hasFlag (participation p) flag.toUInt64 = true →
      old.val ≤ n flag ∧ n flag - old.val + new.val < 2 ^ 64) :
    ∃ totals', EpochTotalBalances.on_effective_balance_change totals slashed p old new = ok (.Ok (), totals') ∧
      TotalsAre totals' fun flag =>
        if !slashed && hasFlag (participation p) flag.toUInt64 then n flag - old.val + new.val else n flag := by
  cases slashed with
  | true => exact ⟨totals, by simp only [EpochTotalBalances.on_effective_balance_change, ↓reduceIte], h.congr fun _ _ => by simp⟩
  | false =>
  simp only [EpochTotalBalances.on_effective_balance_change, EpochTotalBalances.on_effective_balance_change_loop,
    num_flags, Bool.false_eq_true, ↓reduceIte, Bool.not_false, Bool.true_and]
  refine flags_loop h (fun iter s run => ?_) fun i k s m below run held same => ?_
  · simp only [EpochTotalBalances.on_effective_balance_change_loop.body, run, lh]
  · by_cases set : hasFlag (participation p) i.val.toUInt64 = true
    · obtain ⟨b, at_, low, raw⟩ := held i.val below
      obtain ⟨le, fits⟩ := inside rfl i.val below set
      rw [← same, ← raw] at le fits
      suffices ∃ x : U64, EpochTotalBalances.on_effective_balance_change_loop.body p old new ⟨i, 3#usize⟩ s =
          ok (.cont (⟨k, 3#usize⟩, ⟨Array.from_slice s.total_flag_balances ((Array.to_slice s.total_flag_balances).set_opt i
            (some { b with raw := x }))⟩)) ∧ x.val = b.raw.val - old.val + new.val by
        obtain ⟨x, step, value⟩ := this
        refine ⟨_, step, held.set (array_write_back _ _ _) low ?_⟩
        rw [value, raw, same]
        simp only [set, ↓reduceIte]
      by_cases more : new > old
      · have more' : old.val < new.val := more
        have diff : subChecked (u64 new) (u64 old) = .ok (u64 new - u64 old) := by
          rw [subChecked, ite_eq_left ((u64_le_iff _ _).mpr (Nat.le_of_lt more'))]
        have value : (u64 new - u64 old).toNat = new.val - old.val :=
          UInt64.toNat_sub_of_le _ _ ((u64_le_iff _ _).mpr (Nat.le_of_lt more'))
        have sum : addChecked (u64 b.raw) (u64 new - u64 old) = .ok (u64 b.raw + (u64 new - u64 old)) := by
          rw [addChecked, ite_eq_left (by rw [value, u64_toNat]; omega)]
        refine ⟨toU64 (u64 b.raw + (u64 new - u64 old)), ?_, ?_⟩
        · simp only [EpochTotalBalances.on_effective_balance_change_loop.body, run, lh, has_flag_eq p below, set, ↓reduceIte,
            Array.to_slice_mut, at_, more, diff, types.state.balance.Balance.safe_add_assign, sum, u64_toU64]
        · rw [toU64_val, UInt64.toNat_add, value, u64_toNat, Nat.mod_eq_of_lt (by omega)]
          omega
      · have less : new.val ≤ old.val := Nat.le_of_not_lt more
        have diff : subChecked (u64 old) (u64 new) = .ok (u64 old - u64 new) := by
          rw [subChecked, ite_eq_left ((u64_le_iff _ _).mpr less)]
        have value : (u64 old - u64 new).toNat = old.val - new.val :=
          UInt64.toNat_sub_of_le _ _ ((u64_le_iff _ _).mpr less)
        have le' : u64 old - u64 new ≤ u64 b.raw := by
          rw [UInt64.le_iff_toNat_le, value, u64_toNat]; omega
        have rest : subChecked (u64 b.raw) (u64 old - u64 new) = .ok (u64 b.raw - (u64 old - u64 new)) := by
          rw [subChecked, ite_eq_left le']
        refine ⟨toU64 (u64 b.raw - (u64 old - u64 new)), ?_, ?_⟩
        · simp only [EpochTotalBalances.on_effective_balance_change_loop.body, run, lh, has_flag_eq p below, set, ↓reduceIte,
            Array.to_slice_mut, at_, more, diff, types.state.balance.Balance.safe_sub_assign, rest, u64_toU64]
        · rw [toU64_val, UInt64.toNat_sub_of_le _ _ le', value, u64_toNat]
          omega
    · refine ⟨s, ?_, held.congr fun j _ => ?_⟩
      · simp only [EpochTotalBalances.on_effective_balance_change_loop.body, run, lh, has_flag_eq p below, set,
          Bool.false_eq_true, ↓reduceIte]
      · by_cases e : j = i.val
        · subst e; simp only [set, Bool.false_eq_true, ↓reduceIte, same]
        · simp only [e, ↓reduceIte]

/-- New totals are all zero. -/
theorem totals_new_ok {spec : types.core.chain_spec.ChainSpec} (increment : spec.effective_balance_increment.val = 10 ^ 9) :
    ∃ totals, EpochTotalBalances.new spec = ok totals ∧ TotalsAre totals fun _ => 0 := by
  refine ⟨_, by simp only [EpochTotalBalances.new, types.state.balance.Balance.zero, lh]; rfl, fun flag inside => ?_⟩
  refine ⟨⟨0#u64, spec.effective_balance_increment⟩, ?_, increment, rfl⟩
  have : flag = 0 ∨ flag = 1 ∨ flag = 2 := by omega
  rcases this with rfl | rfl | rfl <;> rfl

end LeanLh.Refines
