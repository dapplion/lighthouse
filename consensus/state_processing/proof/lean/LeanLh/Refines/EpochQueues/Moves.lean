module

public import LeanLh.Refines.EpochQueues.NewValidator
public import LeanLh.Refines.Balances

/-!
# Writes of a balance after the loop

As `increase_balance_corr` and `decrease_balance_corr`, but with no assumption on the caches: after the loop some of
them are old. With enough room no write fails.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The sum of two amounts, when it fits. -/
theorem sum_fits {a b : U64} (fits : a.val + b.val < 2 ^ 64) :
    ∃ c : U64, c.val = a.val + b.val ∧ addChecked (u64 a) (u64 b) = .ok (u64 c) := by
  have fits' : (u64 a).toNat + (u64 b).toNat < 2 ^ 64 := by rwa [u64_toNat, u64_toNat]
  refine ⟨toU64 (u64 a + u64 b), ?_, by rw [addChecked, ite_eq_left fits', u64_toU64]⟩
  rw [← u64_toNat, u64_toU64, UInt64.toNat_add, Nat.mod_eq_of_lt fits', u64_toNat, u64_toNat]

theorem increaseBalance_ok (setting : Setting spec config) (v : View f) (i : Usize) {b delta total : U64}
    (here : v.balances.vals[i.val]? = some b) (sum : addChecked (u64 b) (u64 delta) = .ok (u64 total)) :
    increaseBalance v.abs (index i) (u64 delta) = .ok (v.setBalance i.val total).abs := by
  have inside : i.val < v.balances.vals.length := (List.getElem?_eq_some_iff.mp here).1
  simp only [increaseBalance, getBalance_abs setting.h64, here, lh, sum, setBalance_abs setting.h64 v i total inside]

theorem increase_balance_ok (setting : Setting spec config) (v : View f) (i : Usize) {b delta : U64}
    (here : v.balances.vals[i.val]? = some b) (fits : b.val + delta.val < 2 ^ 64) :
    ∃ total : U64, total.val = b.val + delta.val ∧
      state_processing.common.increase_balance v.state i delta = ok (.Ok (), (v.setBalance i.val total).state) ∧
      increaseBalance v.abs (index i) (u64 delta) = .ok (v.setBalance i.val total).abs := by
  obtain ⟨total, value, sum⟩ := sum_fits fits
  refine ⟨total, value, ?_, increaseBalance_ok setting v i here sum⟩
  simp only [state_processing.common.increase_balance, state_processing.common.increase_balance_directly, here, lh, sum]
  rfl

theorem decrease_balance_ok (setting : Setting spec config) (v : View f) (i : Usize) {b delta : U64}
    (here : v.balances.vals[i.val]? = some b) (le : delta.val ≤ b.val) :
    ∃ left : U64, left.val = b.val - delta.val ∧
      state_processing.common.decrease_balance v.state i delta = ok (.Ok (), (v.setBalance i.val left).state) ∧
      decreaseBalance v.abs (index i) (u64 delta) = .ok (v.setBalance i.val left).abs := by
  have inside : i.val < v.balances.vals.length := (List.getElem?_eq_some_iff.mp here).1
  refine ⟨_, ?_, by
    simp only [state_processing.common.decrease_balance, state_processing.common.decrease_balance_directly, here, lh]
    rfl, by
    simp only [decreaseBalance, getBalance_abs setting.h64, here, lh]
    rw [← u64_saturating_sub, setBalance_abs setting.h64 v i _ inside]⟩
  have value := congrArg UInt64.toNat (u64_saturating_sub b delta)
  rw [toNat_saturatingSub] at value
  simpa only [u64_toNat] using value

/-- The sum of the balances. -/
def View.funds (v : View f) : Nat := (v.balances.vals.map (·.val)).sum

/-- The sum of the effective balances. -/
def View.staked (v : View f) : Nat := (v.validators.vals.map (·.effective_balance.val)).sum

theorem amounts_set {xs : List U64} {i : Nat} {old new : U64} (here : xs[i]? = some old) :
    ((xs.set i new).map (·.val)).sum + old.val = (xs.map (·.val)).sum + new.val := by
  induction xs generalizing i with
  | nil => simp at here
  | cons x xs ih =>
    cases i with
    | zero => simp only [List.getElem?_cons_zero, Option.some.injEq] at here; subst here; simp; omega
    | succ i =>
      simp only [List.getElem?_cons_succ] at here
      have := ih here
      simp only [List.set_cons_succ, List.map_cons, List.sum_cons]
      omega

theorem funds_setBalance {v : View f} {i : Nat} {old new : U64} (here : v.balances.vals[i]? = some old) :
    (v.setBalance i new).funds + old.val = v.funds + new.val := amounts_set here

theorem le_funds {v : View f} {i : Nat} {b : U64} (here : v.balances.vals[i]? = some b) : b.val ≤ v.funds := by
  have := amounts_set (new := 0#u64) here
  simp only [View.funds]
  have : (0#u64 : U64).val = 0 := rfl
  omega

end LeanLh.Refines
