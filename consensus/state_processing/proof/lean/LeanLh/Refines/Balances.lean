module

public import LeanLh.Refines.Run
public import LeanLh.Refines.Saturating
public import LeanLh.Refines.Frame

/-!
# Balances

`increase_balance` and `decrease_balance` are the functions of the spec with the same names.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs

variable {f : Live}

theorem index_toNat (h64 : System.Platform.numBits = 64) (i : Usize) : (index i).toNat = i.val := by
  have small := i.hBounds
  simp only [UScalarTy.numBits, h64] at small
  simp only [index, UInt64.toNat_ofNat']
  exact Nat.mod_eq_of_lt small

/-- `getBalance` on the state of a view. -/
theorem getBalance_abs (h64 : System.Platform.numBits = 64) (v : View f) (i : Usize) :
    getBalance v.abs (index i) = match v.balances.vals[i.val]? with
      | some balance => .ok (u64 balance)
      | none => .error (.indexOutOfRange (index i)) := by
  simp only [getBalance, index_toNat h64, View.abs_balances, View.vals_data, List.getElem?_toArray, List.getElem?_map]
  cases v.balances.vals[i.val]? <;> rfl

/-- The view with another balance for one validator. -/
def View.setBalance (v : View f) (i : Nat) (balance : U64) : View f := { v with balances := setAt v.balances i balance }

theorem setBalance_abs (h64 : System.Platform.numBits = 64) (v : View f) (i : Usize) (balance : U64)
    (inside : i.val < v.balances.vals.length) :
    v.abs.setBalance (index i) (u64 balance) = .ok (v.setBalance i.val balance).abs := by
  have inside' : (index i).toNat < v.abs.balances.data.size := by
    simpa only [index_toNat h64, View.abs_balances_data, List.size_toArray, List.length_map]
  simp only [BeaconState.setBalance, inside', ↓reduceDIte, BeaconState.putBalance]
  refine congrArg Except.ok (View.with_balances_eq v ?_)
  apply Array.toList_inj.mp
  simp [index_toNat h64]

/-- `get_balance_mut` gives the balance, and a function that writes a new one. -/
@[lh] theorem get_balance_mut_eq (v : View f) (i : Usize) :
    types.state.beacon_state.BeaconState.get_balance_mut v.state i =
      ok (match v.balances.vals[i.val]? with
          | some balance => .Ok balance
          | none => .Err (.BalancesOutOfBounds i),
        fun r => match r with
          | .Ok balance => (v.setBalance i.val balance).state
          | .Err _ => v.state) := by
  simp only [types.state.beacon_state.BeaconState.get_balance_mut, lh]
  cases v.balances.vals[i.val]? <;> refine ok_back fun r => ?_ <;> cases r <;> simp [View.setBalance]

theorem increase_balance_corr {spec : types.core.chain_spec.ChainSpec} {config : Config}
    (setting : Setting spec config) (v : View f) (caches : CachesOk v) (i : Usize) (delta : U64) :
    StepCorr (state_processing.common.increase_balance v.state i delta)
      (increaseBalance v.abs (index i) (u64 delta))
      (fun _ w => (∃ balances, w = { v with balances }) ∧ CachesOk w) := by
  simp only [state_processing.common.increase_balance, increaseBalance, getBalance_abs setting.h64, lh]
  cases entry : v.balances.vals[i.val]? with
  | none =>
    simp only [lh]
    exact .err
  | some balance =>
    have inside : i.val < v.balances.vals.length := (List.getElem?_eq_some_iff.mp entry).1
    simp only [state_processing.common.increase_balance_directly, lh]
    cases sum : addChecked (u64 balance) (u64 delta) with
    | error e =>
      obtain ⟨e', failed⟩ := checked_error e
      simp only [failed, lh]
      exact .err
    | ok total =>
      simp only [lh]
      rw [← u64_toU64 total, setBalance_abs setting.h64 v i _ inside]
      exact .ok ⟨⟨_, rfl⟩, caches.with_balances _⟩

theorem decrease_balance_corr {spec : types.core.chain_spec.ChainSpec} {config : Config}
    (setting : Setting spec config) (v : View f) (caches : CachesOk v) (i : Usize) (delta : U64) :
    StepCorr (state_processing.common.decrease_balance v.state i delta)
      (decreaseBalance v.abs (index i) (u64 delta))
      (fun _ w => (∃ balances, w = { v with balances }) ∧ CachesOk w) := by
  simp only [state_processing.common.decrease_balance, decreaseBalance, getBalance_abs setting.h64, lh]
  cases entry : v.balances.vals[i.val]? with
  | none =>
    simp only [lh]
    exact .err
  | some balance =>
    have inside : i.val < v.balances.vals.length := (List.getElem?_eq_some_iff.mp entry).1
    simp only [state_processing.common.decrease_balance_directly, lh]
    rw [← u64_saturating_sub, setBalance_abs setting.h64 v i _ inside]
    exact .ok ⟨⟨_, rfl⟩, caches.with_balances _⟩

end LeanLh.Refines
