module

public import LeanLh.Refines.EpochRest.Totals
public import EthLib.Consensus.Proofs.Participation
public import EthLib.Consensus.Proofs.Transition.BlockRewards

/-!
# The sums over the registry

`activeSum` and `flagSum` change by the terms of one validator when one validator changes.
-/

@[expose] public section

namespace LeanLh.Refines

open EthLib EthLib.Base EthLib.Consensus

/-- What one validator adds to `activeSum`. -/
def activeWeight (epoch : Epoch) (v : Validator) : Nat :=
  if isActiveValidator v epoch then v.effectiveBalance.toNat else 0

/-- What one validator adds to `flagSum`. -/
def flagWeight (epoch : Epoch) (flag : UInt64) (v : Validator) (p : ParticipationFlags) : Nat :=
  if isActiveValidator v epoch && !v.slashed && hasFlag p flag then v.effectiveBalance.toNat else 0

theorem activeSum_eq (validators : List Validator) (epoch : Epoch) :
    activeSum validators epoch = (validators.map (activeWeight epoch)).sum := rfl

theorem flagSum_eq (validators : List Validator) (flags : List ParticipationFlags) (epoch : Epoch) (flag : UInt64) :
    flagSum validators flags epoch flag = ((validators.zip flags).map fun x => flagWeight epoch flag x.1 x.2).sum := rfl

theorem sum_set {l : List Nat} {i x y : Nat} (here : l[i]? = some x) : (l.set i y).sum + x = l.sum + y := by
  induction l generalizing i with
  | nil => simp at here
  | cons z l ih =>
    cases i with
    | zero =>
      obtain rfl : z = x := by simpa using here
      simp only [List.set_cons_zero, List.sum_cons]; omega
    | succ i =>
      have := ih (i := i) (by simpa using here)
      simp only [List.set_cons_succ, List.sum_cons]; omega

theorem le_sum {l : List Nat} {i x : Nat} (here : l[i]? = some x) : x ≤ l.sum := by
  have := sum_set (y := 0) here; omega

theorem flagWeight_le (epoch : Epoch) (flag : UInt64) (v : Validator) (p : ParticipationFlags) :
    flagWeight epoch flag v p ≤ activeWeight epoch v := by
  unfold flagWeight activeWeight
  cases isActiveValidator v epoch <;> simp
  split <;> omega

theorem flagSum_le (validators : List Validator) (flags : List ParticipationFlags) (epoch : Epoch) (flag : UInt64) :
    flagSum validators flags epoch flag ≤ activeSum validators epoch := by
  induction validators generalizing flags with
  | nil => simp [flagSum_eq]
  | cons v validators ih =>
    cases flags with
    | nil => simp [flagSum_eq]
    | cons p flags =>
      have := ih flags
      have := flagWeight_le epoch flag v p
      simp only [flagSum_eq, activeSum_eq, List.zip_cons_cons, List.map_cons, List.sum_cons] at *
      omega

/-- The total balance that the active validators have is not more than the sum over the registry. -/
theorem activeSum_le (validators : List Validator) (epoch : Epoch) :
    activeSum validators epoch ≤ (validators.map (·.effectiveBalance.toNat)).sum := by
  induction validators with
  | nil => simp [activeSum_eq]
  | cons v validators ih =>
    simp only [activeSum_eq, List.map_cons, List.sum_cons] at *
    have : activeWeight epoch v ≤ v.effectiveBalance.toNat := by unfold activeWeight; split <;> omega
    omega

/-- Another validator at one index. -/
theorem activeSum_set {validators : List Validator} {i : Nat} {v : Validator} (here : validators[i]? = some v)
    (epoch : Epoch) (w : Validator) :
    activeSum (validators.set i w) epoch + activeWeight epoch v = activeSum validators epoch + activeWeight epoch w := by
  simp only [activeSum_eq, List.map_set]
  exact sum_set (by simp [here])

theorem zip_set_left {α β : Type} (xs : List α) (ys : List β) (i : Nat) (x : α) :
    (xs.set i x).zip ys = match ys[i]? with
      | some y => (xs.zip ys).set i (x, y)
      | none => xs.zip ys := by
  induction xs generalizing ys i with
  | nil => cases ys[i]? <;> simp
  | cons x' xs ih =>
    cases ys with
    | nil => simp
    | cons y ys =>
      cases i with
      | zero => simp
      | succ i =>
        simp only [List.set_cons_succ, List.zip_cons_cons, ih, List.getElem?_cons_succ]
        cases ys[i]? <;> simp

theorem flagSum_set {validators : List Validator} {flags : List ParticipationFlags} {i : Nat} {v : Validator}
    {p : ParticipationFlags} (here : validators[i]? = some v) (flagged : flags[i]? = some p)
    (epoch : Epoch) (flag : UInt64) (w : Validator) :
    flagSum (validators.set i w) flags epoch flag + flagWeight epoch flag v p =
      flagSum validators flags epoch flag + flagWeight epoch flag w p := by
  simp only [flagSum_eq, zip_set_left, flagged, List.map_set]
  exact sum_set (by simp [List.getElem?_zip_eq_some, List.getElem?_map, here, flagged])

theorem flagWeight_le_flagSum {validators : List Validator} {flags : List ParticipationFlags} {i : Nat} {v : Validator}
    {p : ParticipationFlags} (here : validators[i]? = some v) (flagged : flags[i]? = some p)
    (epoch : Epoch) (flag : UInt64) : flagWeight epoch flag v p ≤ flagSum validators flags epoch flag := by
  rw [flagSum_eq]
  exact le_sum (i := i) (by simp [List.getElem?_zip_eq_some, List.getElem?_map, here, flagged])

/-- Other flags for the validator at one index. -/
theorem flagSum_set_flags {validators : List Validator} {flags : List ParticipationFlags} {i : Nat} {v : Validator}
    {p : ParticipationFlags} (here : validators[i]? = some v) (flagged : flags[i]? = some p)
    (epoch : Epoch) (flag : UInt64) (q : ParticipationFlags) :
    flagSum validators (flags.set i q) epoch flag + flagWeight epoch flag v p =
      flagSum validators flags epoch flag + flagWeight epoch flag v q := by
  have zip : validators.zip (flags.set i q) = (validators.zip flags).set i (v, q) := by
    apply List.ext_getElem?
    intro j
    by_cases same : i = j
    · subst same
      have a := (List.getElem?_eq_some_iff.mp here).1
      have b := (List.getElem?_eq_some_iff.mp flagged).1
      rw [List.getElem?_set_self (by simp; omega), (List.getElem?_zip_eq_some (z := (v, q))).mpr ⟨here, List.getElem?_set_self b⟩]
    · rw [List.getElem?_set_ne same]
      simp only [List.zip, List.getElem?_zipWith, List.getElem?_set_ne same]
  simp only [flagSum_eq, zip, List.map_set]
  exact sum_set (by simp [List.getElem?_zip_eq_some, List.getElem?_map, here, flagged])

/-- A new validator at the end. -/
theorem activeSum_append (validators : List Validator) (v : Validator) (epoch : Epoch) :
    activeSum (validators ++ [v]) epoch = activeSum validators epoch + activeWeight epoch v := by
  simp [activeSum_eq]

theorem flagSum_append {validators : List Validator} {flags : List ParticipationFlags} (size : flags.length = validators.length)
    (v : Validator) (p : ParticipationFlags) (epoch : Epoch) (flag : UInt64) :
    flagSum (validators ++ [v]) (flags ++ [p]) epoch flag = flagSum validators flags epoch flag + flagWeight epoch flag v p := by
  simp [flagSum_eq, List.zip_append size.symm]

/-! ## Flags -/

/-- No flag of an empty byte is set. -/
theorem hasFlag_zero {flag : Nat} (inside : flag < 3) : hasFlag 0 flag.toUInt64 = false := by
  have : flag = 0 ∨ flag = 1 ∨ flag = 2 := by omega
  rcases this with rfl | rfl | rfl <;> decide

theorem ne_zero_of_hasFlag {p : ParticipationFlags} {flag : Nat} (inside : flag < 3)
    (set : hasFlag p flag.toUInt64 = true) : p ≠ 0 := by
  rintro rfl; rw [hasFlag_zero inside] at set; cases set

theorem flagWeight_zero (epoch : Epoch) {flag : Nat} (inside : flag < 3) (v : Validator) :
    flagWeight epoch flag.toUInt64 v 0 = 0 := by simp [flagWeight, hasFlag_zero inside]

/-- With no flag set, each total is zero. -/
theorem flagSum_zero (validators : List Validator) (n : Nat) (epoch : Epoch) {flag : Nat} (inside : flag < 3) :
    flagSum validators (List.replicate n 0) epoch flag.toUInt64 = 0 := by
  rw [flagSum_eq, List.sum_eq_zero]
  intro x member
  obtain ⟨⟨v, p⟩, within, rfl⟩ := List.mem_map.mp member
  obtain rfl := List.eq_of_mem_replicate (List.of_mem_zip within).2
  exact flagWeight_zero epoch inside v

end LeanLh.Refines
