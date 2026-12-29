module

public import LeanLh.Refines.Step

/-!
# Checked arithmetic, and the operator `?`

Lighthouse's `safe_*` operations are the spec's checked operations. Each lemma rewrites one of them to
`ok (checked ..)` of the operation of the spec, so a proof needs no case for an overflow.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs

/-! ## Machine integers as integers of the spec -/

@[simp] theorem u64_toNat (x : U64) : (u64 x).toNat = x.val := rfl
@[simp] theorem u64_toU64 (x : UInt64) : u64 (toU64 x) = x := rfl
@[simp] theorem toU64_u64 (x : U64) : toU64 (u64 x) = x := rfl
@[simp] theorem toU64_val (x : UInt64) : (toU64 x).val = x.toNat := rfl

theorem u64_injective {a b : U64} (h : u64 a = u64 b) : a = b := by
  rw [← toU64_u64 a, h, toU64_u64]

theorem u64_eq_iff (a b : U64) : u64 a = u64 b ↔ a = b := ⟨u64_injective, congrArg u64⟩
theorem u64_le_iff (a b : U64) : u64 a ≤ u64 b ↔ a.val ≤ b.val := Iff.rfl
theorem u64_lt_iff (a b : U64) : u64 a < u64 b ↔ a.val < b.val := Iff.rfl

theorem u64_of_val {a : U64} {x : UInt64} (h : a.val = x.toNat) : u64 a = x := UInt64.toNat_inj.mp h

/-! ## Checked operations -/

/-- The result of a checked operation of the spec, as Lighthouse returns it. -/
def checked : Except ArithError UInt64 → core.result.Result U64 safe_arith.ArithError
  | .ok x => .Ok (toU64 x)
  | .error .divisionByZero => .Err .DivisionByZero
  | .error _ => .Err .Overflow

@[simp] theorem checked_ok (x : UInt64) : checked (.ok x) = .Ok (toU64 x) := rfl

theorem checked_error (e : ArithError) : ∃ e', checked (.error e) = .Err e' := by
  cases e <;> exact ⟨_, rfl⟩

theorem checked_corr (y : Except ArithError UInt64) : ReadCorr (ok (checked y)) y (fun a x => u64 a = x) := by
  cases y with
  | ok x => exact .both ⟨_, rfl, rfl⟩
  | error e => exact .stop (checked_error e)

theorem checked_add_eq (a b : U64) :
    U64.checked_add a b = (match addChecked (u64 a) (u64 b) with | .ok x => some (toU64 x) | .error _ => none) := by
  have spec := U64.checked_add_bv_spec a b
  cases e : U64.checked_add a b with
  | none =>
    rw [e] at spec
    have over : ¬ a.val + b.val < 2 ^ 64 := by simp [U64.max, U64.numBits] at spec; omega
    simp only [addChecked, u64_toNat, over, ↓reduceIte]
  | some c =>
    rw [e] at spec
    have fits : a.val + b.val < 2 ^ 64 := by have := spec.1; simp [U64.max, U64.numBits] at this; omega
    simp only [addChecked, u64_toNat, fits, ↓reduceIte]
    exact congrArg some (u64_injective (by simp only [u64, spec.2.2]; rfl))

theorem checked_sub_eq (a b : U64) :
    U64.checked_sub a b = (match subChecked (u64 a) (u64 b) with | .ok x => some (toU64 x) | .error _ => none) := by
  have spec := U64.checked_sub_bv_spec a b
  cases e : U64.checked_sub a b with
  | none =>
    rw [e] at spec
    have under : ¬ u64 b ≤ u64 a := by rw [u64_le_iff]; simp at spec; omega
    simp only [subChecked, under, ↓reduceIte]
  | some c =>
    rw [e] at spec
    have fits : u64 b ≤ u64 a := by rw [u64_le_iff]; exact spec.1
    simp only [subChecked, fits, ↓reduceIte]
    exact congrArg some (u64_injective (by simp only [u64, spec.2.2]; rfl))

theorem checked_mul_eq (a b : U64) :
    U64.checked_mul a b = (match mulChecked (u64 a) (u64 b) with | .ok x => some (toU64 x) | .error _ => none) := by
  have spec := U64.checked_mul_bv_spec a b
  cases e : U64.checked_mul a b with
  | none =>
    rw [e] at spec
    have over : ¬ a.val * b.val < 2 ^ 64 := by simp [U64.max, U64.numBits] at spec; omega
    simp only [mulChecked, u64_toNat, over, ↓reduceIte]
  | some c =>
    rw [e] at spec
    have fits : a.val * b.val < 2 ^ 64 := by have := spec.1; simp [U64.max, U64.numBits] at this; omega
    simp only [mulChecked, u64_toNat, fits, ↓reduceIte]
    exact congrArg some (u64_injective (by simp only [u64, spec.2.2]; rfl))

theorem checked_div_eq (a b : U64) :
    U64.checked_div a b = (match divChecked (u64 a) (u64 b) with | .ok x => some (toU64 x) | .error _ => none) := by
  have spec := U64.checked_div_bv_spec a b
  cases e : U64.checked_div a b with
  | none =>
    rw [e] at spec
    have zero : u64 b = 0 := u64_of_val (by simpa using spec)
    simp only [divChecked, zero, ↓reduceIte]
  | some c =>
    rw [e] at spec
    have positive : u64 b ≠ 0 := fun h => by
      have := congrArg UInt64.toNat h
      exact spec.1 (by simpa using this)
    simp only [divChecked, positive, ↓reduceIte]
    exact congrArg some (u64_injective (u64_of_val spec.2.1))

/-- What `a % b` is when `b` is not zero. The spec has no checked remainder. -/
theorem checked_rem_eq (a b : U64) :
    U64.checked_rem a b = if u64 b = 0 then none else some (toU64 (u64 a % u64 b)) := by
  have spec := U64.checked_rem_bv_spec a b
  cases e : U64.checked_rem a b with
  | none =>
    rw [e] at spec
    have zero : u64 b = 0 := u64_of_val (by simpa using spec)
    simp only [zero, ↓reduceIte]
  | some c =>
    rw [e] at spec
    have positive : u64 b ≠ 0 := fun h => by
      have := congrArg UInt64.toNat h
      exact spec.1 (by simpa using this)
    simp only [positive, ↓reduceIte]
    exact congrArg some (u64_injective (u64_of_val spec.2.1))

/-- `a % b`, an error if `b = 0`. The spec has no such operation: it writes `%` on constants only. -/
def remChecked (a b : UInt64) : Except ArithError UInt64 := if b = 0 then .error .divisionByZero else .ok (a % b)

section
variable (a b : U64) (s t : types.core.slot_epoch.Slot) (e g : types.core.slot_epoch.Epoch)

local macro "safe_op" "[" defs:Lean.Parser.Tactic.simpLemma,* "]" "(" cond:term ")" : tactic =>
  `(tactic| by_cases c : $cond <;>
      simp only [$defs,*, c, ↓reduceIte, core.convert.IntoFrom.into, core.convert.FromSame,
        core.convert.FromSame.from, U64.Insts.CoreConvertFromEpoch, U64.Insts.CoreConvertFromEpoch.from,
        U64.Insts.CoreConvertFromSlot, U64.Insts.CoreConvertFromSlot.from, lift, bind_ok, bind_tc_ok,
        core.option.Option.map, core.option.Option.ok_or, types.core.slot_epoch.Epoch.new.as_FnOnce,
        types.core.slot_epoch.Epoch.new.as_FnOnce.call_once, types.core.slot_epoch.Epoch.new,
        types.core.slot_epoch.Slot.new.as_FnOnce, types.core.slot_epoch.Slot.new.as_FnOnce.call_once,
        types.core.slot_epoch.Slot.new, checked])

@[simp] theorem safe_add_eq : U64.Insts.Safe_arithSafeArithU64.safe_add a b = ok (checked (addChecked (u64 a) (u64 b))) := by
  safe_op [U64.Insts.Safe_arithSafeArithU64.safe_add, checked_add_eq, addChecked, u64_toNat] (a.val + b.val < 2 ^ 64)

@[simp] theorem safe_sub_eq : U64.Insts.Safe_arithSafeArithU64.safe_sub a b = ok (checked (subChecked (u64 a) (u64 b))) := by
  safe_op [U64.Insts.Safe_arithSafeArithU64.safe_sub, checked_sub_eq, subChecked, u64_toNat] (u64 b ≤ u64 a)

@[simp] theorem safe_mul_eq : U64.Insts.Safe_arithSafeArithU64.safe_mul a b = ok (checked (mulChecked (u64 a) (u64 b))) := by
  safe_op [U64.Insts.Safe_arithSafeArithU64.safe_mul, checked_mul_eq, mulChecked, u64_toNat] (a.val * b.val < 2 ^ 64)

@[simp] theorem safe_div_eq : U64.Insts.Safe_arithSafeArithU64.safe_div a b = ok (checked (divChecked (u64 a) (u64 b))) := by
  safe_op [U64.Insts.Safe_arithSafeArithU64.safe_div, checked_div_eq, divChecked, u64_toNat] (u64 b = 0)

@[simp] theorem safe_rem_eq : U64.Insts.Safe_arithSafeArithU64.safe_rem a b = ok (checked (remChecked (u64 a) (u64 b))) := by
  safe_op [U64.Insts.Safe_arithSafeArithU64.safe_rem, checked_rem_eq, remChecked, u64_toNat] (u64 b = 0)

@[simp] theorem epoch_safe_add_eq : types.core.slot_epoch.Epoch.Insts.Safe_arithSafeArithU64.safe_add e b = ok (checked (addChecked (u64 e) (u64 b))) := by
  safe_op [types.core.slot_epoch.Epoch.Insts.Safe_arithSafeArithU64.safe_add, checked_add_eq, addChecked, u64_toNat] (e.val + b.val < 2 ^ 64)

@[simp] theorem epoch_safe_sub_eq : types.core.slot_epoch.Epoch.Insts.Safe_arithSafeArithU64.safe_sub e b = ok (checked (subChecked (u64 e) (u64 b))) := by
  safe_op [types.core.slot_epoch.Epoch.Insts.Safe_arithSafeArithU64.safe_sub, checked_sub_eq, subChecked, u64_toNat] (u64 b ≤ u64 e)

@[simp] theorem epoch_safe_mul_eq : types.core.slot_epoch.Epoch.Insts.Safe_arithSafeArithU64.safe_mul e b = ok (checked (mulChecked (u64 e) (u64 b))) := by
  safe_op [types.core.slot_epoch.Epoch.Insts.Safe_arithSafeArithU64.safe_mul, checked_mul_eq, mulChecked, u64_toNat] (e.val * b.val < 2 ^ 64)

@[simp] theorem epoch_safe_div_eq : types.core.slot_epoch.Epoch.Insts.Safe_arithSafeArithU64.safe_div e b = ok (checked (divChecked (u64 e) (u64 b))) := by
  safe_op [types.core.slot_epoch.Epoch.Insts.Safe_arithSafeArithU64.safe_div, checked_div_eq, divChecked, u64_toNat] (u64 b = 0)

@[simp] theorem epoch_safe_rem_eq : types.core.slot_epoch.Epoch.Insts.Safe_arithSafeArithU64.safe_rem e b = ok (checked (remChecked (u64 e) (u64 b))) := by
  safe_op [types.core.slot_epoch.Epoch.Insts.Safe_arithSafeArithU64.safe_rem, checked_rem_eq, remChecked, u64_toNat] (u64 b = 0)

@[simp] theorem epoch_epoch_safe_add_eq : types.core.slot_epoch.Epoch.Insts.Safe_arithSafeArithEpoch.safe_add e g = ok (checked (addChecked (u64 e) (u64 g))) := by
  safe_op [types.core.slot_epoch.Epoch.Insts.Safe_arithSafeArithEpoch.safe_add, checked_add_eq, addChecked, u64_toNat] (e.val + g.val < 2 ^ 64)

@[simp] theorem epoch_epoch_safe_sub_eq : types.core.slot_epoch.Epoch.Insts.Safe_arithSafeArithEpoch.safe_sub e g = ok (checked (subChecked (u64 e) (u64 g))) := by
  safe_op [types.core.slot_epoch.Epoch.Insts.Safe_arithSafeArithEpoch.safe_sub, checked_sub_eq, subChecked, u64_toNat] (u64 g ≤ u64 e)

@[simp] theorem epoch_epoch_safe_div_eq : types.core.slot_epoch.Epoch.Insts.Safe_arithSafeArithEpoch.safe_div e g = ok (checked (divChecked (u64 e) (u64 g))) := by
  safe_op [types.core.slot_epoch.Epoch.Insts.Safe_arithSafeArithEpoch.safe_div, checked_div_eq, divChecked, u64_toNat] (u64 g = 0)

@[simp] theorem epoch_epoch_safe_rem_eq : types.core.slot_epoch.Epoch.Insts.Safe_arithSafeArithEpoch.safe_rem e g = ok (checked (remChecked (u64 e) (u64 g))) := by
  safe_op [types.core.slot_epoch.Epoch.Insts.Safe_arithSafeArithEpoch.safe_rem, checked_rem_eq, remChecked, u64_toNat] (u64 g = 0)

@[simp] theorem slot_safe_add_eq : types.core.slot_epoch.Slot.Insts.Safe_arithSafeArithU64.safe_add s b = ok (checked (addChecked (u64 s) (u64 b))) := by
  safe_op [types.core.slot_epoch.Slot.Insts.Safe_arithSafeArithU64.safe_add, checked_add_eq, addChecked, u64_toNat] (s.val + b.val < 2 ^ 64)

@[simp] theorem slot_safe_sub_eq : types.core.slot_epoch.Slot.Insts.Safe_arithSafeArithU64.safe_sub s b = ok (checked (subChecked (u64 s) (u64 b))) := by
  safe_op [types.core.slot_epoch.Slot.Insts.Safe_arithSafeArithU64.safe_sub, checked_sub_eq, subChecked, u64_toNat] (u64 b ≤ u64 s)

@[simp] theorem slot_safe_mul_eq : types.core.slot_epoch.Slot.Insts.Safe_arithSafeArithU64.safe_mul s b = ok (checked (mulChecked (u64 s) (u64 b))) := by
  safe_op [types.core.slot_epoch.Slot.Insts.Safe_arithSafeArithU64.safe_mul, checked_mul_eq, mulChecked, u64_toNat] (s.val * b.val < 2 ^ 64)

@[simp] theorem slot_safe_div_eq : types.core.slot_epoch.Slot.Insts.Safe_arithSafeArithU64.safe_div s b = ok (checked (divChecked (u64 s) (u64 b))) := by
  safe_op [types.core.slot_epoch.Slot.Insts.Safe_arithSafeArithU64.safe_div, checked_div_eq, divChecked, u64_toNat] (u64 b = 0)

@[simp] theorem slot_safe_rem_eq : types.core.slot_epoch.Slot.Insts.Safe_arithSafeArithU64.safe_rem s b = ok (checked (remChecked (u64 s) (u64 b))) := by
  safe_op [types.core.slot_epoch.Slot.Insts.Safe_arithSafeArithU64.safe_rem, checked_rem_eq, remChecked, u64_toNat] (u64 b = 0)

@[simp] theorem slot_slot_safe_sub_eq : types.core.slot_epoch.Slot.Insts.Safe_arithSafeArithSlot.safe_sub s t = ok (checked (subChecked (u64 s) (u64 t))) := by
  safe_op [types.core.slot_epoch.Slot.Insts.Safe_arithSafeArithSlot.safe_sub, checked_sub_eq, subChecked, u64_toNat] (u64 t ≤ u64 s)

end

/-! ## The operator `?` -/

@[simp] theorem branch_ok {R E : Type} (x : R) :
    core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch (.Ok x : core.result.Result R E) = ok (.Continue x) := rfl

@[simp] theorem branch_err {R E : Type} (e : E) :
    core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch (.Err e : core.result.Result R E) =
      ok (.Break (.Err e)) := rfl

namespace Corr

variable {R E ε γ δ β : Type} {Rel' : γ → δ → Prop} {Stop' : γ → Prop}

/-- A read that returns a `Result`, then the rest of the function. `k` starts with the `?`. -/
theorem read {run : Result (core.result.Result R E)} {spec : Except ε β} {Rel : R → β → Prop}
    {k : core.result.Result R E → Result γ} {l : β → Except ε δ} (h : ReadCorr run spec Rel)
    (next : ∀ x b, Rel x b → Corr (k (.Ok x)) (l b) Rel' Stop')
    (pass : ∀ e, ∃ c, k (.Err e) = ok c ∧ Stop' c) : Corr (run >>= k) (spec >>= l) Rel' Stop' :=
  h.bind (fun _ _ ⟨x, value, rel⟩ => value ▸ next x _ rel) fun _ ⟨e, value⟩ => value ▸ pass e

/-- A step that changes the state, then the rest of the function. -/
theorem step {f : Live} {run : Result (core.result.Result R E × types.state.beacon_state.BeaconState)}
    {spec : Except ε (BeaconState Preset.mainnet f.fork)} {Keep : R → View f → Prop}
    {k : core.result.Result R E × types.state.beacon_state.BeaconState → Result γ}
    {l : BeaconState Preset.mainnet f.fork → Except ε δ} (h : StepCorr run spec Keep)
    (next : ∀ x w, Keep x w → Corr (k (.Ok x, w.state)) (l w.abs) Rel' Stop')
    (pass : ∀ e s, ∃ c, k (.Err e, s) = ok c ∧ Stop' c) : Corr (run >>= k) (spec >>= l) Rel' Stop' :=
  h.bind (fun _ _ ⟨x, w, value, same, keep⟩ => value ▸ same ▸ next x w keep) fun r ⟨e, value⟩ => by
    obtain ⟨_, s⟩ := r; cases value; exact pass e s

/-- An error of an accessor of the spec, lifted to an error of the transition. -/
theorem lifted {α : Type} {x : Result α} {y : Except AccessorError β} {Rel : α → β → Prop} {Stop : α → Prop}
    (h : Corr x y Rel Stop) : Corr x (liftAccessor y) Rel Stop := h.map_error _

end Corr

end LeanLh.Refines
