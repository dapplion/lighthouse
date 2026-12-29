module

public import LeanLh.Refines.Run
public import LeanLh.Refines.Saturating
public import LeanLh.Refines.Compare

/-!
# Single steps, on natural numbers

`Arith.lean` gives the checked operations of the code as those of the spec. The functions of this area for one
validator never overflow, so here are the same operations with a bound: the result is `Ok`, with the value of
the natural number. Then: ranges, and the flags of a validator.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open Aeneas Aeneas.Std Result Std.WP core.iter.range core.ops.range
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs

/-! ## Checked operations of the spec that fit -/

theorem addChecked_fits {a b : UInt64} (fits : a.toNat + b.toNat < 2 ^ 64) :
    addChecked a b = .ok (a + b) := ite_eq_left fits

theorem subChecked_fits {a b : UInt64} (fits : b.toNat ≤ a.toNat) :
    subChecked a b = .ok (a - b) := ite_eq_left (UInt64.le_iff_toNat_le.mpr fits)

theorem mulChecked_fits {a b : UInt64} (fits : a.toNat * b.toNat < 2 ^ 64) :
    mulChecked a b = .ok (a * b) := ite_eq_left fits

theorem divChecked_fits {a b : UInt64} (fits : b.toNat ≠ 0) : divChecked a b = .ok (a / b) :=
  ite_eq_right fun h => fits (by rw [h]; rfl)

theorem ofNatChecked_fits {n : Nat} (fits : n < 2 ^ 64) : ofNatChecked n = .ok n.toUInt64 := by
  unfold ofNatChecked ofNat?
  rw [dite_eq_left fits]
  exact congrArg _ (UInt64.toNat_inj.mp (by simp; omega))

/-! ## Checked operations of the code that fit -/

theorem safe_add_ok {a b : U64} (h : a.val + b.val < 2 ^ 64) :
    ∃ c : U64, U64.Insts.Safe_arithSafeArithU64.safe_add a b = ok (.Ok c) ∧ c.val = a.val + b.val := by
  refine ⟨toU64 (u64 a + u64 b), by rw [safe_add_eq, addChecked_fits (a := u64 a) (b := u64 b) h, checked_ok], ?_⟩
  rw [toU64_val, UInt64.toNat_add, u64_toNat, u64_toNat, Nat.mod_eq_of_lt h]

theorem safe_sub_ok {a b : U64} (h : b.val ≤ a.val) :
    ∃ c : U64, U64.Insts.Safe_arithSafeArithU64.safe_sub a b = ok (.Ok c) ∧ c.val = a.val - b.val := by
  refine ⟨toU64 (u64 a - u64 b), by rw [safe_sub_eq, subChecked_fits (a := u64 a) (b := u64 b) h, checked_ok], ?_⟩
  rw [toU64_val, UInt64.toNat_sub_of_le (u64 a) (u64 b) h, u64_toNat, u64_toNat]

theorem safe_mul_ok {a b : U64} (h : a.val * b.val < 2 ^ 64) :
    ∃ c : U64, U64.Insts.Safe_arithSafeArithU64.safe_mul a b = ok (.Ok c) ∧ c.val = a.val * b.val := by
  refine ⟨toU64 (u64 a * u64 b), by rw [safe_mul_eq, mulChecked_fits (a := u64 a) (b := u64 b) h, checked_ok], ?_⟩
  rw [toU64_val, UInt64.toNat_mul, u64_toNat, u64_toNat, Nat.mod_eq_of_lt h]

theorem safe_div_ok {a b : U64} (h : b.val ≠ 0) :
    ∃ c : U64, U64.Insts.Safe_arithSafeArithU64.safe_div a b = ok (.Ok c) ∧ c.val = a.val / b.val := by
  refine ⟨toU64 (u64 a / u64 b), by rw [safe_div_eq, divChecked_fits (a := u64 a) (b := u64 b) h, checked_ok], ?_⟩
  rw [toU64_val, UInt64.toNat_div, u64_toNat, u64_toNat]

theorem safe_add_assign_ok {a b : U64} (h : a.val + b.val < 2 ^ 64) :
    ∃ c : U64, safe_arith.SafeArith.safe_add_assign U64.Insts.Safe_arithSafeArithU64 a b = ok (.Ok (), c) ∧
      c.val = a.val + b.val := by
  obtain ⟨c, run, value⟩ := safe_add_ok h
  refine ⟨c, ?_, value⟩
  simp only [safe_arith.SafeArith.safe_add_assign, run, bind_ok, branch_ok]

theorem safe_sub_assign_ok {a b : U64} (h : b.val ≤ a.val) :
    ∃ c : U64, safe_arith.SafeArith.safe_sub_assign U64.Insts.Safe_arithSafeArithU64 a b = ok (.Ok (), c) ∧
      c.val = a.val - b.val := by
  obtain ⟨c, run, value⟩ := safe_sub_ok h
  refine ⟨c, ?_, value⟩
  simp only [safe_arith.SafeArith.safe_sub_assign, run, bind_ok, branch_ok]

/-! ## Loops and ranges -/

theorem loop_cont {α β : Type} {f : α → Result (ControlFlow α β)} {x y : α}
    (h : f x = ok (.cont y)) : loop f x = loop f y := by
  rw [loop.eq_1, h, bind_ok]

theorem loop_done {α β : Type} {f : α → Result (ControlFlow α β)} {x : α} {b : β}
    (h : f x = ok (.done b)) : loop f x = ok b := by
  rw [loop.eq_1, h, bind_ok]

theorem exists_of_spec {α : Type} {m : Result α} {p : α → Prop} (h : spec m p) :
    ∃ x, m = ok x ∧ p x := by
  cases m <;> simp_all

theorem lt_usize (a b : Usize) :
    core.cmp.PartialOrdUsize.lt a b = ok (decide (a.val < b.val)) := by
  simp [core.cmp.impls.PartialOrdUsize.lt, liftFun2]

/-- The next index of a range that is not at its end. -/
theorem next_lt {a b : Usize} (h : a.val < b.val) :
    ∃ a' : Usize, a'.val = a.val + 1 ∧
      IteratorRange.next StepUsize ⟨a, b⟩ = ok (some a, ⟨a', b⟩) := by
  have step := IteratorRange.next_UScalar_some_spec (ty := .Usize)
    (cloneInst := core.clone.CloneUsize) (partialOrdInst := core.cmp.PartialOrdUsize)
    (fun _ => rfl) lt_usize ⟨a, b⟩ h
  obtain ⟨⟨o, ⟨a', b'⟩⟩, next, some_a, start, stop⟩ := exists_of_spec step
  simp only at some_a start stop
  subst some_a stop
  exact ⟨a', start, next⟩

/-- A range at its end gives nothing. -/
theorem next_ge {a b : Usize} (h : b.val ≤ a.val) :
    IteratorRange.next StepUsize ⟨a, b⟩ = ok (none, ⟨a, b⟩) := by
  have step := IteratorRange.next_UScalar_none_spec (ty := .Usize)
    (cloneInst := core.clone.CloneUsize) (partialOrdInst := core.cmp.PartialOrdUsize)
    lt_usize ⟨a, b⟩ h
  obtain ⟨⟨o, r⟩, next, none_o, same⟩ := exists_of_spec step
  subst none_o same
  exact next

/-! ## Flags -/

/-- `ParticipationFlags::has_flag`, for the three flags. -/
theorem has_flag_ok (flags : types.attestation.participation_flags.ParticipationFlags) (i : Usize) (small : i.val < 3) :
    types.attestation.participation_flags.ParticipationFlags.has_flag flags i =
      ok (.Ok (hasFlag (participation flags) i.val.toUInt64)) := by
  have three : i = 0#usize ∨ i = 1#usize ∨ i = 2#usize := by
    rcases (by omega : i.val = 0 ∨ i.val = 1 ∨ i.val = 2) with h | h | h
    · exact .inl (UScalar.eq_of_val_eq (by simpa using h))
    · exact .inr (.inl (UScalar.eq_of_val_eq (by simpa using h)))
    · exact .inr (.inr (UScalar.eq_of_val_eq (by simpa using h)))
  have flag : ∀ b : U8, ∀ k : UInt64, byte b = flagBit k →
      hasFlag (participation flags) k = decide (flags.bits &&& b = b) := by
    intro b k h
    rw [participation, hasFlag, ← h, Bool.eq_iff_iff]
    simp only [beq_iff_eq, decide_eq_true_eq]
    exact ⟨fun h => UScalar.eq_equiv_bv_eq _ _ |>.2 (congrArg UInt8.toBitVec h),
      fun h => congrArg byte h⟩
  rcases three with rfl | rfl | rfl
  · have shift : U8.Insts.Safe_arithSafeArithU8.safe_shl 1#u8 (UScalar.cast .U32 0#usize) = ok (.Ok 1#u8) := by
      simp [U8.Insts.Safe_arithSafeArithU8.safe_shl, core.num.U8.checked_shl]; rfl
    simp [types.attestation.participation_flags.ParticipationFlags.has_flag, shift, lift,
      types.core.consts.altair.NUM_FLAG_INDICES, flag 1#u8 0 rfl]
  · have shift : U8.Insts.Safe_arithSafeArithU8.safe_shl 1#u8 (UScalar.cast .U32 1#usize) = ok (.Ok 2#u8) := by
      simp [U8.Insts.Safe_arithSafeArithU8.safe_shl, core.num.U8.checked_shl]; rfl
    simp [types.attestation.participation_flags.ParticipationFlags.has_flag, shift, lift,
      types.core.consts.altair.NUM_FLAG_INDICES, flag 2#u8 1 rfl]
  · have shift : U8.Insts.Safe_arithSafeArithU8.safe_shl 1#u8 (UScalar.cast .U32 2#usize) = ok (.Ok 4#u8) := by
      simp [U8.Insts.Safe_arithSafeArithU8.safe_shl, core.num.U8.checked_shl]; rfl
    simp [types.attestation.participation_flags.ParticipationFlags.has_flag, shift, lift,
      types.core.consts.altair.NUM_FLAG_INDICES, flag 4#u8 2 rfl]

end LeanLh.Refines.SinglePass
