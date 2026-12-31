module

public import LeanLh.Refines.Epochs
public import LeanLh.Refines.Frame

/-!
# The participation flags, and the loops over them

Each loop of the progressive balances visits the three flags. `flags_loop` runs such a loop when each turn
goes on to the next flag.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs

theorem num_flags : types.core.consts.altair.NUM_FLAG_INDICES = 3#usize := by
  simp [types.core.consts.altair.NUM_FLAG_INDICES]

theorem usize_succ_fits (n : Usize) (i : Usize) (inside : i.val < n.val) : i.val + 1 ≤ UScalar.max .Usize := by
  have := n.hmax
  simp only [UScalar.max] at this ⊢
  omega

/-- The next number of a range. -/
theorem range_next_some {i n : Usize} (inside : i.val < n.val) :
    ∃ k : Usize, k.val = i.val + 1 ∧
      core.iter.range.IteratorRange.next core.iter.range.StepUsize ⟨i, n⟩ = ok (some i, ⟨k, n⟩) := by
  have fits : i.val + (1#usize).val ≤ UScalar.max .Usize := usize_succ_fits n i inside
  have small : i.val + (1#usize).val < 2 ^ UScalarTy.Usize.numBits := by
    have := n.hBounds
    have e : (1#usize).val = 1 := rfl
    omega
  obtain ⟨k, value, forward⟩ : ∃ k : Usize, k.val = i.val + 1 ∧
      (core.iter.range.StepUsize).forward_checked i 1#usize = ok (some k) := by
    refine ⟨UScalar.ofNatCore (i.val + (1#usize).val) small, by simp, ?_⟩
    show core.iter.range.UScalarStep.forward_checked i 1#usize = _
    simp only [core.iter.range.UScalarStep.forward_checked, dif_pos fits]
  have less : core.iter.range.StepUsize.partialOrdInst.lt i n = ok (decide (i.val < n.val)) := rfl
  have same : core.iter.range.StepUsize.cloneInst.clone i = ok i := rfl
  refine ⟨k, value, ?_⟩
  simp only [core.iter.range.IteratorRange.next, less, same, inside, decide_true, bind_ok, if_true]
  exact (congrArg (Aeneas.Std.bind · _) forward).trans (by simp only [bind_ok])

theorem range_next_none {i n : Usize} (outside : ¬ i.val < n.val) :
    core.iter.range.IteratorRange.next core.iter.range.StepUsize ⟨i, n⟩ = ok (none, ⟨i, n⟩) := by
  have less : core.iter.range.StepUsize.partialOrdInst.lt i n = ok (decide (i.val < n.val)) := rfl
  simp [core.iter.range.IteratorRange.next, less, outside]

/-- A loop over a range whose turns all go on. `P i s` is what holds of the rest of the state before number `i`. -/
theorem range_loop {T B : Type} {body : core.ops.range.Range Usize × T → Result (ControlFlow (core.ops.range.Range Usize × T) B)}
    {n : Usize} {P : Nat → T → Prop} {Fin : B → Prop}
    (step : ∀ (i k : Usize) (s : T), i.val < n.val → k.val = i.val + 1 →
      core.iter.range.IteratorRange.next core.iter.range.StepUsize ⟨i, n⟩ = ok (some i, ⟨k, n⟩) → P i.val s →
      ∃ s', body (⟨i, n⟩, s) = ok (.cont (⟨k, n⟩, s')) ∧ P k.val s')
    (finish : ∀ (i : Usize) (s : T), i.val = n.val →
      core.iter.range.IteratorRange.next core.iter.range.StepUsize ⟨i, n⟩ = ok (none, ⟨i, n⟩) → P n.val s →
      ∃ b, body (⟨i, n⟩, s) = ok (.done b) ∧ Fin b)
    (i : Usize) (s : T) (le : i.val ≤ n.val) (start : P i.val s) :
    ∃ b, loop body (⟨i, n⟩, s) = ok b ∧ Fin b := by
  obtain ⟨m, size⟩ : ∃ m, n.val - i.val = m := ⟨_, rfl⟩
  induction m generalizing i s with
  | zero =>
    have same : i.val = n.val := by omega
    obtain ⟨b, run, fin⟩ := finish i s same (range_next_none (by omega)) (same ▸ start)
    exact ⟨b, by rw [loop.eq_1, run, bind_ok], fin⟩
  | succ m ih =>
    obtain ⟨k, next, run⟩ := range_next_some (show i.val < n.val by omega)
    obtain ⟨s', turn, held⟩ := step i k s (by omega) next run start
    obtain ⟨b, rest, fin⟩ := ih k s' (by omega) held (by omega)
    exact ⟨b, by rw [loop.eq_1, turn, bind_ok]; exact rest, fin⟩

/-- `ParticipationFlags::has_flag`, for the three flags. -/
theorem has_flag_eq (p : types.attestation.participation_flags.ParticipationFlags) {i : Usize} (inside : i.val < 3) :
    types.attestation.participation_flags.ParticipationFlags.has_flag p i =
      ok (.Ok (hasFlag (participation p) i.val.toUInt64)) := by
  have below : ¬ i ≥ types.core.consts.altair.NUM_FLAG_INDICES := by
    rw [num_flags]; intro h; have : (3#usize).val ≤ i.val := h; simp at this; omega
  have shifted : ∀ j : Usize, j.val = i.val → ∃ b : U8, U8.Insts.Safe_arithSafeArithU8.safe_shl 1#u8 (UScalar.cast .U32 j) = ok (.Ok b) ∧ byte b = flagBit i.val.toUInt64 := by
    intro j same
    have cases : i.val = 0 ∨ i.val = 1 ∨ i.val = 2 := by omega
    have value : (UScalar.cast .U32 j).val = i.val := by
      rw [UScalar.cast_val_eq, same]
      exact Nat.mod_eq_of_lt (Nat.lt_trans inside (by decide))
    rw [← value] at cases ⊢
    generalize UScalar.cast .U32 j = k at cases
    simp only [U8.Insts.Safe_arithSafeArithU8.safe_shl, core.num.U8.checked_shl]
    have small : k = 0#u32 ∨ k = 1#u32 ∨ k = 2#u32 := by
      rcases cases with h | h | h
      · exact .inl (UScalar.eq_of_val_eq h)
      · exact .inr (.inl (UScalar.eq_of_val_eq h))
      · exact .inr (.inr (UScalar.eq_of_val_eq h))
    have run : ∀ {o : Option U8} {b : U8}, o = some b →
        (do let o ← ok o; core.option.Option.ok_or o safe_arith.ArithError.Overflow) = ok (core.result.Result.Ok b) :=
      fun h => by simp only [h, bind_ok, bind_tc_ok]; rfl
    rcases small with rfl | rfl | rfl
    · exact ⟨1#u8, run rfl, rfl⟩
    · exact ⟨2#u8, run rfl, rfl⟩
    · exact ⟨4#u8, run rfl, rfl⟩
  obtain ⟨b, shift, bit⟩ := shifted i rfl
  simp only [types.attestation.participation_flags.ParticipationFlags.has_flag, below, ↓reduceIte, shift, lh, hasFlag, ← bit]
  refine congrArg (fun b => ok (core.result.Result.Ok b)) ?_
  rw [Bool.eq_iff_iff, decide_eq_true_eq, beq_iff_eq]
  have inject : ∀ x y : U8, byte x = byte y ↔ x = y := fun x y =>
    ⟨fun h => UScalar.eq_of_val_eq (congrArg UInt8.toNat h), congrArg byte⟩
  exact (inject (p.bits &&& b) b).symm

end LeanLh.Refines
