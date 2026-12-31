module

public import LeanLh.Refines.EpochRest.Flags

/-!
# The closure `all_bits_set` of `weigh_justification_and_finalization`

For a range inside the bitfield it does not panic or fail, and it tells if every bit is set.
-/

@[expose] public section

namespace LeanLh.Refines.EpochRest

open Aeneas Aeneas.Std Result
open lean_entry
open lean_entry.state_processing.per_epoch_processing.weigh_justification_and_finalization

local notation "bitsLoop" =>
  weigh_justification_and_finalization.closure.Insts.CoreOpsFunctionFnTupleRangeUsizeResultBoolEpochProcessingError.call_loop

local notation "bitsBody" =>
  weigh_justification_and_finalization.closure.Insts.CoreOpsFunctionFnTupleRangeUsizeResultBoolEpochProcessingError.call_loop.body

local notation "bitsCall" =>
  weigh_justification_and_finalization.closure.Insts.CoreOpsFunctionFnTupleRangeUsizeResultBoolEpochProcessingError.call

/-- Whether bits `i` to `i + n - 1` are all set. -/
def allSet (bits : List Bool) (i n : Nat) : Bool := (List.range' i n).all fun k => bits[k]?.getD false

/-- One turn of the loop, at a bit inside the bitfield. -/
theorem all_bits_set_step {c : ssz.bitfield.Bitfield ssz.bitfield.Fixed.U4} {i j k : Usize} (inside : i.val < c.bits.length)
    (next : core.iter.range.IteratorRange.next core.iter.range.StepUsize ⟨i, j⟩ = ok (some i, ⟨k, j⟩)) :
    bitsBody ⟨i, j⟩ c = ok (if c.bits[i.val] then .cont (⟨k, j⟩, c) else .done (.Ok false)) := by
  cases bit : c.bits[i.val] <;>
    simp [weigh_justification_and_finalization.closure.Insts.CoreOpsFunctionFnTupleRangeUsizeResultBoolEpochProcessingError.call_loop.body,
      next, ssz.bitfield.Bitfield.get, List.getElem?_eq_getElem inside, bit,
      core.result.Result.map_err, core.result.Result.Insts.CoreOpsTry.branch]

theorem all_bits_set (c : ssz.bitfield.Bitfield ssz.bitfield.Fixed.U4) (n : Nat) :
    ∀ i j : Usize, j.val - i.val = n → j.val ≤ c.bits.length → bitsLoop ⟨i, j⟩ c = ok (.Ok (allSet c.bits i.val n)) := by
  induction n with
  | zero =>
    intro i j size _
    unfold weigh_justification_and_finalization.closure.Insts.CoreOpsFunctionFnTupleRangeUsizeResultBoolEpochProcessingError.call_loop
    rw [loop.eq_def]
    simp [weigh_justification_and_finalization.closure.Insts.CoreOpsFunctionFnTupleRangeUsizeResultBoolEpochProcessingError.call_loop.body,
      range_next_none (show ¬ i.val < j.val by omega), allSet]
  | succ n ih =>
    intro i j size bound
    obtain ⟨k, step, next⟩ := range_next_some (show i.val < j.val by omega)
    have inside : i.val < c.bits.length := by omega
    have rest := ih k j (by omega) bound
    unfold weigh_justification_and_finalization.closure.Insts.CoreOpsFunctionFnTupleRangeUsizeResultBoolEpochProcessingError.call_loop at rest ⊢
    rw [loop.eq_def]
    simp only [all_bits_set_step inside next, bind_ok]
    cases bit : c.bits[i.val]
    · simp [allSet, List.range'_succ, List.getElem?_eq_getElem inside, bit]
    · have size : allSet c.bits i.val (n + 1) = allSet c.bits k.val n := by
        simp [allSet, List.range'_succ, List.getElem?_eq_getElem inside, bit, step]
      rw [size]
      simp only [if_true]
      exact rest

/-! The four ranges that the function reads. -/

variable (a b c d : Bool)

theorem all_bits_set_1_4 : bitsCall ⟨[a, b, c, d]⟩ ⟨1#usize, 4#usize⟩ = ok (.Ok (b && c && d)) :=
  (all_bits_set ⟨[a, b, c, d]⟩ 3 1#usize 4#usize rfl (by simp)).trans (by simp [allSet, List.range', Bool.and_assoc])

theorem all_bits_set_1_3 : bitsCall ⟨[a, b, c, d]⟩ ⟨1#usize, 3#usize⟩ = ok (.Ok (b && c)) :=
  (all_bits_set ⟨[a, b, c, d]⟩ 2 1#usize 3#usize rfl (by simp)).trans (by simp [allSet, List.range'])

theorem all_bits_set_0_3 : bitsCall ⟨[a, b, c, d]⟩ ⟨0#usize, 3#usize⟩ = ok (.Ok (a && b && c)) :=
  (all_bits_set ⟨[a, b, c, d]⟩ 3 0#usize 3#usize rfl (by simp)).trans (by simp [allSet, List.range', Bool.and_assoc])

theorem all_bits_set_0_2 : bitsCall ⟨[a, b, c, d]⟩ ⟨0#usize, 2#usize⟩ = ok (.Ok (a && b)) :=
  (all_bits_set ⟨[a, b, c, d]⟩ 2 0#usize 2#usize rfl (by simp)).trans (by simp [allSet, List.range'])

end LeanLh.Refines.EpochRest
