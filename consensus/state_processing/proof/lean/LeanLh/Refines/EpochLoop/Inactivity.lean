module

public import LeanLh.Refines.EpochLoop.RewardCode

/-!
# `process_single_inactivity_update`

Lighthouse changes the inactivity score of one eligible validator as the spec does.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open Aeneas Aeneas.Std Result
open EthLib EthLib.Consensus
open lean_entry LeanLh.StateAbs
open lean_entry.state_processing.per_epoch_processing.single_pass

attribute [-simp] safe_add_eq safe_sub_eq safe_mul_eq safe_div_eq

/-- The next score, in natural numbers. See `processInactivityUpdates_scores` in EthLib. -/
def nextScore (hit leak : Bool) (score bias rate : Nat) : Nat :=
  (if hit then score - 1 else score + bias) - if leak then 0 else rate

theorem nextScore_le (hit leak : Bool) (score bias rate : Nat) :
    nextScore hit leak score bias rate ≤ score + bias := by
  unfold nextScore
  cases hit <;> cases leak <;> simp <;> omega

/-- Outside a leak, the score loses the recovery rate, but does not go below 0. -/
theorem recovery (rate s : U64) :
    ∃ c : U64, safe_arith.SafeArith.safe_sub_assign U64.Insts.Safe_arithSafeArithU64 s
        (core.cmp.impls.OrdU64.min rate s) = ok (.Ok (), c) ∧ c.val = s.val - rate.val := by
  have small : (core.cmp.impls.OrdU64.min rate s).val ≤ s.val := by simp
  obtain ⟨c, run, value⟩ := safe_sub_assign_ok small
  refine ⟨c, run, ?_⟩
  rw [value]
  simp
  omega

/-- An ineligible validator keeps its score. -/
theorem process_single_inactivity_update_ineligible (score : milhouse.cow.Cow U64) (v : ValidatorInfo)
    (state : StateContext) (spec : types.core.chain_spec.ChainSpec) (ineligible : v.is_eligible = false) :
    process_single_inactivity_update score v state spec = ok (.Ok (), score) := by
  unfold process_single_inactivity_update
  simp [ineligible]

/-- An eligible validator gets the score of the spec. -/
theorem process_single_inactivity_update_ok (score : milhouse.cow.Cow U64) (v : ValidatorInfo)
    (state : StateContext) (spec : types.core.chain_spec.ChainSpec) (eligible : v.is_eligible = true)
    (fits : score.value.val + spec.inactivity_score_bias.val < 2 ^ 64) :
    ∃ s : U64, process_single_inactivity_update score v state spec = ok (.Ok (), ⟨s⟩) ∧
      s.val = nextScore (participates v 1) state.is_in_inactivity_leak score.value.val
        spec.inactivity_score_bias.val spec.inactivity_score_recovery_rate.val := by
  unfold process_single_inactivity_update nextScore
  simp only [eligible, target_index,
    is_unslashed_eq v types.core.consts.altair.TIMELY_TARGET_FLAG_INDEX (by simp [target_index]), branch_ok,
    milhouse.cow.Cow.Insts.CoreOpsDerefDeref.deref, milhouse.cow.Cow.make_mut, core.cmp.min, liftFun2, if_true,
    bind_ok]
  cases hit : participates v 1
  · obtain ⟨c, run, value⟩ := safe_add_assign_ok fits
    obtain ⟨c', run', value'⟩ := recovery spec.inactivity_score_recovery_rate c
    cases state.is_in_inactivity_leak
    · exact ⟨c', by simp [run, run'], by simp [value, value']⟩
    · exact ⟨c, by simp [run], by simp [value]⟩
  · by_cases zero : score.value = 0#u64
    · obtain ⟨value⟩ := score
      obtain rfl : value = 0#u64 := zero
      exact ⟨0#u64, by simp, by simp⟩
    · have positive : (1#u64).val ≤ score.value.val := by
        have : score.value.val ≠ 0 := fun h => zero (UScalar.eq_of_val_eq (by simpa using h))
        simp; omega
      obtain ⟨c, run, value⟩ := safe_sub_assign_ok positive
      obtain ⟨c', run', value'⟩ := recovery spec.inactivity_score_recovery_rate c
      have some : ¬ score.value.val = 0 := fun h => zero (UScalar.eq_of_val_eq h)
      cases state.is_in_inactivity_leak
      · exact ⟨c', by simp [some, run, run'], by simp [value, value']⟩
      · exact ⟨c, by simp [some, run], by simp [value]⟩

end LeanLh.Refines.SinglePass
