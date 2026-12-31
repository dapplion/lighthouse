module

public import LeanLh.Refines.EpochLoop.Steps

/-!
# `process_single_reward_and_penalty`

What Lighthouse adds to and takes from one balance, in natural numbers.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open Aeneas Aeneas.Std Result
open EthLib EthLib.Consensus
open lean_entry LeanLh.StateAbs
open lean_entry.state_processing.per_epoch_processing
open lean_entry.state_processing.per_epoch_processing.single_pass

attribute [-simp] safe_add_eq safe_sub_eq safe_mul_eq safe_div_eq

def flagWeight (k : Nat) : Nat := [14, 26, 14].getD k 0

/-- A validator that was active, not slashed, and set flag `k`. -/
def participates (v : ValidatorInfo) (k : Nat) : Bool :=
  v.is_active_previous_epoch && !v.is_slashed &&
    hasFlag (participation v.previous_epoch_participation) k.toUInt64

/-- The reward for flag `k`: a share of the base reward, by the balance that set the flag. -/
def flagReward (v : ValidatorInfo) (ctx : RewardsAndPenaltiesContext) (leak : Bool) (k : Nat) :
    Nat :=
  if participates v k && !leak then
    v.base_reward.val * flagWeight k *
        (ctx.unslashed_participating_increments_array.val.getD k 0#u64).val /
      (ctx.active_increments.val * 64)
  else 0

/-- The penalty for flag `k`. A missed head vote costs nothing. -/
def flagPenalty (v : ValidatorInfo) (k : Nat) : Nat :=
  if participates v k || k == 2 then 0 else v.base_reward.val * flagWeight k / 64

/-- The penalty for inactivity, which falls on a validator that missed the target. -/
def inactivityPenalty (v : ValidatorInfo) (score : U64) (bias quotient : U64) : Nat :=
  if participates v 1 then 0 else v.effective_balance.val * score.val / (bias.val * quotient.val)

/-- The bounds under which nothing overflows. -/
structure RewardFits (v : ValidatorInfo) (ctx : RewardsAndPenaltiesContext) (score : U64)
    (bias quotient : U64) : Prop where
  /-- The products with the greatest weight, 26, and the greatest participation. -/
  numerator : ∀ k < 3, v.base_reward.val * flagWeight k *
    (ctx.unslashed_participating_increments_array.val.getD k 0#u64).val < 2 ^ 64
  weighted : v.base_reward.val * 26 < 2 ^ 64
  active : 0 < ctx.active_increments.val
  denominator : ctx.active_increments.val * 64 < 2 ^ 64
  inactivity : v.effective_balance.val * score.val < 2 ^ 64
  divisor : bias.val * quotient.val < 2 ^ 64
  /-- At least 2, so the penalty leaves room for those of the flags. -/
  divisorPos : 2 ≤ bias.val * quotient.val

theorem is_unslashed_eq (v : ValidatorInfo) (i : Usize) (small : i.val < 3) :
    ValidatorInfo.is_unslashed_participating_index v i = ok (.Ok (participates v i.val)) := by
  unfold ValidatorInfo.is_unslashed_participating_index participates
  cases v.is_active_previous_epoch <;> cases v.is_slashed <;>
    simp [has_flag_ok _ i small, core.result.Result.map_err]

theorem get_flag_weight_ok (i : Usize) (small : i.val < 3) :
    ∃ w : U64, get_flag_weight i = ok (.Ok w) ∧ w.val = flagWeight i.val := by
  rcases (by omega : i.val = 0 ∨ i.val = 1 ∨ i.val = 2) with h | h | h <;>
    simp [get_flag_weight, lift, core.option.OptionShared0T.copied, core.slice.Slice.get, h,
      types.core.consts.altair.PARTICIPATION_FLAG_WEIGHTS, flagWeight,
      types.core.consts.altair.TIMELY_SOURCE_WEIGHT, types.core.consts.altair.TIMELY_TARGET_WEIGHT,
      types.core.consts.altair.TIMELY_HEAD_WEIGHT]

theorem get_increments_ok (ctx : RewardsAndPenaltiesContext) (i : Usize) (small : i.val < 3) :
    RewardsAndPenaltiesContext.get_unslashed_participating_increments ctx i =
      ok (.Ok (ctx.unslashed_participating_increments_array.val.getD i.val 0#u64)) := by
  have inside : i.val < ctx.unslashed_participating_increments_array.val.length := by
    simpa [types.core.consts.altair.NUM_FLAG_INDICES] using small
  simp [RewardsAndPenaltiesContext.get_unslashed_participating_increments, lift,
    core.option.OptionShared0T.copied, core.slice.Slice.get, List.getD_eq_getElem?_getD,
    List.getElem?_eq_getElem inside]

theorem reward_ok (d : Delta) (x : U64) (fits : d.rewards.val + x.val < 2 ^ 64) :
    ∃ r : U64, Delta.reward d x = ok (.Ok (), { d with rewards := r }) ∧
      r.val = d.rewards.val + x.val := by
  obtain ⟨r, run, value⟩ := safe_add_ok fits
  exact ⟨r, by simp [Delta.reward, run], value⟩

theorem penalize_ok (d : Delta) (x : U64) (fits : d.penalties.val + x.val < 2 ^ 64) :
    ∃ p : U64, Delta.penalize d x = ok (.Ok (), { d with penalties := p }) ∧
      p.val = d.penalties.val + x.val := by
  obtain ⟨p, run, value⟩ := safe_add_ok fits
  exact ⟨p, by simp [Delta.penalize, run], value⟩

theorem head_index : types.core.consts.altair.TIMELY_HEAD_FLAG_INDEX.val = 2 := by
  simp [types.core.consts.altair.TIMELY_HEAD_FLAG_INDEX]

theorem target_index : types.core.consts.altair.TIMELY_TARGET_FLAG_INDEX.val = 1 := by
  simp [types.core.consts.altair.TIMELY_TARGET_FLAG_INDEX]

theorem weight_denominator : types.core.consts.altair.WEIGHT_DENOMINATOR.val = 64 := by
  simp [types.core.consts.altair.WEIGHT_DENOMINATOR]

theorem flagWeight_le (k : Nat) : flagWeight k ≤ 26 := by
  unfold flagWeight
  match k with
  | 0 | 1 | 2 => simp
  | k + 3 => simp

/-- A reward or a penalty for one flag is a 64-bit product over at least 64. -/
theorem flagReward_lt {v ctx score bias quotient} (fits : RewardFits v ctx score bias quotient)
    (leak : Bool) {k : Nat} (small : k < 3) : flagReward v ctx leak k < 2 ^ 58 := by
  unfold flagReward
  split
  · have := fits.numerator k small
    have pos := fits.active
    exact Nat.div_lt_of_lt_mul (by nlinarith)
  · simp

theorem flagPenalty_lt {v ctx score bias quotient} (fits : RewardFits v ctx score bias quotient)
    (k : Nat) : flagPenalty v k < 2 ^ 58 := by
  unfold flagPenalty
  split
  · simp
  · have := fits.weighted
    have := flagWeight_le k
    exact Nat.div_lt_of_lt_mul (by nlinarith)

theorem inactivityPenalty_lt {v ctx score bias quotient}
    (fits : RewardFits v ctx score bias quotient) :
    inactivityPenalty v score bias quotient < 2 ^ 63 := by
  unfold inactivityPenalty
  split
  · simp
  · have := fits.inactivity
    have := fits.divisorPos
    exact Nat.div_lt_of_lt_mul (by nlinarith)

theorem get_flag_index_delta_ok (d : Delta) (v : ValidatorInfo) (i : Usize) (small : i.val < 3)
    (ctx : RewardsAndPenaltiesContext) (state : StateContext) {score bias quotient : U64}
    (fits : RewardFits v ctx score bias quotient)
    (rewards : d.rewards.val < 2 ^ 63) (penalties : d.penalties.val < 2 ^ 63) :
    ∃ d' : Delta, get_flag_index_delta d v i ctx state = ok (.Ok (), d') ∧
      d'.rewards.val = d.rewards.val + flagReward v ctx state.is_in_inactivity_leak i.val ∧
      d'.penalties.val = d.penalties.val + flagPenalty v i.val := by
  obtain ⟨w, weight, w_val⟩ := get_flag_weight_ok i small
  have limit := flagWeight_le i.val
  have scaled : v.base_reward.val * w.val < 2 ^ 64 := by
    have := fits.weighted
    rw [w_val]; nlinarith
  obtain ⟨a, mulBase, a_val⟩ := safe_mul_ok scaled
  have small_reward := flagReward_lt fits state.is_in_inactivity_leak small
  have small_penalty := flagPenalty_lt fits i.val
  unfold flagReward at small_reward ⊢
  unfold flagPenalty at small_penalty ⊢
  unfold get_flag_index_delta
  simp only [weight, branch_ok, bind_tc_ok, get_increments_ok ctx i small,
    is_unslashed_eq v i small]
  cases set : participates v i.val
  · by_cases head : i = types.core.consts.altair.TIMELY_HEAD_FLAG_INDEX
    · have two : i.val = 2 := by rw [head, head_index]
      exact ⟨d, by simp [head], by simp, by simp [two]⟩
    · have two : i.val ≠ 2 := fun h => head (UScalar.eq_of_val_eq (by rw [h, head_index]))
      obtain ⟨q, divide, q_val⟩ := safe_div_ok (a := a)
        (b := types.core.consts.altair.WEIGHT_DENOMINATOR) (by simp [weight_denominator])
      rw [a_val, w_val, weight_denominator] at q_val
      simp only [set, Bool.false_or, beq_iff_eq, two, if_false] at small_penalty ⊢
      obtain ⟨p, pay, p_val⟩ := penalize_ok d q (by omega)
      exact ⟨{ d with penalties := p }, by simp [head, mulBase, divide, pay], by simp,
        by simp [p_val, q_val]⟩
  · cases leak : state.is_in_inactivity_leak
    · obtain ⟨n, mulShare, n_val⟩ := safe_mul_ok (a := a)
        (b := ctx.unslashed_participating_increments_array.val.getD i.val 0#u64)
        (by rw [a_val, w_val]; exact fits.numerator _ small)
      obtain ⟨m, mulActive, m_val⟩ := safe_mul_ok (a := ctx.active_increments)
        (b := types.core.consts.altair.WEIGHT_DENOMINATOR)
        (by rw [weight_denominator]; exact fits.denominator)
      have pos := fits.active
      obtain ⟨q, divide, q_val⟩ := safe_div_ok (a := n) (b := m) (by rw [m_val, weight_denominator]; omega)
      rw [n_val, m_val, a_val, w_val, weight_denominator] at q_val
      simp only [set, leak, Bool.not_false, Bool.and_self, if_true] at small_reward ⊢
      obtain ⟨r, pay, r_val⟩ := reward_ok d q (by omega)
      exact ⟨{ d with rewards := r }, by
          simp [-List.getD_eq_getElem?_getD, mulBase, mulShare, mulActive, divide, pay],
        by simp [r_val, q_val],
        by simp⟩
    · exact ⟨d, by simp, by simp, by simp⟩

theorem get_inactivity_penalty_delta_ok (d : Delta) (v : ValidatorInfo) (score : U64)
    (ctx : RewardsAndPenaltiesContext) (state : StateContext)
    (spec : types.core.chain_spec.ChainSpec) {quotient : U64}
    (read : spec.inactivity_penalty_quotient_for_fork state.fork_name = ok quotient)
    (fits : RewardFits v ctx score spec.inactivity_score_bias quotient)
    (penalties : d.penalties.val < 2 ^ 63) :
    ∃ p : U64, get_inactivity_penalty_delta d v score state spec =
        ok (.Ok (), { d with penalties := p }) ∧
      p.val = d.penalties.val +
        inactivityPenalty v score spec.inactivity_score_bias quotient := by
  have small := inactivityPenalty_lt fits
  unfold inactivityPenalty at small ⊢
  unfold get_inactivity_penalty_delta
  simp only [is_unslashed_eq v types.core.consts.altair.TIMELY_TARGET_FLAG_INDEX (by simp [target_index]),
    target_index, branch_ok, bind_tc_ok, read]
  cases hit : participates v 1
  · obtain ⟨n, mulScore, n_val⟩ := safe_mul_ok fits.inactivity
    obtain ⟨m, mulQuotient, m_val⟩ := safe_mul_ok fits.divisor
    have pos := fits.divisorPos
    obtain ⟨q, divide, q_val⟩ := safe_div_ok (a := n) (b := m) (by omega)
    rw [n_val, m_val] at q_val
    simp only [hit, Bool.false_eq_true, if_false] at small ⊢
    obtain ⟨p, pay, p_val⟩ := penalize_ok d q (by omega)
    exact ⟨p, by simp [mulScore, mulQuotient, divide, pay], by simp [p_val, q_val]⟩
  · exact ⟨d.penalties, by simp, by simp⟩

/-- All that Lighthouse adds to the balance of an eligible validator. -/
def rewardSum (v : ValidatorInfo) (ctx : RewardsAndPenaltiesContext) (leak : Bool) : Nat :=
  flagReward v ctx leak 0 + flagReward v ctx leak 1 + flagReward v ctx leak 2

/-- All that Lighthouse then takes from it. -/
def penaltySum (v : ValidatorInfo) (score : U64) (bias quotient : U64) : Nat :=
  flagPenalty v 0 + flagPenalty v 1 + flagPenalty v 2 + inactivityPenalty v score bias quotient

theorem process_single_reward_and_penalty_ineligible (balance : milhouse.cow.Cow U64)
    (score : U64) (v : ValidatorInfo) (ctx : RewardsAndPenaltiesContext) (state : StateContext)
    (spec : types.core.chain_spec.ChainSpec) (ineligible : v.is_eligible = false) :
    process_single_reward_and_penalty balance score v ctx state spec = ok (.Ok (), balance) := by
  simp [process_single_reward_and_penalty, ineligible]

/-- Lighthouse adds the three rewards at once, then takes the four penalties at once. -/
theorem process_single_reward_and_penalty_ok (balance : milhouse.cow.Cow U64) (score : U64)
    (v : ValidatorInfo) (ctx : RewardsAndPenaltiesContext) (state : StateContext)
    (spec : types.core.chain_spec.ChainSpec) {quotient : U64} (eligible : v.is_eligible = true)
    (read : spec.inactivity_penalty_quotient_for_fork state.fork_name = ok quotient)
    (fits : RewardFits v ctx score spec.inactivity_score_bias quotient)
    (room : balance.value.val + rewardSum v ctx state.is_in_inactivity_leak < 2 ^ 64) :
    ∃ b : U64, process_single_reward_and_penalty balance score v ctx state spec =
        ok (.Ok (), ⟨b⟩) ∧
      b.val = balance.value.val + rewardSum v ctx state.is_in_inactivity_leak -
        penaltySum v score spec.inactivity_score_bias quotient := by
  have r0 := flagReward_lt fits state.is_in_inactivity_leak (k := 0) (by omega)
  have r1 := flagReward_lt fits state.is_in_inactivity_leak (k := 1) (by omega)
  have r2 := flagReward_lt fits state.is_in_inactivity_leak (k := 2) (by omega)
  have p0 := flagPenalty_lt fits 0
  have p1 := flagPenalty_lt fits 1
  have p2 := flagPenalty_lt fits 2
  have three : types.core.consts.altair.NUM_FLAG_INDICES.val = 3 := by
    simp [types.core.consts.altair.NUM_FLAG_INDICES]
  obtain ⟨i1, i1_val, next0⟩ := next_lt (a := 0#usize)
    (b := types.core.consts.altair.NUM_FLAG_INDICES) (by simp [three])
  obtain ⟨i2, i2_val, next1⟩ := next_lt (a := i1)
    (b := types.core.consts.altair.NUM_FLAG_INDICES) (by simp at i1_val; omega)
  obtain ⟨i3, i3_val, next2⟩ := next_lt (a := i2)
    (b := types.core.consts.altair.NUM_FLAG_INDICES) (by simp at i1_val; omega)
  have next3 := next_ge (a := i3) (b := types.core.consts.altair.NUM_FLAG_INDICES)
    (by simp at i1_val; omega)
  have one : i1.val = 1 := by simpa using i1_val
  have two : i2.val = 2 := by omega
  have zero : (0#u64).val = 0 := rfl
  obtain ⟨d1, run1, reward1, penalty1⟩ := get_flag_index_delta_ok ⟨0#u64, 0#u64⟩ v 0#usize
    (by simp) ctx state fits (by simp) (by simp)
  obtain ⟨d2, run2, reward2, penalty2⟩ := get_flag_index_delta_ok d1 v i1
    (by omega) ctx state fits (by simp only [UScalar.ofNatCore_val_eq] at *; omega)
    (by simp only [UScalar.ofNatCore_val_eq] at *; omega)
  rw [one] at reward2 penalty2
  obtain ⟨d3, run3, reward3, penalty3⟩ := get_flag_index_delta_ok d2 v i2
    (by omega) ctx state fits (by simp only [UScalar.ofNatCore_val_eq] at *; omega)
    (by simp only [UScalar.ofNatCore_val_eq] at *; omega)
  rw [two] at reward3 penalty3
  obtain ⟨p, run4, penalty4⟩ := get_inactivity_penalty_delta_ok d3 v score ctx state spec read fits
    (by simp only [UScalar.ofNatCore_val_eq] at *; omega)
  have rewards : d3.rewards.val = rewardSum v ctx state.is_in_inactivity_leak := by
    simp only [UScalar.ofNatCore_val_eq, rewardSum] at *; omega
  have penalties : p.val = penaltySum v score spec.inactivity_score_bias quotient := by
    simp only [UScalar.ofNatCore_val_eq, penaltySum] at *; omega
  obtain ⟨s, add, s_val⟩ := safe_add_assign_ok (a := balance.value) (b := d3.rewards)
    (by rw [rewards]; exact room)
  unfold process_single_reward_and_penalty process_single_reward_and_penalty_loop
  have start : Delta.Insts.CoreDefaultDefault.default = ok ⟨0#u64, 0#u64⟩ := rfl
  rw [if_pos eligible, start]
  simp only [bind_ok]
  rw [loop_cont (y := (⟨i1, types.core.consts.altair.NUM_FLAG_INDICES⟩, d1))
      (by simp [process_single_reward_and_penalty_loop.body, next0, run1]),
    loop_cont (y := (⟨i2, types.core.consts.altair.NUM_FLAG_INDICES⟩, d2))
      (by simp [process_single_reward_and_penalty_loop.body, next1, run2]),
    loop_cont (y := (⟨i3, types.core.consts.altair.NUM_FLAG_INDICES⟩, d3))
      (by simp [process_single_reward_and_penalty_loop.body, next2, run3]),
    loop_done (b := (d3, none)) (by simp [process_single_reward_and_penalty_loop.body, next3])]
  have value : balance.value.val + rewardSum v ctx state.is_in_inactivity_leak -
      penaltySum v score spec.inactivity_score_bias quotient = balance.value.val + d3.rewards.val - p.val := by
    rw [rewards, penalties]
  rw [value]
  by_cases change : d3.rewards = 0#u64 ∧ p = 0#u64
  · refine ⟨balance.value, ?_, ?_⟩
    · simp [run4, change]
    · rw [change.1, change.2]; simp
  · refine ⟨core.num.U64.saturating_sub s p, ?_, by rw [← s_val]; exact saturating_sub_val s p⟩
    by_cases none : d3.rewards = 0#u64
    · have some : ¬ p.val = 0 := fun h => change ⟨none, UScalar.eq_of_val_eq h⟩
      rw [none] at add
      simp [run4, none, some, add, milhouse.cow.Cow.make_mut, lift]
    · have some : ¬ d3.rewards.val = 0 := fun h => none (UScalar.eq_of_val_eq h)
      simp [run4, some, add, milhouse.cow.Cow.make_mut, lift]

end LeanLh.Refines.SinglePass
