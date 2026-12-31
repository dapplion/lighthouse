module

public import LeanLh.Refines.Caches
public import LeanLh.Refines.Committees.Totals
public import LeanLh.Spec.Rewards
public import LeanLh.Spec.Slashings

/-!
# The rewards of the spec, for one validator

EthLib applies four lists of deltas, one after the other. `rewards_at` gives the sum for one validator. Ported from
the Silver proof (`Refines/Rewards.lean`). Lighthouse divides the summed balance of the participants, as the spec
does, so there is no condition on whole increments.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.Spec (eligibleAt rewardTerm penaltyTerm)

variable {fork : Base.Fork} {s : BeaconState Preset.mainnet fork}

/-- A validator that was active in the epoch, is not slashed, and set flag `k`. -/
def voted (epoch : Epoch) (v : Validator) (p : ParticipationFlags) (k : Nat) : Bool :=
  isActiveValidator v epoch && !v.slashed && hasFlag p k.toUInt64

theorem small_index {j : Nat} (small : j < 2 ^ 64) : j.toUInt64.toNat = j := by
  rw [Nat.toUInt64_eq, UInt64.toNat_ofNat_of_lt' small]

theorem mem_participating_iff (altair : .altair ≤ fork) (indexable : s.validators.data.size < 2 ^ 64)
    (differ : getPreviousEpoch s ≠ getCurrentEpoch s) (k : Nat) (small : k < 3) {part : List ValidatorIndex}
    (computed : getUnslashedParticipatingIndices s altair k.toUInt64 (getPreviousEpoch s) = .ok part)
    {j : Nat} {v : Validator} {p : ParticipationFlags} (found : s.validators.data[j]? = some v)
    (flag : (s.previousEpochParticipation altair).data[j]? = some p) :
    j.toUInt64 ∈ part ↔ voted (getPreviousEpoch s) v p k = true := by
  have inside : j < s.validators.data.size := (Array.getElem?_eq_some_iff.mp found).1
  have hj64 := small_index (Nat.lt_trans inside indexable)
  constructor
  · intro member
    obtain ⟨active, ⟨w, hw, unslashed⟩, flags, hflags, set⟩ := mem_getUnslashedParticipatingIndices computed _ member
    rw [getValidator_eq_ok_iff, hj64, found, Option.some.injEq] at hw
    simp only [differ, ↓reduceIte, hj64, flag, Option.some.injEq] at hflags
    subst hw hflags
    have indexable : s.RegistryIndexable := Nat.le_of_lt indexable
    obtain ⟨w, hw, active⟩ := (mem_getActiveValidatorIndices_of_indexable indexable).mp active
    rw [hj64, found, Option.some.injEq] at hw
    rw [voted, hw, active, ← hw, unslashed, set]; rfl
  · intro h
    simp only [voted, Bool.and_eq_true, Bool.not_eq_true'] at h
    exact mem_getUnslashedParticipatingIndices_of_flag computed differ (Nat.lt_trans inside indexable) found h.1.1
      h.1.2 flag h.2

/-- The balance of the participants with flag `k`. -/
theorem sumMarked_participating (altair : .altair ≤ fork) (indexable : s.validators.data.size < 2 ^ 64)
    (sized : (s.previousEpochParticipation altair).data.size = s.validators.data.size)
    (differ : getPreviousEpoch s ≠ getCurrentEpoch s) (k : Nat) (small : k < 3) {part : List ValidatorIndex}
    (computed : getUnslashedParticipatingIndices s altair k.toUInt64 (getPreviousEpoch s) = .ok part) :
    sumMarked s.validators.data (markIndices s.validators.data.size part) =
      flagSum s.validators.data.toList (s.previousEpochParticipation altair).data.toList (getPreviousEpoch s)
        k.toUInt64 := by
  rw [sumMarked_eq_sum, flagSum]
  have := LeanLh.Spec.sum_zip_eq_range
    (fun v p => if isActiveValidator v (getPreviousEpoch s) && !v.slashed && hasFlag p k.toUInt64 then
      v.effectiveBalance.toNat else 0) s.validators.data.toList (s.previousEpochParticipation altair).data.toList
    (by simpa using sized)
  rw [this, Array.length_toList]
  congr 1
  apply List.map_congr_left
  intro j member
  have inside : j < s.validators.data.size := List.mem_range.1 member
  have inside' : j < (s.previousEpochParticipation altair).data.size := by omega
  have marked := markIndices_getD_iff (state := s) (Nat.le_of_lt indexable) inside part
  rw [Array.getD_eq_getD_getElem?, mem_participating_iff altair indexable differ k small computed
    (Array.getElem?_eq_getElem inside) (Array.getElem?_eq_getElem inside')] at marked
  simp only [Array.getElem?_toList, Array.getElem?_eq_getElem inside, Array.getElem?_eq_getElem inside',
    Option.map_some, Option.getD_some, voted] at marked ⊢
  exact if_congr marked rfl rfl

/-- The balance that the spec takes for flag `k`: at least one increment. -/
def votedBalance (s : BeaconState Preset.mainnet fork) (altair : .altair ≤ fork) (k : Nat) : Nat :=
  max (10 ^ 9) (flagSum s.validators.data.toList (s.previousEpochParticipation altair).data.toList
    (getPreviousEpoch s) k.toUInt64)

theorem getTotalBalance_participating (altair : .altair ≤ fork) (indexable : s.validators.data.size < 2 ^ 64)
    (sized : (s.previousEpochParticipation altair).data.size = s.validators.data.size)
    (differ : getPreviousEpoch s ≠ getCurrentEpoch s) (k : Nat) (small : k < 3) {part : List ValidatorIndex}
    (computed : getUnslashedParticipatingIndices s altair k.toUInt64 (getPreviousEpoch s) = .ok part)
    {balance : Gwei} (sum : getTotalBalance s part = .ok balance) : balance.toNat = votedBalance s altair k := by
  obtain ⟨-, fits, value⟩ := getTotalBalance_ok_iff.mp sum
  rw [sumMarked_participating altair indexable sized differ k small computed] at fits value
  rw [value, votedBalance, UInt64.max_def]
  have increment : Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat = 10 ^ 9 := rfl
  have whole := small_index fits
  split
  · rename_i h
    have := UInt64.le_iff_toNat_le.1 h
    rw [whole, increment] at this
    rw [whole]; omega
  · rename_i h
    have := UInt64.lt_iff_toNat_lt.1 (UInt64.not_le.1 h)
    rw [whole, increment] at this
    rw [increment]; omega

/-- In an eligible validator, only the flag and the slashing decide: an unslashed one was active. -/
theorem flagDelta_at (altair : .altair ≤ fork) (indexable : s.validators.data.size < 2 ^ 64)
    (sized : (s.previousEpochParticipation altair).data.size = s.validators.data.size)
    (differ : getPreviousEpoch s ≠ getCurrentEpoch s) {total : Gwei} (sum : getTotalActiveBalance s = .ok total)
    {leak : Bool} (leaks : isInInactivityLeak s = .ok leak) (k : Nat) (small : k < 3) {d : RewardsAndPenalties}
    (deltas : getFlagIndexDeltas s altair ⟨k, small⟩ = .ok d)
    {j : Nat} {v : Validator} {p : ParticipationFlags} (found : s.validators.data[j]? = some v)
    (flag : (s.previousEpochParticipation altair).data[j]? = some p) :
    (eligibleAt (getPreviousEpoch s) v = false → d.rewards.getD j 0 = 0 ∧ d.penalties.getD j 0 = 0) ∧
    (eligibleAt (getPreviousEpoch s) v = true → ∃ base, getBaseReward s total j.toUInt64 = .ok base ∧
      (d.rewards.getD j 0).toNat = rewardTerm base.toNat (votedBalance s altair k / 10 ^ 9) (total.toNat / 10 ^ 9)
        (voted (getPreviousEpoch s) v p k) leak k ∧
      (d.penalties.getD j 0).toNat = penaltyTerm base.toNat (voted (getPreviousEpoch s) v p k) k) := by
  have inside : j < s.validators.data.size := (Array.getElem?_eq_some_iff.mp found).1
  have here : s.validators.data[j] = v := by
    rw [Array.getElem?_eq_getElem inside] at found; exact Option.some.inj found
  obtain ⟨part, balance, total', hpart, hbalance, htotal, each⟩ := getFlagIndexDeltas_getD (Nat.le_of_lt indexable) deltas
  obtain rfl : total' = total := Except.ok.inj (htotal.symm.trans sum)
  obtain ⟨el, hel, no, yes⟩ := each j inside
  rw [isEligibleValidator_getPreviousEpoch, Except.ok.injEq, here] at hel
  change eligibleAt _ v = el at hel
  subst hel
  refine ⟨no, fun eligible => ?_⟩
  obtain ⟨base, hbase, inPart, outPart⟩ := yes eligible
  have hiff := mem_participating_iff altair indexable differ k small hpart found flag
  refine ⟨base, hbase, ?_⟩
  by_cases hit : voted (getPreviousEpoch s) v p k = true
  · obtain ⟨leak', hleak', reward, penalty⟩ := inPart (hiff.2 hit)
    obtain rfl : leak' = leak := Except.ok.inj (hleak'.symm.trans leaks)
    refine ⟨?_, by rw [penalty]; simp [penaltyTerm, hit]⟩
    rw [reward, LeanLh.Spec.weight_toNat, getTotalBalance_participating altair indexable sized differ k small hpart hbalance,
      show Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat = 10 ^ 9 from rfl,
      show WEIGHT_DENOMINATOR.toNat = 64 from rfl]
    cases leak' <;> simp [rewardTerm, hit]
  · have miss : voted (getPreviousEpoch s) v p k = false := by simpa using hit
    obtain ⟨reward, penalty⟩ := outPart (fun h => hit (hiff.1 h))
    refine ⟨by rw [reward]; simp [rewardTerm, miss], ?_⟩
    rw [penalty, penaltyTerm, LeanLh.Spec.weight_toNat, show WEIGHT_DENOMINATOR.toNat = 64 from rfl]
    simp only [LeanLh.Spec.head_index_iff k small, miss, true_and, ne_eq]
    by_cases h2 : k = 2 <;> simp [h2]

/-- The penalty for inactivity. -/
def inactivityTerm (hit : Bool) (effective score divisor : Nat) : Nat :=
  if hit then 0 else effective * score / divisor

theorem inactivityDelta_at {config : Config} (altair : .altair ≤ fork) (indexable : s.validators.data.size < 2 ^ 64)
    (differ : getPreviousEpoch s ≠ getCurrentEpoch s) {d : RewardsAndPenalties}
    (deltas : getInactivityPenaltyDeltas config s = .ok d)
    {j : Nat} {v : Validator} {p : ParticipationFlags} {score : UInt64} (found : s.validators.data[j]? = some v)
    (flag : (s.previousEpochParticipation altair).data[j]? = some p)
    (scored : (s.inactivityScores altair).data[j]? = some score) :
    d.rewards.getD j 0 = 0 ∧ (eligibleAt (getPreviousEpoch s) v = false → d.penalties.getD j 0 = 0) ∧
    (eligibleAt (getPreviousEpoch s) v = true →
      (d.penalties.getD j 0).toNat = inactivityTerm (voted (getPreviousEpoch s) v p 1) v.effectiveBalance.toNat score.toNat
        (config.INACTIVITY_SCORE_BIAS.toNat * (parameters Preset.mainnet fork).INACTIVITY_PENALTY_QUOTIENT.toNat)) := by
  have inside : j < s.validators.data.size := (Array.getElem?_eq_some_iff.mp found).1
  have here : s.validators.data[j] = v := by
    rw [Array.getElem?_eq_getElem inside] at found; exact Option.some.inj found
  obtain ⟨r, q⟩ := d
  obtain ⟨matching, hmatching, each⟩ := getInactivityPenaltyDeltas_getD_of_altair altair (Nat.le_of_lt indexable) deltas
  obtain ⟨el, hel, noReward, zero, pays⟩ := each j inside
  rw [isEligibleValidator_getPreviousEpoch, Except.ok.injEq, here] at hel
  change eligibleAt _ v = el at hel
  subst hel
  refine ⟨noReward, fun no => zero (.inl no), fun eligible => ?_⟩
  have hiff := mem_participating_iff altair indexable differ 1 (by omega)
    (by rw [show (1 : Nat).toUInt64 = TIMELY_TARGET_FLAG_INDEX from rfl]; exact hmatching) found flag
  by_cases hit : voted (getPreviousEpoch s) v p 1 = true
  · rw [zero (.inr (hiff.2 hit)), inactivityTerm]; simp [hit]
  · obtain ⟨score', hs, value⟩ := pays eligible (fun h => hit (hiff.1 h))
    obtain rfl : score' = score := Option.some.inj (hs.symm.trans scored)
    rw [value, here, inactivityTerm, if_neg hit]

/-- All that the spec gives to a validator for its votes. -/
def rewardsOf (s : BeaconState Preset.mainnet fork) (altair : .altair ≤ fork) (total : Gwei) (leak : Bool) (base : Nat)
    (v : Validator) (p : ParticipationFlags) : Nat :=
  let term k := rewardTerm base (votedBalance s altair k / 10 ^ 9) (total.toNat / 10 ^ 9) (voted (getPreviousEpoch s) v p k) leak k
  term 0 + term 1 + term 2

/-- All that the spec takes from a validator for the votes it missed. -/
def penaltiesOf (config : Config) (s : BeaconState Preset.mainnet fork) (base : Nat) (v : Validator)
    (p : ParticipationFlags) (score : UInt64) : Nat :=
  let term k := penaltyTerm base (voted (getPreviousEpoch s) v p k) k
  term 0 + term 1 + term 2 +
    inactivityTerm (voted (getPreviousEpoch s) v p 1) v.effectiveBalance.toNat score.toNat
      (config.INACTIVITY_SCORE_BIAS.toNat * (parameters Preset.mainnet fork).INACTIVITY_PENALTY_QUOTIENT.toNat)

/-- The balance after the rewards and penalties. The base reward is at most the balance (`BaseRewardsFunded`), so
the balance does not stop at 0 between two flags. -/
theorem rewards_at {config : Config} (altair : .altair ≤ fork) (indexable : s.validators.data.size < 2 ^ 64)
    (sized : (s.previousEpochParticipation altair).data.size = s.validators.data.size)
    (later : getCurrentEpoch s ≠ GENESIS_EPOCH)
    (differ : getPreviousEpoch s ≠ getCurrentEpoch s) {total : Gwei} (sum : getTotalActiveBalance s = .ok total)
    {leak : Bool} (leaks : isInInactivityLeak s = .ok leak) (funded : LeanLh.Spec.BaseRewardsFunded s)
    {after : BeaconState Preset.mainnet fork} (computed : processRewardsAndPenalties config s = .ok after)
    {j : Nat} {v : Validator} {p : ParticipationFlags} {score balance : UInt64} (found : s.validators.data[j]? = some v)
    (flag : (s.previousEpochParticipation altair).data[j]? = some p)
    (scored : (s.inactivityScores altair).data[j]? = some score) (holds : s.balances.data[j]? = some balance) :
    ∃ balance', after.balances.data[j]? = some balance' ∧
      (eligibleAt (getPreviousEpoch s) v = false → balance' = balance) ∧
      (eligibleAt (getPreviousEpoch s) v = true → ∃ base, getBaseReward s total j.toUInt64 = .ok base ∧
        balance'.toNat = balance.toNat + rewardsOf s altair total leak base.toNat v p -
          penaltiesOf config s base.toNat v p score) := by
  have inside : j < s.validators.data.size := (Array.getElem?_eq_some_iff.mp found).1
  have here : s.validators.data[j] = v := by
    rw [Array.getElem?_eq_getElem inside] at found; exact Option.some.inj found
  obtain ⟨flagDeltas, inact, hflags, hinact, each⟩ := processRewardsAndPenalties_balances_of_altair altair later computed
  obtain ⟨d0, d1, d2, h0, h1, h2, rfl⟩ := LeanLh.Spec.mapM_finRange_flags hflags
  have value := (each j).1 inside
  have steps := (each j).2.1 inside balance holds
  rw [holds, Option.map_some] at value
  refine ⟨_, value, ?_⟩
  have hxn := LeanLh.Spec.foldlM_apply_toNat j _ _ _ steps
  generalize (([d0, d1, d2] ++ [inact]).foldl _ balance) = x at hxn ⊢
  simp only [List.cons_append, List.nil_append, List.foldl_cons, List.foldl_nil] at hxn
  obtain ⟨noReward, no3, yes3⟩ := inactivityDelta_at altair indexable differ hinact found flag scored
  have F0 := flagDelta_at altair indexable sized differ sum leaks 0 (by decide) h0 found flag
  have F1 := flagDelta_at altair indexable sized differ sum leaks 1 (by decide) h1 found flag
  have F2 := flagDelta_at altair indexable sized differ sum leaks 2 (by decide) h2 found flag
  rw [noReward, UInt64.toNat_zero] at hxn
  constructor
  · intro no
    rw [(F0.1 no).1, (F0.1 no).2, (F1.1 no).1, (F1.1 no).2, (F2.1 no).1, (F2.1 no).2, no3 no, UInt64.toNat_zero] at hxn
    apply UInt64.toNat_inj.1
    omega
  · intro yes
    obtain ⟨base, hbase, r0, p0⟩ := F0.2 yes
    obtain ⟨base1, hbase1, r1, p1⟩ := F1.2 yes
    obtain ⟨base2, hbase2, r2, p2⟩ := F2.2 yes
    obtain rfl : base1 = base := Except.ok.inj (hbase1.symm.trans hbase)
    obtain rfl : base2 = base1 := Except.ok.inj (hbase2.symm.trans hbase)
    have floor := UInt64.le_iff_toNat_le.mp (funded total sum j inside
      (by rw [isEligibleValidator_getPreviousEpoch, here]; exact congrArg Except.ok yes) base2 hbase balance holds)
    refine ⟨base2, hbase, ?_⟩
    simp only [rewardsOf, penaltiesOf]
    have z0 := LeanLh.Spec.reward_or_penalty_zero base2.toNat (votedBalance s altair 0 / 10 ^ 9) (total.toNat / 10 ^ 9)
      (voted (getPreviousEpoch s) v p 0) leak 0
    have z1 := LeanLh.Spec.reward_or_penalty_zero base2.toNat (votedBalance s altair 1 / 10 ^ 9) (total.toNat / 10 ^ 9)
      (voted (getPreviousEpoch s) v p 1) leak 1
    have q0 := LeanLh.Spec.penaltyTerm_le base2.toNat (voted (getPreviousEpoch s) v p 0) 0
    have q1 := LeanLh.Spec.penaltyTerm_le base2.toNat (voted (getPreviousEpoch s) v p 1) 1
    have q2 := LeanLh.Spec.penaltyTerm_two base2.toNat (voted (getPreviousEpoch s) v p 2)
    rw [show LeanLh.Spec.flagWeight 0 = 14 from rfl] at q0
    rw [show LeanLh.Spec.flagWeight 1 = 26 from rfl] at q1
    rw [yes3 yes, r0, p0, r1, p1, r2, p2] at hxn
    omega

end LeanLh.Refines.SinglePass
