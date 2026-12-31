module

public import LeanLh.Refines.EpochLoop.Ready
public import LeanLh.Refines.EpochLoop.Inactivity
public import LeanLh.Refines.EpochLoop.RewardsSpec

/-!
# The votes of one validator, in the spec

`votes_at`: what the passes `processInactivityUpdates` and `processRewardsAndPenalties` do to one validator, and the
bounds under which the code computes the same with no overflow.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.Spec (eligibleAt rewardTerm penaltyTerm)

variable {fork : Base.Fork} {f : Live} {config : Config} {budget scoreBound : Nat}

/-- The sizes of what the code computes for one validator. -/
structure VoteFits (config : Config) (t : BeaconState Preset.mainnet fork) (altair : .altair ≤ fork) (total : Gwei)
    (leak : Bool) (base : Nat) (v : Validator) (p : ParticipationFlags) (score balance : UInt64) : Prop where
  numerator : ∀ k < 3, base * LeanLh.Spec.flagWeight k * (votedBalance t altair k / 10 ^ 9) < 2 ^ 64
  weighted : base * 26 < 2 ^ 64
  active : 0 < total.toNat / 10 ^ 9
  denominator : total.toNat / 10 ^ 9 * 64 < 2 ^ 64
  inactivity : v.effectiveBalance.toNat * score.toNat < 2 ^ 64
  divisor : config.INACTIVITY_SCORE_BIAS.toNat * (parameters Preset.mainnet fork).INACTIVITY_PENALTY_QUOTIENT.toNat < 2 ^ 64
  room : balance.toNat + rewardsOf t altair total leak base v p < 2 ^ 64

theorem flagSum_le_effective (vs : List Validator) (ps : List ParticipationFlags) (epoch : Epoch) (flag : UInt64) :
    flagSum vs ps epoch flag ≤ (vs.map fun v => v.effectiveBalance.toNat).sum := by
  induction vs generalizing ps with
  | nil => simp [flagSum]
  | cons v vs ih =>
    cases ps with
    | nil => simp [flagSum]
    | cons p ps =>
      have := ih ps
      simp only [flagSum, List.zip_cons_cons, List.map_cons, List.sum_cons] at this ⊢
      split <;> omega

theorem votedBalance_le {t : BeaconState Preset.mainnet fork} (altair : .altair ≤ fork) (k : Nat)
    (summed : effectiveBalanceSum t ≤ budget) :
    votedBalance t altair k / 10 ^ 9 ≤ Preset.mainnet.budgetIncrements budget := by
  have le := flagSum_le_effective t.validators.data.toList (t.previousEpochParticipation altair).data.toList
    (getPreviousEpoch t) k.toUInt64
  have sum : effectiveBalanceSum t = (t.validators.data.toList.map fun v => v.effectiveBalance.toNat).sum := rfl
  apply Nat.div_le_div_right
  rw [votedBalance, show Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat = 10 ^ 9 from rfl]
  omega

theorem rewardTerm_le {base increments active : Nat} {hit leak : Bool} {k : Nat} (positive : 0 < active) :
    rewardTerm base increments active hit leak k ≤ base * LeanLh.Spec.flagWeight k * increments / 64 := by
  unfold rewardTerm
  split
  · exact Nat.div_le_div_left (by omega) (by omega)
  · exact Nat.zero_le _

/-- The bounds hold in a state with `Ready`. -/
theorem voteFits_of {t : BeaconState Preset.mainnet f.fork} (constants : ConfigReady config budget scoreBound)
    (ready : Ready config budget scoreBound t) {total : Gwei} (sum : getTotalActiveBalance t = .ok total) (leak : Bool)
    {j : Nat} {v : Validator} {balance : UInt64} (p : ParticipationFlags) (found : t.validators.data[j]? = some v)
    (small : j < 2 ^ 64) (holds : t.balances.data[j]? = some balance) {base : Gwei}
    (reward : getBaseReward t total j.toUInt64 = .ok base) {score : UInt64} (scored : score.toNat ≤ scoreBound) :
    VoteFits config t (late_altair f) total leak base.toNat v p score balance := by
  have fit := constants.rewards
  have one := one_le_budgetIncrements Preset.divisorsPositive_mainnet.increment budget
  have n14 := fit.flagNumerator 14 (by decide)
  have n26 := fit.flagNumerator 26 (by decide)
  rw [show (14 : UInt64).toNat = 14 from rfl] at n14
  rw [show (26 : UInt64).toNat = 26 from rfl] at n26
  have ceilingLt : Preset.mainnet.baseRewardCeiling < 2 ^ 64 :=
    Nat.lt_of_le_of_lt (Nat.le_trans (Nat.le_mul_of_pos_right _ (by decide)) (Nat.le_mul_of_pos_right _ one)) n14
  have summed64 : effectiveBalanceSum t < 2 ^ 64 := Nat.lt_of_le_of_lt ready.summed fit.budget_lt
  have within : t.RegistryWithinLimit := by
    have := ready.load
    unfold registryLoad at this
    have limit : Preset.mainnet.VALIDATOR_REGISTRY_LIMIT.toNat = 2 ^ 40 := rfl
    show t.validators.data.size ≤ _
    generalize t.validators.data.size = size at this
    omega
  obtain ⟨total', sum', low, high⟩ := getTotalActiveBalance_exists_ok within summed64
  obtain rfl : total' = total := Except.ok.inj (sum'.symm.trans sum)
  obtain ⟨per, perOk, perLe⟩ := getBaseRewardPerIncrement_le Preset.divisorsPositive_mainnet.increment fit.perIncrement low
  have cap := (UInt64.le_iff_toNat_le.mp (ready.capped v (Array.mem_of_getElem? found))).trans
    (maxEffectiveBalanceAtFork_le_largestEffectiveBalance Preset.mainnet f.fork v)
  obtain ⟨base', reward', ceil⟩ := getBaseReward_le (late_altair f) (by decide) perOk perLe ceilingLt
    (index := j.toUInt64) (by rw [small_index small]; exact found) cap
  obtain rfl : base' = base := Except.ok.inj (reward'.symm.trans reward)
  have lowNat := UInt64.le_iff_toNat_le.mp low
  rw [show Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat = 10 ^ 9 from rfl] at lowNat
  have active : 0 < total'.toNat / 10 ^ 9 := Nat.div_pos lowNat (by decide)
  have activeLe : total'.toNat / 10 ^ 9 ≤ Preset.mainnet.budgetIncrements budget := by
    apply Nat.div_le_div_right
    rw [show Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat = 10 ^ 9 from rfl]
    have := ready.summed
    rcases high with rfl | high
    · exact Nat.le_max_left _ _
    · omega
  have weighted := fun k => Nat.mul_le_mul (Nat.mul_le_mul_right (LeanLh.Spec.flagWeight k) ceil)
    (votedBalance_le (late_altair f) k ready.summed)
  refine ⟨?_, ?_, active, ?_, ?_, fit.penaltyQuotient f.fork, ?_⟩
  · intro k small
    have cases3 : k = 0 ∨ k = 1 ∨ k = 2 := by omega
    rcases cases3 with rfl | rfl | rfl
    · exact Nat.lt_of_le_of_lt (weighted 0) n14
    · exact Nat.lt_of_le_of_lt (weighted 1) n26
    · exact Nat.lt_of_le_of_lt (weighted 2) n14
  · exact Nat.lt_of_le_of_lt (Nat.le_trans (Nat.mul_le_mul_right _ ceil) (Nat.le_mul_of_pos_right _ one)) n26
  · exact Nat.lt_of_le_of_lt (Nat.mul_le_mul_right _ activeLe) fit.activeIncrements
  · exact Nat.lt_of_le_of_lt (Nat.mul_le_mul cap scored) fit.scorePenalty
  · have ceiling := fit.flagRewards
    have funded := ready.funded balance (Array.mem_of_getElem? holds)
    rw [Preset.rewardsCeiling, show (PARTICIPATION_FLAG_WEIGHTS.map (·.toNat)).sum = 54 from rfl,
      show WEIGHT_DENOMINATOR.toNat = 64 from rfl] at ceiling
    have each := fun k => (rewardTerm_le (base := base'.toNat) (increments := votedBalance t (late_altair f) k / 10 ^ 9)
      (hit := voted (getPreviousEpoch t) v p k) (leak := leak) (k := k) active).trans (Nat.div_le_div_right (weighted k))
    have e0 := each 0
    have e1 := each 1
    have e2 := each 2
    rw [show LeanLh.Spec.flagWeight 0 = 14 from rfl] at e0
    rw [show LeanLh.Spec.flagWeight 1 = 26 from rfl] at e1
    rw [show LeanLh.Spec.flagWeight 2 = 14 from rfl] at e2
    have split : ∀ w, Preset.mainnet.baseRewardCeiling * w * Preset.mainnet.budgetIncrements budget =
        Preset.mainnet.baseRewardCeiling * Preset.mainnet.budgetIncrements budget * w := fun w => by
      rw [Nat.mul_right_comm]
    rw [split] at e0 e1 e2 ceiling
    unfold rewardsOf
    dsimp only
    omega

/-- A later epoch than the first has another epoch before it. -/
theorem previous_differs {t : BeaconState Preset.mainnet fork} (later : getCurrentEpoch t ≠ GENESIS_EPOCH) :
    getPreviousEpoch t ≠ getCurrentEpoch t := by
  unfold getPreviousEpoch
  intro same
  have := congrArg UInt64.toNat same
  have positive : (getCurrentEpoch t).toNat ≠ 0 := fun h => later (UInt64.toNat_inj.mp h)
  rw [saturatingSub_toNat, UInt64.toNat_one] at this
  omega

/-- The two passes of the votes, for one validator. -/
theorem votes_at {t s1 s2 : BeaconState Preset.mainnet f.fork} (constants : ConfigReady config budget scoreBound)
    (ready : Ready config budget scoreBound t) (later : getCurrentEpoch t ≠ GENESIS_EPOCH)
    (inactivity : processInactivityUpdates config t (late_altair f) = .ok s1)
    (rewards : processRewardsAndPenalties config s1 = .ok s2)
    {total : Gwei} (sum : getTotalActiveBalance t = .ok total) {leak : Bool} (leaks : isInInactivityLeak t = .ok leak)
    {j : Nat} {v : Validator} {p : ParticipationFlags} {score balance : UInt64} (found : t.validators.data[j]? = some v)
    (flag : (t.previousEpochParticipation (late_altair f)).data[j]? = some p)
    (scored : (t.inactivityScores (late_altair f)).data[j]? = some score) (holds : t.balances.data[j]? = some balance) :
    ∃ score' balance', (s1.inactivityScores (late_altair f)).data[j]? = some score' ∧
      s2.balances.data[j]? = some balance' ∧
      (eligibleAt (getPreviousEpoch t) v = false → score' = score ∧ balance' = balance) ∧
      (eligibleAt (getPreviousEpoch t) v = true →
        score'.toNat = nextScore (voted (getPreviousEpoch t) v p 1) leak score.toNat
          config.INACTIVITY_SCORE_BIAS.toNat config.INACTIVITY_SCORE_RECOVERY_RATE.toNat ∧
        ∃ base, getBaseReward t total j.toUInt64 = .ok base ∧
          balance'.toNat = balance.toNat + rewardsOf t (late_altair f) total leak base.toNat v p -
            penaltiesOf config t base.toNat v p score' ∧
          VoteFits config t (late_altair f) total leak base.toNat v p score' balance) := by
  have inside : j < t.validators.data.size := (Array.getElem?_eq_some_iff.mp found).1
  have count : t.validators.data.size < 2 ^ 32 := by
    have := ready.load
    unfold registryLoad at this
    omega
  have indexable : t.validators.data.size < 2 ^ 64 := by omega
  have small : j < 2 ^ 64 := by omega
  have differ := previous_differs later
  obtain ⟨eligible, listed, others, scores⟩ := processInactivityUpdates_scores later inactivity
  have member : j.toUInt64 ∈ eligible ↔ eligibleAt (getPreviousEpoch t) v = true := by
    obtain ⟨decided, rule, iff⟩ := (getEligibleValidatorIndices_ok listed).2 j inside
    have here : t.validators.data[j] = v := by
      rw [Array.getElem?_eq_getElem inside] at found; exact Option.some.inj found
    rw [isEligibleValidator_getPreviousEpoch, Except.ok.injEq, here] at rule
    change eligibleAt _ v = decided at rule
    rw [rule]
    constructor
    · intro m
      exact iff.mp ⟨_, m, small_index small⟩
    · intro m
      obtain ⟨i, m, same⟩ := iff.mpr m
      rwa [show i = j.toUInt64 from UInt64.toNat_inj.mp (same.trans (small_index small).symm)] at m
  have frame := processInactivityUpdates_frame inactivity
  generalize s1.inactivityScores = scoresAfter at frame
  subst frame
  have scoreAt : ∃ score', (scoresAfter (late_altair f)).data[j]? = some score' ∧
      (eligibleAt (getPreviousEpoch t) v = false → score' = score) ∧
      (eligibleAt (getPreviousEpoch t) v = true →
        score'.toNat = nextScore (voted (getPreviousEpoch t) v p 1) leak score.toNat
          config.INACTIVITY_SCORE_BIAS.toNat config.INACTIVITY_SCORE_RECOVERY_RATE.toNat) := by
    by_cases yes : eligibleAt (getPreviousEpoch t) v = true
    · obtain ⟨hitters, leak', score0, score', hit, leaks', found0, found', value⟩ := scores _ (member.mpr yes)
      obtain rfl : leak' = leak := Except.ok.inj (leaks'.symm.trans leaks)
      rw [small_index small] at found0 found'
      obtain rfl : score0 = score := Option.some.inj (found0.symm.trans scored)
      refine ⟨score', found', fun no => by simp [no] at yes, fun _ => ?_⟩
      have iff := mem_participating_iff (late_altair f) indexable differ 1 (by omega)
        (by rw [show (1 : Nat).toUInt64 = TIMELY_TARGET_FLAG_INDEX from rfl]; exact hit) found flag
      rw [value, nextScore]
      by_cases hits : voted (getPreviousEpoch t) v p 1 = true
      · rw [if_pos (iff.mpr hits), if_pos hits]
      · rw [if_neg (fun m => hits (iff.mp m)), if_neg hits]
    · refine ⟨score, ?_, fun _ => rfl, fun h => absurd h yes⟩
      exact (others j fun index m same => yes (member.mp
        (by rwa [show index = j.toUInt64 from UInt64.toNat_inj.mp (same.trans (small_index small).symm)] at m))).trans scored
  obtain ⟨score', scored', keeps, moves⟩ := scoreAt
  obtain ⟨balance', holds', same, changed⟩ := rewards_at (s := { t with inactivityScores := scoresAfter })
    (late_altair f) indexable (ready.participation (late_altair f)).1 later differ sum leaks ready.based rewards
    found flag scored' holds
  refine ⟨score', balance', scored', holds', fun no => ⟨keeps no, same no⟩, fun yes => ⟨moves yes, ?_⟩⟩
  obtain ⟨base, reward, value⟩ := changed yes
  refine ⟨base, reward, value, voteFits_of constants ready sum leak p found small holds reward ?_⟩
  rw [moves yes]
  exact (nextScore_le _ _ _ _ _).trans (ready.scored score (Array.mem_of_getElem? scored))

end LeanLh.Refines.SinglePass
