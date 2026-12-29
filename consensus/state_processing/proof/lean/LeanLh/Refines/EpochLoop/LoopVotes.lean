module

public import LeanLh.Refines.EpochRest.EpochCacheReads
public import LeanLh.Refines.EpochLoop.Contexts
public import LeanLh.Refines.EpochLoop.LoopBody
public import LeanLh.Refines.EpochLoop.Inactivity
public import LeanLh.Refines.EpochLoop.Votes

/-!
# The votes of one validator in the loop

The base reward from the epoch cache, the inactivity score, and the rewards with the penalties: they are the values
that the two passes of the spec give for the validator.

The loop reads the base reward of each eligible validator, and one that exited in this epoch is eligible. So
`get_base_reward_ok` of the area `EpochRest`, for the active validators, is stated here again for each validator
that has been activated.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs View LeanLh.Spec
open lean_entry.types.state.beacon_state
open lean_entry.state_processing.per_epoch_processing.single_pass

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The epoch cache -/

theorem effective_balance_read {v : View f} (caches : CachesOk v) {inner : types.state.epoch_cache.Inner} {i : Usize}
    {x : Validator} (built : v.epoch_cache.inner = some ⟨inner⟩) (epoch : inner.key.epoch = v.currentEpoch)
    (here : v.abs.validators.data[i.val]? = some x) (begun : x.activationEpoch ≤ getCurrentEpoch v.abs) :
    ∃ b, types.state.epoch_cache.EpochCache.get_effective_balance v.epoch_cache i = ok (.Ok b) ∧ u64 b = x.effectiveBalance := by
  obtain ⟨_, holds⟩ := caches.epoch _ built
  obtain ⟨_, _, balances, _⟩ := holds (.inl (by simp only [epoch, u64_currentEpoch]))
  have started : ¬ getCurrentEpoch v.abs < x.activationEpoch := UInt64.not_lt.mpr begun
  rcases balances i.val x here with found | ⟨_, late⟩
  · cases e : inner.effective_balances.val[i.val]? with
    | none => rw [e] at found; cases found
    | some b =>
      rw [e] at found
      refine ⟨b, ?_, UInt64.toNat_inj.mp (by simpa using found)⟩
      simp only [types.state.epoch_cache.EpochCache.get_effective_balance, built, lh,
        alloc.rcs.arc.Arc.Insts.CoreOpsDerefDeref.deref, EpochRest.vec_get, EpochRest.copied_u64, e]
  · rw [epoch, u64_currentEpoch] at late
    exact absurd late started

/-- The base reward of an activated validator. -/
theorem base_reward_read (setting : Setting spec config) {v : View f} (caches : CachesOk v) {inner : types.state.epoch_cache.Inner}
    {i : Usize} {x : Validator} (built : v.epoch_cache.inner = some ⟨inner⟩) (epoch : inner.key.epoch = v.currentEpoch)
    (here : v.abs.validators.data[i.val]? = some x) (begun : x.activationEpoch ≤ getCurrentEpoch v.abs)
    (capped : x.effectiveBalance.toNat ≤ 2048 * 10 ^ 9) {total : Gwei}
    (sum : getTotalActiveBalance v.abs = .ok total) :
    ∃ reward, v.epoch_cache.get_base_reward i = ok (.Ok reward) ∧
      getBaseReward v.abs total i.val.toUInt64 = .ok (u64 reward) := by
  obtain ⟨b, read, value⟩ := effective_balance_read caches built epoch here begun
  obtain ⟨_, holds⟩ := caches.epoch _ built
  obtain ⟨increment, _, _, per, perOk, table⟩ := holds (.inl (by simp only [epoch, u64_currentEpoch]))
  simp only [epoch, u64_currentEpoch] at increment perOk table
  have unit : u64 inner.effective_balance_increment = 1000000000 := UInt64.toNat_inj.mp increment
  have total_eq : total = (max (10 ^ 9) (activeSum v.abs.validators.data.toList (getCurrentEpoch v.abs))).toUInt64 := by
    rw [getTotalActiveBalance_abs setting] at sum
    split at sum
    · exact (Except.ok.inj sum).symm
    · cases sum
  have big : b.val = x.effectiveBalance.toNat := by rw [← value, u64_toNat]
  obtain ⟨reward, found, amount⟩ := table (b.val / 10 ^ 9) (by omega)
  have quotient : (u64 b / 1000000000).toNat = b.val / 10 ^ 9 := by rw [UInt64.toNat_div, u64_toNat]; rfl
  have cast : (UScalar.cast .Usize (toU64 (u64 b / 1000000000)) : Usize).val = b.val / 10 ^ 9 := by
    have := (toU64 (u64 b / 1000000000)).hBounds
    rw [UScalar.cast_val_eq, toU64_val, quotient]
    refine Nat.mod_eq_of_lt ?_
    have : 2 ^ UScalarTy.Usize.numBits = 2 ^ 64 := by simp [setting.h64]
    omega
  refine ⟨reward, ?_, ?_⟩
  · have divided : divChecked (u64 b) (1000000000 : UInt64) = .ok (u64 b / 1000000000) := rfl
    simp only [types.state.epoch_cache.EpochCache.get_base_reward, built, lh, read,
      alloc.rcs.arc.Arc.Insts.CoreOpsDerefDeref.deref, unit, divided, EpochRest.vec_get, EpochRest.copied_u64, cast, found]
  · have at_i : getValidator v.abs i.val.toUInt64 = .ok x := by
      show getValidator v.abs (index i) = _
      rw [getValidator, index_toNat setting.h64, here]
    have fits := reward.hBounds
    have shape : getBaseReward v.abs total i.val.toUInt64 =
        liftArith (mulChecked (x.effectiveBalance / 1000000000) per) := by
      simp only [getBaseReward, at_i, total_eq, perOk, f.altair, ↓reduceIte]
      rfl
    have product : (x.effectiveBalance / 1000000000).toNat * per.toNat = reward.val := by
      rw [amount, ← value, quotient]
    rw [shape, mulChecked, ite_eq_left (by rw [product]; exact fits)]
    refine congrArg Except.ok (UInt64.toNat_inj.mp ?_)
    rw [UInt64.toNat_mul, product, u64_toNat]
    exact Nat.mod_eq_of_lt fits


/-! ## The code and the spec say the same of the votes -/

section
variable {previous current : types.core.slot_epoch.Epoch} {i : Usize} {x : types.validator.validator.Validator} {p c : Flags}
  {base : U64}

theorem participates_eq (k : Nat) : participates (infoAt previous current i x p c base) k =
    voted (u64 previous) (validator x) (participation p) k := rfl

theorem rewardSum_eq {v : View f} {total : Gwei} {rewards : RewardsAndPenaltiesContext} (context : RewardsReady v total rewards)
    (before : u64 previous = getPreviousEpoch v.abs) (leak : Bool) :
    rewardSum (infoAt previous current i x p c base) rewards leak =
      rewardsOf v.abs (late_altair f) total leak (u64 base).toNat (validator x) (participation p) := by
  have term : ∀ k < 3, flagReward (infoAt previous current i x p c base) rewards leak k =
      rewardTerm (u64 base).toNat (votedBalance v.abs (late_altair f) k / 10 ^ 9) (total.toNat / 10 ^ 9)
        (voted (getPreviousEpoch v.abs) (validator x) (participation p) k) leak k := fun k small => by
    rw [flagReward, rewardTerm, participates_eq, before, context.voted k small, context.active, u64_toNat]
    cases voted (getPreviousEpoch v.abs) (validator x) (participation p) k <;> cases leak <;> rfl
  rw [rewardSum, rewardsOf, term 0 (by omega), term 1 (by omega), term 2 (by omega)]

theorem penaltySum_eq {v : View f} {score bias quotient : U64} (before : u64 previous = getPreviousEpoch v.abs)
    (biasIs : bias.val = config.INACTIVITY_SCORE_BIAS.toNat)
    (quotientIs : quotient.val = (parameters Preset.mainnet f.fork).INACTIVITY_PENALTY_QUOTIENT.toNat) :
    penaltySum (infoAt previous current i x p c base) score bias quotient =
      penaltiesOf config v.abs (u64 base).toNat (validator x) (participation p) (u64 score) := by
  have term : ∀ k < 3, flagPenalty (infoAt previous current i x p c base) k =
      penaltyTerm (u64 base).toNat (voted (getPreviousEpoch v.abs) (validator x) (participation p) k) k := fun k small => by
    rw [flagPenalty, penaltyTerm, participates_eq, before, u64_toNat]
    rcases (by omega : k = 0 ∨ k = 1 ∨ k = 2) with rfl | rfl | rfl <;>
      cases voted (getPreviousEpoch v.abs) (validator x) (participation p) _ <;> rfl
  have last : inactivityPenalty (infoAt previous current i x p c base) score bias quotient =
      inactivityTerm (voted (getPreviousEpoch v.abs) (validator x) (participation p) 1) (validator x).effectiveBalance.toNat
        (u64 score).toNat (config.INACTIVITY_SCORE_BIAS.toNat *
          (parameters Preset.mainnet f.fork).INACTIVITY_PENALTY_QUOTIENT.toNat) := by
    rw [inactivityPenalty, inactivityTerm, participates_eq, before, biasIs, quotientIs, u64_toNat]
    rfl
  rw [penaltySum, penaltiesOf, term 0 (by omega), term 1 (by omega), term 2 (by omega), last]

end

theorem inactivity_quotient_ok (setting : Setting spec config) (f : Live) :
    ∃ q, spec.inactivity_penalty_quotient_for_fork f.forkName = ok q ∧
      q.val = (parameters Preset.mainnet f.fork).INACTIVITY_PENALTY_QUOTIENT.toNat := by
  refine ⟨spec.inactivity_penalty_quotient_bellatrix, ?_, ?_⟩
  · cases f <;>
      simp [types.core.chain_spec.ChainSpec.inactivity_penalty_quotient_for_fork, core.cmp.PartialOrd.ge.trait_default,
        core.cmp.PartialOrd.ge.default, core.cmp.PartialOrd.ge_body,
        types.fork.fork_name.ForkName.Insts.CoreCmpPartialOrdForkName.partial_cmp,
        types.fork.fork_name.ForkName.Insts.CoreCmpOrd.cmp, types.fork.fork_name.ForkName.read_discriminant] <;>
      exact fun h => absurd rfl h
  · have := congrArg UInt64.toNat setting.fits.inactivity_penalty_quotient_bellatrix
    rw [u64_toNat] at this
    rw [this]
    cases f <;> rfl

/-- What the loop has of the state before it: the values of the state, and the caches. -/
structure Entry (config : Config) (v : View f) (previous : types.core.slot_epoch.Epoch) (ctx : StateContext) : Prop where
  named : ctx.fork_name = f.forkName
  current : u64 ctx.current_epoch = getCurrentEpoch v.abs
  previous : u64 previous = getPreviousEpoch v.abs
  next : ctx.next_epoch.val = (getCurrentEpoch v.abs).toNat + 1
  finalized : u64 ctx.finalized_checkpoint.epoch = v.abs.finalizedCheckpoint.epoch
  active : getTotalActiveBalance v.abs = .ok (u64 ctx.total_active_balance)
  leak : isInInactivityLeak v.abs = .ok ctx.is_in_inactivity_leak

/-- The epoch cache is for the current epoch. -/
def CacheReady (v : View f) : Prop :=
  ∃ inner, v.epoch_cache.inner = some ⟨inner⟩ ∧ inner.key.epoch = v.currentEpoch

theorem eligible_started {t : BeaconState Preset.mainnet f.fork} (slashed : SlashedStarted t) {w : Validator}
    (member : w ∈ t.validators.data) (eligible : eligibleIn (getPreviousEpoch t) w = true) :
    w.activationEpoch ≤ getCurrentEpoch t := by
  simp only [eligibleIn, Bool.or_eq_true, Bool.and_eq_true, isActiveValidator, decide_eq_true_eq] at eligible
  rcases eligible with active | hit
  · exact UInt64.le_trans active.1 (getPreviousEpoch_le t)
  · exact slashed w member hit.1

/-- The votes of one validator: the code gives the values that the two passes of the spec write. -/
theorem votes_run {budget scoreBound : Nat} (setting : Setting spec config) (constants : ConfigReady config budget scoreBound)
    {v : View f} (caches : CachesOk v) (ready : Ready config budget scoreBound v.abs) (cached : CacheReady v)
    {previous : types.core.slot_epoch.Epoch} {ctx : StateContext} (entry : Entry config v previous ctx)
    {rewards : RewardsAndPenaltiesContext} (context : RewardsReady v (u64 ctx.total_active_balance) rewards)
    {s1 s2 : BeaconState Preset.mainnet f.fork}
    (inactivity : processInactivityUpdates config v.abs (late_altair f) = .ok s1)
    (rewarded : processRewardsAndPenalties config s1 = .ok s2)
    {i : Usize} {x : types.validator.validator.Validator} {p : Flags} (c : Flags) {balance score : U64}
    (found : v.validators.vals[i.val]? = some x) (flag : v.previous_epoch_participation.vals[i.val]? = some p)
    (scored : v.inactivity_scores.vals[i.val]? = some score) (holds : v.balances.vals[i.val]? = some balance) :
    ∃ base score' balance', VoteRuns spec previous ctx v.epoch_cache rewards i x p c balance score base score' balance' ∧
      (s1.inactivityScores (late_altair f)).data[i.val]? = some (u64 score') ∧
      s2.balances.data[i.val]? = some (u64 balance') := by
  have found' : v.abs.validators.data[i.val]? = some (validator x) := by simp [found]
  have flag' : (v.abs.previousEpochParticipation (late_altair f)).data[i.val]? = some (participation p) := by simp [flag]
  have scored' : (v.abs.inactivityScores (late_altair f)).data[i.val]? = some (u64 score) := by simp [scored]
  have holds' : v.abs.balances.data[i.val]? = some (u64 balance) := by simp [holds]
  have member : validator x ∈ v.abs.validators.data := Array.mem_of_getElem? found'
  have wrapped : ∀ {a b : U64}, u64 a = u64 b → a = b := fun h => u64_injective h
  -- the base reward
  have reads : ∃ base, (if eligibleIn (u64 previous) (validator x) then v.epoch_cache.get_base_reward i = ok (.Ok base) else base = 0#u64) ∧
      (eligibleIn (u64 previous) (validator x) = true →
        getBaseReward v.abs (u64 ctx.total_active_balance) i.val.toUInt64 = .ok (u64 base)) := by
    cases eligible : eligibleIn (u64 previous) (validator x) with
    | false => exact ⟨0#u64, by simp, by simp⟩
    | true =>
      obtain ⟨inner, built, epoch⟩ := cached
      rw [entry.previous] at eligible
      obtain ⟨base, read, value⟩ := base_reward_read setting caches built epoch found'
        (eligible_started ready.slashedStarted member eligible) (ready.effective_le member) entry.active
      exact ⟨base, by simpa using read, fun _ => value⟩
  obtain ⟨base, reads, based⟩ := reads
  by_cases later : getCurrentEpoch v.abs = GENESIS_EPOCH
  · have genesis : u64 ctx.current_epoch = 0 := by rw [entry.current, later]; rfl
    rw [processInactivityUpdates_genesis _ later] at inactivity
    obtain rfl := Except.ok.inj inactivity
    rw [processRewardsAndPenalties_genesis config later] at rewarded
    obtain rfl := Except.ok.inj rewarded
    exact ⟨base, score, balance, ⟨reads, fun no => absurd genesis no, fun no => absurd genesis no, fun _ => ⟨rfl, rfl⟩⟩,
      scored', holds'⟩
  have notGenesis : u64 ctx.current_epoch ≠ 0 := by rw [entry.current]; exact later
  obtain ⟨score1, balance1, score1At, balance1At, idle, busy⟩ :=
    votes_at constants ready later inactivity rewarded entry.active entry.leak found' flag' scored' holds'
  cases eligible : eligibleIn (u64 previous) (validator x) with
  | false =>
    obtain ⟨rfl, rfl⟩ := idle (by rw [← entry.previous]; exact eligible)
    refine ⟨base, score, balance, ⟨reads, fun _ => ?_, fun _ => ?_, fun _ => ⟨rfl, rfl⟩⟩, score1At, balance1At⟩
    · exact process_single_inactivity_update_ineligible _ _ _ _ eligible
    · exact process_single_reward_and_penalty_ineligible _ _ _ _ _ _ eligible
  | true =>
    obtain ⟨scoreIs, base', baseIs, balanceIs, fits⟩ := busy (by rw [← entry.previous]; exact eligible)
    have same : base' = u64 base := Except.ok.inj (baseIs.symm.trans (based eligible))
    subst same
    have biasIs : spec.inactivity_score_bias.val = config.INACTIVITY_SCORE_BIAS.toNat := by
      rw [← setting.fits.inactivity_score_bias, u64_toNat]
    have rateIs : spec.inactivity_score_recovery_rate.val = config.INACTIVITY_SCORE_RECOVERY_RATE.toNat := by
      rw [← setting.fits.inactivity_score_recovery_rate, u64_toNat]
    obtain ⟨quotient, readQuotient, quotientIs⟩ := inactivity_quotient_ok setting f
    rw [← entry.named] at readQuotient
    have scoreRoom : score.val + spec.inactivity_score_bias.val < 2 ^ 64 := by
      have := ready.scored _ (Array.mem_of_getElem? scored')
      have := ready.scoreBound
      rw [biasIs]
      rw [u64_toNat] at *
      omega
    obtain ⟨score', runScore, score'Is⟩ := process_single_inactivity_update_ok ⟨score⟩
      (infoAt previous ctx.current_epoch i x p c base) ctx spec eligible scoreRoom
    rw [participates_eq, entry.previous, biasIs, rateIs] at score'Is
    have sameScore : score1 = u64 score' := UInt64.toNat_inj.mp (by rw [scoreIs, u64_toNat score', score'Is, u64_toNat])
    subst sameScore
    have rewardFits : RewardFits (infoAt previous ctx.current_epoch i x p c base) rewards score' spec.inactivity_score_bias quotient := {
      numerator := fun k small => by
        rw [context.voted k small]
        have := fits.numerator k small
        rw [u64_toNat] at this
        exact this
      weighted := by have := fits.weighted; rw [u64_toNat] at this; exact this
      active := by rw [context.active]; exact fits.active
      denominator := by rw [context.active]; exact fits.denominator
      inactivity := by have := fits.inactivity; rw [u64_toNat] at this; exact this
      divisor := by rw [biasIs, quotientIs]; exact fits.divisor
      divisorPos := by
        rw [biasIs, quotientIs]
        have one : config.INACTIVITY_SCORE_BIAS.toNat ≠ 0 := fun h => constants.divisors.scoreBias (UInt64.toNat_inj.mp h)
        have two : 2 ≤ (parameters Preset.mainnet f.fork).INACTIVITY_PENALTY_QUOTIENT.toNat := by cases f <;> decide
        nlinarith [Nat.pos_of_ne_zero one] }
    obtain ⟨balance', runBalance, balance'Is⟩ := process_single_reward_and_penalty_ok ⟨balance⟩ score'
      (infoAt previous ctx.current_epoch i x p c base) rewards ctx spec eligible readQuotient rewardFits
      (by rw [rewardSum_eq context entry.previous]; have := fits.room; rw [u64_toNat] at this; exact this)
    rw [rewardSum_eq context entry.previous, penaltySum_eq (config := config) entry.previous biasIs quotientIs] at balance'Is
    have sameBalance : balance1 = u64 balance' := UInt64.toNat_inj.mp (by rw [balanceIs, u64_toNat balance', balance'Is, u64_toNat])
    subst sameBalance
    exact ⟨base, score', balance', ⟨reads, fun _ => runScore, fun _ => runBalance, fun zero => absurd zero notGenesis⟩,
      score1At, balance1At⟩

end LeanLh.Refines.SinglePass
