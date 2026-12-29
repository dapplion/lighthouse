module

public import LeanLh.Refines.EpochLoop.Fields
public import LeanLh.Refines.EpochLoop.Steps
public import LeanLh.Refines.Registry.Validator

/-!
# One turn of the loop

The body of the loop when each of its parts succeeds, and when the registry update fails.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs View Registry
open lean_entry.state_processing.per_epoch_processing.single_pass

attribute [-simp] safe_add_eq safe_sub_eq safe_mul_eq safe_div_eq

variable {f : Live}

/-- A validator is eligible for rewards and penalties if it was active in the previous epoch, or if it is slashed
and not yet withdrawable. -/
def eligibleIn (previous : Epoch) (v : Validator) : Bool :=
  isActiveValidator v previous || (v.slashed && decide (previous.toNat + 1 < v.withdrawableEpoch.toNat))

/-- What the loop passes on about a validator. It all comes from the start of the epoch. -/
def infoAt (previous current : types.core.slot_epoch.Epoch) (index : Usize) (x : types.validator.validator.Validator)
    (p c : Flags) (base : U64) : ValidatorInfo where
  index
  effective_balance := x.effective_balance
  base_reward := base
  is_eligible := eligibleIn (u64 previous) (validator x)
  is_slashed := x.slashed
  is_active_current_epoch := isActiveValidator (validator x) (u64 current)
  is_active_previous_epoch := isActiveValidator (validator x) (u64 previous)
  previous_epoch_participation := p
  current_epoch_participation := c

theorem next_epoch_ok {previous : types.core.slot_epoch.Epoch} (fits : previous.val + 1 < 2 ^ 64) :
    ∃ e : types.core.slot_epoch.Epoch, checked (addChecked (u64 previous) 1) = core.result.Result.Ok e ∧
      (u64 e).toNat = (u64 previous).toNat + 1 := by
  have h := addChecked_fits (a := u64 previous) (b := 1) (by simpa using fits)
  exact ⟨toU64 (u64 previous + 1), by rw [h]; rfl, by
    rw [u64_toU64, UInt64.toNat_add]; exact Nat.mod_eq_of_lt (by simpa using fits)⟩

/-- What the parts of the body return for one validator: `x` is the validator at the start, `x'` the one after the
registry update and `y` the one with the new effective balance. -/
structure TurnRuns (spec : types.core.chain_spec.ChainSpec) (previous : types.core.slot_epoch.Epoch) (ctx : StateContext)
    (slashings : SlashingsContext) (deposits : PendingDepositsContext)
    (members : alloc.collections.btree.set.BTreeSet Usize alloc.alloc.Global) (epochs : types.state.epoch_cache.EpochCache)
    (rewards : RewardsAndPenaltiesContext) (band : EffectiveBalancesContext) (index : Usize)
    (x : types.validator.validator.Validator) (p c : Flags) (balance score : U64)
    (cache : state_processing.epoch_cache.PreEpochCache)
    (progressive : types.state.progressive_balances_cache.ProgressiveBalancesCache)
    (base score' balance1 balance2 balance3 : U64) (x' y : types.validator.validator.Validator)
    (cache' : state_processing.epoch_cache.PreEpochCache)
    (progressive' : types.state.progressive_balances_cache.ProgressiveBalancesCache) : Prop where
  slashing : process_single_slashing ⟨balance1⟩ x' slashings ctx spec = ok (.Ok (), ⟨balance2⟩)
  deposit : process_pending_deposits_for_validator ⟨balance2⟩ (infoAt previous ctx.current_epoch index x p c base) deposits =
    ok (.Ok (), ⟨balance3⟩)
  effective : ∃ member : Bool,
    alloc.collections.btree.set.BTreeSet.contains alloc.alloc.Global.Insts.CoreAllocAllocatorClone
      (core.borrow.Borrow.Blanket Usize) core.cmp.OrdUsize core.cmp.OrdUsize members index = ok member ∧
    if member then
      process_single_dummy_effective_balance_update index ⟨x'⟩ cache ctx = ok (.Ok (), cache') ∧ y = x' ∧
        progressive' = progressive
    else process_single_effective_balance_update index balance3 ⟨x'⟩ c cache progressive band ctx spec =
        ok (.Ok (), ⟨y⟩, cache', progressive')

/-- The votes: the base reward, the inactivity score and the rewards. In the first epoch only the base reward. -/
structure VoteRuns (spec : types.core.chain_spec.ChainSpec) (previous : types.core.slot_epoch.Epoch) (ctx : StateContext)
    (epochs : types.state.epoch_cache.EpochCache) (rewards : RewardsAndPenaltiesContext) (index : Usize)
    (x : types.validator.validator.Validator) (p c : Flags) (balance score base score' balance' : U64) : Prop where
  reads : if eligibleIn (u64 previous) (validator x) then epochs.get_base_reward index = ok (.Ok base) else base = 0#u64
  inactivity : u64 ctx.current_epoch ≠ 0 →
    process_single_inactivity_update ⟨score⟩ (infoAt previous ctx.current_epoch index x p c base) ctx spec =
      ok (.Ok (), ⟨score'⟩)
  reward : u64 ctx.current_epoch ≠ 0 →
    process_single_reward_and_penalty ⟨balance⟩ score' (infoAt previous ctx.current_epoch index x p c base) rewards ctx spec =
      ok (.Ok (), ⟨balance'⟩)
  genesis : u64 ctx.current_epoch = 0 → score' = score ∧ balance' = balance

set_option hygiene false in
/-- The body after the eligibility and the base reward, when all parts succeed. -/
local macro "votes_and_rest" : tactic => `(tactic| (
  by_cases first : u64 current = 0
  · obtain ⟨rfl, rfl⟩ := genesis first
    have test : (u64 current ≠ 0) = False := by simp [first]
    cases member <;> simp only [↓reduceIte, Bool.false_eq_true] at effective
    · simp only [test, ↓reduceIte, lh, allOn, core.option.Option.as_mut, registry, slashing,
        deposit, contained, effective, Bool.false_eq_true]
    · obtain ⟨run, rfl, rfl⟩ := effective
      simp only [test, ↓reduceIte, lh, allOn, core.option.Option.as_mut, registry, slashing,
        deposit, contained, run]
  · cases member <;> simp only [↓reduceIte, Bool.false_eq_true] at effective
    · simp only [first, ne_eq, not_false_eq_true, ↓reduceIte, lh, allOn, inactivityRun first, rewardRun first,
        core.option.Option.as_mut, registry, slashing, deposit, contained, effective, Bool.false_eq_true]
    · obtain ⟨run, rfl, rfl⟩ := effective
      simp only [first, ne_eq, not_false_eq_true, ↓reduceIte, lh, allOn, inactivityRun first, rewardRun first,
        core.option.Option.as_mut, registry, slashing, deposit, contained, run]))

set_option hygiene false in
/-- The same when the registry update fails. -/
local macro "votes_and_stop" : tactic => `(tactic| (
  by_cases first : u64 current = 0
  · obtain ⟨rfl, rfl⟩ := genesis first
    have test : (u64 current ≠ 0) = False := by simp [first]
    simp only [test, ↓reduceIte, lh, allOn, core.option.Option.as_mut, registry]
    exact ⟨_, _, rfl, rfl⟩
  · simp only [first, ne_eq, not_false_eq_true, ↓reduceIte, lh, allOn, inactivityRun first, rewardRun first,
      core.option.Option.as_mut, registry]
    exact ⟨_, _, rfl, rfl⟩))

section
variable {back previous_flags current_flags backV backB backS} {idV idB idS}
    {spec : types.core.chain_spec.ChainSpec} {previous : types.core.slot_epoch.Epoch} {ctx : StateContext}
    {slashings : SlashingsContext} {deposits : PendingDepositsContext}
    {members : alloc.collections.btree.set.BTreeSet Usize alloc.alloc.Global}
    {epochs : types.state.epoch_cache.EpochCache} {rewards : RewardsAndPenaltiesContext} {band : EffectiveBalancesContext}
    {iter iter' cache progressive exits vs bs ss} {e : types.core.slot_epoch.Epoch} {l : U64} {index : Usize} {p c : Flags}
    {i j k x balance score backV' backB' backS'} {base score' balance1 balance2 balance3 : U64}
    {x' y : types.validator.validator.Validator} {cache' progressive'}

theorem loop_body_ok (fits : previous.val + 1 < 2 ^ 64)
    (item : core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator.next itemsInst
        process_epoch_single_pass.closure_3.Insts.CoreOpsFunctionFnMutTuplePairPairUsizeParticipationFlagsParticipationFlagsTupleUsizeParticipationFlagsParticipationFlags
        iter = ok (some (index, p, c), iter'))
    (validatorNext : milhouse.any_list.AnyListIterCow.next_cow vs = ok (some (i, ⟨x⟩), backV'))
    (balanceNext : milhouse.any_list.AnyListIterCow.next_cow bs = ok (some (j, ⟨balance⟩), backB'))
    (scoreNext : milhouse.any_list.AnyListIterCow.next_cow ss = ok (some (k, ⟨score⟩), backS'))
    (votes : VoteRuns spec previous ctx epochs rewards index x p c balance score base score' balance1)
    {exits' e' l'}
    (registry : process_single_registry_update ⟨x⟩ (infoAt previous ctx.current_epoch index x p c base) exits none ctx
      (some e) (some l) spec = ok (.Ok (), ⟨x'⟩, exits', none, some e', some l'))
    (turn : TurnRuns spec previous ctx slashings deposits members epochs rewards band index x p c balance score cache
      progressive base score' balance1 balance2 balance3 x' y cache' progressive') :
    process_epoch_single_pass_loop0.body back previous_flags current_flags backV backB backS idV idB idS spec
      previous ctx.current_epoch ctx.current_epoch ctx.next_epoch ctx.finalized_checkpoint ctx.is_in_inactivity_leak
      ctx.total_active_balance ctx.churn_limit ctx.fork_name slashings (some deposits) members epochs rewards
      band iter allOn cache (some e) (some l) progressive exits none vs bs ss =
    ok (.cont (iter', allOn, cache', some e', some l', progressive', exits', none,
      backV' (some (i, ⟨y⟩)), backB' (some (j, ⟨balance3⟩)), backS' (some (k, ⟨score'⟩)))) := by
  obtain ⟨current, next, finalized, leak, total, churn, fork⟩ := ctx
  obtain ⟨baseRun, inactivityRun, rewardRun, genesis⟩ := votes
  obtain ⟨slashing, deposit, member, contained, effective⟩ := turn
  obtain ⟨n, step, value⟩ := next_epoch_ok fits
  simp only [infoAt] at inactivityRun rewardRun registry deposit
  have late : decide (u64 n < u64 x.withdrawable_epoch) =
      decide ((u64 previous).toNat + 1 < (validator x).withdrawableEpoch.toNat) := by rw [← value]; rfl
  have same : (validator x).slashed = x.slashed := rfl
  generalize eligibility : eligibleIn (u64 previous) (validator x) = eligible at *
  simp only [eligibleIn, same, ← late] at eligibility
  simp only [process_epoch_single_pass_loop0.body, item, validatorNext, balanceNext, scoreNext, lh, step,
    is_active_at_eq, milhouse.cow.Cow.Insts.CoreOpsDerefDeref.deref]
  cases active : isActiveValidator (validator x) (u64 previous) with
  | true =>
    simp only [active, Bool.true_or] at eligibility inactivityRun rewardRun registry deposit
    subst eligibility
    simp only [↓reduceIte] at baseRun
    simp only [↓reduceIte, lh, baseRun]
    votes_and_rest
  | false =>
    cases slashed : x.slashed with
    | false =>
      simp only [active, slashed, Bool.false_or, Bool.false_and] at eligibility inactivityRun rewardRun registry deposit
      subst eligibility
      simp only [↓reduceIte, Bool.false_eq_true] at baseRun
      subst baseRun
      simp only [↓reduceIte, lh, Bool.false_eq_true]
      votes_and_rest
    | true =>
      simp only [active, slashed, Bool.false_or, Bool.true_and] at eligibility inactivityRun rewardRun registry deposit
      simp only [↓reduceIte, lh, Bool.false_eq_true, eligibility]
      clear eligibility
      cases eligible with
      | true =>
        simp only [↓reduceIte] at baseRun
        simp only [↓reduceIte, lh, baseRun]
        votes_and_rest
      | false =>
        simp only [↓reduceIte, Bool.false_eq_true] at baseRun
        subst baseRun
        simp only [↓reduceIte, lh, Bool.false_eq_true]
        votes_and_rest

theorem loop_body_err (fits : previous.val + 1 < 2 ^ 64)
    (item : core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator.next itemsInst
        process_epoch_single_pass.closure_3.Insts.CoreOpsFunctionFnMutTuplePairPairUsizeParticipationFlagsParticipationFlagsTupleUsizeParticipationFlagsParticipationFlags
        iter = ok (some (index, p, c), iter'))
    (validatorNext : milhouse.any_list.AnyListIterCow.next_cow vs = ok (some (i, ⟨x⟩), backV'))
    (balanceNext : milhouse.any_list.AnyListIterCow.next_cow bs = ok (some (j, ⟨balance⟩), backB'))
    (scoreNext : milhouse.any_list.AnyListIterCow.next_cow ss = ok (some (k, ⟨score⟩), backS'))
    (votes : VoteRuns spec previous ctx epochs rewards index x p c balance score base score' balance1)
    {failed x' exits' queues' e' l'}
    (registry : process_single_registry_update ⟨x⟩ (infoAt previous ctx.current_epoch index x p c base) exits none ctx
      (some e) (some l) spec = ok (.Err failed, x', exits', queues', e', l')) :
    ∃ r err, process_epoch_single_pass_loop0.body back previous_flags current_flags backV backB backS idV idB idS spec
      previous ctx.current_epoch ctx.current_epoch ctx.next_epoch ctx.finalized_checkpoint ctx.is_in_inactivity_leak
      ctx.total_active_balance ctx.churn_limit ctx.fork_name slashings (some deposits) members epochs rewards
      band iter allOn cache (some e) (some l) progressive exits none vs bs ss = ok (.done r) ∧
      r.2.2.2.2.2.2 = some (.Err err) := by
  obtain ⟨current, next, finalized, leak, total, churn, fork⟩ := ctx
  obtain ⟨baseRun, inactivityRun, rewardRun, genesis⟩ := votes
  obtain ⟨n, step, value⟩ := next_epoch_ok fits
  simp only [infoAt] at inactivityRun rewardRun registry
  have late : decide (u64 n < u64 x.withdrawable_epoch) =
      decide ((u64 previous).toNat + 1 < (validator x).withdrawableEpoch.toNat) := by rw [← value]; rfl
  have same : (validator x).slashed = x.slashed := rfl
  generalize eligibility : eligibleIn (u64 previous) (validator x) = eligible at *
  simp only [eligibleIn, same, ← late] at eligibility
  simp only [process_epoch_single_pass_loop0.body, item, validatorNext, balanceNext, scoreNext, lh, step,
    is_active_at_eq, milhouse.cow.Cow.Insts.CoreOpsDerefDeref.deref]
  cases active : isActiveValidator (validator x) (u64 previous) with
  | true =>
    simp only [active, Bool.true_or] at eligibility inactivityRun rewardRun registry
    subst eligibility
    simp only [↓reduceIte] at baseRun
    simp only [↓reduceIte, lh, baseRun]
    votes_and_stop
  | false =>
    cases slashed : x.slashed with
    | false =>
      simp only [active, slashed, Bool.false_or, Bool.false_and] at eligibility inactivityRun rewardRun registry
      subst eligibility
      simp only [↓reduceIte, Bool.false_eq_true] at baseRun
      subst baseRun
      simp only [↓reduceIte, lh, Bool.false_eq_true]
      votes_and_stop
    | true =>
      simp only [active, slashed, Bool.false_or, Bool.true_and] at eligibility inactivityRun rewardRun registry
      simp only [↓reduceIte, lh, Bool.false_eq_true, eligibility]
      clear eligibility
      cases eligible with
      | true =>
        simp only [↓reduceIte] at baseRun
        simp only [↓reduceIte, lh, baseRun]
        votes_and_stop
      | false =>
        simp only [↓reduceIte, Bool.false_eq_true] at baseRun
        subst baseRun
        simp only [↓reduceIte, lh, Bool.false_eq_true]
        votes_and_stop

end

end LeanLh.Refines.SinglePass
