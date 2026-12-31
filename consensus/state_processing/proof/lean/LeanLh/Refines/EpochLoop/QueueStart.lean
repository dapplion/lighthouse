module

public import LeanLh.Refines.EpochLoop.LoopFacts
import EthLib.Consensus.Proofs.Transition.Totality.Inactivity

/-!
# From the loop to the queues

The spec takes the pending deposits from the state `s4` after the slashings. This file shows that `s4` is ready for the
queues, that the plan that Lighthouse makes before the loop is the plan of the spec at `s4`, and that the credits of the
plan are small.

This file is about the spec only, but for `Env.reach`.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open Cryptography.Bls
open lean_entry LeanLh.StateAbs

variable {f : Live} {config : Config} {budget scoreBound : Nat} {t s1 s2 s4 : BeaconState Preset.mainnet f.fork}
  {total sum : Gwei} {w : Walked}

/-! ## The credits of the plan -/

theorem one_index_sum (index amount n : Nat) :
    ((List.range n).map fun i => if i = index then amount else 0).sum = if index < n then amount else 0 := by
  induction n with
  | zero => simp
  | succ n ih =>
    rw [List.range_succ, List.map_append, List.sum_append, ih]
    simp only [List.map_cons, List.map_nil, List.sum_cons, List.sum_nil]
    split <;> split <;> split <;> omega

/-- The credits are amounts of the deposits of the queue, each at most once. -/
theorem credits_sum_le {target : BLSPubkey → Option DepositTarget} {waits : PendingDeposit → Bool} {limit available : Nat}
    (n : Nat) (deposits : List PendingDeposit) : ∀ processed count,
    ((List.range n).map (depositPlan target waits limit available processed count deposits).credits).sum ≤
      pendingAmount deposits := by
  induction deposits with
  | nil => intro _ _; simp [depositPlan, DepositPlan.stop, pendingAmount]
  | cons d rest ih =>
    intro processed count
    have stop : ∀ p b, ((List.range n).map (DepositPlan.stop p b).credits).sum = 0 := by intros; simp [DepositPlan.stop]
    have tail : pendingAmount (d :: rest) = d.amount.toNat + pendingAmount rest := rfl
    have credit : ∀ (plan : DepositPlan) index, ((List.range n).map (plan.credit index d.amount.toNat).credits).sum ≤
        d.amount.toNat + ((List.range n).map plan.credits).sum := by
      intro plan index
      have split : ((List.range n).map (plan.credit index d.amount.toNat).credits).sum =
          ((List.range n).map fun i => if i = index then d.amount.toNat else 0).sum + ((List.range n).map plan.credits).sum :=
        List.sum_map_add
      rw [split, one_index_sum]
      split <;> omega
    rw [tail]
    unfold depositPlan
    split
    · rw [stop]; omega
    · dsimp only
      split
      · have := ih processed (count + 1)
        exact (credit _ _).trans (by omega)
      · have := ih processed (count + 1)
        exact Nat.le_trans this (Nat.le_add_left _ _)
      · split
        · rw [stop]; omega
        · have := ih (processed + d.amount.toNat) (count + 1)
          exact (credit _ _).trans (by omega)
      · split
        · rw [stop]; omega
        · have := ih (processed + d.amount.toNat) (count + 1)
          exact Nat.le_trans this (Nat.le_add_left _ _)

theorem range_getD_sum (l : List UInt64) : ((List.range l.length).map fun j => (l.getD j 0).toNat).sum = (l.map (·.toNat)).sum := by
  refine congrArg List.sum (List.ext_getElem (by simp) fun j low high => ?_)
  simp only [List.length_map, List.length_range] at low
  simp [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem low]

/-- All that the validators can have is the balances after the rewards with the pending deposits. -/
theorem Env.reach_le (env : Env f) (size : env.s2.balances.data.size = env.list.length) {churn : Gwei} {slot : Consensus.Slot}
    (plan : env.plan = earlyPlan config env.v.abs f.electra' churn slot) :
    env.reach env.list.length ≤ balanceSum env.s2 + pendingDepositSum env.v.abs := by
  have split : env.reach env.list.length =
      ((List.range env.list.length).map env.rewarded).sum + ((List.range env.list.length).map env.plan.credits).sum :=
    List.sum_map_add
  have paid : ((List.range env.list.length).map env.rewarded).sum = balanceSum env.s2 := by
    rw [← size, ← Array.length_toList]; exact range_getD_sum _
  have credits : ((List.range env.list.length).map env.plan.credits).sum ≤ pendingDepositSum env.v.abs := by
    rw [plan, pendingDepositSum_of_electra f.electra']; exact credits_sum_le _ _ _ _
  omega

/-! ## The state after the slashings -/

theorem sum_le_of_each {l l' : List Nat} (size : l.length = l'.length) (each : ∀ (j a b : Nat), l[j]? = some a → l'[j]? = some b → a ≤ b) :
    l.sum ≤ l'.sum := by
  induction l generalizing l' with
  | nil => simp
  | cons a l ih =>
    cases l' with
    | nil => simp at size
    | cons b l' =>
      have first := each 0 a b rfl rfl
      have rest := ih (l' := l') (by simpa using size) fun j x y one two => each (j + 1) x y (by simpa using one) (by simpa using two)
      simp only [List.sum_cons]
      omega

namespace Slashed

theorem count (h : Slashed config t s1 s2 total sum w s4) : s4.validators.data.size = t.validators.data.size := by
  rw [← Array.length_toList, h.validators, h.kept.size, Array.length_toList]

/-- The validator at an index, before and after. -/
theorem entry (h : Slashed config t s1 s2 total sum w s4) {i : Nat} {v : Validator} (at_ : s4.validators.data[i]? = some v) :
    ∃ x, t.validators.data[i]? = some x ∧ EntryKept (getCurrentEpoch t) x v := by
  have inside := (Array.getElem?_eq_some_iff.mp at_).1
  rw [h.count] at inside
  obtain ⟨u, now, kept⟩ := h.kept.each i t.validators.data[i] (by
    rw [Array.getElem?_toList]; exact Array.getElem?_eq_getElem inside)
  rw [← h.validators, Array.getElem?_toList, at_] at now
  obtain rfl := Option.some.inj now
  exact ⟨_, Array.getElem?_eq_getElem inside, kept⟩

theorem epoch (h : Slashed config t s1 s2 total sum w s4) : getCurrentEpoch s4 = getCurrentEpoch t := by
  obtain ⟨_, _, fields⟩ := h.fields
  rw [fields]; rfl

theorem list_map (h : Slashed config t s1 s2 total sum w s4) {α : Type} (g : Validator → α)
    (same : ∀ x v, EntryKept (getCurrentEpoch t) x v → g v = g x) :
    s4.validators.data.toList.map g = t.validators.data.toList.map g := by
  refine List.ext_getElem (by simp [h.count]) fun i low high => ?_
  simp only [List.length_map, Array.length_toList] at low high
  obtain ⟨x, before, kept⟩ := h.entry (Array.getElem?_eq_getElem low)
  rw [Array.getElem?_eq_getElem high] at before
  simp only [List.getElem_map, Array.getElem_toList]
  rw [same _ _ kept, Option.some.inj before]

/-- The slashings only take from the balances. -/
theorem balanceSum_le (h : Slashed config t s1 s2 total sum w s4) (size : s2.balances.data.size = t.validators.data.size) :
    balanceSum s4 ≤ balanceSum s2 := by
  refine sum_le_of_each (by simp [h.size]) fun j a b one two => ?_
  rw [List.getElem?_map, Option.map_eq_some_iff] at one two
  obtain ⟨x, atX, rfl⟩ := one
  obtain ⟨y, atY, rfl⟩ := two
  rw [Array.getElem?_toList] at atX atY
  have inside := (Array.getElem?_eq_some_iff.mp atY).1
  obtain ⟨v, atV, -⟩ := h.kept.each j t.validators.data[j] (by
    rw [Array.getElem?_toList]; exact Array.getElem?_eq_getElem (by omega))
  obtain ⟨z, atZ, value⟩ := h.balances j v y atV atY
  obtain rfl := Option.some.inj (atX.symm.trans atZ)
  rw [value]
  exact slashedBalance_le _ _ _ _ _ _ _

/-- The queues start from a state that is ready for them. -/
theorem queuesReady (h : Slashed config t s1 s2 total sum w s4) (constants : ConfigReady config budget scoreBound)
    (ready : Ready config budget scoreBound t) (inactivity : processInactivityUpdates config t (late_altair f) = .ok s1)
    (rewards : processRewardsAndPenalties config s1 = .ok s2) : QueuesReady s4 f.altair' f.electra' := by
  have count := h.count
  have sizes := processInactivityUpdates_sizes inactivity
  have paid : s2.balances.data.size = t.validators.data.size :=
    ((processRewardsAndPenalties_sameSizes rewards).2.trans sizes.1.2).trans ready.balances
  have issued := issued_le ready inactivity rewards
  have less := h.balanceSum_le paid
  have effective : effectiveBalanceSum s4 = effectiveBalanceSum t :=
    congrArg List.sum (h.list_map (·.effectiveBalance.toNat) fun _ _ kept => by rw [kept.effective])
  have keys : validatorKeys s4 = validatorKeys t := h.list_map (·.pubkey) fun _ _ kept => kept.pubkey
  have load := ready.load
  obtain ⟨validators, balances, fields⟩ := h.fields
  have queue : s4.pendingDeposits = t.pendingDeposits := by rw [fields]
  have now := h.epoch
  have entry := fun {i v} => h.entry (i := i) (v := v)
  constructor
  · exact h.size.trans (paid.trans count.symm)
  · intro altair
    have := ready.participation altair
    rw [count, show s4.previousEpochParticipation = t.previousEpochParticipation by rw [fields],
      show s4.currentEpochParticipation = t.currentEpochParticipation by rw [fields]]
    exact this
  · intro altair
    rw [count, show s4.inactivityScores = s1.inactivityScores by rw [fields]]
    exact sizes.2.trans (ready.scores altair)
  · show (validatorKeys s4).Nodup
    rw [keys]; exact ready.keys
  · have active := fun {i v} (at_ : s4.validators.data[i]? = some v) => entry at_
    constructor
    · intro i v p at_ flag set
      obtain ⟨x, before, kept⟩ := active at_
      rw [now, kept.active _ (Nat.le_add_right _ _)]
      rw [show s4.currentEpochParticipation = t.currentEpochParticipation by rw [fields]] at flag
      exact ready.flags.current i x p before flag set
    · intro i v p at_ flag set
      obtain ⟨x, before, kept⟩ := active at_
      rw [show getPreviousEpoch s4 = getPreviousEpoch t by simp only [getPreviousEpoch, now],
        kept.active _ (by rw [getPreviousEpoch_toNat]; omega)]
      rw [show s4.previousEpochParticipation = t.previousEpochParticipation by rw [fields]] at flag
      exact ready.flags.previous i x p before flag set
  · intro electra c member
    rw [show s4.pendingConsolidations = t.pendingConsolidations by rw [fields]] at member
    rw [count]
    exact ready.consolidations electra c member
  · have : pendingDepositSum s4 = pendingDepositSum t := by simp only [pendingDepositSum, queue]
    omega
  · rw [count, queue]
    simp only [registryLoad, f.electra', ↓reduceDIte] at load
    omega
  · intro gloas
    rw [show s4.builderPendingWithdrawals = t.builderPendingWithdrawals by rw [fields]]
    exact ready.payments gloas

/-- The plan of the spec is the one that Lighthouse makes before the loop. -/
theorem plan (h : Slashed config t s1 s2 total sum w s4) (constants : ConfigReady config budget scoreBound)
    (ready : Ready config budget scoreBound t) (inactivity : processInactivityUpdates config t (late_altair f) = .ok s1)
    (rewards : processRewardsAndPenalties config s1 = .ok s2) (churn : Gwei) (slot : Consensus.Slot) :
    specPlan s4 f.electra' churn slot = earlyPlan config t f.electra' churn slot ∧
      depositChurnLimitAtFork config s4 = depositChurnLimitAtFork config t ∧ s4.finalizedCheckpoint = t.finalizedCheckpoint ∧
      s4.depositBalanceToConsume = t.depositBalanceToConsume ∧ s4.pendingDeposits = t.pendingDeposits := by
  obtain ⟨s3, registry, slashings⟩ := h.passes
  exact specPlan_eq_earlyPlan f.electra' ⟨constants.ejection, constants.delay⟩ ready.ordered
    ((BalanceStep.of_inactivity inactivity).trans (.of_rewards rewards)) registry (.of_slashings slashings) churn slot

end Slashed

/-! ## No churn for the deposits -/

/-- The queues start with the churn. -/
theorem queuePasses_error {checks : SignatureChecks} {s : BeaconState Preset.mainnet f.fork} {e : AccessorError}
    (failed : depositAvailable config s f.electra' = .error e) : ∃ failure, queuePasses config checks s = .error failure := by
  have first : ∃ failure, processPendingDeposits config checks s f.electra' = .error failure := by
    unfold processPendingDeposits
    unfold depositAvailable at failed
    cases next : addChecked (getCurrentEpoch s) 1 with
    | error => exact ⟨_, rfl⟩
    | ok n =>
      cases churn : depositChurnLimitAtFork config s with
      | error => exact ⟨_, rfl⟩
      | ok c =>
        rw [churn] at failed
        cases added : addChecked (s.depositBalanceToConsume f.electra') c with
        | error =>
          simp only [liftAccessor, liftArith, Except.mapError, bind, Except.bind]
          rw [added]
          exact ⟨_, rfl⟩
        | ok a =>
          simp only [liftArith, Except.mapError, bind, Except.bind] at failed
          rw [added] at failed
          cases failed
  obtain ⟨failure, first⟩ := first
  refine ⟨failure, ?_⟩
  simp only [queuePasses, processPendingBalances, f.electra', ↓reduceDIte]
  rw [first]
  rfl

/-- When the churn of the deposits overflows, the spec rejects: in the passes before the deposits, or there. -/
theorem stages_error (constants : ConfigReady config budget scoreBound) (ready : Ready config budget scoreBound t) {e : AccessorError}
    (failed : depositAvailable config t f.electra' = .error e) : ∃ failure, runStages config stages t = .error failure := by
  obtain ⟨s1, s2, inactivity, rewards⟩ := votes_total constants ready
  obtain ⟨total, active, -⟩ := ready.supplied
  obtain ⟨sum, summed, -⟩ := slashingsSum_ok ready
  have passes := loopStages_run constants ready inactivity rewards active summed
  have split : stages = loopStages ++ (queueStages ++ [.proposerLookahead, .ptcWindow]) := rfl
  rw [split]
  split at passes
  · obtain ⟨s4, slashed, passes⟩ := passes
    obtain ⟨-, churn, -, consume, -⟩ := slashed.plan constants ready inactivity rewards 0 0
    have same : depositAvailable config s4 f.electra' = depositAvailable config t f.electra' := by
      simp only [depositAvailable, churn, consume]
    obtain ⟨failure, stop⟩ := queuePasses_error (checks := .bls) (same.trans failed)
    exact ⟨failure, by rw [passes, queueStages_run, stop]; rfl⟩
  · obtain ⟨failure, passes⟩ := passes
    exact ⟨failure, passes _⟩

end LeanLh.Refines.SinglePass
