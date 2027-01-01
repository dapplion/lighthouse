module

public import EthLib.Consensus.Proofs.Transition.EffectiveKept
public import LeanLh.Refines.EpochQueues.PlanSpec
public import LeanLh.Spec.ActivatedWereQueued

/-!
# Lighthouse makes the plan of the deposits early

`PendingDepositsContext::new` reads the registry before the registry updates of the epoch. The spec
reads it after them. An update can start the exit of a validator, so Lighthouse also counts a
validator as exiting when the update will eject it. It counts so by the balance of an active validator alone, and
the spec does not eject a validator that joins the activation queue. No such validator is active
(`ActivatedWereQueued`). This file is about EthLib only.
-/

@[expose] public section

namespace LeanLh.Refines

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open Cryptography.Bls

variable {preset : Preset} {fork : Base.Fork} {config : Config}

/-- Whether the registry update of the epoch ejects a validator. -/
def willExit (config : Config) (epoch : Epoch) (v : Validator) : Bool :=
  isActiveValidator v epoch && v.effectiveBalance ≤ config.EJECTION_BALANCE

/-- The targets that Lighthouse reads, before the registry updates. -/
def earlyTarget (config : Config) (state : BeaconState preset fork) :
    BLSPubkey → Option DepositTarget :=
  depositTarget
    (fun v => v.exitEpoch < FAR_FUTURE_EPOCH || willExit config (getCurrentEpoch state) v)
    (fun v => v.withdrawableEpoch < getCurrentEpoch state + 1) state.validators.data

/-- The plan that Lighthouse makes. -/
def earlyPlan (config : Config) (state : BeaconState preset fork) (electra : .pectra ≤ fork)
    (churn : Gwei) (finalizedSlot : Slot) : DepositPlan :=
  depositPlan (earlyTarget config state) (depositWaits state finalizedSlot)
    preset.MAX_PENDING_DEPOSITS_PER_EPOCH.toNat
    ((state.depositBalanceToConsume electra).toNat + churn.toNat) 0 0
    (state.pendingDeposits electra).data.toList

/-- Two registries with the same keys and the same tests at each index have the same targets. -/
theorem depositTarget_congr {exits withdrawn exits' withdrawn' : Validator → Bool}
    {before after : Array Validator} (size : after.size = before.size)
    (entry : ∀ i (inside : i < before.size) (inside' : i < after.size),
      after[i].pubkey = before[i].pubkey ∧ exits' after[i] = exits before[i] ∧
        withdrawn' after[i] = withdrawn before[i]) (key : BLSPubkey) :
    depositTarget exits' withdrawn' after key = depositTarget exits withdrawn before key := by
  have keys : after.map (·.pubkey) = before.map (·.pubkey) := by
    apply Array.ext
    · simpa using size
    · intro i inside' inside
      simp only [Array.size_map] at inside inside'
      simpa using (entry i inside inside').1
  have found : after.findIdx? (·.pubkey == key) = before.findIdx? (·.pubkey == key) := by
    have := congrArg (Array.findIdx? (· == key)) keys
    rw [Array.findIdx?_map, Array.findIdx?_map] at this
    exact this
  unfold depositTarget
  rw [found]
  cases index : before.findIdx? (·.pubkey == key) with
  | none => rfl
  | some i =>
    obtain ⟨inside, -⟩ := Array.findIdx?_eq_some_iff_getElem.mp index
    have inside' : i < after.size := by omega
    obtain ⟨-, exit, withdraw⟩ := entry i inside inside'
    simp [inside, inside', exit, withdraw]

/-! ## One update of the registry -/

/-- What an update of the registry writes. -/
def RegistryStep (state after : BeaconState preset fork) : Prop :=
  ∃ validators left earliest, after = { state with
    validators := validators, exitBalanceToConsume := left, earliestExitEpoch := earliest }

theorem RegistryStep.trans {first second third : BeaconState preset fork}
    (one : RegistryStep first second) (two : RegistryStep second third) :
    RegistryStep first third := by
  obtain ⟨_, _, _, rfl⟩ := one
  obtain ⟨_, _, _, rfl⟩ := two
  exact ⟨_, _, _, rfl⟩

/-- What the plan reads from a validator after the update, from the validator before it. -/
structure EntryStep (config : Config) (epoch : Epoch) (before after : Validator) : Prop where
  pubkey : after.pubkey = before.pubkey
  exits : after.exitEpoch < FAR_FUTURE_EPOCH ↔
    before.exitEpoch < FAR_FUTURE_EPOCH ∨ willExit config epoch before = true
  withdrawn : after.withdrawableEpoch < epoch + 1 ↔ before.withdrawableEpoch < epoch + 1

/-- The fact about the configuration that makes the early reading right. -/
structure EarlyFacts (preset : Preset) (config : Config) : Prop where
  /-- The exit epoch that an ejection writes is not the far future. -/
  delay : 0 < config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY.toNat

theorem earlyFacts_mainnet : EarlyFacts .mainnet .mainnet := ⟨by decide⟩

theorem updateRegistryEntryElectra_step (electra : .pectra ≤ fork)
    (facts : EarlyFacts preset config)
    {state after : BeaconState preset fork} {activationEpoch : Epoch} {index : Nat} {v : Validator}
    (read : state.validators.data[index]? = some v) (ordered : v.exitEpoch ≤ v.withdrawableEpoch)
    (queued : v.activationEpoch ≠ FAR_FUTURE_EPOCH → v.activationEligibilityEpoch ≠ FAR_FUTURE_EPOCH)
    (ok : updateRegistryEntryElectra config activationEpoch state index = .ok after) :
    RegistryStep state after ∧ ∃ w inside, after.validators.data =
      state.validators.data.set index w inside ∧
        EntryStep config (getCurrentEpoch state) v w := by
  -- An update that keeps both epochs is right for a validator that it does not eject.
  have kept : ∀ w : Validator, w.pubkey = v.pubkey → w.exitEpoch = v.exitEpoch →
      w.withdrawableEpoch = v.withdrawableEpoch →
      willExit config (getCurrentEpoch state) v = false →
      EntryStep config (getCurrentEpoch state) v w := fun w key exit withdraw stays =>
    ⟨key, by simp [exit, stays], by rw [withdraw]⟩
  have inside := (Array.getElem?_eq_some_iff.mp read).1
  have same : state.validators.data = state.validators.data.set index v inside := by
    have := (Array.getElem?_eq_some_iff.mp read).2
    rw [← this, Array.set_getElem_self]
  simp only [updateRegistryEntryElectra, bind_ok_iff, liftAccessor_ok] at ok
  obtain ⟨v', found, ok⟩ := ok
  obtain rfl : v' = v := Option.some.inj ((getValidatorAt_eq_ok_iff.mp found).symm.trans read)
  split at ok
  · next joins =>
    simp only [bind_ok_iff, liftAccessor_ok] at ok
    obtain ⟨_, _, set⟩ := ok
    obtain ⟨_, rfl⟩ := setValidatorAt_ok set
    refine ⟨⟨_, _, _, rfl⟩, _, inside, rfl, kept _ rfl rfl rfl ?_⟩
    -- It has no eligibility epoch, so it has no activation epoch and is not active.
    have idle : isActiveValidator v' (getCurrentEpoch state) = false := LeanLh.Spec.not_active_of_queue queued joins
    show (isActiveValidator v' (getCurrentEpoch state) && _) = false
    rw [idle]
    rfl
  split at ok
  · next ejected =>
    simp only [bind_ok_iff, liftAccessor_ok, liftArith, mapError_ok_iff] at ok
    obtain ⟨position, converted, exited⟩ := ok
    have value := (ofNatChecked_ok_iff.mp converted).2
    have ejects : willExit config (getCurrentEpoch state) v' = true := ejected
    have largest : FAR_FUTURE_EPOCH.toNat = 2 ^ 64 - 1 := rfl
    obtain ⟨u, entry, ⟨started, rfl⟩ |
        ⟨far, queued, exitEpoch, withdrawableEpoch, queue, sum, set⟩⟩ :=
      initiateValidatorExit_ok exited
    all_goals
      rw [getValidator_eq_getValidatorAt, value, found] at entry
      obtain rfl := Except.ok.inj entry
    · -- It exits already, so nothing changes.
      have before : v'.exitEpoch < FAR_FUTURE_EPOCH := by
        have := v'.exitEpoch.toNat_lt
        have : v'.exitEpoch.toNat ≠ FAR_FUTURE_EPOCH.toNat :=
          fun h => started (UInt64.toNat_inj.mp h)
        rw [UInt64.lt_iff_toNat_lt]; omega
      exact ⟨⟨_, _, _, rfl⟩, v', inside, same, rfl, by simp [before], Iff.rfl⟩
    · obtain ⟨left, earliest, rfl⟩ := exitEpochAndUpdateChurnAtFork_eq queue
      obtain ⟨_, rfl⟩ := setValidator_ok set
      unfold exitEpochAndUpdateChurnAtFork at queue
      simp only [electra, dite_eq_left] at queue
      have first := (computeExitEpochAndUpdateChurn_first queue).1
      obtain ⟨fits, total⟩ := addChecked_ok_iff.mp sum
      have positive := facts.delay
      have next : (getCurrentEpoch state + 1).toNat ≤ (getCurrentEpoch state).toNat + 1 := by
        rw [UInt64.toNat_add]; exact Nat.mod_le _ _
      refine ⟨⟨_, _, _, rfl⟩, { v' with exitEpoch, withdrawableEpoch }, inside, ?_, rfl, ?_, ?_⟩
      · simp only [BeaconState.putValidator, value]
        rfl
      · simp only [ejects, or_true, iff_true]
        rw [UInt64.lt_iff_toNat_lt]; omega
      · have old := UInt64.le_iff_toNat_le.mp ordered
        rw [far] at old
        simp only [UInt64.lt_iff_toNat_lt]
        omega
  next stays =>
  have stays : willExit config (getCurrentEpoch state) v' = false := by simpa [willExit] using stays
  split at ok
  · obtain ⟨_, rfl⟩ := setValidatorAt_ok (liftAccessor_ok.mp ok)
    exact ⟨⟨_, _, _, rfl⟩, _, inside, rfl, kept _ rfl rfl rfl stays⟩
  · simp only [pure, Except.pure, Except.ok.injEq] at ok
    subst ok
    exact ⟨⟨_, _, _, rfl⟩, v', inside, same, kept _ rfl rfl rfl stays⟩

/-! ## All updates of the registry -/

theorem foldlM_updateRegistryEntryElectra (electra : .pectra ≤ fork)
    (facts : EarlyFacts preset config) {state : BeaconState preset fork}
    (ordered : ExitsOrdered state) (queued : LeanLh.Spec.ActivatedWereQueued state) (activationEpoch : Epoch) (count : Nat) :
    ∀ after, (List.range count).foldlM (updateRegistryEntryElectra config activationEpoch) state =
        .ok after → count ≤ state.validators.data.size →
      RegistryStep state after ∧ after.validators.data.size = state.validators.data.size ∧
        ∀ i v, state.validators.data[i]? = some v → ∃ w, after.validators.data[i]? = some w ∧
          (i < count → EntryStep config (getCurrentEpoch state) v w) ∧ (count ≤ i → w = v) := by
  induction count with
  | zero =>
    intro after ok _
    simp only [List.range_zero, List.foldlM_nil, pure, Except.pure, Except.ok.injEq] at ok
    subst ok
    exact ⟨⟨_, _, _, rfl⟩, rfl, fun i v read => ⟨v, read, by omega, fun _ => rfl⟩⟩
  | succ count ih =>
    intro after ok bound
    rw [List.range_succ, List.foldlM_append] at ok
    obtain ⟨middle, before, last⟩ := bind_ok_iff.mp ok
    simp only [List.foldlM_cons, List.foldlM_nil, bind_ok_iff, pure, Except.pure,
      Except.ok.injEq] at last
    obtain ⟨_, step, rfl⟩ := last
    obtain ⟨one, size, entries⟩ := ih middle before (by omega)
    have read : state.validators.data[count]? = some state.validators.data[count] := by
      simp [show count < state.validators.data.size by omega]
    obtain ⟨u, now, -, untouched⟩ := entries count _ read
    obtain rfl := untouched (Nat.le_refl _)
    obtain ⟨two, w, inside, written, entry⟩ := updateRegistryEntryElectra_step electra facts now
      (ordered _ (Array.getElem_mem _)) (queued count _ read) step
    have epoch : getCurrentEpoch middle = getCurrentEpoch state := by
      obtain ⟨_, _, _, rfl⟩ := one; rfl
    rw [epoch] at entry
    refine ⟨one.trans two, by rw [written, Array.size_set, size], fun i v old => ?_⟩
    rw [written, Array.getElem?_set]
    by_cases here : count = i
    · subst here
      obtain rfl := Option.some.inj (read.symm.trans old)
      exact ⟨w, by simp, fun _ => entry, by omega⟩
    · obtain ⟨w', now', done, later⟩ := entries i v old
      exact ⟨w', by simp [here, now'], fun small => done (by omega), fun large => later (by omega)⟩

/-- After the registry updates, the spec reads the targets that Lighthouse reads before them. -/
theorem specTarget_processRegistryUpdates (electra : .pectra ≤ fork)
    (facts : EarlyFacts preset config) {state after : BeaconState preset fork}
    (ordered : ExitsOrdered state) (queued : LeanLh.Spec.ActivatedWereQueued state)
    (ok : processRegistryUpdates config state = .ok after) :
    RegistryStep state after ∧ specTarget after = earlyTarget config state := by
  obtain ⟨activationEpoch, -, folded⟩ := processRegistryUpdates_ok_of_electra electra ok
  obtain ⟨step, size, entries⟩ := foldlM_updateRegistryEntryElectra electra facts ordered queued
    activationEpoch _ after folded (Nat.le_refl _)
  refine ⟨step, funext fun key => ?_⟩
  have epoch : getCurrentEpoch after = getCurrentEpoch state := by
    obtain ⟨_, _, _, rfl⟩ := step; rfl
  unfold specTarget earlyTarget
  rw [epoch]
  refine depositTarget_congr size (fun i inside inside' => ?_) key
  obtain ⟨w, read, entry, -⟩ := entries i _ (Array.getElem?_eq_getElem inside)
  obtain rfl := Option.some.inj ((Array.getElem?_eq_getElem inside').symm.trans read)
  have entry := entry inside
  refine ⟨entry.pubkey, ?_, by simp only [entry.withdrawn]⟩
  rw [Bool.eq_iff_iff]
  simpa using entry.exits

/-! ## The other inputs of the plan -/

/-- The registry updates keep the total active balance: no validator starts or stops being active
in the current epoch. -/
theorem getTotalActiveBalance_processRegistryUpdates {state after : BeaconState preset fork}
    (ok : processRegistryUpdates config state = .ok after) :
    getTotalActiveBalance after = getTotalActiveBalance state := by
  have step := (stepKeeps_processRegistryUpdates ok).2
  refine DirectSafety.total_active_congr (fun epoch now => step.2 epoch ?_) ?_
    (effectiveKept_registry ok)
  · refine UInt64.le_trans now (UInt64.le_iff_toNat_le.mpr ?_)
    have := (getCurrentEpoch state).toNat_lt
    unfold activityFixedEpoch
    rw [UInt64.toNat_ofNat_of_lt' (by show _ < 2 ^ 64; omega)]
    omega
  · simp only [getCurrentEpoch, step.1]

theorem depositChurnLimit_processRegistryUpdates {state after : BeaconState preset fork}
    (ok : processRegistryUpdates config state = .ok after) :
    depositChurnLimitAtFork config after = depositChurnLimitAtFork config state := by
  have total := getTotalActiveBalance_processRegistryUpdates ok
  simp only [depositChurnLimitAtFork, getActivationChurnLimit, getExitChurnLimit,
    getActivationExitChurnLimit, getBalanceChurnLimit, total]

/-- Steps that write only balances, inactivity scores or deposit votes. The plan reads none of
them. -/
def BalanceStep (state after : BeaconState preset fork) : Prop :=
  ∃ balances scores votes, after = { state with
    balances := balances, inactivityScores := scores, eth1DataVotes := votes }

theorem BalanceStep.trans {first second third : BeaconState preset fork}
    (one : BalanceStep first second) (two : BalanceStep second third) :
    BalanceStep first third := by
  obtain ⟨_, _, _, rfl⟩ := one
  obtain ⟨_, _, _, rfl⟩ := two
  exact ⟨_, _, _, rfl⟩

/-- Lighthouse makes its plan at the start of its single pass. The spec first updates the
inactivity scores, the balances, the registry, then takes the slashing penalties and resets the
deposit votes. The plan that the spec then follows is the one that Lighthouse made. -/
theorem specPlan_eq_earlyPlan (electra : .pectra ≤ fork) (facts : EarlyFacts preset config)
    {start rewarded registered ready : BeaconState preset fork} (ordered : ExitsOrdered start)
    (queued : LeanLh.Spec.ActivatedWereQueued start) (before : BalanceStep start rewarded)
    (registry : processRegistryUpdates config rewarded = .ok registered)
    (after : BalanceStep registered ready) (churn : Gwei) (finalizedSlot : Consensus.Slot) :
    specPlan ready electra churn finalizedSlot =
        earlyPlan config start electra churn finalizedSlot ∧
      depositChurnLimitAtFork config ready = depositChurnLimitAtFork config start ∧
      ready.finalizedCheckpoint = start.finalizedCheckpoint ∧
      ready.depositBalanceToConsume = start.depositBalanceToConsume ∧
      ready.pendingDeposits = start.pendingDeposits := by
  obtain ⟨_, _, _, rfl⟩ := before
  have churnLimit := depositChurnLimit_processRegistryUpdates registry
  have read := fun kept joined => specTarget_processRegistryUpdates electra facts kept joined registry
  obtain ⟨⟨_, _, _, rfl⟩, targets⟩ := read ordered queued
  obtain ⟨_, _, _, rfl⟩ := after
  refine ⟨?_, churnLimit, rfl, rfl, rfl⟩
  exact congrArg (fun target => depositPlan target (depositWaits start finalizedSlot)
    preset.MAX_PENDING_DEPOSITS_PER_EPOCH.toNat
    ((start.depositBalanceToConsume electra).toNat + churn.toNat) 0 0
    (start.pendingDeposits electra).data.toList) targets

theorem BalanceStep.of_inactivity {altair : .altair ≤ fork} {state after : BeaconState preset fork}
    (ok : processInactivityUpdates config state altair = .ok after) : BalanceStep state after := by
  rw [processInactivityUpdates_frame ok]; exact ⟨_, _, _, rfl⟩

theorem BalanceStep.of_rewards {state after : BeaconState preset fork}
    (ok : processRewardsAndPenalties config state = .ok after) : BalanceStep state after := by
  rw [processRewardsAndPenalties_frame ok]; exact ⟨_, _, _, rfl⟩

theorem BalanceStep.of_slashings {state after : BeaconState preset fork}
    (ok : processSlashings state = .ok after) : BalanceStep state after := by
  rw [processSlashings_frame ok]; exact ⟨_, _, _, rfl⟩

theorem BalanceStep.of_votes {state after : BeaconState preset fork}
    (ok : processEth1DataReset state = .ok after) : BalanceStep state after := by
  rw [processEth1DataReset_frame ok]; exact ⟨_, _, _, rfl⟩

/-- `processPendingDeposits` follows the plan that Lighthouse made at the start of its single
pass. -/
theorem processPendingDeposits_eq_early {checks : SignatureChecks} (electra : .pectra ≤ fork)
    (facts : EarlyFacts preset config) {start rewarded registered ready : BeaconState preset fork}
    (ordered : ExitsOrdered start) (queued : LeanLh.Spec.ActivatedWereQueued start) (before : BalanceStep start rewarded)
    (registry : processRegistryUpdates config rewarded = .ok registered)
    (after : BalanceStep registered ready) {churn : Gwei} {finalizedSlot : Consensus.Slot}
    (inputs : DepositInputs config ready electra churn finalizedSlot) {plan : DepositPlan}
    (made : plan = earlyPlan config start electra churn finalizedSlot)
    (fits : ∀ i < ready.validators.data.size,
      (ready.balances.data.getD i 0).toNat + plan.credits i < 2 ^ 64) :
    ∃ short, processPendingDeposits config checks ready electra =
      (plan.created.foldlM (applyPendingDeposit config checks)
        (creditAll plan.credits ready)).map fun next =>
          { next with
            pendingDeposits := fun _ => plan.queueAfter (start.pendingDeposits electra) short
            depositBalanceToConsume := fun _ => (plan.carried
              ((start.depositBalanceToConsume electra).toNat + churn.toNat)).toUInt64 } := by
  obtain ⟨same, -, -, consume, queue⟩ :=
    specPlan_eq_earlyPlan electra facts ordered queued before registry after churn finalizedSlot
  obtain rfl : plan = specPlan ready electra churn finalizedSlot := made.trans same.symm
  have eq := processPendingDeposits_eq (checks := checks) inputs fits
  rw [← consume, ← queue]
  exact ⟨_, eq⟩

/-- The same for the steps of the spec's epoch, from the state after justification. -/
theorem epoch_specPlan_eq_earlyPlan (electra : .pectra ≤ fork) {altair : .altair ≤ fork}
    (facts : EarlyFacts preset config)
    {justified scored rewarded registered slashed ready : BeaconState preset fork}
    (ordered : ExitsOrdered justified) (queued : LeanLh.Spec.ActivatedWereQueued justified)
    (inactivity : processInactivityUpdates config justified altair = .ok scored)
    (rewards : processRewardsAndPenalties config scored = .ok rewarded)
    (registry : processRegistryUpdates config rewarded = .ok registered)
    (slashings : processSlashings registered = .ok slashed)
    (votes : processEth1DataReset slashed = .ok ready) (churn : Gwei) (finalizedSlot : Consensus.Slot) :
    specPlan ready electra churn finalizedSlot =
        earlyPlan config justified electra churn finalizedSlot ∧
      depositChurnLimitAtFork config ready = depositChurnLimitAtFork config justified ∧
      ready.finalizedCheckpoint = justified.finalizedCheckpoint := by
  have last : BalanceStep slashed ready := .of_votes votes
  obtain ⟨plan, churnLimit, finality, -⟩ := specPlan_eq_earlyPlan electra facts ordered queued
    ((BalanceStep.of_inactivity inactivity).trans (.of_rewards rewards)) registry
    ((BalanceStep.of_slashings slashings).trans last) churn finalizedSlot
  exact ⟨plan, churnLimit, finality⟩

end LeanLh.Refines
