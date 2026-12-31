module

public import LeanLh.Refines.EpochLoop.Basics
import EthLib.Consensus.Proofs.Mutators

/-!
# The registry update of one validator, from Electra

`registryRule` is the rule of the spec, without the state around it.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus

/-- All that the registry update of one validator reads and writes: the validator and the queue of
exits. -/
structure RegistryEntry where
  validator : Validator
  earliestExitEpoch : Epoch
  exitBalanceToConsume : Gwei

/-- `exitChurnLimitAtFork` for a total active balance. -/
def exitChurn (config : Config) (preset : Preset) (fork : Base.Fork) (total : Gwei) :
    Except ArithError Gwei := do
  if .glamsterdam ≤ fork then
    roundToIncrement preset (max config.MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA
      (← divChecked total config.CHURN_LIMIT_QUOTIENT_GLOAS))
  else
    return min config.MAX_PER_EPOCH_ACTIVATION_EXIT_CHURN_LIMIT
      (← roundToIncrement preset (max config.MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA
        (← divChecked total config.CHURN_LIMIT_QUOTIENT)))

/-- `isEligibleForActivation` for a finalized epoch. -/
def canActivate (finalized : Epoch) (v : Validator) : Bool :=
  v.activationEligibilityEpoch ≤ finalized && v.activationEpoch == FAR_FUTURE_EPOCH

/-- `initiateValidatorExit` on one validator. -/
def exitRule (config : Config) (preset : Preset) (fork : Base.Fork) (current : Epoch)
    (total : Gwei) (e : RegistryEntry) : Except ArithError RegistryEntry :=
  if e.validator.exitEpoch != FAR_FUTURE_EPOCH then return e
  else do
    let firstEpoch ← computeActivationExitEpoch preset current
    let churn ← exitChurn config preset fork total
    let queue ← placeInChurnQueue ⟨e.earliestExitEpoch, e.exitBalanceToConsume⟩ firstEpoch churn
      e.validator.effectiveBalance
    let withdrawableEpoch ← addChecked queue.epoch config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY
    return ⟨{ e.validator with exitEpoch := queue.epoch, withdrawableEpoch }, queue.epoch, queue.churnLeft⟩

/-- `updateRegistryEntryElectra` on one validator. -/
def registryRule (config : Config) (preset : Preset) (fork : Base.Fork)
    (current finalized : Epoch) (total : Gwei) (e : RegistryEntry) :
    Except ArithError RegistryEntry :=
  if isEligibleForActivationQueue preset fork e.validator then do
    let activationEligibilityEpoch ← addChecked current 1
    return { e with validator := { e.validator with activationEligibilityEpoch } }
  else if isActiveValidator e.validator current &&
      e.validator.effectiveBalance ≤ config.EJECTION_BALANCE then
    exitRule config preset fork current total e
  else if canActivate finalized e.validator then do
    let activationEpoch ← computeActivationExitEpoch preset current
    return { e with validator := { e.validator with activationEpoch } }
  else return e

variable {preset : Preset} {fork : Base.Fork}

/-- The validator at `index` and the queue of exits, from the state. -/
def readEntry (state : BeaconState preset fork) (electra : .pectra ≤ fork) (v : Validator) :
    RegistryEntry :=
  ⟨v, state.earliestExitEpoch electra, state.exitBalanceToConsume electra⟩

/-- The state with the validator at `index` and the queue of exits replaced. -/
def writeEntry (state : BeaconState preset fork) (index : Nat) (e : RegistryEntry) :
    Except AccessorError (BeaconState preset fork) :=
  { state with
    earliestExitEpoch := fun _ => e.earliestExitEpoch,
    exitBalanceToConsume := fun _ => e.exitBalanceToConsume }.setValidatorAt index e.validator

/-- The spec reads the state only for the total active balance. -/
theorem exitChurnLimit_eq {config : Config} {state : BeaconState preset fork} {total : Gwei}
    (sum : getTotalActiveBalance state = .ok total) :
    exitChurnLimitAtFork config state = liftArith (exitChurn config preset fork total) := by
  unfold exitChurnLimitAtFork exitChurn getActivationExitChurnLimit getExitChurnLimit
    getBalanceChurnLimit
  rw [sum]
  split
  · cases h : divChecked total config.CHURN_LIMIT_QUOTIENT_GLOAS <;>
      simp only [h, bind, Except.bind, liftArith]
  · cases h : divChecked total config.CHURN_LIMIT_QUOTIENT with
    | error => simp only [h, bind, Except.bind, liftArith, Except.mapError]
    | ok share =>
      cases round : roundToIncrement preset (max config.MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA share) <;>
        simp only [h, round, bind, Except.bind, liftArith, Except.mapError] <;> rfl

/-- To write back what was read changes nothing. -/
theorem writeEntry_readEntry {state : BeaconState preset fork} {index : Nat} {v : Validator}
    (electra : .pectra ≤ fork) (found : getValidatorAt state index = .ok v) :
    writeEntry state index (readEntry state electra v) = .ok state := by
  have entry := getValidatorAt_eq_ok_iff.mp found
  obtain ⟨inside, value⟩ := Array.getElem?_eq_some_iff.mp entry
  unfold writeEntry readEntry BeaconState.setValidatorAt BeaconState.putValidator
  rw [dif_pos inside]
  have same : state.validators.set index v inside = state.validators :=
    Serialization.Ssz.RootedForkList.ext (by
      subst value
      exact Array.set_getElem_self inside)
  simp only [same]

/-- `initiateValidatorExit` is `exitRule` on the entry of the validator, errors included. -/
theorem initiateValidatorExit_eq {config : Config} {state : BeaconState preset fork}
    {index : ValidatorIndex} {v : Validator} {total : Gwei} (electra : .pectra ≤ fork)
    (found : getValidatorAt state index.toNat = .ok v)
    (sum : getTotalActiveBalance state = .ok total) :
    initiateValidatorExit config state index = (do
      let e ← liftArith (exitRule config preset fork (getCurrentEpoch state) total
        (readEntry state electra v))
      writeEntry state index.toNat e) := by
  unfold initiateValidatorExit exitRule exitEpochAndUpdateChurnAtFork computeExitEpochAndUpdateChurn
  rw [getValidator_eq_getValidatorAt, found, exitChurnLimit_eq sum]
  simp only [dif_pos electra]
  by_cases started : v.exitEpoch != FAR_FUTURE_EPOCH
  · have kept := writeEntry_readEntry electra found
    simp only [readEntry] at kept
    simp only [readEntry, started, if_true, bind, Except.bind, pure, Except.pure, liftArith,
      Except.mapError, kept]
  · simp only [readEntry, started, Bool.false_eq_true, if_false, bind, Except.bind, pure,
      Except.pure, liftArith, Except.mapError]
    cases computeActivationExitEpoch preset (getCurrentEpoch state) with
    | error => rfl
    | ok first =>
      cases exitChurn config preset fork total with
      | error => rfl
      | ok churn =>
        dsimp only
        cases placeInChurnQueue ⟨state.earliestExitEpoch electra, state.exitBalanceToConsume electra⟩ first churn
          v.effectiveBalance with
        | error => rfl
        | ok queued =>
          dsimp only
          cases addChecked queued.epoch config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY with
          | error => rfl
          | ok withdrawable => exact setValidator_eq_setValidatorAt _ _ _

/-- `updateRegistryEntryElectra` is `registryRule` on the entry of the validator, errors
included. -/
theorem updateRegistryEntryElectra_eq {config : Config} {state : BeaconState preset fork}
    {index : Nat} {v : Validator} {total : Gwei} {activationEpoch : Epoch}
    (electra : .pectra ≤ fork) (found : getValidatorAt state index = .ok v)
    (small : index < 2 ^ 64) (sum : getTotalActiveBalance state = .ok total)
    (activation : computeActivationExitEpoch preset (getCurrentEpoch state) = .ok activationEpoch) :
    updateRegistryEntryElectra config activationEpoch state index = liftAccessor (do
      let e ← liftArith (registryRule config preset fork (getCurrentEpoch state)
        state.finalizedCheckpoint.epoch total (readEntry state electra v))
      writeEntry state index e) := by
  have converted : ofNatChecked index = .ok index.toUInt64 := ofNatChecked_of_lt small
  have position : index.toUInt64.toNat = index := toNat_toUInt64 small
  have exited := initiateValidatorExit_eq (config := config) (index := index.toUInt64) electra
    (by rw [position]; exact found) sum
  rw [position] at exited
  have kept := writeEntry_readEntry electra found
  have ready : isEligibleForActivation state v =
    canActivate state.finalizedCheckpoint.epoch v := rfl
  unfold updateRegistryEntryElectra registryRule readEntry
  rw [found]
  dsimp only
  by_cases queue : isEligibleForActivationQueue preset fork v = true
  · simp only [queue, if_true, bind, Except.bind, liftAccessor, liftArith,
      Except.mapError, pure, Except.pure]
    cases addChecked (getCurrentEpoch state) 1 <;> rfl
  by_cases eject : (isActiveValidator v (getCurrentEpoch state) &&
      decide (v.effectiveBalance ≤ config.EJECTION_BALANCE)) = true
  · simp only [readEntry] at exited
    simp only [queue, eject, Bool.false_eq_true, if_true, if_false, converted, exited,
      bind, Except.bind, liftAccessor, liftArith, Except.mapError]
  by_cases activate : canActivate state.finalizedCheckpoint.epoch v = true
  · simp only [queue, eject, ready, activate, activation, Bool.false_eq_true, if_true,
      if_false, bind, Except.bind, liftAccessor, liftArith, Except.mapError, pure, Except.pure]
    rfl
  · simp only [readEntry] at kept
    simp only [queue, eject, ready, activate, kept, Bool.false_eq_true, if_false, bind,
      Except.bind, liftAccessor, liftArith, Except.mapError, pure, Except.pure]

end LeanLh.Refines.SinglePass
