module

public import LeanLh.Spec.SlashedWereActive
public import EthLib.Consensus.Proofs.Transition.Invariants
public import EthLib.Consensus.Proofs.Transition.FfgStake
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.RunKept
import EthLib.Consensus.Proofs.Transition.ActiveKept
import EthLib.Consensus.Proofs.Transition.EpochDecomposition
import EthLib.Consensus.Proofs.Transition.EpochUpdates
import EthLib.Consensus.Proofs.Transition.PayloadInputs

/-!
# A validator with an activation epoch has joined the activation queue

The spec gives an activation epoch only to a validator whose eligibility epoch is at most the finalized epoch, and after
Electra nothing takes an eligibility epoch away. So no validator has an activation epoch and no eligibility epoch.

An active validator has an activation epoch. So a validator that can join the activation queue, which has no eligibility
epoch, is not active, and the registry update does not eject it. Lighthouse tests the two with separate `if`s where the
spec has `else if`.

The proofs follow `PendingTail.lean` of EthLib, which keeps a similar property of the two epochs through the same steps.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Consensus.Internal EthLib.Consensus.Models

variable {preset : Preset} {fork : Fork} {config : Config} {checks : SignatureChecks}

/-- Each validator with an activation epoch has an activation eligibility epoch. -/
def ActivatedWereQueued (t : BeaconState preset fork) : Prop :=
  ∀ (index : Nat) (validator : Validator), t.validators.data[index]? = some validator →
    validator.activationEpoch ≠ FAR_FUTURE_EPOCH → validator.activationEligibilityEpoch ≠ FAR_FUTURE_EPOCH

/-! ## One validator -/

/-- A validator that can join the activation queue has no eligibility epoch. -/
theorem eligibility_far_of_queue {validator : Validator}
    (queue : isEligibleForActivationQueue preset fork validator = true) :
    validator.activationEligibilityEpoch = FAR_FUTURE_EPOCH := by
  simp only [isEligibleForActivationQueue, Bool.and_eq_true, beq_iff_eq] at queue
  exact queue.1

/-- An active validator has an activation epoch. -/
theorem activation_set_of_active {validator : Validator} {epoch : Epoch}
    (active : isActiveValidator validator epoch = true) : validator.activationEpoch ≠ FAR_FUTURE_EPOCH := by
  simp only [isActiveValidator, Bool.and_eq_true, decide_eq_true_eq] at active
  have low : validator.activationEpoch.toNat ≤ epoch.toNat := active.1
  have high : epoch.toNat < validator.exitEpoch.toNat := active.2
  have limit := validator.exitEpoch.toNat_lt
  intro far
  rw [far] at low
  have : FAR_FUTURE_EPOCH.toNat = 2 ^ 64 - 1 := rfl
  omega

/-- A validator that can join the activation queue is not active. -/
theorem not_active_of_queue {validator : Validator} {epoch : Epoch}
    (queued : validator.activationEpoch ≠ FAR_FUTURE_EPOCH → validator.activationEligibilityEpoch ≠ FAR_FUTURE_EPOCH)
    (queue : isEligibleForActivationQueue preset fork validator = true) : isActiveValidator validator epoch = false :=
  Bool.eq_false_iff.mpr fun active => queued (activation_set_of_active active) (eligibility_far_of_queue queue)

theorem ActivatedWereQueued.mem {t : BeaconState preset fork} (held : ActivatedWereQueued t) {validator : Validator}
    (member : validator ∈ t.validators.data) :
    validator.activationEpoch ≠ FAR_FUTURE_EPOCH → validator.activationEligibilityEpoch ≠ FAR_FUTURE_EPOCH := by
  obtain ⟨index, found⟩ := Array.mem_iff_getElem?.mp member
  exact held index validator found

/-! ## Writes to the registry -/

/-- A state with the same validators, of any fork. -/
theorem activatedWereQueued_of_validators {later : Fork} {state : BeaconState preset fork}
    {after : BeaconState preset later} (same : after.validators.data = state.validators.data)
    (held : ActivatedWereQueued state) : ActivatedWereQueued after := by
  intro index validator found
  exact held index validator (same ▸ found)

/-- A write of one validator keeps the property when the new validator has it if the old one had it. -/
theorem activatedWereQueued_setValidatorAt_of {state after : BeaconState preset fork} {position : Nat}
    {old validator : Validator} (found : getValidatorAt state position = .ok old)
    (set : state.setValidatorAt position validator = .ok after)
    (kept : (old.activationEpoch ≠ FAR_FUTURE_EPOCH → old.activationEligibilityEpoch ≠ FAR_FUTURE_EPOCH) →
      validator.activationEpoch ≠ FAR_FUTURE_EPOCH → validator.activationEligibilityEpoch ≠ FAR_FUTURE_EPOCH)
    (held : ActivatedWereQueued state) : ActivatedWereQueued after := by
  obtain ⟨inside, rfl⟩ := setValidatorAt_ok set
  have oldEq : state.validators.data[position] = old := by
    simpa [getValidatorAt, inside] using found
  intro index entry read
  simp only [BeaconState.putValidator, Serialization.Ssz.RootedForkList.data_set,
    Array.getElem?_set] at read
  split at read
  · rename_i same
    subst index
    cases read
    exact kept (held position old (by rw [Array.getElem?_eq_getElem inside, oldEq]))
  · exact held index entry read

/-- A write that keeps both epochs. -/
theorem activatedWereQueued_setValidatorAt {state after : BeaconState preset fork} {position : Nat}
    {old validator : Validator} (found : getValidatorAt state position = .ok old)
    (set : state.setValidatorAt position validator = .ok after)
    (eligibility : validator.activationEligibilityEpoch = old.activationEligibilityEpoch)
    (activation : validator.activationEpoch = old.activationEpoch)
    (held : ActivatedWereQueued state) : ActivatedWereQueued after :=
  activatedWereQueued_setValidatorAt_of found set
    (fun before assigned => by
      rw [eligibility]
      exact before (by rw [← activation]; exact assigned)) held

/-- A new validator has no activation epoch. -/
theorem activatedWereQueued_addValidator {state after : BeaconState preset fork}
    {pubkey : Cryptography.Bls.BLSPubkey} {credentials : Bytes32} {amount : Gwei}
    (run : addValidatorToRegistry state pubkey credentials amount = .ok after)
    (held : ActivatedWereQueued state) : ActivatedWereQueued after := by
  have added := addValidatorToRegistry_validators_eq_push run
  intro index validator found
  rw [added, Array.getElem?_push] at found
  split at found
  · cases found
    exact fun assigned => absurd rfl assigned
  · exact held index validator found

/-! ## The operations of a block -/

theorem activatedWereQueued_initiateValidatorExit {state after : BeaconState preset fork} {index : ValidatorIndex}
    (run : initiateValidatorExit config state index = .ok after)
    (held : ActivatedWereQueued state) : ActivatedWereQueued after := by
  obtain ⟨validator, found, unchanged | ⟨_, queued, _, _, queue, _, set⟩⟩ :=
    initiateValidatorExit_ok run
  · rw [unchanged.2]; exact held
  · have same := (exitEpochAndUpdateChurnAtFork_validators queue).1
    rw [setValidator_eq_setValidatorAt] at set
    have queuedFound : getValidatorAt queued index.toNat = .ok validator := by
      rw [← getValidator_eq_getValidatorAt, getValidator_of_validators_eq same]
      exact found
    exact activatedWereQueued_setValidatorAt queuedFound set rfl rfl
      (activatedWereQueued_of_validators (congrArg (·.data) same) held)

theorem activatedWereQueued_slashValidator {state after : BeaconState preset fork} {index : ValidatorIndex}
    {whistleblower : Option ValidatorIndex}
    (run : slashValidator config state index whistleblower = .ok after)
    (held : ActivatedWereQueued state) : ActivatedWereQueued after := by
  obtain ⟨run, done⟩ := slashValidator_ok run
  have kept : after.validators = run.whistleblowerPaid.validators := by rw [done, run.validators_result]
  have same := kept.trans ((increaseBalance_validators run.whistleblowerPaidOk).trans
      ((increaseBalance_validators run.raisedOk).trans (decreaseBalance_validators run.loweredOk)))
  have set := run.markedOk
  have found := run.validatorOk
  rw [setValidator_eq_setValidatorAt] at set
  rw [getValidator_eq_getValidatorAt] at found
  exact activatedWereQueued_of_validators (congrArg (·.data) same)
    (activatedWereQueued_setValidatorAt found set rfl rfl
      (activatedWereQueued_initiateValidatorExit run.exitedOk held))

theorem activatedWereQueued_processProposerSlashing {state after : BeaconState preset fork}
    {slashing : ProposerSlashing}
    (run : processProposerSlashing config checks state slashing = .ok after)
    (held : ActivatedWereQueued state) : ActivatedWereQueued after :=
  activatedWereQueued_slashValidator (slashValidator_of_processProposerSlashing run) held

theorem activatedWereQueued_slashIfSlashable {step next : BeaconState preset fork × Bool} {index : ValidatorIndex}
    (run : slashIfSlashable config step index = .ok next)
    (held : ActivatedWereQueued step.1) : ActivatedWereQueued next.1 := by
  obtain ⟨state, flag⟩ := step
  obtain ⟨steps, rfl⟩ := slashIfSlashable_steps run
  exact steps.result_of flag held fun _ _ slashed => activatedWereQueued_slashValidator slashed held

theorem activatedWereQueued_processAttesterSlashing {state after : BeaconState preset fork}
    {slashing : AttesterSlashing preset fork}
    (run : processAttesterSlashing config checks state slashing = .ok after)
    (held : ActivatedWereQueued state) : ActivatedWereQueued after := by
  have folded := foldlM_slashIfSlashable_of_processAttesterSlashing run
  exact foldlM_ok_invariant (fun step : BeaconState preset fork × Bool => ActivatedWereQueued step.1)
    (fun _ _ _ before ok => activatedWereQueued_slashIfSlashable ok before) held folded

theorem activatedWereQueued_applyPendingDeposit {state after : BeaconState preset fork} {deposit : PendingDeposit}
    (run : applyPendingDeposit config checks state deposit = .ok after)
    (held : ActivatedWereQueued state) : ActivatedWereQueued after := by
  rcases applyPendingDeposit_cases run with rfl | ⟨_, run⟩ | ⟨_, run⟩
  · exact held
  · exact activatedWereQueued_of_validators (congrArg (·.data) (increaseBalance_validators run)) held
  · exact activatedWereQueued_addValidator run held

theorem activatedWereQueued_applyDeposit {state after : BeaconState preset fork}
    {pubkey : Cryptography.Bls.BLSPubkey} {credentials : Bytes32} {amount : Gwei}
    {signature : Cryptography.Bls.BLSSignature}
    (run : applyDeposit config checks state pubkey credentials amount signature = .ok after)
    (held : ActivatedWereQueued state) : ActivatedWereQueued after := by
  rcases applyDeposit_cases run with rfl | ⟨_, middle, _, rfl | ⟨-, added⟩, -, rfl⟩ | ⟨_, applied⟩
  · exact held
  · exact activatedWereQueued_of_validators rfl held
  · exact activatedWereQueued_of_validators (state := middle) rfl
      (activatedWereQueued_addValidator added held)
  · exact activatedWereQueued_applyPendingDeposit applied held

theorem activatedWereQueued_processDeposit {state after : BeaconState preset fork}
    {deposit : Deposit} (run : processDeposit config checks state deposit = .ok after)
    (held : ActivatedWereQueued state) : ActivatedWereQueued after := by
  obtain ⟨_, _, _, _, applied⟩ := processDeposit_ok run
  exact activatedWereQueued_applyDeposit applied (activatedWereQueued_of_validators rfl held)

theorem activatedWereQueued_processVoluntaryExit {state after : BeaconState preset fork}
    {signed : SignedVoluntaryExit} (run : processVoluntaryExit config checks state signed = .ok after)
    (held : ActivatedWereQueued state) : ActivatedWereQueued after :=
  activatedWereQueued_initiateValidatorExit (processVoluntaryExit_initiates run) held

theorem activatedWereQueued_processBlsToExecutionChange {state after : BeaconState preset fork}
    {signed : SignedBLSToExecutionChange}
    (run : processBlsToExecutionChange config checks state signed = .ok after)
    (held : ActivatedWereQueued state) : ActivatedWereQueued after := by
  obtain ⟨changeRun, rfl⟩ := processBlsToExecutionChange_ok run
  have found := changeRun.validatorOk
  have set := changeRun.nextOk
  rw [setValidator_eq_setValidatorAt] at set
  have read :
      getValidatorAt state signed.message.validatorIndex.toNat = .ok changeRun.validator := by
    rwa [← getValidator_eq_getValidatorAt]
  exact activatedWereQueued_setValidatorAt read set rfl rfl held

theorem activatedWereQueued_processWithdrawalRequest {state after : BeaconState preset fork}
    {electra : .pectra ≤ fork} {request : WithdrawalRequest}
    (run : processWithdrawalRequest config state electra request = .ok after)
    (held : ActivatedWereQueued state) : ActivatedWereQueued after := by
  rcases withdrawalRequest_cases run with rfl | ⟨_, _, _, exited⟩ | ⟨_, _, _, _, withdrawn⟩
  · exact held
  · exact activatedWereQueued_initiateValidatorExit exited held
  · exact activatedWereQueued_of_validators
      (congrArg (·.data) (requestPartialWithdrawal_kept withdrawn).1) held

theorem activatedWereQueued_switchToCompoundingValidator {state after : BeaconState preset fork}
    {electra : .pectra ≤ fork} {index : ValidatorIndex}
    (run : switchToCompoundingValidator state electra index = .ok after)
    (held : ActivatedWereQueued state) : ActivatedWereQueued after := by
  obtain ⟨switch, rfl⟩ := switchToCompoundingValidator_steps run
  have set := switch.switchedOk
  rw [setValidator_eq_setValidatorAt] at set
  have read : getValidatorAt state index.toNat = .ok switch.validator := by
    rw [← getValidator_eq_getValidatorAt]
    exact switch.validatorOk
  exact activatedWereQueued_of_validators
    (congrArg (·.data) (queueExcessActiveBalance_validators switch.queuedOk))
    (activatedWereQueued_setValidatorAt read set rfl rfl held)

theorem activatedWereQueued_queueConsolidation {state after : BeaconState preset fork}
    {electra : .pectra ≤ fork} {index target : ValidatorIndex} {source : Validator}
    (found : state.validators.data[index.toNat]? = some source)
    (run : queueConsolidation config state electra index source target = .ok after)
    (held : ActivatedWereQueued state) : ActivatedWereQueued after := by
  obtain ⟨done, rfl⟩ := queueConsolidation_steps run
  have set := done.writtenOk
  rw [setValidator_eq_setValidatorAt] at set
  exact activatedWereQueued_of_validators (state := done.written) rfl
    (activatedWereQueued_setValidatorAt (old := source)
      (by rw [← getValidator_eq_getValidatorAt]; exact getValidator_eq_ok_iff.mpr found) set rfl
      rfl (activatedWereQueued_of_validators rfl held))

theorem activatedWereQueued_processConsolidationRequest {state after : BeaconState preset fork}
    {electra : .pectra ≤ fork} {request : ConsolidationRequest}
    (run : processConsolidationRequest config state electra request = .ok after)
    (held : ActivatedWereQueued state) : ActivatedWereQueued after := by
  rcases consolidationRequest_cases run with rfl | ⟨_, _, _, switched⟩ |
    ⟨_, _, _, _, accepted, queued⟩
  · exact held
  · exact activatedWereQueued_switchToCompoundingValidator switched held
  · exact activatedWereQueued_queueConsolidation accepted.sourceAt queued held

theorem activatedWereQueued_processExecutionRequests {source after : BeaconState preset fork}
    {body : BeaconBlockBody preset fork} {electra : .pectra ≤ fork ∧ fork < .glamsterdam}
    (run : processExecutionRequests config source body electra = .ok after)
    (held : ActivatedWereQueued source) : ActivatedWereQueued after := by
  simp only [processExecutionRequests, bind_ok_iff, ← Array.foldlM_toList] at run
  obtain ⟨requested, requestRun, withdrawn, withdrawalRun, consolidationRun⟩ := run
  have requestedHeld := foldlM_ok_invariant (ActivatedWereQueued (preset := preset) (fork := fork))
    (fun _ _ _ holds ok => activatedWereQueued_of_validators
      (congrArg (·.data) (depositRequest_ok ok).2.1) holds) held requestRun
  have withdrawnHeld := foldlM_ok_invariant (ActivatedWereQueued (preset := preset) (fork := fork))
    (fun _ _ _ holds ok => activatedWereQueued_processWithdrawalRequest ok holds)
    requestedHeld withdrawalRun
  exact foldlM_ok_invariant (ActivatedWereQueued (preset := preset) (fork := fork))
    (fun _ _ _ holds ok => activatedWereQueued_processConsolidationRequest ok holds)
    withdrawnHeld consolidationRun

theorem activatedWereQueued_processOperations {source after : BeaconState preset fork}
    {body : BeaconBlockBody preset fork} {parentSlot : Slot}
    (run : processOperations config checks source body parentSlot = .ok after)
    (held : ActivatedWereQueued source) : ActivatedWereQueued after := by
  let R := fun (s t : BeaconState preset fork) => ActivatedWereQueued s → ActivatedWereQueued t
  obtain ⟨_, _, _, proposersOk, slashingsOk, attestedOk, rest⟩ :=
    processOperations_folds_of R (fun _ held => held) (fun one two held => two (one held))
      (fun ok held => activatedWereQueued_processDeposit ok held)
      (fun ok held => activatedWereQueued_processVoluntaryExit ok held)
      (fun ok held => activatedWereQueued_processBlsToExecutionChange ok held)
      (fun ok held => activatedWereQueued_processExecutionRequests ok held) run
  have proposerHeld := foldlM_ok_invariant (ActivatedWereQueued (preset := preset) (fork := fork))
    (fun _ _ _ held ok => activatedWereQueued_processProposerSlashing ok held) held proposersOk
  have slashingHeld := foldlM_ok_invariant (ActivatedWereQueued (preset := preset) (fork := fork))
    (fun _ _ _ held ok => activatedWereQueued_processAttesterSlashing ok held) proposerHeld slashingsOk
  exact rest (foldlM_ok_invariant (ActivatedWereQueued (preset := preset) (fork := fork))
    (fun _ _ _ held ok => activatedWereQueued_of_validators
      (congrArg (·.data) (processAttestation_registry ok).1) held) slashingHeld attestedOk)

/-- A block keeps the property. No operation of a block writes an activation epoch or an eligibility epoch, and a new
validator has neither. -/
theorem activatedWereQueued_processBlock {engine : ExecutionEngine preset fork} {source after : BeaconState preset fork}
    {block : BeaconBlock preset fork} (ok : processBlock config checks engine source block = .ok after)
    (held : ActivatedWereQueued source) : ActivatedWereQueued after := by
  obtain ⟨run, rfl⟩ := processBlock_ok ok
  have started := OperationsInput.of_run run.input
  have inputHeld : ActivatedWereQueued run.input.result :=
    started.step_of (fun s t => ActivatedWereQueued s → ActivatedWereQueued t)
      (fun _ held => held) (fun one two held => two (one held))
      (fun _ ok => processParentExecutionPayload_step_of
        (fun s t => ActivatedWereQueued s → ActivatedWereQueued t)
        (fun _ held => held) (fun one two held => two (one held))
        (fun _ same held => activatedWereQueued_of_validators (congrArg (·.data) same) held)
        (fun ok held => activatedWereQueued_processWithdrawalRequest ok held)
        (fun ok held => activatedWereQueued_processConsolidationRequest ok held) ok)
      (fun headed held => by
        obtain ⟨_, _, rfl⟩ := processBlockHeader_eq headed
        exact held)
      (fun _ executed held =>
        activatedWereQueued_of_validators (congrArg (·.data) (processBlockExecution_validators executed))
          held)
      (fun revealed held => by
        obtain ⟨_, rfl⟩ := processRandao_eq revealed
        exact held)
      (fun voted held => by
        obtain ⟨_, _, rest⟩ := processEth1Data_eq voted
        exact activatedWereQueued_of_validators (by rw [← rest]) held) held
  have same : run.result.validators = run.operated.validators := by
    by_cases altair : .altair ≤ fork
    · obtain ⟨_, synced⟩ := processSyncAggregate_eq (run.syncedOk altair)
      show run.synced.validators = _
      rw [synced]
    · show run.synced.validators = _
      rw [run.syncedBefore (Nat.lt_of_not_le altair)]
  exact activatedWereQueued_of_validators (congrArg (·.data) same)
    (activatedWereQueued_processOperations run.operatedOk inputHeld)

/-! ## The epoch -/

theorem activatedWereQueued_processEffectiveBalanceUpdates {state after : BeaconState preset fork}
    (run : processEffectiveBalanceUpdates state = .ok after)
    (held : ActivatedWereQueued state) : ActivatedWereQueued after := by
  apply processEffectiveBalanceUpdates_induction (ActivatedWereQueued (preset := preset) (fork := fork))
    (fun s i t before ok => ?_) held run
  simp only [updateEffectiveBalance, bind_ok_iff, liftAccessor_ok] at ok
  obtain ⟨_, found, _, _, _, _, set⟩ := ok
  exact activatedWereQueued_setValidatorAt found set rfl rfl before

theorem activatedWereQueued_processPendingDeposits {state after : BeaconState preset fork}
    {electra : .pectra ≤ fork} (run : processPendingDeposits config checks state electra = .ok after)
    (held : ActivatedWereQueued state) : ActivatedWereQueued after := by
  obtain ⟨record, rfl⟩ := processPendingDeposits_applied run
  exact activatedWereQueued_of_validators rfl
    (foldlM_ok_invariant (ActivatedWereQueued (preset := preset) (fork := fork))
      (fun _ _ _ holds ok => activatedWereQueued_applyPendingDeposit ok holds) held record.applies :)

/-- The registry update of one validator, from Electra.

- A validator that joins the queue has no eligibility epoch, so it had no activation epoch, and it gets none.
- An exit keeps both epochs.
- An activation is for a validator whose eligibility epoch is at most the finalized epoch, which is not the far future. -/
theorem activatedWereQueued_updateRegistryEntryElectra {state after : BeaconState preset fork} {index : Nat}
    {activation : Epoch} (run : updateRegistryEntryElectra config activation state index = .ok after)
    (finite : state.finalizedCheckpoint.epoch < FAR_FUTURE_EPOCH)
    (held : ActivatedWereQueued state) : ActivatedWereQueued after := by
  simp only [updateRegistryEntryElectra, bind_ok_iff, liftAccessor_ok] at run
  obtain ⟨old, found, rest⟩ := run
  split at rest
  · rename_i queue
    simp only [bind_ok_iff, liftAccessor_ok] at rest
    obtain ⟨_, _, set⟩ := rest
    apply activatedWereQueued_setValidatorAt_of found set (fun before assigned => ?_) held
    exact absurd (eligibility_far_of_queue queue) (before assigned)
  split at rest
  · simp only [bind_ok_iff, liftAccessor_ok, liftArith, mapError_ok_iff] at rest
    obtain ⟨_, _, exited⟩ := rest
    exact activatedWereQueued_initiateValidatorExit exited held
  split at rest
  · rename_i eligible
    apply activatedWereQueued_setValidatorAt_of found (liftAccessor_ok.mp rest) (fun _ _ far => ?_) held
    have lower : old.activationEligibilityEpoch ≤ state.finalizedCheckpoint.epoch := by
      simp only [isEligibleForActivation, Bool.and_eq_true, decide_eq_true_eq,
        beq_iff_eq] at eligible
      exact eligible.1
    rw [show old.activationEligibilityEpoch = FAR_FUTURE_EPOCH from far] at lower
    exact UInt64.not_lt.mpr lower finite
  · cases rest; exact held

theorem activatedWereQueued_processRegistryUpdates {state after : BeaconState preset fork}
    (electra : .pectra ≤ fork) (run : processRegistryUpdates config state = .ok after)
    (finite : state.finalizedCheckpoint.epoch < FAR_FUTURE_EPOCH)
    (held : ActivatedWereQueued state) : ActivatedWereQueued after := by
  have result := processRegistryUpdates_invariant_of_electra electra
    (fun s => ActivatedWereQueued s ∧ s.finalizedCheckpoint = state.finalizedCheckpoint)
    (fun _ _ s i t before ok => by
      have frame := frame_updateRegistryEntryElectra ok
      refine ⟨activatedWereQueued_updateRegistryEntryElectra ok ?_ before.1, frame.finalized.trans before.2⟩
      simpa only [before.2] using finite)
    ⟨held, rfl⟩ run
  exact result.1

/-- Each stage of the epoch but the registry updates. -/
theorem activatedWereQueued_epochStage {stage : EpochStage} {source after : BeaconState preset fork}
    (run : EpochStage.action config checks stage source = .ok after)
    (other : stage ≠ .registry) (held : ActivatedWereQueued source) : ActivatedWereQueued after := by
  have edge := EpochStage.action_cases.mp run
  cases stage
  case registry => exact absurd rfl other
  case pendingDeposits =>
    simp only [EpochStage.Edge] at edge
    split at edge
    · exact activatedWereQueued_processPendingDeposits edge held
    · exact edge ▸ held
  case effectiveBalances => exact activatedWereQueued_processEffectiveBalanceUpdates edge held
  all_goals
    exact activatedWereQueued_of_validators
      (congrArg (·.data) (edge.validators_eq ⟨nofun, nofun, nofun⟩)) held

theorem activatedWereQueued_epochTrace {stages : List EpochStage} {source after : BeaconState preset fork}
    (trace : EpochTrace (EpochStage.action config checks) stages source after)
    (other : ∀ stage ∈ stages, stage ≠ .registry)
    (held : ActivatedWereQueued source) : ActivatedWereQueued after := by
  exact trace.transport
    (fun s t => ActivatedWereQueued s → ActivatedWereQueued t)
    (fun _ holds => holds) (fun one two holds => two (one holds))
    (fun stage member _ _ run holds =>
      activatedWereQueued_epochStage run (other stage member) holds) held

/-- The stages before the registry updates keep the registry. -/
theorem epochPrefix_validators {source ready : BeaconState preset fork}
    (beforeRegistry : EpochTrace (EpochStage.action config checks)
      [.justification, .inactivity, .rewards] source ready) :
    ready.validators = source.validators ∧ ready.slot = source.slot := by
  apply beforeRegistry.transport
    (fun (s t : BeaconState preset fork) => t.validators = s.validators ∧ t.slot = s.slot)
    (fun _ => ⟨rfl, rfl⟩)
    (fun {a b c} (one : b.validators = a.validators ∧ b.slot = a.slot)
      (two : c.validators = b.validators ∧ c.slot = b.slot) =>
      ⟨two.1.trans one.1, two.2.trans one.2⟩)
  intro stage member s t run
  have edge := EpochStage.action_cases.mp run
  simp only [List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl
  all_goals first
    | rw [processRewardsAndPenalties_frame edge]; exact ⟨rfl, rfl⟩
    | exact ⟨edge.validators_eq ⟨nofun, nofun, nofun⟩,
        (edge.records ⟨nofun, nofun, nofun, nofun, nofun, nofun⟩).2.2.2.2⟩

/-- Each stage after justification keeps the finalized checkpoint. -/
theorem epochTrace_finalized {stages : List EpochStage} {source after : BeaconState preset fork}
    (trace : EpochTrace (EpochStage.action config checks) stages source after)
    (other : ∀ stage ∈ stages, stage ≠ .justification) :
    after.finalizedCheckpoint = source.finalizedCheckpoint := by
  apply trace.transport
    (fun (s t : BeaconState preset fork) => t.finalizedCheckpoint = s.finalizedCheckpoint)
    (fun _ => rfl) (fun one two => two.trans one)
  intro stage member s t run
  have edge := EpochStage.action_cases.mp run
  by_cases deposits : stage = .pendingDeposits
  · subst stage
    simp only [EpochStage.Edge] at edge
    split at edge
    · exact (frame_processPendingDeposits edge).finalized
    · exact edge ▸ rfl
  by_cases payments : stage = .payments
  · subst stage
    simp only [EpochStage.Edge] at edge
    split at edge
    · exact (frame_processBuilderPendingPayments edge).finalized
    · exact edge ▸ rfl
  by_cases participation : stage = .participation
  · subst stage
    simp only [EpochStage.Edge] at edge
    split at edge
    · subst edge; exact (frame_processParticipationFlagUpdates _ _).finalized
    · exact (frame_processParticipationRecordUpdates edge).finalized
  exact (mutatorEpochFrameLaws.toEpochStepLaws.epochEdge
    ⟨other stage member, payments, participation, deposits⟩ run).finalized

/-- The epoch keeps the property, from Electra, when the finalized epoch after it is not the far future. -/
theorem activatedWereQueued_processEpoch {source after : BeaconState preset fork} (electra : .pectra ≤ fork)
    (run : processEpoch config checks source = .ok after)
    (finite : after.finalizedCheckpoint.epoch < FAR_FUTURE_EPOCH)
    (held : ActivatedWereQueued source) : ActivatedWereQueued after := by
  obtain ⟨ready, registered, beforeRegistry, registry, suffix⟩ := processEpoch_registryCut run
  obtain ⟨validators, -⟩ := epochPrefix_validators beforeRegistry
  have readyHeld := activatedWereQueued_of_validators (congrArg (·.data) validators) held
  have same := epochTrace_finalized
    (EpochTrace.cons ((EpochStage.action_cases (stage := .registry)).mpr registry) suffix)
    (by simp [EpochStage.middleStages, EpochStage.tailStages])
  have readyFinite : ready.finalizedCheckpoint.epoch < FAR_FUTURE_EPOCH := by
    simpa only [same] using finite
  exact activatedWereQueued_epochTrace suffix
    (by simp [EpochStage.middleStages, EpochStage.tailStages])
    (activatedWereQueued_processRegistryUpdates electra registry readyFinite readyHeld)

/-! ## The slots -/

/-- The finalized epoch of a valid state is at most its current epoch. -/
theorem finalized_lt_far {s : BeaconState Preset.mainnet fork} (valid : Invariant s) :
    s.finalizedCheckpoint.epoch < FAR_FUTURE_EPOCH := by
  have settled : s.finalizedCheckpoint.epoch ≤ getCurrentEpoch s :=
    UInt64.le_trans (UInt64.le_trans (UInt64.le_trans valid.ordered.1 valid.ordered.2) valid.settled)
      (getPreviousEpoch_le s)
  have low := UInt64.le_iff_toNat_le.mp settled
  have now := currentEpoch_lt_far s
  exact UInt64.lt_iff_toNat_lt.mpr (by omega)

/-- A slot keeps the property, from Electra. -/
theorem activatedWereQueued_advanceSlot {s t : BeaconState Preset.mainnet fork} (electra : .pectra ≤ fork)
    (valid : Invariant s) (ok : advanceSlot config checks s = .ok t) (held : ActivatedWereQueued s) :
    ActivatedWereQueued t := by
  have finite := finalized_lt_far (advanceSlot_invariant valid ok).1
  obtain ⟨run, rfl⟩ := advanceSlot_steps ok
  have cachedHeld : ActivatedWereQueued run.cached := by
    obtain ⟨_, cached⟩ := processSlot_ok run.cachedOk
    exact activatedWereQueued_of_validators (by rw [cached]) held
  rcases processEpochIfLastSlot_cases run.epochedOk with ⟨_, epochedOk⟩ | ⟨_, same⟩
  · have epochedFinite : run.epoched.finalizedCheckpoint.epoch < FAR_FUTURE_EPOCH := finite
    exact activatedWereQueued_of_validators (state := run.epoched) rfl
      (activatedWereQueued_processEpoch electra epochedOk epochedFinite cachedHeld)
  · exact activatedWereQueued_of_validators (congrArg (·.validators.data) same) cachedHeld

/-- An upgrade from Fulu keeps the registry. -/
theorem activatedWereQueued_upgradeNext {pre : ForkedBeaconState Preset.mainnet}
    {post : {post : ForkedBeaconState Preset.mainnet // pre.fork < post.fork}} (fulu : .fusaka ≤ pre.fork)
    (ok : upgradeNext config checks pre = .ok post) (held : ActivatedWereQueued pre.state) :
    ActivatedWereQueued post.val.state :=
  activatedWereQueued_of_validators (upgradeNext_validators_of_electra (Nat.le_trans (by decide) fulu) ok) held

/-- A walk of slots keeps the property, from a valid state. -/
theorem activatedWereQueued_advanceSlotsAcross {count : Nat} {s t : ForkedBeaconState Preset.mainnet}
    (fulu : .fusaka ≤ s.fork) (valid : Invariant s.state) (ok : advanceSlotsAcross config checks count s = .ok t)
    (held : ActivatedWereQueued s.state) : ActivatedWereQueued t.state :=
  (advanceSlotsAcross_walk (property := fun st => Invariant st.state ∧ ActivatedWereQueued st.state)
    (fun fulu step held => ⟨(advanceSlot_invariant held.1 step).1,
      activatedWereQueued_advanceSlot (Nat.le_trans (by decide) fulu) held.1 step held.2⟩)
    (fun fulu _ step held => ⟨(upgradeNext_invariant held.1 step).1, activatedWereQueued_upgradeNext fulu step held.2⟩)
    fulu ok ⟨valid, held⟩).2.2

/-- The slots before a block keep the property, from a valid state. -/
theorem activatedWereQueued_processSlotsAcross {s t : ForkedBeaconState Preset.mainnet} {slot : Slot}
    (fulu : .fusaka ≤ s.fork) (valid : Invariant s.state) (ok : processSlotsAcross config checks s slot = .ok t)
    (held : ActivatedWereQueued s.state) : ActivatedWereQueued t.state := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at ok
  obtain ⟨_, _, advanced⟩ := ok
  exact activatedWereQueued_advanceSlotsAcross fulu valid advanced held

end LeanLh.Spec
