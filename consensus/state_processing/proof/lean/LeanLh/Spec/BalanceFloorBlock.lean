module

public import LeanLh.Spec.BalanceFloor
public import EthLib.Consensus.Proofs.Transition.BlockLedger
public import EthLib.Consensus.Proofs.Transition.BlockStep
import LeanLh.Spec.WithdrawalsFloor
import EthLib.Consensus.Proofs.Transition.ActiveKept
import EthLib.Consensus.Proofs.Transition.BalanceCappedBlock
import EthLib.Consensus.Proofs.Transition.PayloadInputs
import EthLib.Consensus.Proofs.Transition.Requests
import Batteries.Data.UInt

/-!
# A block keeps the floor of the balances

`FloorStep` says what each step of a block does to the validators and to their balances. The steps of a block compose, and
only the sync committee, the slashings and the withdrawals lower a balance.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Consensus.Internal EthLib.Base.Uint64

variable {fork : Fork} {config : Config} {checks : SignatureChecks}

/-! ## The validators -/

/-- What a step of a block does to one validator. -/
structure Moved (config : Config) (now : Epoch) (v w : Validator) : Prop where
  effective : w.effectiveBalance = v.effectiveBalance
  slashed : v.slashed = true → w.slashed = true
  waits : ExitWaits config v → ExitWaits config w
  /-- A validator that can withdraw stays so. -/
  locked : ExitWaits config v → now < w.withdrawableEpoch → now < v.withdrawableEpoch

theorem Moved.refl (now : Epoch) (v : Validator) : Moved config now v v := ⟨rfl, id, id, fun _ => id⟩

theorem Moved.trans {now : Epoch} {u v w : Validator} (one : Moved config now u v) (two : Moved config now v w) :
    Moved config now u w :=
  ⟨two.effective.trans one.effective, two.slashed ∘ one.slashed, two.waits ∘ one.waits,
    fun waits later => one.locked waits (two.locked (one.waits waits) later)⟩

theorem Moved.paid_le {now : Epoch} {v w : Validator} (moved : Moved config now v w) : slashingPaid v ≤ slashingPaid w := by
  unfold slashingPaid
  rw [moved.effective]
  split
  · next slashed => rw [ite_eq_left (moved.slashed slashed)]
  · exact Nat.zero_le _

/-- To give a date to an exit that has none. -/
theorem Moved.exit {now : Epoch} {v : Validator} {exitEpoch withdrawableEpoch : Epoch} (far : v.exitEpoch = FAR_FUTURE_EPOCH)
    (sum : addChecked exitEpoch config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY = .ok withdrawableEpoch) :
    Moved config now v { v with exitEpoch, withdrawableEpoch } := by
  have value := (addChecked_ok_iff.mp sum).2
  refine ⟨rfl, id, fun _ => ⟨?_, fun _ => Nat.le_of_eq value.symm⟩, fun waits later => ?_⟩
  · rw [UInt64.le_iff_toNat_le]
    dsimp only
    omega
  · have latest := waits.1
    rw [far] at latest
    exact UInt64.lt_of_lt_of_le later (UInt64.le_trans (le_far _) latest)

/-- What a step of a block does to the validators. A new validator has no effective balance yet. -/
structure ValidatorsStep (config : Config) (s t : BeaconState Preset.mainnet fork) : Prop where
  slot : t.slot = s.slot
  old : ∀ (i : ℕ) v, s.validators.data[i]? = some v →
    ∃ w, t.validators.data[i]? = some w ∧ Moved config (getCurrentEpoch s) v w
  new : ∀ (i : ℕ) w, s.validators.data[i]? = none → t.validators.data[i]? = some w →
    w.effectiveBalance.toNat = 0 ∧ ExitWaits config w

namespace ValidatorsStep

variable {s t u : BeaconState Preset.mainnet fork}

theorem epoch (step : ValidatorsStep config s t) : getCurrentEpoch t = getCurrentEpoch s := by
  simp only [getCurrentEpoch, step.slot]

theorem of_validators (validators : t.validators.data = s.validators.data) (slot : t.slot = s.slot) : ValidatorsStep config s t :=
  ⟨slot, fun _ v found => ⟨v, by rw [validators]; exact found, .refl _ v⟩,
    fun _ _ none found => by rw [validators, none] at found; cases found⟩

theorem trans (one : ValidatorsStep config s u) (two : ValidatorsStep config u t) : ValidatorsStep config s t where
  slot := two.slot.trans one.slot
  old i v found := by
    obtain ⟨w, middle, first⟩ := one.old i v found
    obtain ⟨x, last, second⟩ := two.old i w middle
    exact ⟨x, last, first.trans (one.epoch ▸ second)⟩
  new i x none last := by
    cases middle : u.validators.data[i]? with
    | none => exact two.new i x middle last
    | some w =>
      obtain ⟨x', last', second⟩ := two.old i w middle
      obtain rfl := Option.some.inj (last.symm.trans last')
      obtain ⟨zero, waits⟩ := one.new i w none middle
      exact ⟨by rw [second.effective]; exact zero, second.waits waits⟩

theorem setValidatorAt {position : ℕ} {v w : Validator} (found : getValidatorAt s position = .ok v)
    (set : s.setValidatorAt position w = .ok t) (moved : Moved config (getCurrentEpoch s) v w) : ValidatorsStep config s t := by
  obtain ⟨inside, rfl⟩ := setValidatorAt_ok set
  have read : s.validators.data[position]? = some v := getValidatorAt_eq_ok_iff.mp found
  refine ⟨rfl, fun i x there => ?_, fun i x none there => ?_⟩
  · simp only [BeaconState.putValidator, Serialization.Ssz.RootedForkList.data_set, Array.getElem?_set]
    split
    · rename_i same
      subst same
      obtain rfl := Option.some.inj (read.symm.trans there)
      exact ⟨w, rfl, moved⟩
    · exact ⟨x, there, .refl _ x⟩
  · simp only [BeaconState.putValidator, Serialization.Ssz.RootedForkList.data_set, Array.getElem?_set] at there
    split at there
    · rename_i same
      subst same
      rw [read] at none
      cases none
    · rw [none] at there
      cases there

theorem setValidator {index : ValidatorIndex} {v w : Validator} (found : getValidator s index = .ok v)
    (set : s.setValidator index w = .ok t) (moved : Moved config (getCurrentEpoch s) v w) : ValidatorsStep config s t :=
  setValidatorAt (by rwa [← getValidator_eq_getValidatorAt]) (by rwa [← setValidator_eq_setValidatorAt]) moved

theorem exit {index : ValidatorIndex} (ok : initiateValidatorExit config s index = .ok t) : ValidatorsStep config s t := by
  obtain ⟨v, found, ⟨-, rfl⟩ | ⟨far, queued, _, _, queue, sum, set⟩⟩ := initiateValidatorExit_ok ok
  · exact of_validators rfl rfl
  · have same := (exitEpochAndUpdateChurnAtFork_validators queue).1
    exact (of_validators (congrArg (·.data) same) (frame_exitEpochAndUpdateChurnAtFork queue).slot).trans
      (setValidator ((getValidator_of_validators_eq same index).trans found) set (.exit far sum))

/-- Only a validator that cannot withdraw yet is slashed. -/
theorem slash {index : ValidatorIndex} {v : Validator} (found : getValidator s index = .ok v)
    (slashable : isSlashableValidator v (getCurrentEpoch s) = true) (ok : slashValidator config s index = .ok t) :
    ValidatorsStep config s t := by
  obtain ⟨run, rfl⟩ := slashValidator_ok ok
  have exited := exit run.exitedOk
  have read : s.validators.data[index.toNat]? = some v := getValidator_eq_ok_iff.mp found
  obtain ⟨x, there, moved⟩ := exited.old _ v read
  have marks := run.validatorOk
  obtain rfl := Option.some.inj (there.symm.trans (getValidator_eq_ok_iff.mp marks))
  have latest : run.validator.withdrawableEpoch ≤ max run.validator.withdrawableEpoch run.withdrawable := by
    rw [UInt64.max_def]
    split
    · assumption
    · exact UInt64.le_refl _
  have now : getCurrentEpoch s < v.withdrawableEpoch := by
    simp only [isSlashableValidator, Bool.and_eq_true, decide_eq_true_eq] at slashable
    exact slashable.2
  obtain ⟨inside, marked⟩ := setValidator_ok run.markedOk
  have lowered : run.lowered.validators = run.marked.validators := by
    have same := decreaseBalance_validators run.loweredOk
    exact same
  have kept : run.result.validators = run.marked.validators :=
    run.validators_result.trans ((increaseBalance_validators run.whistleblowerPaidOk).trans
      ((increaseBalance_validators run.raisedOk).trans lowered))
  have data : run.result.validators.data = run.exited.validators.data.set index.toNat
      { run.validator with slashed := true, withdrawableEpoch := max run.validator.withdrawableEpoch run.withdrawable } inside := by
    rw [kept, marked]
    simp only [BeaconState.putValidator, Serialization.Ssz.RootedForkList.data_set]
  refine ⟨(frame_slashValidator ok).slot, fun i y before => ?_, fun i y none after => ?_⟩
  · rw [data, Array.getElem?_set]
    split
    · rename_i same
      subst same
      obtain rfl := Option.some.inj (read.symm.trans before)
      refine ⟨_, rfl, moved.effective, fun _ => rfl, fun waits => ?_, fun _ _ => now⟩
      obtain ⟨one, two⟩ := moved.waits waits
      refine ⟨UInt64.le_trans one latest, fun set => Nat.le_trans (two set) ?_⟩
      exact UInt64.le_iff_toNat_le.mp latest
    · exact exited.old i y before
  · rw [data, Array.getElem?_set] at after
    split at after
    · rename_i same
      subst same
      rw [read] at none
      cases none
    · exact exited.new i y none after

/-- A new validator has no effective balance and no exit. -/
theorem push {pubkey : Cryptography.Bls.BLSPubkey} {credentials : Bytes32}
    (added : addValidatorToRegistry s pubkey credentials 0 = .ok t) : ValidatorsStep config s t := by
  have pushed := addValidatorToRegistry_validators_eq_push added
  have slot : t.slot = s.slot := by
    unfold addValidatorToRegistry at added
    split at added
    · simp only [addValidatorToRegistryAltair, liftAccessor_ok, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at added
      obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, rfl⟩ := added
      rfl
    obtain ⟨_, -, added⟩ := bind_ok_iff.mp added
    split at added
    · cases added
      rfl
    · cases added
  refine ⟨slot, fun i v found => ⟨v, ?_, .refl _ v⟩, fun i w none found => ?_⟩
  · have inside := (Array.getElem?_eq_some_iff.mp found).1
    rw [pushed, Array.getElem?_push, ite_eq_right (Nat.ne_of_lt inside)]
    exact found
  · rw [pushed, Array.getElem?_push] at found
    split at found
    · obtain rfl := Option.some.inj found
      refine ⟨?_, UInt64.le_refl _, fun set => absurd rfl set⟩
      simp only [validatorOfDeposit, validatorOfRounded, UInt64.toNat_min]
      exact Nat.le_zero.mp (Nat.le_trans (Nat.min_le_left _ _) (by decide))
    · rw [none] at found
      cases found

end ValidatorsStep

/-! ## The balances -/

/-- What a step of a block does to the validators and their balances.

A validator that cannot withdraw in full loses at most `loss` and the penalty of a slashing, or it still has 32 ETH. -/
structure FloorStep (config : Config) (loss : ℕ) (s t : BeaconState Preset.mainnet fork) : Prop
    extends ValidatorsStep config s t where
  falls : ∀ (i : ValidatorIndex) v w, s.validators.data[i.toNat]? = some v → t.validators.data[i.toNat]? = some w →
    ExitWaits config v → getCurrentEpoch s < w.withdrawableEpoch →
    min (actualBalanceAt ⟨fork, s⟩ i.toNat) (32 * 10 ^ 9) ≤
      actualBalanceAt ⟨fork, t⟩ i.toNat + loss + (slashingPaid w - slashingPaid v)

namespace FloorStep

variable {s t u : BeaconState Preset.mainnet fork}

theorem of_rises {loss : ℕ} (step : ValidatorsStep config s t)
    (rises : ∀ i : ValidatorIndex, i.toNat < s.validators.data.size →
      actualBalanceAt ⟨fork, s⟩ i.toNat ≤ actualBalanceAt ⟨fork, t⟩ i.toNat + loss) : FloorStep config loss s t :=
  { step with
    falls := fun i _ _ found _ _ _ => by
      have := rises i (Array.getElem?_eq_some_iff.mp found).1
      omega }

theorem of_same (validators : t.validators.data = s.validators.data) (slot : t.slot = s.slot)
    (balances : t.balances.data = s.balances.data) : FloorStep config 0 s t :=
  of_rises (.of_validators validators slot) fun i _ => by simp [actualBalanceAt, balances]

theorem refl (s : BeaconState Preset.mainnet fork) : FloorStep config 0 s s := of_same rfl rfl rfl

theorem trans {one two : ℕ} (first : FloorStep config one s u) (second : FloorStep config two u t) :
    FloorStep config (one + two) s t :=
  { first.toValidatorsStep.trans second.toValidatorsStep with
    falls := fun i v x found last waits later => by
      obtain ⟨w, middle, moved⟩ := first.old _ v found
      obtain ⟨x', last', moved'⟩ := second.old _ w middle
      obtain rfl := Option.some.inj (last.symm.trans last')
      have later' : getCurrentEpoch u < x.withdrawableEpoch := first.epoch ▸ later
      have here := first.falls i v w found middle waits (first.epoch ▸ moved'.locked (moved.waits waits) later')
      have there := second.falls i w x middle last (moved.waits waits) later'
      have := moved.paid_le
      have := moved'.paid_le
      omega }

theorem next (first : FloorStep config 0 s u) (second : FloorStep config 0 u t) : FloorStep config 0 s t := first.trans second

/-- A ledger of EthLib without withdrawals, credits aside. -/
theorem of_ledger {conv : Finset ValidatorIndex} {other : ValidatorIndex → ℕ} (step : ValidatorsStep config s t)
    (ledger : BlockLedger.Ledger s t ∅ conv 0 other 0) : FloorStep config 0 s t :=
  { step with
    falls := fun i _ _ _ _ _ _ => by
      have least := minActivation_eq
      by_cases converted : i ∈ conv
      · have := ledger.lowered i converted (Finset.notMem_empty i)
        simp only [Pi.zero_apply, least] at this
        omega
      · have := ledger.down i (Finset.notMem_empty i) converted
        simp only [Pi.zero_apply] at this
        omega }

/-- To write one validator, without a change of a balance. -/
theorem setValidatorAt {position : ℕ} {v w : Validator} (found : getValidatorAt s position = .ok v)
    (set : s.setValidatorAt position w = .ok t) (moved : Moved config (getCurrentEpoch s) v w) : FloorStep config 0 s t :=
  of_rises (.setValidatorAt found set moved) fun i _ => by
    have same : t.balances = s.balances := by obtain ⟨_, rfl⟩ := setValidatorAt_ok set; rfl
    simp only [actualBalanceAt, same, Nat.add_zero, Nat.le_refl]

theorem exit {index : ValidatorIndex} (ok : initiateValidatorExit config s index = .ok t) : FloorStep config 0 s t :=
  of_rises (.exit ok) fun i _ => by
    have same : t.balances = s.balances := by
      obtain ⟨_, _, ⟨_, exited⟩ | ⟨_, queued, _, _, queue, _, set⟩⟩ := initiateValidatorExit_ok ok
      · rw [exited]
      · obtain ⟨_, exited⟩ := setValidator_ok set
        rw [exited]
        exact (exitEpochAndUpdateChurnAtFork_validators queue).2
    simp [actualBalanceAt, same]

/-- A slashing takes 1/4096 of the effective balance, once. -/
theorem slash (electra : .pectra ≤ fork) {index : ValidatorIndex} {v : Validator} (found : getValidator s index = .ok v)
    (slashable : isSlashableValidator v (getCurrentEpoch s) = true) (ok : slashValidator config s index = .ok t) :
    FloorStep config 0 s t := by
  have step := ValidatorsStep.slash found slashable ok
  refine { step with falls := fun i x w before after waits later => ?_ }
  have flag := (slashValidator_slashedFlag ok).1
  obtain ⟨run, rfl⟩ := slashValidator_ok ok
  have exited := exit run.exitedOk
  have marked : run.marked.balances = run.exited.balances := by
    obtain ⟨_, marked⟩ := setValidator_ok run.markedOk
    rw [marked]
    rfl
  have result : actualBalanceAt ⟨fork, run.result⟩ i.toNat = actualBalanceAt ⟨fork, run.whistleblowerPaid⟩ i.toNat := by
    simp only [actualBalanceAt, run.balances_result]
  have paidOut : actualBalanceAt ⟨fork, run.lowered⟩ i.toNat ≤ actualBalanceAt ⟨fork, run.whistleblowerPaid⟩ i.toNat := by
    rw [actualBalanceAt_increaseBalance run.whistleblowerPaidOk, actualBalanceAt_increaseBalance run.raisedOk]
    omega
  have lowered := actualBalanceAt_decreaseBalance run.loweredOk i.toNat
  have start : actualBalanceAt ⟨fork, { run.marked with slashings := run.slashings }⟩ i.toNat =
      actualBalanceAt ⟨fork, run.exited⟩ i.toNat := by simp only [actualBalanceAt, marked]
  have kept : actualBalanceAt ⟨fork, run.exited⟩ i.toNat = actualBalanceAt ⟨fork, s⟩ i.toNat := by
    have same : run.exited.balances = s.balances := by
      obtain ⟨_, _, ⟨_, exited⟩ | ⟨_, queued, _, _, queue, _, set⟩⟩ := initiateValidatorExit_ok run.exitedOk
      · rw [exited]
      · obtain ⟨_, exited⟩ := setValidator_ok set
        rw [exited]
        exact (exitEpochAndUpdateChurnAtFork_validators queue).2
    simp only [actualBalanceAt, same]
  rw [start, kept] at lowered
  rw [result]
  by_cases here : index.toNat = i.toNat
  · obtain rfl := UInt64.toNat_inj.mp here
    obtain rfl := Option.some.inj ((getValidator_eq_ok_iff.mp found).symm.trans before)
    have unslashed : v.slashed = false := by
      simp only [isSlashableValidator, Bool.and_eq_true, Bool.not_eq_true'] at slashable
      exact slashable.1.1
    obtain ⟨y, there, moved⟩ := exited.old _ v before
    obtain rfl := Option.some.inj (there.symm.trans (getValidator_eq_ok_iff.mp run.validatorOk))
    obtain ⟨w', after', moved'⟩ := step.old _ v before
    obtain rfl := Option.some.inj (after.symm.trans after')
    have slashed : w.slashed = true := by
      simpa only [slashedFlag, getValidator, after, Except.map, Except.ok.injEq] using flag
    have quotient : (parameters Preset.mainnet fork).MIN_SLASHING_PENALTY_QUOTIENT.toNat = 4096 := by
      have : (parameters Preset.mainnet fork).MIN_SLASHING_PENALTY_QUOTIENT = 4096 := by
        cases fork <;> first | rfl | exact absurd electra (by decide)
      rw [this]
      rfl
    have paid : slashingPaid w - slashingPaid v = v.effectiveBalance.toNat / 4096 := by
      simp [slashingPaid, slashed, unslashed, moved'.effective]
    simp only [↓reduceIte, UInt64.toNat_div, quotient, moved.effective] at lowered
    omega
  · simp only [here, ↓reduceIte] at lowered
    omega

end FloorStep

/-! ## The steps of a block -/

section Steps

variable {s t : BeaconState Preset.mainnet fork}

theorem ValidatorsStep.withdrawalRequest {electra : .pectra ≤ fork} {request : WithdrawalRequest}
    (ok : processWithdrawalRequest config s electra request = .ok t) : ValidatorsStep config s t := by
  have slot := (frame_processWithdrawalRequest ok).slot
  rcases withdrawalRequest_cases ok with rfl | ⟨_, _, _, exited⟩ | ⟨_, _, _, _, requested⟩
  · exact .of_validators rfl rfl
  · exact .exit exited
  · exact .of_validators (congrArg (·.data) (requestPartialWithdrawal_kept requested).1) slot

theorem ValidatorsStep.consolidationRequest {electra : .pectra ≤ fork} {request : ConsolidationRequest}
    (ok : processConsolidationRequest config s electra request = .ok t) : ValidatorsStep config s t := by
  have slot := (frame_processConsolidationRequest ok).slot
  rcases consolidationRequest_cases ok with rfl | ⟨_, _, _, switched⟩ | ⟨_, _, _, _, accepted, queued⟩
  · exact .of_validators rfl rfl
  · obtain ⟨run, rfl⟩ := switchToCompoundingValidator_steps switched
    have first : ValidatorsStep config s run.switched :=
      .setValidator run.validatorOk run.switchedOk ⟨rfl, id, id, fun _ => id⟩
    exact first.trans (.of_validators (congrArg (·.data) (queueExcessActiveBalance_validators run.queuedOk))
      (slot.trans first.slot.symm))
  · obtain ⟨run, rfl⟩ := queueConsolidation_steps queued
    have first : ValidatorsStep config s run.churn.result.1 := .of_validators rfl rfl
    have found := accepted.sourceAt
    exact (first.trans (.setValidator (v := _) (getValidator_eq_ok_iff.mpr found) run.writtenOk
      (.exit accepted.sourceStays run.withdrawalOk))).trans (.of_validators rfl rfl)

/-- A deposit of a block gives a new validator no balance: the deposit waits in the queue. -/
theorem FloorStep.deposit (electra : .pectra ≤ fork) {deposit : Deposit}
    (ok : processDeposit config checks s deposit = .ok t) : FloorStep config 0 s t := by
  obtain ⟨_, _, next, _, applied⟩ := processDeposit_ok ok
  rcases applyDeposit_cases applied with rfl | ⟨_, middle, _, rfl | ⟨-, added⟩, -, rfl⟩ | ⟨early, -⟩
  · exact .of_same rfl rfl rfl
  · exact .of_same rfl rfl rfl
  · have start : FloorStep config 0 s { s with eth1DepositIndex := next } := .of_same rfl rfl rfl
    have pushed : FloorStep config 0 { s with eth1DepositIndex := next } middle := .of_rises (.push added)
      fun i inside => by
        have same := (addValidatorToRegistry_kept (Nat.le_trans (by decide) electra) added inside).2.1
        simp only [actualBalanceAt, same, Nat.add_zero, Nat.le_refl]
    refine (start.trans pushed).trans (two := 0) ?_
    exact .of_same rfl rfl rfl
  · exact absurd electra (Nat.not_le_of_lt early)

theorem FloorStep.executionRequests {body : BeaconBlockBody Preset.mainnet fork}
    {electra : .pectra ≤ fork ∧ fork < .glamsterdam} (ok : processExecutionRequests config s body electra = .ok t) :
    FloorStep config 0 s t := by
  obtain ⟨_, ledger, -⟩ := BlockLedger.ledger_processExecutionRequests ok
  exact .of_ledger (processExecutionRequests_step_of (ValidatorsStep config) (fun _ => .of_validators rfl rfl)
    (fun one two => one.trans two)
    (fun ok => by
      obtain ⟨-, same, -, _, _, rfl⟩ := depositRequest_ok ok
      exact .of_validators rfl rfl) .withdrawalRequest .consolidationRequest ok) ledger

theorem FloorStep.parentPayload {gloas : .glamsterdam ≤ fork} {body : BeaconBlockBody Preset.mainnet fork}
    (ok : processParentExecutionPayload config checks s gloas body = .ok t) : FloorStep config 0 s t := by
  obtain ⟨_, ledger, -⟩ := BlockLedger.ledger_processParentExecutionPayload ok
  exact .of_ledger (processParentExecutionPayload_step_of (ValidatorsStep config) (fun _ => .of_validators rfl rfl)
    (fun one two => one.trans two) (fun frame same => .of_validators (congrArg (·.data) same) frame.slot)
    .withdrawalRequest .consolidationRequest ok) ledger

theorem FloorStep.attestation {parentSlot : Slot} {attestation : Attestation Preset.mainnet fork}
    (ok : processAttestation config checks s parentSlot attestation = .ok t) : FloorStep config 0 s t :=
  .of_rises (.of_validators (congrArg (·.data) (processAttestation_registry ok).1) (frame_processAttestation ok).slot)
    fun i _ => by
      have rises := balanceRises_processAttestation ok i.toNat
      cases found : s.balances.data[i.toNat]? with
      | none => simp [actualBalanceAt, found]
      | some earlier =>
        obtain ⟨later, there, le⟩ := rises earlier found
        have := UInt64.le_iff_toNat_le.mp le
        simpa [actualBalanceAt, found, there] using this

/-- The sync committee takes at most one reward for each of the 512 seats. -/
theorem FloorStep.syncAggregate {altair : .altair ≤ fork} {aggregate : SyncAggregate Preset.mainnet}
    (ok : processSyncAggregate config checks s altair aggregate = .ok t) : FloorStep config (512 * syncRewardAt s) s t := by
  obtain ⟨_, reward, _, sync, rewardOk, -, -, seats, ledger⟩ := BlockLedger.ledger_processSyncAggregate ok
  have slot : t.slot = s.slot := by obtain ⟨_, rfl⟩ := processSyncAggregate_eq ok; rfl
  refine .of_rises (.of_validators (congrArg (·.data) (BlockLedger.processSyncAggregate_kept ok).1) slot) fun i _ => ?_
  have down := ledger.down i (Finset.notMem_empty i) (Finset.notMem_empty i)
  have most := seats i
  have few : syncSeats t altair i.toNat ≤ 512 := by
    unfold syncSeats
    refine Nat.le_trans (List.length_filter_le _ _) ?_
    rw [Vector.length_toList]
    decide
  rw [syncParticipantReward_toNat rewardOk] at most
  have := Nat.mul_le_mul_right (syncRewardAt s) few
  simp only [Pi.zero_apply] at down
  omega

theorem FloorStep.proposerSlashing (electra : .pectra ≤ fork) {slashing : ProposerSlashing}
    (ok : processProposerSlashing config checks s slashing = .ok t) : FloorStep config 0 s t := by
  obtain ⟨run, rfl⟩ := processProposerSlashing_steps ok
  exact .slash electra run.proposerOk run.slashable run.nextOk

theorem FloorStep.attesterSlashing (electra : .pectra ≤ fork) {slashing : AttesterSlashing Preset.mainnet fork}
    (ok : processAttesterSlashing config checks s slashing = .ok t) : FloorStep config 0 s t :=
  foldlM_slashIfSlashable_rel (FloorStep config 0) .refl .next
    (fun found slashable done => .slash electra found slashable done) (foldlM_slashIfSlashable_of_processAttesterSlashing ok)

theorem FloorStep.credentials {position : ℕ} {old new : Validator} {address : ExecutionAddress}
    (found : getValidatorAt s position = .ok old) (set : s.setValidatorAt position new = .ok t)
    (credentials : new = { old with withdrawalCredentials := eth1WithdrawalCredentials address }) : FloorStep config 0 s t := by
  refine .setValidatorAt found set ?_
  subst credentials
  exact ⟨rfl, id, fun waits => ⟨waits.1, waits.2⟩, fun _ later => later⟩

theorem FloorStep.operations (electra : .pectra ≤ fork) :
    BlockOperationLaws config checks (FloorStep (fork := fork) config 0) where
  refl := .refl
  trans := .next
  proposerSlashing := .proposerSlashing electra
  attesterSlashing := .attesterSlashing electra
  attestation := .attestation
  deposit := .deposit electra
  initiateValidatorExit := .exit
  setValidatorAt := fun found set _ changed => .credentials found set changed
  executionRequests := .executionRequests

/-- Before the withdrawals no step adds a validator, so the registry is still within its limit there. -/
theorem FloorStep.input (electra : .pectra ≤ fork) {engine : ExecutionEngine Preset.mainnet fork}
    {block : BeaconBlock Preset.mainnet fork} (within : s.RegistryWithinLimit)
    (started : OperationsInput config checks engine s block t) : FloorStep config 0 s t := by
  let Step (a b : BeaconState Preset.mainnet fork) : Prop :=
    b.validators.data.size = a.validators.data.size ∧ (a.RegistryWithinLimit → FloorStep config 0 a b)
  have same {a b : BeaconState Preset.mainnet fork} (validators : b.validators.data = a.validators.data)
      (slot : b.slot = a.slot) (balances : b.balances.data = a.balances.data) : Step a b :=
    ⟨congrArg Array.size validators, fun _ => .of_same validators slot balances⟩
  refine (OperationsInput.step_of Step (fun _ => same rfl rfl rfl)
    (fun one two => ⟨two.1.trans one.1, fun within => (one.2 within).trans (two.2 (by
      unfold BeaconState.RegistryWithinLimit at within ⊢
      rw [one.1]
      exact within))⟩)
    (fun _ paid => ⟨processParentExecutionPayload_step_of (fun a b => b.validators.data.size = a.validators.data.size)
      (fun _ => rfl) (fun one two => two.trans one) (fun _ same => by rw [same])
      (fun ok => (sameSizes_processWithdrawalRequest ok).1) (fun ok => (sameSizes_processConsolidationRequest ok).1) paid,
      fun _ => .parentPayload paid⟩)
    (fun headed => by obtain ⟨_, _, rfl⟩ := processBlockHeader_eq headed; exact same rfl rfl rfl)
    (fun _ executed => ?_)
    (fun revealed => by obtain ⟨_, rfl⟩ := processRandao_eq revealed; exact same rfl rfl rfl)
    (fun voted => by obtain ⟨_, _, rest⟩ := processEth1Data_eq voted; rw [← rest]; exact same rfl rfl rfl) started).2 within
  have validators := congrArg (·.data) (processBlockExecution_validators executed)
  refine ⟨congrArg Array.size validators, fun within => ?_⟩
  have step := ValidatorsStep.of_validators (config := config) validators (frame_processBlockExecution executed).slot
  exact { step with
    falls := fun i v w found after _ later => by
      obtain rfl := Option.some.inj (found.symm.trans (validators ▸ after))
      have := processBlockExecution_leaves electra within executed found later
      omega }

/-- What a block does to the validators and their balances. -/
theorem FloorStep.block (electra : .pectra ≤ fork) {engine : ExecutionEngine Preset.mainnet fork}
    {block : BeaconBlock Preset.mainnet fork} (within : s.RegistryWithinLimit)
    (ok : processBlock config checks engine s block = .ok t) : FloorStep config (512 * syncRewardAt t) s t := by
  obtain ⟨run, rfl⟩ := processBlock_ok ok
  have altair : .altair ≤ fork := Nat.le_trans (by decide) electra
  have started := OperationsInput.of_run run.input
  have operated := run.operatedOk
  have synced := run.syncedOk altair
  have tail := FloorStep.syncAggregate (config := config) synced
  have same : syncRewardAt run.operated = syncRewardAt run.result := by
    have validators := (BlockLedger.processSyncAggregate_kept synced).1
    have epoch := tail.epoch
    unfold syncRewardAt activeBalanceTotal isActiveAt
    rw [epoch, validators]
  have whole := ((FloorStep.input electra within started).trans ((FloorStep.operations electra).processOperations operated)).trans tail
  rw [same] at whole
  simpa only [Nat.zero_add] using whole

end Steps

end LeanLh.Spec
