module

public import EthLib.Consensus.Proofs.Transition.BlockStep
public import EthLib.Consensus.Proofs.Transition.BlockLedger
public import EthLib.Consensus.Proofs.Transition.BuilderRequests
public import EthLib.Consensus.Proofs.Transition.EffectiveFall
public import EthLib.Consensus.Proofs.Transition.ForkBoundary
public import EthLib.Consensus.Proofs.Transition.ParentPayload
public import EthLib.Consensus.Proofs.Transition.PartialWithdrawalQueue
public import EthLib.Consensus.Proofs.Transition.Requests
public import EthLib.Consensus.Proofs.Transition.SyncAggregate
public import EthLib.Consensus.Proofs.Transition.Upgrade
public import EthLib.Consensus.Proofs.Transition.ValidatorStep

/-!
# Each queued partial withdrawal names a compounding validator

Only a withdrawal request of a validator with compounding credentials joins the queue of partial withdrawals, and such a
validator keeps these credentials. So the property holds along every run from Electra on.

Lighthouse returns an error for a queued withdrawal of a validator without an address. This is why that never happens.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

variable {fork : Fork} {config : Config} {checks : SignatureChecks}

/-- The validator at a position exists and has compounding credentials. -/
def Compounds (s : BeaconState Preset.mainnet fork) (i : Nat) : Prop :=
  ∃ v, s.validators.data[i]? = some v ∧ hasCompoundingWithdrawalCredential v = true

/-- Each queued partial withdrawal names a compounding validator. -/
def PartialsCompound (s : BeaconState Preset.mainnet fork) : Prop :=
  ∀ electra : .pectra ≤ fork, ∀ entry ∈ (s.pendingPartialWithdrawals electra).data, Compounds s entry.validatorIndex.toNat

/-- A step after which compounding validators still compound, and each new entry of the queue names one. -/
structure CompoundStep {f h : Fork} (s : BeaconState Preset.mainnet f) (t : BeaconState Preset.mainnet h) : Prop where
  stays : .pectra ≤ f → ∀ i, Compounds s i → Compounds t i
  queue : ∀ (electra : .pectra ≤ f) (electra' : .pectra ≤ h), ∀ entry ∈ (t.pendingPartialWithdrawals electra').data,
    entry ∈ (s.pendingPartialWithdrawals electra).data ∨ Compounds t entry.validatorIndex.toNat

theorem PartialsCompound.step {f h : Fork} {s : BeaconState Preset.mainnet f} {t : BeaconState Preset.mainnet h}
    (held : PartialsCompound s) (electra : .pectra ≤ f) (step : CompoundStep s t) : PartialsCompound t := by
  intro electra' entry member
  rcases step.queue electra electra' entry member with old | new
  · exact step.stays electra _ (held electra entry old)
  · exact new

namespace CompoundStep

theorem refl (s : BeaconState Preset.mainnet fork) : CompoundStep s s := ⟨fun _ _ => id, fun _ _ _ => .inl⟩

theorem trans {s t u : BeaconState Preset.mainnet fork} (one : CompoundStep s t) (two : CompoundStep t u) :
    CompoundStep s u where
  stays electra i h := two.stays electra i (one.stays electra i h)
  queue electra electra' entry member := by
    rcases two.queue electra electra' entry member with old | new
    · rcases one.queue electra electra entry old with older | mid
      · exact .inl older
      · exact .inr (two.stays electra _ mid)
    · exact .inr new

/-- A step that keeps the registry and does not add to the queue. -/
theorem of_validators {s t : BeaconState Preset.mainnet fork} (validators : t.validators = s.validators)
    (queue : ∀ electra : .pectra ≤ fork, ∀ entry ∈ (t.pendingPartialWithdrawals electra).data,
      entry ∈ (s.pendingPartialWithdrawals electra).data) : CompoundStep s t where
  stays _ i h := by unfold Compounds at h ⊢; rw [validators]; exact h
  queue electra _ entry member := .inl (queue electra entry member)

/-- A validator that compounds still does after a step that never lowers the largest effective balance. -/
theorem stays_of_cap {f h : Fork} {s : BeaconState Preset.mainnet f} {t : BeaconState Preset.mainnet h}
    (step : Internal.CapStep config s t) (electra : .pectra ≤ f) (i : Nat) (compounds : Compounds s i) :
    Compounds t i := by
  obtain ⟨v, found, compounding⟩ := compounds
  obtain ⟨w, found', cap⟩ := step.monotone i v found
  refine ⟨w, found', ?_⟩
  have electra' : .pectra ≤ h := Nat.le_trans electra step.forks
  by_contra other
  simp only [withdrawalMaxEffectiveBalance, electra, electra', ↓reduceIte, getMaxEffectiveBalance, compounding, other,
    Bool.false_eq_true] at cap
  exact absurd cap (by decide)

/-- A step that never lowers the largest effective balance, and keeps the queue. -/
theorem of_cap {s t : BeaconState Preset.mainnet fork} (step : Internal.CapStep config s t)
    (queue : ∀ electra : .pectra ≤ fork, departureQueues electra t = departureQueues electra s) : CompoundStep s t where
  stays := stays_of_cap step
  queue electra _ entry member := .inl (by
    have same := congrArg (·.2.2.2.2) (queue electra)
    simp only [departureQueues] at same
    exact same ▸ member)

theorem fold {α ε : Type} {step : BeaconState Preset.mainnet fork → α → Except ε (BeaconState Preset.mainnet fork)}
    (each : ∀ {s x t}, step s x = .ok t → CompoundStep s t) {items : List α} {s t : BeaconState Preset.mainnet fork}
    (ok : items.foldlM step s = .ok t) : CompoundStep s t :=
  foldlM_ok_rel CompoundStep refl trans (fun _ _ _ => each) ok

/-! ## The steps of a block -/

theorem exit {s t : BeaconState Preset.mainnet fork} {index : ValidatorIndex}
    (ok : initiateValidatorExit config s index = .ok t) : CompoundStep s t where
  stays := stays_of_cap (Internal.CapStep.exit ok).1
  queue electra _ entry member := .inl (by
    obtain ⟨_, _, ⟨_, rfl⟩ | ⟨_, _, _, _, queue, _, set⟩⟩ := initiateValidatorExit_ok ok
    · exact member
    · obtain ⟨_, _, rfl⟩ := exitQueue_eq queue
      obtain ⟨_, rfl⟩ := setValidator_ok set
      exact member)

theorem slash {s t : BeaconState Preset.mainnet fork} {index : ValidatorIndex} {whistleblower : Option ValidatorIndex}
    (ok : slashValidator config s index whistleblower = .ok t) (electra : .pectra ≤ fork) :
    ∀ entry ∈ (t.pendingPartialWithdrawals electra).data, entry ∈ (s.pendingPartialWithdrawals electra).data := by
  obtain ⟨exited, exitedOk, same⟩ := slashValidator_departureQueues electra ok
  intro entry member
  have same := congrArg (·.2.2.2.2) same
  simp only [departureQueues] at same
  rw [same] at member
  obtain ⟨_, _, ⟨_, rfl⟩ | ⟨_, _, _, _, queue, _, set⟩⟩ := initiateValidatorExit_ok exitedOk
  · exact member
  · obtain ⟨_, _, rfl⟩ := exitQueue_eq queue
    obtain ⟨_, rfl⟩ := setValidator_ok set
    exact member

theorem withdrawalRequest {s t : BeaconState Preset.mainnet fork} {electra : .pectra ≤ fork} {request : WithdrawalRequest}
    (ok : processWithdrawalRequest config s electra request = .ok t) : CompoundStep s t := by
  have stays := stays_of_cap (Internal.CapStep.withdrawalRequest ok).1
  rcases withdrawalRequest_cases ok with rfl | ⟨_, _, _, exited⟩ | ⟨index, v, owed, accepted, withdrawn⟩
  · exact refl _
  · exact exit exited
  · refine ⟨stays, fun _ _ entry member => ?_⟩
    have validators := (requestPartialWithdrawal_kept withdrawn).1
    simp only [requestPartialWithdrawal, bind_ok_iff, liftAccessor_ok, pure, Except.pure] at withdrawn
    obtain ⟨_, _, _, _, withdrawn⟩ := withdrawn
    split at withdrawn
    · rename_i allowed
      have compounding : hasCompoundingWithdrawalCredential v = true := by
        simp only [Bool.and_eq_true] at allowed
        exact allowed.1.1
      simp only [bind_ok_iff, liftAccessor_ok, Except.ok.injEq] at withdrawn
      obtain ⟨⟨middle, _⟩, churned, _, _, pending, appended, rfl⟩ := withdrawn
      have queue : middle.pendingPartialWithdrawals = s.pendingPartialWithdrawals := by
        obtain ⟨_, ⟨⟩⟩ := computeExitEpochAndUpdateChurn_steps churned
        rfl
      change entry ∈ pending.data at member
      rw [appendWithinLimit_data appended, Array.mem_push, queue] at member
      rcases member with old | rfl
      · exact .inl old
      · exact .inr ⟨v, by rw [validators]; exact accepted.found, compounding⟩
    · cases withdrawn
      exact .inl member

theorem depositRequest {s t : BeaconState Preset.mainnet fork} {electra : .pectra ≤ fork} {request : DepositRequest}
    (ok : processDepositRequest s electra request = .ok t) : CompoundStep s t := by
  obtain ⟨-, -, -, _, _, rfl⟩ := processDepositRequest_ok ok
  exact of_validators rfl fun _ _ => id

theorem consolidationRequest {s t : BeaconState Preset.mainnet fork} {electra : .pectra ≤ fork}
    {request : ConsolidationRequest} (ok : processConsolidationRequest config s electra request = .ok t) :
    CompoundStep s t where
  stays := stays_of_cap (Internal.CapStep.consolidationRequest CapOrder.mainnet.compounding ok).1
  queue _ _ entry member := .inl (by
    rcases consolidationRequest_cases ok with rfl | ⟨_, _, _, switched⟩ | ⟨_, _, _, _, _, queued⟩
    · exact member
    · have same := congrArg (·.2.2.2.2) (switchToCompounding_departureQueues electra switched)
      simp only [departureQueues] at same
      exact same ▸ member
    · obtain ⟨run, rfl⟩ := queueConsolidation_steps queued
      obtain ⟨_, written⟩ := setValidator_ok run.writtenOk
      change entry ∈ (run.written.pendingPartialWithdrawals electra).data at member
      rw [written] at member
      exact member)

theorem withdrawals {s t : BeaconState Preset.mainnet fork} {capella : .shapella ≤ fork}
    {payload : Until .glamsterdam fork (ExecutionPayload Preset.mainnet fork)}
    (ok : processWithdrawals s capella payload = .ok t) : CompoundStep s t := by
  refine of_validators ?_ ?_
  · refine processWithdrawals_of (fun a b => b.validators = a.validators) rfl (fun _ applied => ?_) ok
    exact applyExpectedWithdrawals_of (fun a b => b.validators = a.validators) (fun _ => rfl)
      (fun one two => two.trans one) (fun step => by rw [applyWithdrawal_eq step]) (fun _ same => same) applied
  · intro electra entry member
    rcases withdrawals_departureQueues electra ok with ⟨_, expected, _, same⟩ | ⟨_, _, rfl⟩
    · have same := congrArg (·.2.2.2.2) same
      simp only [departureQueues] at same
      rw [same] at member
      have dropped := updatePendingPartialWithdrawals_toList s electra expected.processedPartialWithdrawalsCount
      rw [← Array.mem_toList_iff, dropped] at member
      exact Array.mem_toList_iff.mp (List.mem_of_mem_drop member)
    · exact member

theorem execution {s t : BeaconState Preset.mainnet fork} {bellatrix : .bellatrix ≤ fork}
    {engine : ExecutionEngine Preset.mainnet fork} {body : BeaconBlockBody Preset.mainnet fork}
    (ok : processBlockExecution config checks engine s body bellatrix = .ok t) : CompoundStep s t :=
  processBlockExecution_of_writes CompoundStep (refl _) trans withdrawals
    (fun _ _ => of_validators rfl fun _ _ => id) ok

theorem header {s t : BeaconState Preset.mainnet fork} {block : BeaconBlock Preset.mainnet fork}
    (ok : processBlockHeader s block = .ok t) : CompoundStep s t := by
  obtain ⟨_, _, rfl⟩ := processBlockHeader_eq ok
  exact of_validators rfl fun _ _ => id

theorem settle {s t : BeaconState Preset.mainnet fork} {gloas : .glamsterdam ≤ fork}
    (ok : settleParentPayment s gloas = .ok t) : CompoundStep s t := by
  unfold settleParentPayment settleBuilderPayment at ok
  simp only [bind, Except.bind, pure, Except.pure, liftAccessor, Except.mapError] at ok
  repeat' split at ok
  all_goals first
    | (cases ok; done)
    | (cases ok; exact of_validators rfl fun _ _ => id)
    | (rename_i inner; repeat' split at inner
       all_goals first
         | (cases inner; done)
         | (cases inner; cases ok; exact of_validators rfl fun _ _ => id))

theorem parentPayload {s t : BeaconState Preset.mainnet fork} {gloas : .glamsterdam ≤ fork}
    {body : BeaconBlockBody Preset.mainnet fork} (ok : processParentExecutionPayload config checks s gloas body = .ok t) :
    CompoundStep s t := by
  rcases processParentExecutionPayload_ok ok with ⟨-, -, rfl⟩ |
    ⟨-, _, _, _, _, _, _, _, settledOk, one, two, three, four, five, -, rfl⟩
  · exact refl _
  · refine (settle settledOk).trans ((fold depositRequest one).trans ((fold withdrawalRequest two).trans
      ((fold consolidationRequest three).trans ((fold ?_ four).trans ((fold ?_ five).trans ?_)))))
    · intro a request b step
      obtain ⟨_, rfl⟩ := processBuilderDepositRequest_builders step
      exact of_validators rfl fun _ _ => id
    · intro a request b step
      obtain ⟨_, rfl⟩ := processBuilderExitRequest_builders step
      exact of_validators rfl fun _ _ => id
    · exact of_validators rfl fun _ _ => id

theorem sync {s t : BeaconState Preset.mainnet fork} {altair : .altair ≤ fork} {aggregate : SyncAggregate Preset.mainnet}
    (ok : processSyncAggregate config checks s altair aggregate = .ok t) : CompoundStep s t := by
  obtain ⟨_, rfl⟩ := processSyncAggregate_eq ok
  exact of_validators rfl fun _ _ => id

theorem attestation {s t : BeaconState Preset.mainnet fork} {parentSlot : Slot}
    {attestation : Attestation Preset.mainnet fork} (altair : .altair ≤ fork)
    (ok : processAttestation config checks s parentSlot attestation = .ok t) : CompoundStep s t := by
  refine of_validators ?_ fun electra entry member => ?_
  · rw [processAttestation_of_altair altair] at ok
    obtain ⟨_, _, _, raised, raisedOk, written⟩ := processAttestationAltair_writes ok
    have last : t.validators = raised.validators := by rw [written]
    rw [last, increaseBalance_validators raisedOk]
    unfold setEpochParticipation
    split <;> rfl
  · have same := congrArg (·.2.2.2.2) (attestation_departureQueues electra ok)
    simp only [departureQueues] at same
    exact same ▸ member

end CompoundStep

/-- A block keeps the property: each of its steps is a compound step. -/
theorem compoundStep_processBlock {s t : BeaconState Preset.mainnet fork} (electra : .pectra ≤ fork)
    {engine : ExecutionEngine Preset.mainnet fork} {block : BeaconBlock Preset.mainnet fork}
    (ok : processBlock config checks engine s block = .ok t) : CompoundStep s t := by
  have altair : .altair ≤ fork := Nat.le_trans (by decide) electra
  have input : BlockInputLaws config checks (@CompoundStep fork fork) :=
    { refl := .refl
      trans := .trans
      parentPayload := .parentPayload
      header := .header
      execution := .execution
      randao := fun ok => by
        obtain ⟨_, rfl⟩ := processRandao_eq ok
        exact .of_validators rfl fun _ _ => id
      eth1 := fun ok => by
        have same := (processEth1Data_eq ok).2.2
        exact .of_validators (congrArg (·.validators) same)
          fun electra _ member => congrFun (congrArg (·.pendingPartialWithdrawals) same) electra ▸ member }
  have operations : BlockOperationLaws config checks (@CompoundStep fork fork) :=
    { refl := .refl
      trans := .trans
      proposerSlashing := fun ok => by
        refine ⟨CompoundStep.stays_of_cap (Internal.CapStep.proposerSlashing ok).1, fun electra _ entry member => .inl ?_⟩
        obtain ⟨run, rfl⟩ := processProposerSlashing_steps ok
        exact CompoundStep.slash run.nextOk electra entry member
      attesterSlashing := fun ok => by
        refine ⟨CompoundStep.stays_of_cap (Internal.CapStep.attesterSlashing ok).1, fun electra _ entry member => .inl ?_⟩
        exact foldlM_slashIfSlashable_rel (fun a b => ∀ entry ∈ (b.pendingPartialWithdrawals electra).data,
            entry ∈ (a.pendingPartialWithdrawals electra).data)
          (fun _ _ => id) (fun one two entry member => one entry (two entry member))
          (fun _ _ slashed => CompoundStep.slash slashed electra)
          (foldlM_slashIfSlashable_of_processAttesterSlashing ok) entry member
      attestation := .attestation altair
      deposit := fun ok => .of_cap (Internal.CapStep.processDeposit ok).1 fun electra => deposit_departureQueues electra ok
      initiateValidatorExit := .exit
      setValidatorAt := fun {s t position old new address} found set prefixed same => by
        obtain ⟨inside, rfl⟩ := setValidatorAt_ok set
        refine ⟨fun _ i compounds => ?_, fun _ _ entry member => .inl member⟩
        obtain ⟨v, read, compounding⟩ := compounds
        have read' := getValidatorAt_eq_ok_iff.mp found
        by_cases here : position = i
        · subst here
          rw [read'] at read
          cases read
          simp only [hasCompoundingWithdrawalCredential, isCompoundingWithdrawalCredential, prefixed] at compounding
          exact absurd compounding (by decide)
        · exact ⟨v, by simpa [BeaconState.putValidator, Array.getElem?_set, here] using read, compounding⟩
      executionRequests := fun ok => by
        exact processExecutionRequests_step_of CompoundStep .refl .trans .depositRequest .withdrawalRequest
          .consolidationRequest ok }
  exact operations.processBlock (fun started => input.walk started) .sync ok

/-- A block keeps the property. -/
theorem partialsCompound_processBlock {s t : BeaconState Preset.mainnet fork} (electra : .pectra ≤ fork)
    {engine : ExecutionEngine Preset.mainnet fork} {block : BeaconBlock Preset.mainnet fork}
    (ok : processBlock config checks engine s block = .ok t) (held : PartialsCompound s) : PartialsCompound t :=
  held.step electra (compoundStep_processBlock electra ok)

/-! ## Slots and upgrades -/

/-- One slot, with its epoch transition, keeps the property. -/
theorem partialsCompound_advanceSlot {s t : BeaconState Preset.mainnet fork} (electra : .pectra ≤ fork)
    (ok : advanceSlot config checks s = .ok t) (held : PartialsCompound s) : PartialsCompound t := by
  have later := advanceSlot_slot ok
  have once : processSlots config checks s t.slot = .ok t := by
    simp only [processSlots, bind_ok_iff, ensure_ok_iff]
    refine ⟨(), UInt64.lt_iff_toNat_lt.mpr (by omega), ?_⟩
    rw [show t.slot.toNat - s.slot.toNat = 1 by omega]
    simp only [advanceSlots, bind_ok_iff]
    exact ⟨t, ok, rfl⟩
  have same := processSlots_pendingPartialWithdrawals (Nat.le_trans (by decide) electra) once
  refine held.step electra ⟨CompoundStep.stays_of_cap (Internal.CapStep.advanceSlot ok), fun electra _ entry member => ?_⟩
  exact .inl (same electra ▸ member)

/-- An upgrade from Fulu on keeps the property. -/
theorem partialsCompound_upgradeNext {s : ForkedBeaconState Preset.mainnet}
    {t : {t : ForkedBeaconState Preset.mainnet // s.fork < t.fork}} (fulu : .fusaka ≤ s.fork)
    (ok : upgradeNext config checks s = .ok t) (held : PartialsCompound s.state) : PartialsCompound t.val.state := by
  have electra : .pectra ≤ s.fork := Nat.le_trans (by decide) fulu
  refine held.step electra ⟨CompoundStep.stays_of_cap (Internal.CapStep.upgrade CapOrder.mainnet ok).1, ?_⟩
  intro electra electra' entry member
  refine .inl ?_
  obtain ⟨fork, s⟩ := s
  have fulu' : Fork.fusaka ≤ fork := fulu
  cases fork <;> first | exact absurd fulu' (by decide) | skip
  all_goals simp only [upgradeNext, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at ok
  all_goals first | (cases ok; done) | obtain ⟨_, upgraded, rfl⟩ := ok
  · unfold upgradeToGloas at upgraded
    obtain ⟨_, -, rest⟩ := bind_ok_iff.mp upgraded
    obtain ⟨_, -, onboarded⟩ := bind_ok_iff.mp rest
    obtain ⟨⟨_, _, rfl⟩, -⟩ := onboardBuildersFromPendingDeposits_spec onboarded
    exact member
  · obtain rfl := upgradeToHeze_ok_iff.mp upgraded
    exact member

/-- The upgrades due at a slot keep the property. -/
theorem partialsCompound_processUpgrades {s t : ForkedBeaconState Preset.mainnet} (fulu : .fusaka ≤ s.fork)
    (ok : processUpgrades config checks s = .ok t) (held : PartialsCompound s.state) :
    .fusaka ≤ t.fork ∧ PartialsCompound t.state :=
  processUpgrades_induction (property := fun st => .fusaka ≤ st.fork ∧ PartialsCompound st.state)
    (fun {_ post} held step =>
      ⟨Nat.le_trans held.1 (Nat.le_of_lt post.property), partialsCompound_upgradeNext held.1 step held.2⟩)
    ⟨fulu, held⟩ ok

/-- A walk of slots keeps the property, across epochs and upgrades. -/
theorem partialsCompound_advanceSlotsAcross :
    ∀ {count : Nat} {s t : ForkedBeaconState Preset.mainnet}, .fusaka ≤ s.fork →
      advanceSlotsAcross config checks count s = .ok t → PartialsCompound s.state →
      .fusaka ≤ t.fork ∧ PartialsCompound t.state
  | 0, s, t, fulu, ok, held => by
    simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at ok
    exact ok ▸ ⟨fulu, held⟩
  | count + 1, s, t, fulu, ok, held => by
    simp only [advanceSlotsAcross, bind_ok_iff] at ok
    obtain ⟨next, nextOk, rest⟩ := ok
    obtain ⟨advanced, advancedOk, upgraded⟩ := bind_ok_iff.mp nextOk
    have ⟨fulu, held⟩ := partialsCompound_processUpgrades (s := ⟨s.fork, advanced⟩) fulu upgraded
      (partialsCompound_advanceSlot (Nat.le_trans (by decide) fulu) advancedOk held)
    exact partialsCompound_advanceSlotsAcross fulu rest held

/-- The slots before a block keep the property. -/
theorem partialsCompound_processSlotsAcross {s t : ForkedBeaconState Preset.mainnet} {slot : Slot}
    (fulu : .fusaka ≤ s.fork) (ok : processSlotsAcross config checks s slot = .ok t)
    (held : PartialsCompound s.state) : PartialsCompound t.state := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at ok
  obtain ⟨_, _, advanced⟩ := ok
  exact (partialsCompound_advanceSlotsAcross fulu advanced held).2

end LeanLh.Spec
