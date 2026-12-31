module

public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.SlotsWalk
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
import EthLib.Consensus.Proofs.Transition.ActiveKept
import EthLib.Consensus.Proofs.Transition.SlashedFlags
import EthLib.Consensus.Proofs.Transition.PayloadInputs
public import LeanLh.Spec.HeaderOrder

/-!
# A slashed validator was active before

The spec slashes only a validator whose activation epoch has come, and nothing changes an activation epoch that is set.
So the activation epoch of each slashed validator is not after the current epoch.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Consensus.Internal

variable {fork : Fork} {config : Config} {checks : SignatureChecks}

/-- The activation epoch of each slashed validator has come. -/
def SlashedWereActive (t : BeaconState Preset.mainnet fork) : Prop :=
  ∀ v ∈ t.validators.data, v.slashed = true → v.activationEpoch ≤ getCurrentEpoch t

/-- An epoch that a state is in is not the far future. -/
theorem currentEpoch_lt_far (s : BeaconState Preset.mainnet fork) :
    (getCurrentEpoch s).toNat < FAR_FUTURE_EPOCH.toNat := by
  have now : (getCurrentEpoch s).toNat = s.slot.toNat / 32 := getCurrentEpoch_toNat s
  have := s.slot.toNat_lt
  have far : FAR_FUTURE_EPOCH.toNat = 18446744073709551615 := rfl
  omega

/-- A step keeps the property when it slashes nobody new, keeps the epochs that are set and does not go back in time. -/
theorem SlashedWereActive.of_flags {post : Fork} {s : BeaconState Preset.mainnet fork} {t : BeaconState Preset.mainnet post}
    (held : SlashedWereActive s) (life : RegistryLifecycle s t)
    (flags : ∀ i, (slashedFlagAt t i).getD false = (slashedFlagAt s i).getD false)
    (later : (getCurrentEpoch s).toNat ≤ (getCurrentEpoch t).toNat) : SlashedWereActive t := by
  intro w member slashed
  obtain ⟨i, inside, rfl⟩ := Array.mem_iff_getElem.mp member
  have after : t.validators.data[i]? = some t.validators.data[i] := Array.getElem?_eq_getElem inside
  have flag := flags i
  simp only [slashedFlagAt, after, Option.map_some, Option.getD_some, slashed] at flag
  cases before : s.validators.data[i]? with
  | none => simp [before] at flag
  | some v =>
    have old : v.slashed = true := by simpa [before] using flag.symm
    have started := UInt64.le_iff_toNat_le.mp (held v (Array.mem_of_getElem? before) old)
    obtain ⟨u, found, kept⟩ := life.validators i v before
    obtain rfl := Option.some.inj (found.symm.trans after)
    have set : v.activationEpoch ≠ FAR_FUTURE_EPOCH := by
      intro far
      have := currentEpoch_lt_far s
      rw [far] at started
      omega
    rw [kept.activationEpoch set, UInt64.le_iff_toNat_le]
    omega

/-- What each step of a block keeps. -/
def StartedStep (s t : BeaconState Preset.mainnet fork) : Prop :=
  RegistryLifecycle s t ∧ t.slot = s.slot ∧ (SlashedWereActive s → SlashedWereActive t)

namespace StartedStep

theorem refl (s : BeaconState Preset.mainnet fork) : StartedStep s s := ⟨.refl _, rfl, id⟩

theorem trans {s t u : BeaconState Preset.mainnet fork} (one : StartedStep s t) (two : StartedStep t u) :
    StartedStep s u :=
  ⟨one.1.trans two.1, two.2.1.trans one.2.1, two.2.2 ∘ one.2.2⟩

theorem of_flags {s t : BeaconState Preset.mainnet fork} (life : RegistryLifecycle s t) (slot : t.slot = s.slot)
    (flags : ∀ i, (slashedFlagAt t i).getD false = (slashedFlagAt s i).getD false) : StartedStep s t :=
  ⟨life, slot, fun held => held.of_flags life flags (by simp only [getCurrentEpoch, slot]; exact Nat.le_refl _)⟩

theorem of_kept {s t : BeaconState Preset.mainnet fork} (life : RegistryLifecycle s t) (slot : t.slot = s.slot)
    (flags : SlashedFlagsKept s t) : StartedStep s t :=
  of_flags life slot fun i => by rw [flags i]

theorem of_validators {s t : BeaconState Preset.mainnet fork} (same : t.validators.data = s.validators.data)
    (slot : t.slot = s.slot) : StartedStep s t :=
  of_kept ⟨Nat.le_of_eq (congrArg Array.size same).symm, fun _ v found => ⟨v, by rw [same]; exact found, .refl v⟩⟩ slot
    fun i => by simp only [slashedFlagAt, same]

/-- To slash a validator that is slashable. -/
theorem slash {s t : BeaconState Preset.mainnet fork} {index : ValidatorIndex} {validator : Validator}
    (found : getValidator s index = .ok validator) (slashable : isSlashableValidator validator (getCurrentEpoch s) = true)
    (ok : slashValidator config s index = .ok t) : StartedStep s t := by
  have life := registryLifecycle_slashValidator ok
  have slot : t.slot = s.slot := (frame_slashValidator ok).slot
  refine ⟨life, slot, fun held w member slashed => ?_⟩
  have epoch : getCurrentEpoch t = getCurrentEpoch s := by simp only [getCurrentEpoch, slot]
  obtain ⟨i, inside, rfl⟩ := Array.mem_iff_getElem.mp member
  have after : t.validators.data[i]? = some t.validators.data[i] := Array.getElem?_eq_getElem inside
  have started : ∃ v, s.validators.data[i]? = some v ∧ v.activationEpoch ≤ getCurrentEpoch s := by
    by_cases here : i = index.toNat
    · rw [getValidator_eq_getValidatorAt, getValidatorAt_eq_ok_iff] at found
      exact ⟨validator, by rw [here]; exact found, activationLe_of_slashable slashable⟩
    · have flag := (slashValidator_slashedFlag ok).2 i here
      simp only [slashedFlagAt, after, Option.map_some, slashed] at flag
      obtain ⟨v, before, old⟩ := Option.map_eq_some_iff.mp flag.symm
      exact ⟨v, before, held v (Array.mem_of_getElem? before) old⟩
  obtain ⟨v, before, reached⟩ := started
  obtain ⟨u, same, kept⟩ := life.validators i v before
  obtain rfl := Option.some.inj (same.symm.trans after)
  have set : v.activationEpoch ≠ FAR_FUTURE_EPOCH := by
    intro far
    have := currentEpoch_lt_far s
    have := UInt64.le_iff_toNat_le.mp reached
    rw [far] at this
    omega
  rw [kept.activationEpoch set, epoch]
  exact reached

/-- A deposit adds at most one validator, which is not slashed. -/
theorem deposit {s t : BeaconState Preset.mainnet fork} {deposit : Deposit}
    (ok : processDeposit config checks s deposit = .ok t) : StartedStep s t := by
  refine of_flags (registryLifecycle_processDeposit ok) (frame_processDeposit ok).slot ?_
  have pushed : ∀ {a b : BeaconState Preset.mainnet fork} {pubkey credentials amount},
      addValidatorToRegistry a pubkey credentials amount = .ok b →
      ∀ i, (slashedFlagAt b i).getD false = (slashedFlagAt a i).getD false := by
    intro a b pubkey credentials amount added i
    simp only [slashedFlagAt, addValidatorToRegistry_validators_eq_push added, Array.getElem?_push]
    split
    · next atEnd => subst atEnd; simp [validatorOfDeposit, validatorOfRounded]
    · rfl
  have raised : ∀ {a b : BeaconState Preset.mainnet fork} {index amount},
      increaseBalance a index amount = .ok b → ∀ i, (slashedFlagAt b i).getD false = (slashedFlagAt a i).getD false := by
    intro a b index amount done i
    simp only [slashedFlagAt, increaseBalance_validators done]
  obtain ⟨_, _, next, _, applied⟩ := processDeposit_ok ok
  rcases applyDeposit_cases applied with rfl | ⟨_, _, _, rfl | ⟨-, added⟩, -, rfl⟩ | ⟨_, computed⟩
  · exact fun _ => rfl
  · exact fun _ => rfl
  · exact fun i => pushed added i
  · rcases applyPendingDeposit_cases computed with rfl | ⟨_, done⟩ | ⟨_, added⟩
    · exact fun _ => rfl
    · exact fun i => raised done i
    · exact fun i => pushed added i

theorem requests {s t : BeaconState Preset.mainnet fork} {body : BeaconBlockBody Preset.mainnet fork}
    {electra : .pectra ≤ fork ∧ fork < .glamsterdam} (ok : processExecutionRequests config s body electra = .ok t) :
    StartedStep s t :=
  processExecutionRequests_step_of StartedStep refl trans
    (fun ok => by
      obtain ⟨-, same, -, _, _, rfl⟩ := depositRequest_ok ok
      exact of_validators rfl rfl)
    (fun ok => of_kept (registryLifecycle_processWithdrawalRequest ok) (frame_processWithdrawalRequest ok).slot
      (slashedFlagsKept_withdrawalRequest ok))
    (fun ok => of_kept (registryLifecycle_processConsolidationRequest ok) (frame_processConsolidationRequest ok).slot
      (slashedFlagsKept_consolidationRequest ok)) ok

theorem block {s t : BeaconState Preset.mainnet fork} {engine : ExecutionEngine Preset.mainnet fork}
    {block : BeaconBlock Preset.mainnet fork} (ok : processBlock config checks engine s block = .ok t) : StartedStep s t := by
  let laws : BlockOperationLaws config checks (StartedStep (fork := fork)) :=
    { refl := refl
      trans := trans
      proposerSlashing := fun ok => by
        obtain ⟨run, rfl⟩ := processProposerSlashing_steps ok
        exact slash run.proposerOk run.slashable run.nextOk
      attesterSlashing := fun ok =>
        foldlM_slashIfSlashable_rel StartedStep refl trans (fun found slashable done => slash found slashable done)
          (foldlM_slashIfSlashable_of_processAttesterSlashing ok)
      attestation := fun ok => of_validators (congrArg (·.data) (processAttestation_registry ok).1)
        (frame_processAttestation ok).slot
      deposit := deposit
      initiateValidatorExit := fun ok => of_kept (registryLifecycle_initiateValidatorExit ok)
        (frame_initiateValidatorExit ok).slot fun i => slashedFlagAt_initiateValidatorExit ok i
      setValidatorAt := by
        intro a b index old new address found set _ credentials
        subst credentials
        refine of_kept (registryLifecycleBlockLaws (config := config) (checks := checks) |>.setValidatorAt found set (by assumption) rfl) ?_
          fun i => slashedFlagAt_setValidatorAt found set rfl i
        obtain ⟨_, rfl⟩ := setValidatorAt_ok set
        rfl
      executionRequests := requests }
  let input : BlockInputLaws config checks (StartedStep (fork := fork)) :=
    { refl := refl
      trans := trans
      parentPayload := fun paid => of_kept (registryLifecycle_processParentExecutionPayload paid)
        (payloadInputs_processParentExecutionPayload paid).slot (slashedFlagsKept_processParentExecutionPayload paid)
      header := fun headed => by
        obtain ⟨_, _, rfl⟩ := processBlockHeader_eq headed
        exact of_validators rfl rfl
      execution := fun executed => of_validators (congrArg (·.data) (processBlockExecution_validators executed))
        (activeStep_processBlockExecution executed).1
      randao := fun revealed => by
        obtain ⟨_, rfl⟩ := processRandao_eq revealed
        exact of_validators rfl rfl
      eth1 := fun voted => by
        obtain ⟨_, _, rest⟩ := processEth1Data_eq voted
        rw [← rest]
        exact of_validators rfl rfl }
  exact laws.processBlock (fun started => input.walk started)
    (fun synced => by obtain ⟨_, rfl⟩ := processSyncAggregate_eq synced; exact of_validators rfl rfl) ok

end StartedStep

/-- A block keeps the property. -/
theorem slashedWereActive_processBlock {s t : BeaconState Preset.mainnet fork}
    {engine : ExecutionEngine Preset.mainnet fork} {block : BeaconBlock Preset.mainnet fork}
    (ok : processBlock config checks engine s block = .ok t) (held : SlashedWereActive s) : SlashedWereActive t :=
  (StartedStep.block ok).2.2 held

theorem slashedWereActive_advanceSlot {s t : BeaconState Preset.mainnet fork} (ok : advanceSlot config checks s = .ok t)
    (held : SlashedWereActive s) : SlashedWereActive t := by
  refine held.of_flags (registryLifecycle_advanceSlot ok) (slashedFlagAt_advanceSlot ok) ?_
  have next := advanceSlot_slot ok
  have one : (getCurrentEpoch s).toNat = s.slot.toNat / 32 := getCurrentEpoch_toNat s
  have two : (getCurrentEpoch t).toNat = t.slot.toNat / 32 := getCurrentEpoch_toNat t
  omega

theorem slashedWereActive_upgradeNext {pre : ForkedBeaconState Preset.mainnet}
    {post : {post : ForkedBeaconState Preset.mainnet // pre.fork < post.fork}} (fulu : .fusaka ≤ pre.fork)
    (ok : upgradeNext config checks pre = .ok post) (held : SlashedWereActive pre.state) :
    SlashedWereActive post.val.state := by
  have same := upgradeNext_validators_of_electra (Nat.le_trans (by decide) fulu) ok
  have slot := (upgradeFrame_upgradeNext ok).slot
  intro v member slashed
  rw [same] at member
  have := held v member slashed
  simpa only [getCurrentEpoch, slot] using this

/-- The slots before a block keep the property. -/
theorem slashedWereActive_processSlotsAcross {s t : ForkedBeaconState Preset.mainnet} {slot : Slot}
    (fulu : .fusaka ≤ s.fork) (ok : processSlotsAcross config checks s slot = .ok t)
    (held : SlashedWereActive s.state) : SlashedWereActive t.state :=
  (processSlotsAcross_walk (property := fun st => SlashedWereActive st.state)
    (fun _ step held => slashedWereActive_advanceSlot step held)
    (fun fulu _ step held => slashedWereActive_upgradeNext fulu step held) fulu ok held).2

end LeanLh.Spec
