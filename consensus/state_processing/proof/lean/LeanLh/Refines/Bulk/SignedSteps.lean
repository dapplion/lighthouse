module

public import LeanLh.Refines.Bulk.SignedFrame
public import EthLib.Consensus.Proofs.Transition.Execution

/-!
# Each step of the block of the spec keeps who signs

One lemma `signerStep_<spec function>` for each step, about the fields. `SignedSame.lean` turns them into `SameSigners`.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls
open LeanLh.Spec lean_entry

variable {fork : Base.Fork} {config : Config} {checks : SignatureChecks} {s t : BeaconState Preset.mainnet fork}

/-- A step that writes none of the fields. -/
theorem SignerStep.of_fields (slot : t.slot = s.slot := by rfl)
    (genesis : t.genesisValidatorsRoot = s.genesisValidatorsRoot := by rfl) (versions : t.forkVersions = s.forkVersions := by rfl)
    (validators : t.validators = s.validators := by rfl) (lookahead : t.proposerLookahead = s.proposerLookahead := by rfl)
    (committee : t.currentSyncCommittee = s.currentSyncCommittee := by rfl) (window : t.ptcWindow = s.ptcWindow := by rfl)
    (mixes : t.randaoMixes = s.randaoMixes := by rfl) (roots : t.blockRoots = s.blockRoots := by rfl)
    (builders : t.builders = s.builders := by rfl) : SignerStep s t where
  slot := slot
  genesis := genesis
  versions := versions
  keys := by simp only [validatorKeys, validators]
  lookahead := lookahead
  committee := committee
  window := window
  active := .of_validators (by rw [validators]) _
  mixes := fun _ _ => by rw [mixes]
  roots := roots
  builders := fun _ => by rw [builders]

/-! ## The header, the RANDAO reveal and the eth1 vote -/

theorem signerStep_processBlockHeader {block : BeaconBlock Preset.mainnet fork} (ran : processBlockHeader s block = .ok t) :
    SignerStep s t := by
  obtain ⟨_, _, rfl⟩ := processBlockHeader_eq ran
  exact .of_fields

theorem signerStep_processRandao {body : BeaconBlockBody Preset.mainnet fork}
    (ran : processRandao config checks s body = .ok t) : SignerStep s t := by
  have mixes := mixesKeptBut_processRandao ran
  obtain ⟨_, rfl⟩ := processRandao_eq ran
  exact ⟨⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, .of_validators rfl _, mixes⟩, rfl, fun _ => rfl⟩

theorem signerStep_processEth1Data {before : fork < .hegota} {body : BeaconBlockBody Preset.mainnet fork}
    (ran : processEth1Data before s body = .ok t) : SignerStep s t := by
  obtain ⟨_, _, rest⟩ := processEth1Data_eq ran
  rw [← rest]
  exact .of_fields

/-! ## The withdrawals, and the payload or the bid -/

theorem signerStep_applyWithdrawal {withdrawal : Withdrawal} (ran : applyWithdrawal s withdrawal = .ok t) : SignerStep s t := by
  obtain ⟨run, ⟨named, inside, rfl⟩ | ⟨-, lowered⟩⟩ := applyWithdrawal_cases ran
  · have read := getBuilder_eq_ok_iff.mp (run.builderOk named)
    refine ⟨⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, .of_validators rfl _, fun _ _ => rfl⟩, rfl, fun gloas => ?_⟩
    apply Array.ext_getElem?
    intro i
    by_cases same : i = (convertValidatorIndexToBuilderIndex withdrawal.validatorIndex).toNat
    · subst same
      simp [BeaconState.putBuilder, read]
    · simp [BeaconState.putBuilder, Ne.symm same]
  · obtain ⟨_, rfl⟩ := decreaseBalance_eq_ok_iff.mp lowered
    exact .of_fields

theorem signerStep_processWithdrawals {capella : .shapella ≤ fork}
    {payload : Until .glamsterdam fork (ExecutionPayload Preset.mainnet fork)}
    (ran : processWithdrawals s capella payload = .ok t) : SignerStep s t :=
  processWithdrawals_of SignerStep (.refl s) (fun _ applied =>
    applyExpectedWithdrawals_of_updates SignerStep SignerStep.refl (fun one two => one.trans two)
      signerStep_applyWithdrawal (fun _ _ => .of_fields) (fun _ _ _ => .of_fields) (fun _ _ _ _ => .of_fields)
      (fun _ _ => .of_fields) (fun _ _ => .of_fields) (fun _ _ _ => .of_fields) applied) ran

theorem signerStep_processExecutionPayload {engine : ExecutionEngine Preset.mainnet fork}
    {body : BeaconBlockBody Preset.mainnet fork} {execution : .bellatrix ≤ fork ∧ fork < .glamsterdam}
    (ran : processExecutionPayload config engine s body execution = .ok t) : SignerStep s t := by
  obtain ⟨_, _, _, rfl⟩ := processExecutionPayload_ok ran
  exact .of_fields

theorem signerStep_processExecutionPayloadBid {gloas : .glamsterdam ≤ fork}
    {bid : SignedExecutionPayloadBid Preset.mainnet fork}
    (ran : processExecutionPayloadBid config checks s gloas bid = .ok t) : SignerStep s t := by
  obtain ⟨_, rfl⟩ := processExecutionPayloadBid_eq ran
  exact .of_fields

theorem signerStep_processBlockExecution {engine : ExecutionEngine Preset.mainnet fork}
    {body : BeaconBlockBody Preset.mainnet fork} {bellatrix : .bellatrix ≤ fork}
    (ran : processBlockExecution config checks engine s body bellatrix = .ok t) : SignerStep s t :=
  processBlockExecution_of_writes SignerStep (.refl s) (fun one two => one.trans two) signerStep_processWithdrawals
    (fun _ _ => .of_fields) ran

/-! ## The operations -/

theorem signerStep_slashValidator {index : ValidatorIndex} {whistleblower : Option ValidatorIndex}
    (ran : slashValidator config s index whistleblower = .ok t) : SignerStep s t :=
  .of_writes (writesRegistry_slashValidator ran) (keys_of_frame (frame_slashValidator ran).toFrame (sameSizes_slashValidator ran))
    (activeStep_slashValidator ran)

theorem signerStep_initiateValidatorExit {index : ValidatorIndex}
    (ran : initiateValidatorExit config s index = .ok t) : SignerStep s t :=
  .of_writes (writesRegistry_initiateValidatorExit ran)
    (keys_of_frame (frame_initiateValidatorExit ran).toFrame (sameSizes_initiateValidatorExit ran)) (activeStep_initiateValidatorExit ran)

theorem signerStep_processProposerSlashing {slashing : ProposerSlashing}
    (ran : processProposerSlashing config checks s slashing = .ok t) : SignerStep s t :=
  signerStep_slashValidator (slashValidator_of_processProposerSlashing ran)

theorem signerStep_processAttesterSlashing {slashing : AttesterSlashing Preset.mainnet fork}
    (ran : processAttesterSlashing config checks s slashing = .ok t) : SignerStep s t :=
  foldlM_slashIfSlashable_rel SignerStep SignerStep.refl (fun one two => one.trans two)
    (fun _ _ slashed => signerStep_slashValidator slashed) (foldlM_slashIfSlashable_of_processAttesterSlashing ran)

theorem signerStep_processAttestation (altair : .altair ≤ fork) {parentSlot : Slot} {attestation : Attestation Preset.mainnet fork}
    (ran : processAttestation config checks s parentSlot attestation = .ok t) : SignerStep s t := by
  rw [processAttestation_of_altair altair] at ran
  obtain ⟨updated, _, _, raised, paid, written⟩ := processAttestationAltair_writes ran
  obtain ⟨_, _, rfl⟩ := increaseBalance_eq_ok_iff.mp paid
  rw [written]
  unfold setEpochParticipation
  split <;> exact .of_fields

theorem signerStep_processVoluntaryExit {signed : SignedVoluntaryExit}
    (ran : processVoluntaryExit config checks s signed = .ok t) : SignerStep s t :=
  signerStep_initiateValidatorExit (processVoluntaryExit_initiates ran)

theorem signerStep_processBlsToExecutionChange {signed : SignedBLSToExecutionChange}
    (ran : processBlsToExecutionChange config checks s signed = .ok t) : SignerStep s t := by
  have keys := keys_of_frame (frame_processBlsToExecutionChange ran).toFrame (sameSizes_processBlsToExecutionChange ran)
  have active := activeStep_processBlsToExecutionChange ran
  obtain ⟨run, rfl⟩ := processBlsToExecutionChange_ok ran
  exact .of_writes (writesRegistry_setValidator run.nextOk) keys active

theorem signerStep_processPayloadAttestation {gloas : .glamsterdam ≤ fork} {attestation : PayloadAttestation Preset.mainnet}
    (ran : processPayloadAttestation config checks s gloas attestation = .ok t) : SignerStep s t := by
  simp only [processPayloadAttestation, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at ran
  obtain ⟨_, _, _, _, _, _, _, _, _, _, rfl⟩ := ran
  exact .refl s

theorem signerStep_processDepositRequest {electra : .pectra ≤ fork} {request : DepositRequest}
    (ran : processDepositRequest s electra request = .ok t) : SignerStep s t := by
  obtain ⟨-, -, -, _, _, rfl⟩ := processDepositRequest_ok ran
  exact .of_fields

theorem signerStep_processWithdrawalRequest {electra : .pectra ≤ fork} {request : WithdrawalRequest}
    (ran : processWithdrawalRequest config s electra request = .ok t) : SignerStep s t :=
  .of_writes (writesRegistry_processWithdrawalRequest ran)
    (keys_of_frame (frame_processWithdrawalRequest ran).toFrame (sameSizes_processWithdrawalRequest ran))
    (activeStep_processWithdrawalRequest ran)

theorem signerStep_processConsolidationRequest {electra : .pectra ≤ fork} {request : ConsolidationRequest}
    (ran : processConsolidationRequest config s electra request = .ok t) : SignerStep s t :=
  .of_writes (writesRegistry_processConsolidationRequest ran)
    (keys_of_frame (frame_processConsolidationRequest ran).toFrame (sameSizes_processConsolidationRequest ran))
    (activeStep_processConsolidationRequest ran)

theorem signerStep_processExecutionRequests {body : BeaconBlockBody Preset.mainnet fork}
    {electra : .pectra ≤ fork ∧ fork < .glamsterdam} (ran : processExecutionRequests config s body electra = .ok t) :
    SignerStep s t := by
  simp only [processExecutionRequests, bind_ok_iff, ← Array.foldlM_toList] at ran
  obtain ⟨_, deposits, _, withdrawals, consolidations⟩ := ran
  exact ((SignerStep.foldlM (fun _ _ _ ok => signerStep_processDepositRequest ok) deposits).trans
    (.foldlM (fun _ _ _ ok => signerStep_processWithdrawalRequest ok) withdrawals)).trans
    (.foldlM (fun _ _ _ ok => signerStep_processConsolidationRequest ok) consolidations)

theorem signerStep_processDeposit (electra : .pectra ≤ fork) {before : fork < .hegota} {deposit : Deposit}
    (known : ∃ v ∈ s.validators.data, v.pubkey = deposit.data.pubkey)
    (ran : processDeposit config checks before s deposit = .ok t) : SignerStep s t := by
  obtain ⟨_, _, next, _, applied⟩ := processDeposit_ok ran
  simp only [applyDeposit, electra, ↓reduceDIte, applyDepositElectra] at applied
  split at applied
  · rename_i none
    obtain ⟨v, member, same⟩ := known
    have := Array.findIdx?_eq_none_iff.mp none v member
    simp [same] at this
  · obtain ⟨_, rfl⟩ := addPendingDeposit_eq (Consensus.liftAccessor_ok.mp applied)
    exact .of_fields

theorem signerStep_processSyncAggregate {altair : .altair ≤ fork} {aggregate : SyncAggregate Preset.mainnet}
    (ran : processSyncAggregate config checks s altair aggregate = .ok t) : SignerStep s t := by
  obtain ⟨_, rfl⟩ := processSyncAggregate_eq ran
  exact .of_fields

/-- All the operations of a block. From Fulu on none of them is a deposit. -/
theorem signerStep_processOperations (fulu : .fusaka ≤ fork) {body : BeaconBlockBody Preset.mainnet fork} {parentSlot : Slot}
    (ran : processOperations config checks s body parentSlot = .ok t) : SignerStep s t := by
  have altair : Fork.altair ≤ fork := Nat.le_trans (by decide) fulu
  have electra : Fork.pectra ≤ fork := Nat.le_trans (by decide) fulu
  have capella : Fork.shapella ≤ fork := Nat.le_trans (by decide) fulu
  have empty := processOperations_no_deposit fulu ran
  by_cases gloas : .glamsterdam ≤ fork
  · obtain ⟨run, rfl⟩ := processOperations_steps_of_gloas gloas ran
    exact ((((SignerStep.foldlM (fun _ _ _ ok => signerStep_processProposerSlashing ok) run.proposerSlashedOk).trans
      (.foldlM (fun _ _ _ ok => signerStep_processAttesterSlashing ok) run.attesterSlashedOk)).trans
      (.foldlM (fun _ _ _ ok => signerStep_processAttestation altair ok) run.attestedOk)).trans
      (.foldlM (fun _ _ _ ok => signerStep_processVoluntaryExit ok) run.exitedOk)).trans
      ((SignerStep.foldlM (fun _ _ _ ok => signerStep_processBlsToExecutionChange ok) run.changedOk).trans
        (.foldlM (fun _ _ _ ok => signerStep_processPayloadAttestation ok) run.payloadAttestedOk))
  · have none : (body.deposits (Nat.lt_trans (Nat.lt_of_not_le gloas) (by decide))).data = #[] :=
      Array.eq_empty_of_size_eq_zero (empty _)
    simp only [processOperations, gloas, ↓reduceDIte, none, electra, processBlsToExecutionChanges, capella, bind_ok_iff,
      ← Array.foldlM_toList, List.foldlM_nil, pure, Except.pure, Except.ok.injEq, exists_eq_left', Array.toList_empty] at ran
    obtain ⟨_, -, _, -, _, proposers, _, attesters, _, attested, _, exits, _, changes, requests⟩ := ran
    exact ((((SignerStep.foldlM (fun _ _ _ ok => signerStep_processProposerSlashing ok) proposers).trans
      (.foldlM (fun _ _ _ ok => signerStep_processAttesterSlashing ok) attesters)).trans
      (.foldlM (fun _ _ _ ok => signerStep_processAttestation altair ok) attested)).trans
      (.foldlM (fun _ _ _ ok => signerStep_processVoluntaryExit ok) exits)).trans
      ((SignerStep.foldlM (fun _ _ _ ok => signerStep_processBlsToExecutionChange ok) changes).trans
        (signerStep_processExecutionRequests requests))

end LeanLh.Refines.Bulk
