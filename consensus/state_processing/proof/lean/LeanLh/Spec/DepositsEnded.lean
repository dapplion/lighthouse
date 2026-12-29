module

public import LeanLh.Spec.Eth1Votes
public import LeanLh.Spec.PartialsCompound

/-!
# The deposits of the eth1 chain have ended

The deposit index has reached the index of the first deposit request. The finalized state of mainnet at slot 15968672 has
2045126 for both. `DepositsEnded` then holds for each later state: from Fulu no step changes the index of the first
request, and no step lowers the deposit index.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus
open EpochStage EpochTrace

variable {preset : Preset} {fork : Fork} {config : Config} {checks : SignatureChecks}

/-- Each deposit before the first deposit request is in the state. -/
def DepositsEnded (s : BeaconState Preset.mainnet fork) : Prop :=
  ∀ during : .pectra ≤ fork ∧ fork < .hegota, s.depositRequestsStartIndex during ≤ s.eth1DepositIndex during.2

/-- A step that keeps the deposit index and the index of the first deposit request. -/
def IndicesKept (s t : BeaconState preset fork) : Prop :=
  (t.eth1DepositIndex, t.depositRequestsStartIndex) = (s.eth1DepositIndex, s.depositRequestsStartIndex)

theorem IndicesKept.refl (s : BeaconState preset fork) : IndicesKept s s := rfl

theorem IndicesKept.trans {a b c : BeaconState preset fork} (one : IndicesKept a b) (two : IndicesKept b c) :
    IndicesKept a c :=
  Eq.trans two one

/-- A step that keeps the index of the first deposit request, and does not lower the deposit index. -/
def IndexGrows (s t : BeaconState preset fork) : Prop :=
  ∀ during : .pectra ≤ fork ∧ fork < .hegota, t.depositRequestsStartIndex during = s.depositRequestsStartIndex during ∧
    s.eth1DepositIndex during.2 ≤ t.eth1DepositIndex during.2

theorem IndexGrows.refl (s : BeaconState preset fork) : IndexGrows s s := fun _ => ⟨rfl, UInt64.le_refl _⟩

theorem IndexGrows.trans {a b c : BeaconState preset fork} (one : IndexGrows a b) (two : IndexGrows b c) :
    IndexGrows a c := fun during =>
  ⟨(two during).1.trans (one during).1, UInt64.le_trans (one during).2 (two during).2⟩

theorem IndicesKept.grows {s t : BeaconState preset fork} (kept : IndicesKept s t) : IndexGrows s t := by
  intro during
  obtain ⟨index, start⟩ := Prod.mk.inj kept
  rw [index, start]
  exact ⟨rfl, UInt64.le_refl _⟩

theorem IndexGrows.ended {s t : BeaconState Preset.mainnet fork} (grows : IndexGrows s t) (held : DepositsEnded s) :
    DepositsEnded t := fun during => by
  rw [(grows during).1]
  exact UInt64.le_trans (held during) (grows during).2

/-! ## Small steps -/

theorem indicesKept_setBalance {s t : BeaconState preset fork} {index : ValidatorIndex} {balance : Gwei}
    (set : s.setBalance index balance = .ok t) : IndicesKept s t := by
  obtain ⟨_, rfl⟩ := setBalance_ok set
  exact rfl

theorem indicesKept_increaseBalance {s t : BeaconState preset fork} {index : ValidatorIndex} {delta : Gwei}
    (computed : increaseBalance s index delta = .ok t) : IndicesKept s t := by
  obtain ⟨_, set⟩ := increaseBalance_ok computed
  exact indicesKept_setBalance set

theorem indicesKept_decreaseBalance {s t : BeaconState preset fork} {index : ValidatorIndex} {delta : Gwei}
    (computed : decreaseBalance s index delta = .ok t) : IndicesKept s t := by
  obtain ⟨_, set⟩ := decreaseBalance_ok computed
  exact indicesKept_setBalance set

theorem indicesKept_setValidatorAt {s t : BeaconState preset fork} {position : Nat} {validator : Validator}
    (set : s.setValidatorAt position validator = .ok t) : IndicesKept s t := by
  obtain ⟨_, rfl⟩ := setValidatorAt_ok set
  exact rfl

theorem indicesKept_initiateValidatorExit {s t : BeaconState preset fork} {index : ValidatorIndex}
    (computed : initiateValidatorExit config s index = .ok t) : IndicesKept s t := by
  obtain ⟨_, _, ⟨_, rfl⟩ | ⟨_, _, _, _, queue, _, set⟩⟩ := initiateValidatorExit_ok computed
  · exact rfl
  · obtain ⟨_, _, rfl⟩ := exitQueue_eq queue
    obtain ⟨_, rfl⟩ := setValidator_ok set
    exact rfl

theorem indicesKept_addValidatorToRegistry {s t : BeaconState preset fork} {pubkey : Cryptography.Bls.BLSPubkey}
    {credentials : Bytes32} {amount : Gwei}
    (computed : addValidatorToRegistry s pubkey credentials amount = .ok t) : IndicesKept s t := by
  have lifted : ∀ x : Except AccessorError (BeaconState preset fork),
      (∀ u, x = .ok u → IndicesKept s u) → liftAccessor x = .ok t → IndicesKept s t := by
    intro x inner ok
    cases x with
    | error e => simp [liftAccessor, Except.mapError] at ok
    | ok u =>
      simp only [liftAccessor, Except.mapError, Except.ok.injEq] at ok
      exact ok ▸ inner u rfl
  unfold addValidatorToRegistry addValidatorToRegistryAltair at computed
  split at computed
  · refine lifted _ (fun u found => ?_) computed
    simp only [bind, Except.bind, pure, Except.pure] at found
    repeat' (split at found <;> try cases found)
    exact rfl
  · split at computed
    · cases computed
      exact rfl
    · cases computed

theorem indicesKept_setValidator {s t : BeaconState preset fork} {index : ValidatorIndex} {validator : Validator}
    (set : s.setValidator index validator = .ok t) : IndicesKept s t := by
  obtain ⟨_, rfl⟩ := setValidator_ok set
  exact rfl

theorem indicesKept_slashValidator {s t : BeaconState preset fork} {index : ValidatorIndex}
    {whistleblower : Option ValidatorIndex} (computed : slashValidator config s index whistleblower = .ok t) :
    IndicesKept s t := by
  obtain ⟨run, rfl⟩ := slashValidator_ok computed
  have exited := indicesKept_initiateValidatorExit run.exitedOk
  have marked := indicesKept_setValidator run.markedOk
  have lowered := (show IndicesKept run.marked { run.marked with slashings := run.slashings } from rfl).trans
    (indicesKept_decreaseBalance run.loweredOk)
  have raised := indicesKept_increaseBalance run.raisedOk
  have last := indicesKept_increaseBalance run.lastOk
  have written : IndicesKept run.last run.result := by
    rw [run.result_writes]
    exact rfl
  exact exited.trans (marked.trans (lowered.trans (raised.trans (last.trans written))))

theorem indicesKept_processAttestation {s t : BeaconState preset fork} {parentSlot : Consensus.Slot}
    {attestation : Attestation preset fork}
    (computed : processAttestation config checks s parentSlot attestation = .ok t) : IndicesKept s t := by
  by_cases altair : Fork.altair ≤ fork
  · rw [processAttestation_of_altair altair] at computed
    obtain ⟨_, _, _, raised, raisedOk, written⟩ := processAttestationAltair_writes computed
    have flagged : IndicesKept s (setEpochParticipation s
        (attestation.data.target.epoch == getCurrentEpoch s) (by assumption)) := by
      unfold setEpochParticipation
      split <;> exact rfl
    rw [written]
    exact flagged.trans ((indicesKept_increaseBalance raisedOk).trans rfl)
  · obtain ⟨_, _, _, _, _, recorded, _⟩ := processAttestation_records (Nat.lt_of_not_le altair) computed
    have kept := recordPendingAttestation_ok recorded
    split at kept
    all_goals
      obtain ⟨_, rest⟩ := kept
      rw [← rest]
      exact rfl


/-- A deposit adds 1 to the deposit index. -/
theorem indexGrows_processDeposit {s t : BeaconState preset fork} {before : fork < .hegota} {deposit : Deposit}
    (computed : processDeposit config checks before s deposit = .ok t) : IndexGrows s t := by
  obtain ⟨_, _, next, counted, credited⟩ := processDeposit_ok computed
  have first : IndexGrows s { s with eth1DepositIndex := fun _ => next } := by
    intro during
    refine ⟨rfl, UInt64.le_iff_toNat_le.mpr ?_⟩
    show (s.eth1DepositIndex during.2).toNat ≤ next.toNat
    omega
  refine first.trans (IndicesKept.grows ?_)
  rcases applyDeposit_cases credited with rfl | ⟨_, _, _, rfl | ⟨-, added⟩, -, rfl⟩ | ⟨_, applied⟩
  · rfl
  · rfl
  · exact (indicesKept_addValidatorToRegistry added).trans rfl
  · rcases applyPendingDeposit_cases applied with rfl | ⟨_, raised⟩ | ⟨_, added⟩
    · rfl
    · exact indicesKept_increaseBalance raised
    · exact indicesKept_addValidatorToRegistry added

/-! ## Epochs -/

/-- Each stage of an epoch keeps the two indices. -/
theorem indicesKept_action {stage : EpochStage} {s t : BeaconState preset fork}
    (computed : action config checks stage s = .ok t) : IndicesKept s t := by
  have edge := action_cases.mp computed
  cases stage <;> simp only [Edge] at edge
  case pendingConsolidations =>
    split at edge
    · simp only [processPendingConsolidations, bind_ok_iff, liftAccessor_ok, pure, Except.pure,
        Except.ok.injEq] at edge
      obtain ⟨_, _, ⟨passed, read⟩, pass, rfl⟩ := edge
      exact (passPendingConsolidations_of IndicesKept IndicesKept.refl (fun one two => one.trans two)
        (fun _ => True)
        (fun _ _ _ lowered raised => (indicesKept_decreaseBalance lowered).trans (indicesKept_increaseBalance raised))
        (fun _ _ => trivial) pass).2
    · subst edge
      rfl
  case eth1Reset =>
    split at edge
    · rw [processEth1DataReset_frame edge]
      rfl
    · subst edge
      rfl
  case ptcWindow =>
    split at edge
    · rw [processPtcWindow_eq] at edge
      simp only [bind_ok_iff, pure, Except.pure, Except.ok.injEq] at edge
      obtain ⟨_, _, _, _, rfl⟩ := edge
      rfl
    · subst edge
      rfl
  case justification =>
    rw [processJustificationAndFinalization_eq edge]
    rfl
  case inactivity =>
    split at edge
    · rw [processInactivityUpdates_frame edge]
      rfl
    · subst edge
      rfl
  case rewards =>
    rw [processRewardsAndPenalties_frame edge]
    rfl
  case registry =>
    by_cases electra : .pectra ≤ fork
    · refine processRegistryUpdates_invariant_of_electra electra (IndicesKept s)
        (fun _ _ _ _ _ before ok => before.trans ?_) (IndicesKept.refl s) edge
      simp only [updateRegistryEntryElectra, bind_ok_iff, liftAccessor_ok] at ok
      obtain ⟨_, found, ok⟩ := ok
      split at ok
      · simp only [bind_ok_iff, liftAccessor_ok] at ok
        obtain ⟨_, _, set⟩ := ok
        exact (indicesKept_setValidatorAt set)
      split at ok
      · simp only [bind_ok_iff, liftAccessor_ok] at ok
        obtain ⟨_, _, exited⟩ := ok
        exact (indicesKept_initiateValidatorExit exited)
      split at ok
      · exact (indicesKept_setValidatorAt (liftAccessor_ok.mp ok))
      · simp only [pure, Except.pure, Except.ok.injEq] at ok
        exact ok ▸ IndicesKept.refl _
    · obtain ⟨_, _, updated, _, activated⟩ := processRegistryUpdates_ok_of_lt_electra (Nat.lt_of_not_le electra) edge
      refine (foldlM_ok_rel IndicesKept IndicesKept.refl IndicesKept.trans (fun _ _ _ ok => ?_) updated).trans
        (foldlM_ok_rel IndicesKept IndicesKept.refl IndicesKept.trans (fun _ _ _ ok => ?_) activated)
      · simp only [updateRegistryEntry, bind_ok_iff, liftAccessor_ok] at ok
        obtain ⟨_, _, _, _, _, set, ok⟩ := ok
        refine (indicesKept_setValidatorAt set).trans ?_
        split at ok
        · simp only [bind_ok_iff, liftAccessor_ok] at ok
          obtain ⟨_, _, exited⟩ := ok
          exact (indicesKept_initiateValidatorExit exited)
        · simp only [pure, Except.pure, Except.ok.injEq] at ok
          exact ok ▸ IndicesKept.refl _
      · simp only [activateValidator, bind_ok_iff, liftAccessor_ok] at ok
        obtain ⟨_, _, _, _, set⟩ := ok
        exact (indicesKept_setValidator set)
  case slashings =>
    rw [processSlashings_frame edge]
    rfl
  case pendingDeposits =>
    split at edge
    · refine processPendingDeposits_of IndicesKept IndicesKept.refl (fun one two => one.trans two)
        (fun applied => ?_) (fun _ _ _ => rfl) edge
      rcases applyPendingDeposit_cases applied with rfl | ⟨_, raised⟩ | ⟨_, added⟩
      · rfl
      · exact (indicesKept_increaseBalance raised)
      · exact (indicesKept_addValidatorToRegistry added)
    · subst edge
      rfl
  case payments =>
    split at edge
    · rw [processBuilderPendingPayments_eq edge]
      rfl
    · subst edge
      rfl
  case effectiveBalances =>
    rw [processEffectiveBalanceUpdates_frame edge]
    rfl
  case slashingsReset =>
    obtain ⟨_, _, _, _, rfl⟩ := processSlashingsReset_eq edge
    rfl
  case randaoReset =>
    obtain ⟨_, _, _, _, _, _, rfl⟩ := processRandaoMixesReset_eq edge
    rfl
  case history =>
    split at edge
    · unfold processHistoricalSummariesUpdate at edge
      simp only [bind, Except.bind, pure, Except.pure] at edge
      repeat' (split at edge <;> try cases edge)
      all_goals rfl
    · unfold processHistoricalRootsUpdate at edge
      simp only [bind, Except.bind, pure, Except.pure] at edge
      repeat' (split at edge <;> try cases edge)
      all_goals rfl
  case participation =>
    split at edge
    · subst edge
      rfl
    · cases edge
      rfl
  case syncCommittees =>
    split at edge
    · unfold processSyncCommitteeUpdates at edge
      simp only [bind, Except.bind, pure, Except.pure] at edge
      repeat' (split at edge <;> try cases edge)
      all_goals rfl
    · subst edge
      rfl
  case proposerLookahead =>
    split at edge
    · simp only [processProposerLookahead, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at edge
      obtain ⟨_, _, _, _, rfl⟩ := edge
      rfl
    · subst edge
      rfl

/-! ## Blocks -/

theorem indicesKept_depositRequest (fulu : .fusaka ≤ fork) {s t : BeaconState preset fork} {electra : .pectra ≤ fork}
    {request : DepositRequest} (ok : processDepositRequest s electra request = .ok t) : IndicesKept s t := by
  unfold processDepositRequest liftAccessor addPendingDeposit at ok
  simp only [bind_ok_iff, mapError_ok_iff, pure, Except.pure, Except.ok.injEq] at ok
  obtain ⟨a, -, rfl⟩ := ok
  have started : recordDepositRequestsStart s request.index = s := by
    unfold recordDepositRequestsStart
    rw [dif_neg fun electra => absurd electra.2 (Nat.not_lt_of_le fulu)]
  rw [started]
  rfl

theorem indicesKept_withdrawalRequest {s t : BeaconState preset fork} {electra : .pectra ≤ fork}
    {request : WithdrawalRequest} (ok : processWithdrawalRequest config s electra request = .ok t) :
    IndicesKept s t := by
  unfold processWithdrawalRequest at ok
  simp only [bind, Except.bind, pure, Except.pure] at ok
  repeat' split at ok
  all_goals try first
    | (cases ok; rfl)
    | cases ok
  · exact (indicesKept_initiateValidatorExit (liftAccessor_ok.mp ok))
  · simp only [requestPartialWithdrawal, bind_ok_iff, liftAccessor_ok, pure, Except.pure] at ok
    obtain ⟨balance, balanceOk, kept, keptOk, ok⟩ := ok
    split at ok
    · simp only [bind_ok_iff, liftAccessor_ok, Except.ok.injEq] at ok
      obtain ⟨⟨churned, exitEpoch⟩, churnedOk, withdrawable, _, pending, appended, rfl⟩ := ok
      obtain ⟨run, ⟨⟩⟩ := computeExitEpochAndUpdateChurn_steps churnedOk
      rfl
    · cases ok
      rfl

theorem indicesKept_consolidationRequest {s t : BeaconState preset fork} {electra : .pectra ≤ fork}
    {request : ConsolidationRequest} (ok : processConsolidationRequest config s electra request = .ok t) :
    IndicesKept s t := by
  unfold processConsolidationRequest at ok
  simp only [bind, Except.bind, pure, Except.pure] at ok
  repeat' split at ok
  all_goals try first
    | (cases ok; rfl)
    | cases ok
  · have ok := liftAccessor_ok.mp ok
    obtain ⟨run, rfl⟩ := switchToCompoundingValidator_steps ok
    obtain ⟨_, switched⟩ := setValidator_ok run.switchedOk
    obtain ⟨_, queued⟩ := queueExcessActiveBalance_writes run.queuedOk
    rw [SwitchToCompoundingValidatorRun.result, queued, switched]
    rfl
  · obtain ⟨run, rfl⟩ := queueConsolidation_steps ok
    obtain ⟨_, written⟩ := setValidator_ok run.writtenOk
    have kept : IndicesKept s run.written := by
      rw [written]
      rfl
    exact kept

theorem indicesKept_processWithdrawals {s t : BeaconState preset fork} {capella : .shapella ≤ fork}
    {payload : Until .glamsterdam fork (ExecutionPayload preset fork)}
    (computed : processWithdrawals s capella payload = .ok t) : IndicesKept s t :=
  processWithdrawals_of IndicesKept (IndicesKept.refl _) (fun _ applied =>
    applyExpectedWithdrawals_of_updates IndicesKept IndicesKept.refl (fun one two => one.trans two)
      (fun step => by rw [applyWithdrawal_eq step]; rfl) (fun _ _ => rfl) (fun _ _ _ => rfl)
      (fun _ _ _ _ => rfl) (fun _ _ => rfl) (fun _ _ => rfl) (fun _ _ _ => rfl) applied) computed

theorem indicesKept_parentPayload {s t : BeaconState preset fork} {gloas : .glamsterdam ≤ fork}
    {body : BeaconBlockBody preset fork}
    (ok : processParentExecutionPayload config checks s gloas body = .ok t) : IndicesKept s t := by
  rcases processParentExecutionPayload_ok ok with ⟨-, -, rfl⟩ |
    ⟨-, settled, deposited, withdrawn, consolidated, builderDeposited, exited, bits, hs, hd, hw, hc, hb, he, -, rfl⟩
  · rfl
  have paid : IndicesKept s settled := by
    rw [settleParentPayment_eq hs]
    rfl
  have deposits := foldlM_ok_rel IndicesKept IndicesKept.refl IndicesKept.trans
    (fun _ _ _ ok => indicesKept_depositRequest (Nat.le_trans (by decide) gloas) ok) hd
  have withdrawals := foldlM_ok_rel IndicesKept IndicesKept.refl IndicesKept.trans
    (fun _ _ _ ok => indicesKept_withdrawalRequest ok) hw
  have consolidations := foldlM_ok_rel IndicesKept IndicesKept.refl IndicesKept.trans
    (fun _ _ _ ok => indicesKept_consolidationRequest ok) hc
  have builders : ∀ {u u' : BeaconState preset fork}, (∃ b, u' = { u with builders := b }) → IndicesKept u u' := by
    rintro u u' ⟨b, rfl⟩
    rfl
  have builderDeposits := foldlM_ok_rel IndicesKept IndicesKept.refl IndicesKept.trans
    (fun _ _ _ ok => builders (processBuilderDepositRequest_builders ok)) hb
  have builderExits := foldlM_ok_rel IndicesKept IndicesKept.refl IndicesKept.trans
    (fun _ _ _ ok => builders (processBuilderExitRequest_builders ok)) he
  exact paid.trans (deposits.trans (withdrawals.trans (consolidations.trans (builderDeposits.trans builderExits))))

theorem indicesKept_blockExecution {s t : BeaconState preset fork} {bellatrix : .bellatrix ≤ fork}
    {engine : ExecutionEngine preset fork} {body : BeaconBlockBody preset fork}
    (executed : processBlockExecution config checks engine s body bellatrix = .ok t) : IndicesKept s t :=
  processBlockExecution_of_writes IndicesKept (IndicesKept.refl _) (fun one two => one.trans two)
    (fun ok => indicesKept_processWithdrawals ok) (fun _ _ => rfl) executed

theorem indicesKept_blockHeader {s t : BeaconState preset fork} {block : BeaconBlock preset fork}
    (headed : processBlockHeader s block = .ok t) : IndicesKept s t := by
  obtain ⟨_, _, rfl⟩ := processBlockHeader_eq headed
  rfl

theorem indicesKept_randao {s t : BeaconState preset fork} {body : BeaconBlockBody preset fork}
    (revealed : processRandao config checks s body = .ok t) : IndicesKept s t := by
  obtain ⟨_, rfl⟩ := processRandao_eq revealed
  rfl

/-- Each block operation keeps the index of the first deposit request, and does not lower the deposit index. -/
theorem depositOperationLaws (fulu : .fusaka ≤ fork) :
    BlockOperationLaws config checks (IndexGrows (preset := preset) (fork := fork)) where
  refl := IndexGrows.refl
  trans := IndexGrows.trans
  proposerSlashing := fun ok => (indicesKept_slashValidator (slashValidator_of_processProposerSlashing ok)).grows
  attesterSlashing := fun ok =>
    foldlM_slashIfSlashable_rel IndexGrows IndexGrows.refl (fun one two => one.trans two)
      (fun _ _ slashed => (indicesKept_slashValidator slashed).grows)
      (foldlM_slashIfSlashable_of_processAttesterSlashing ok)
  attestation := fun ok => (indicesKept_processAttestation ok).grows
  deposit := fun ok => indexGrows_processDeposit ok
  initiateValidatorExit := fun ok => (indicesKept_initiateValidatorExit ok).grows
  setValidatorAt := fun _ set _ _ => (indicesKept_setValidatorAt set).grows
  executionRequests := fun ok =>
    processExecutionRequests_step_of IndexGrows IndexGrows.refl (fun one two => one.trans two)
      (fun ok => (indicesKept_depositRequest fulu ok).grows) (fun ok => (indicesKept_withdrawalRequest ok).grows)
      (fun ok => (indicesKept_consolidationRequest ok).grows) ok

theorem indexGrows_processBlock (fulu : .fusaka ≤ fork) {s t : BeaconState preset fork}
    {engine : ExecutionEngine preset fork} {block : BeaconBlock preset fork}
    (computed : processBlock config checks engine s block = .ok t) : IndexGrows s t := by
  obtain ⟨first, last, started, -, -, -, operated, synced⟩ :=
    processBlock_parts_of (fun _ _ => True) IndexGrows IndicesKept (fun _ => trivial)
      (fun ok => (depositOperationLaws fulu).processOperations ok) IndicesKept.refl
      (fun ok => by obtain ⟨_, rfl⟩ := processSyncAggregate_eq ok; rfl) computed
  obtain ⟨run, rfl⟩ := started.exists_run
  have parented : IndicesKept s run.parented := by
    by_cases gloas : .glamsterdam ≤ fork
    · exact indicesKept_parentPayload (run.parentedOk gloas)
    · rw [run.parentedBefore (Nat.lt_of_not_le gloas)]
      exact IndicesKept.refl _
  have executed : IndicesKept run.headed run.executed :=
    indicesKept_blockExecution (run.executedOk (Nat.le_trans (by decide) fulu))
  have voted : IndexGrows run.revealed run.voted := by
    intro during
    obtain ⟨-, -, rest⟩ := processEth1Data_eq (run.votedOk during.2)
    have index : run.voted.eth1DepositIndex = run.revealed.eth1DepositIndex := congrArg (·.eth1DepositIndex) rest
    have start : run.voted.depositRequestsStartIndex = run.revealed.depositRequestsStartIndex :=
      congrArg (·.depositRequestsStartIndex) rest
    rw [index, start]
    exact ⟨rfl, UInt64.le_refl _⟩
  have before : IndicesKept s run.revealed :=
    parented.trans ((indicesKept_blockHeader run.headedOk).trans (executed.trans (indicesKept_randao run.revealedOk)))
  exact before.grows.trans (voted.trans (operated.trans synced.grows))

/-- A block from Fulu keeps the property. -/
theorem depositsEnded_processBlock (fulu : .fusaka ≤ fork) {s t : BeaconState Preset.mainnet fork}
    {engine : ExecutionEngine Preset.mainnet fork} {block : BeaconBlock Preset.mainnet fork}
    (ok : processBlock config checks engine s block = .ok t) (held : DepositsEnded s) : DepositsEnded t :=
  (indexGrows_processBlock fulu ok).ended held

/-! ## Slots -/

theorem indicesKept_advanceSlot {s t : BeaconState preset fork} (computed : advanceSlot config checks s = .ok t) :
    IndicesKept s t := by
  obtain ⟨run, rfl⟩ := advanceSlot_steps computed
  obtain ⟨writes, cachedEq⟩ := processSlot_ok run.cachedOk
  have cached : IndicesKept s run.cached := by
    rw [cachedEq]
    rfl
  obtain ⟨boundary, epochedOk⟩ | ⟨inside, same⟩ := epochIfLast_cases run.epochedOk
  · obtain ⟨before, next, head, step, tail⟩ := processEpoch_cut .eth1Reset epochedOk
    exact cached.trans ((head.transport IndicesKept IndicesKept.refl IndicesKept.trans
      fun _ _ _ _ ok => indicesKept_action ok).trans ((indicesKept_action step).trans
        ((tail.transport IndicesKept IndicesKept.refl IndicesKept.trans fun _ _ _ _ ok => indicesKept_action ok).trans rfl)))
  · have kept : IndicesKept s run.epoched := by
      rw [same]
      exact cached
    exact kept.trans rfl

/-- An upgrade from Fulu on keeps the property. -/
theorem depositsEnded_upgradeNext {s : ForkedBeaconState Preset.mainnet}
    {t : {t : ForkedBeaconState Preset.mainnet // s.fork < t.fork}} (fulu : .fusaka ≤ s.fork)
    (ok : upgradeNext config checks s = .ok t) (held : DepositsEnded s.state) : DepositsEnded t.val.state := by
  obtain ⟨fork, s⟩ := s
  have fulu' : Fork.fusaka ≤ fork := fulu
  cases fork <;> first | exact absurd fulu' (by decide) | skip
  all_goals simp only [upgradeNext, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at ok
  all_goals first | (cases ok; done) | obtain ⟨_, upgraded, rfl⟩ := ok
  · unfold upgradeToGloas at upgraded
    obtain ⟨_, -, rest⟩ := bind_ok_iff.mp upgraded
    obtain ⟨_, -, onboarded⟩ := bind_ok_iff.mp rest
    obtain ⟨⟨_, _, rfl⟩, -⟩ := onboardBuildersFromPendingDeposits_spec onboarded
    exact fun _ => held (show Fork.pectra ≤ Fork.fusaka ∧ Fork.fusaka < Fork.hegota by decide)
  · exact fun during => absurd during.2 (show ¬ Fork.hegota < Fork.hegota by decide)

/-- The upgrades due at a slot keep the property. -/
theorem depositsEnded_processUpgrades {s t : ForkedBeaconState Preset.mainnet} (fulu : .fusaka ≤ s.fork)
    (ok : processUpgrades config checks s = .ok t) (held : DepositsEnded s.state) :
    .fusaka ≤ t.fork ∧ DepositsEnded t.state :=
  processUpgrades_induction (property := fun st => .fusaka ≤ st.fork ∧ DepositsEnded st.state)
    (fun {_ post} held step =>
      ⟨Nat.le_trans held.1 (Nat.le_of_lt post.property), depositsEnded_upgradeNext held.1 step held.2⟩)
    ⟨fulu, held⟩ ok

/-- A walk of slots keeps the property, across epochs and upgrades. -/
theorem depositsEnded_advanceSlotsAcross :
    ∀ {count : Nat} {s t : ForkedBeaconState Preset.mainnet}, .fusaka ≤ s.fork →
      advanceSlotsAcross config checks count s = .ok t → DepositsEnded s.state →
      .fusaka ≤ t.fork ∧ DepositsEnded t.state
  | 0, s, t, fulu, ok, held => by
    simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at ok
    exact ok ▸ ⟨fulu, held⟩
  | count + 1, s, t, fulu, ok, held => by
    simp only [advanceSlotsAcross, bind_ok_iff] at ok
    obtain ⟨next, nextOk, rest⟩ := ok
    obtain ⟨advanced, advancedOk, upgraded⟩ := bind_ok_iff.mp nextOk
    have ⟨fulu, held⟩ := depositsEnded_processUpgrades (s := ⟨s.fork, advanced⟩) fulu upgraded
      ((indicesKept_advanceSlot advancedOk).grows.ended held)
    exact depositsEnded_advanceSlotsAcross fulu rest held

/-- The slots before a block keep the property. -/
theorem depositsEnded_processSlotsAcross {s t : ForkedBeaconState Preset.mainnet} {slot : Slot}
    (fulu : .fusaka ≤ s.fork) (ok : processSlotsAcross config checks s slot = .ok t)
    (held : DepositsEnded s.state) : DepositsEnded t.state := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at ok
  obtain ⟨_, _, advanced⟩ := ok
  exact (depositsEnded_advanceSlotsAcross fulu advanced held).2

end LeanLh.Spec
