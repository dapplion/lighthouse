module

public import LeanLh.Spec.BidOversized
public import LeanLh.Spec.EnvelopeChecks
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.SlashValidator
public import EthLib.Base.Proofs.ByteOrder
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Containers.Misc
public import EthLib.Consensus.Proofs.Containers.State
public import EthLib.Consensus.Proofs.ForkSchedule
public import EthLib.Consensus.Proofs.Participation
public import EthLib.Consensus.Proofs.Shuffle
public import EthLib.Consensus.Proofs.ShufflePermutation
public import EthLib.Consensus.Proofs.Signing
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.AttesterSlashingEpoch
public import EthLib.Consensus.Proofs.Transition.Block
public import EthLib.Consensus.Proofs.Transition.BuilderPayments
public import EthLib.Consensus.Proofs.Transition.EffectiveKept
public import EthLib.Consensus.Proofs.Transition.EpochDecomposition
public import EthLib.Consensus.Proofs.Transition.EpochJustification
public import EthLib.Consensus.Proofs.Transition.EpochParticipation
public import EthLib.Consensus.Proofs.Transition.EpochPending
public import EthLib.Consensus.Proofs.Transition.EpochReads
public import EthLib.Consensus.Proofs.Transition.EpochUpdates
public import EthLib.Consensus.Proofs.Transition.FfgStake
public import EthLib.Consensus.Proofs.Transition.ForkBoundary
public import EthLib.Consensus.Proofs.Transition.InactivityLeakVoter
public import EthLib.Consensus.Proofs.Transition.Invariants
public import EthLib.Consensus.Proofs.Transition.Operations
public import EthLib.Consensus.Proofs.Transition.PayloadInputs
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.RegistryWrites
public import EthLib.Consensus.Proofs.Transition.Requests
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.SyncAggregate
public import EthLib.Consensus.Proofs.Transition.Totality.Bound
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.PotentialSteps
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proofs.Transition.Totality.SlashValidator
public import EthLib.Consensus.Proofs.Transition.Upgrade
public import EthLib.Consensus.Proofs.Transition.Withdrawals
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.BuilderRequests
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted
import EthLib.Consensus.Proofs.Transition.Operations
import EthLib.Consensus.Proofs.Transition.RegistryWrites

/-!
# The inputs of an envelope are kept outside the withdrawal step

`EnvelopeKept` says that the expected withdrawals and the latest bid stay the same.
It holds for each step of a block but the bid and the withdrawals, and for each step of a slot.

Source: `Refines/ExpectedWithdrawalsKept.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

variable {preset : Preset} {fork : Base.Fork} {config : Config} {checks : SignatureChecks}
  {engine : ExecutionEngine preset fork} {state after : BeaconState preset fork}
  {gloas : .glamsterdam ≤ fork}

/-- Two states with the same expected withdrawals and the same latest bid. -/
structure EnvelopeKept (state after : BeaconState preset fork) : Prop where
  expected : after.payloadExpectedWithdrawals = state.payloadExpectedWithdrawals
  bid : after.latestExecutionPayloadBid = state.latestExecutionPayloadBid

theorem EnvelopeKept.refl (state : BeaconState preset fork) : EnvelopeKept state state := ⟨rfl, rfl⟩

theorem EnvelopeKept.trans {first second third : BeaconState preset fork}
    (one : EnvelopeKept first second) (two : EnvelopeKept second third) : EnvelopeKept first third :=
  ⟨two.expected.trans one.expected, two.bid.trans one.bid⟩

theorem EnvelopeKept.of_writes (step : WritesRegistry state after) : EnvelopeKept state after :=
  step.keeps fun _ _ => ⟨rfl, rfl⟩

theorem envelopeKept_setValidatorAt {position : Nat} {validator : Validator}
    (set : state.setValidatorAt position validator = .ok after) : EnvelopeKept state after :=
  .of_writes (writesRegistry_setValidatorAt set)

theorem envelopeKept_setValidator {index : ValidatorIndex} {validator : Validator}
    (set : state.setValidator index validator = .ok after) : EnvelopeKept state after :=
  .of_writes (writesRegistry_setValidator set)

theorem envelopeKept_setBalance {index : ValidatorIndex} {balance : Gwei}
    (set : state.setBalance index balance = .ok after) : EnvelopeKept state after :=
  .of_writes (writesRegistry_setBalance set)

theorem envelopeKept_increaseBalance {index : ValidatorIndex} {delta : Gwei}
    (computed : increaseBalance state index delta = .ok after) : EnvelopeKept state after :=
  .of_writes (writesRegistry_increaseBalance computed)

theorem envelopeKept_decreaseBalance {index : ValidatorIndex} {delta : Gwei}
    (computed : decreaseBalance state index delta = .ok after) : EnvelopeKept state after :=
  .of_writes (writesRegistry_decreaseBalance computed)

theorem envelopeKept_exitQueue {exitBalance : Gwei} {exitEpoch : Epoch}
    (computed : exitEpochAndUpdateChurnAtFork config state exitBalance = .ok (after, exitEpoch)) :
    EnvelopeKept state after :=
  .of_writes (writesRegistry_exitQueue computed)

theorem envelopeKept_initiateValidatorExit {index : ValidatorIndex}
    (computed : initiateValidatorExit config state index = .ok after) :
    EnvelopeKept state after :=
  .of_writes (writesRegistry_initiateValidatorExit computed)

/-- Adding a validator keeps the inputs of a payload. -/
theorem envelopeKept_addValidatorToRegistry {pubkey : Cryptography.Bls.BLSPubkey}
    {withdrawalCredentials : Bytes32} {amount : Gwei}
    (computed : addValidatorToRegistry state pubkey withdrawalCredentials amount = .ok after) :
    EnvelopeKept state after :=
  .of_writes (writesRegistry_addValidatorToRegistry computed)

/-- Slashing a validator keeps the inputs of a payload. -/
theorem envelopeKept_slashValidator {slashedIndex : ValidatorIndex}
    {whistleblowerIndex : Option ValidatorIndex}
    (computed : slashValidator config state slashedIndex whistleblowerIndex = .ok after) :
    EnvelopeKept state after :=
  .of_writes (writesRegistry_slashValidator computed)

/-! ## Steps of an epoch -/

/-- The inputs of a payload satisfy the frame base laws of the epoch steps.

Those laws leave out a write of the mixes or of the lookahead, which would change these inputs. -/
theorem envelopeKeptLaws : EpochFrameBaseLaws (@EnvelopeKept preset fork) where
  refl := EnvelopeKept.refl
  trans := EnvelopeKept.trans
  setValidatorAt set _ _ _ _ _ := envelopeKept_setValidatorAt set
  increaseBalance := envelopeKept_increaseBalance
  decreaseBalance := envelopeKept_decreaseBalance
  initiateValidatorExit := envelopeKept_initiateValidatorExit
  eth1DataVotes _ _ := ⟨rfl, rfl⟩
  inactivityScores _ _ := ⟨rfl, rfl⟩
  slashings _ _ := ⟨rfl, rfl⟩
  historicalRoots _ _ := ⟨rfl, rfl⟩
  historicalSummaries _ _ := ⟨rfl, rfl⟩
  participationRecords _ := ⟨rfl, rfl⟩
  pendingConsolidations _ _ := ⟨rfl, rfl⟩
  syncCommittees _ _ _ := ⟨rfl, rfl⟩
  ptcWindow _ _ := ⟨rfl, rfl⟩
  addValidatorToRegistry added _ := envelopeKept_addValidatorToRegistry added
  pendingDeposits _ _ _ := ⟨rfl, rfl⟩

/-- A fold whose every step keeps the inputs of a payload keeps them. -/
theorem EnvelopeKept.foldlM {α ε : Type}
    {step : BeaconState preset fork → α → Except ε (BeaconState preset fork)}
    (kept : ∀ s x s', step s x = .ok s' → EnvelopeKept s s') {items : List α}
    (computed : items.foldlM step state = .ok after) : EnvelopeKept state after :=
  envelopeKeptLaws.foldlM kept computed

theorem envelopeKept_processDepositRequest {electra : .pectra ≤ fork}
    {request : DepositRequest}
    (computed : processDepositRequest state electra request = .ok after) :
    EnvelopeKept state after :=
  .of_writes (writesRegistry_processDepositRequest computed)

theorem envelopeKept_requestPartialWithdrawal {electra : .pectra ≤ fork}
    {index : ValidatorIndex} {validator : Validator} {amount owed : Gwei}
    (computed : requestPartialWithdrawal config state electra index validator amount owed =
      .ok after) :
    EnvelopeKept state after :=
  .of_writes (writesRegistry_requestPartialWithdrawal computed)

theorem envelopeKept_processWithdrawalRequest {electra : .pectra ≤ fork}
    {request : WithdrawalRequest}
    (computed : processWithdrawalRequest config state electra request = .ok after) :
    EnvelopeKept state after :=
  .of_writes (writesRegistry_processWithdrawalRequest computed)

theorem envelopeKept_switchToCompoundingValidator {electra : .pectra ≤ fork}
    {index : ValidatorIndex}
    (computed : switchToCompoundingValidator state electra index = .ok after) :
    EnvelopeKept state after :=
  .of_writes (writesRegistry_switchToCompoundingValidator computed)

theorem envelopeKept_queueConsolidation {electra : .pectra ≤ fork}
    {sourceIndex : ValidatorIndex} {source : Validator} {targetIndex : ValidatorIndex}
    (computed :
      queueConsolidation config state electra sourceIndex source targetIndex = .ok after) :
    EnvelopeKept state after :=
  .of_writes (writesRegistry_queueConsolidation computed)

theorem envelopeKept_processConsolidationRequest {electra : .pectra ≤ fork}
    {request : ConsolidationRequest}
    (computed : processConsolidationRequest config state electra request = .ok after) :
    EnvelopeKept state after :=
  .of_writes (writesRegistry_processConsolidationRequest computed)

/-- From Electra to Fulu, the requests of the execution layer keep the inputs of a payload. -/
theorem envelopeKept_processExecutionRequests {body : BeaconBlockBody preset fork}
    {electra : .pectra ≤ fork ∧ fork < .glamsterdam}
    (computed : processExecutionRequests config state body electra = .ok after) :
    EnvelopeKept state after :=
  .of_writes (writesRegistry_processExecutionRequests computed)

theorem envelopeKept_processBuilderDepositRequest {request : BuilderDepositRequest}
    (computed : processBuilderDepositRequest config checks state gloas request = .ok after) :
    EnvelopeKept state after := by
  unfold processBuilderDepositRequest addBuilderToRegistry at computed
  simp only [bind, Except.bind, pure, Except.pure] at computed
  repeat' split at computed
  all_goals first
    | (cases computed; done)
    | (cases computed; exact ⟨rfl, rfl⟩)

theorem envelopeKept_processBuilderExitRequest {request : BuilderExitRequest}
    (computed : processBuilderExitRequest config state gloas request = .ok after) :
    EnvelopeKept state after := by
  rcases processBuilderExitRequest_cases computed with rfl | ⟨_, _, _, _, _, exited⟩
  · exact EnvelopeKept.refl _
  · simp only [initiateBuilderExit, bind_ok_iff] at exited
    obtain ⟨_, _, _, _, set⟩ := exited
    obtain ⟨_, rfl⟩ := setBuilder_ok set
    exact ⟨rfl, rfl⟩

theorem envelopeKept_settleParentPayment
    (computed : settleParentPayment state gloas = .ok after) : EnvelopeKept state after := by
  rw [settleParentPayment_eq computed]
  exact ⟨rfl, rfl⟩

theorem envelopeKept_processProposerSlashing {slashing : ProposerSlashing}
    (computed : processProposerSlashing config checks state slashing = .ok after) :
    EnvelopeKept state after := by
  have slashed := slashValidator_of_processProposerSlashing computed
  exact envelopeKept_slashValidator slashed

theorem envelopeKept_slashIfSlashable {step next : BeaconState preset fork × Bool}
    {index : ValidatorIndex} (computed : slashIfSlashable config step index = .ok next) :
    EnvelopeKept step.1 next.1 := by
  obtain ⟨state, slashedAny⟩ := step
  obtain ⟨run, rfl⟩ := slashIfSlashable_steps computed
  exact run.result_of slashedAny (EnvelopeKept.refl _) fun _ _ slashed =>
    envelopeKept_slashValidator slashed

theorem envelopeKept_processAttesterSlashing {slashing : AttesterSlashing preset fork}
    (computed : processAttesterSlashing config checks state slashing = .ok after) :
    EnvelopeKept state after := by
  have folded := foldlM_slashIfSlashable_of_processAttesterSlashing computed
  exact foldlM_ok_invariant (fun step => EnvelopeKept state step.1)
    (fun _ _ _ before ok => before.trans (envelopeKept_slashIfSlashable ok))
    (show EnvelopeKept state (state, false).1 from EnvelopeKept.refl state) folded

theorem envelopeKept_processAttestation {attestation : Attestation preset fork}
    {parentSlot : Slot}
    (computed : processAttestation config checks state parentSlot attestation = .ok after) :
    EnvelopeKept state after := by
  by_cases altair : Fork.altair ≤ fork
  · rw [processAttestation_of_altair altair] at computed
    obtain ⟨_, _, _, raised, raisedOk, written⟩ := processAttestationAltair_writes computed
    have last : EnvelopeKept raised after := by
      rw [written]
      exact ⟨rfl, rfl⟩
    have flags : ∀ (current : Bool) (participation : EpochParticipation preset fork),
        EnvelopeKept state (setEpochParticipation state current participation) := by
      intro current participation
      unfold setEpochParticipation
      split <;> exact ⟨rfl, rfl⟩
    exact (flags _ _).trans ((envelopeKept_increaseBalance raisedOk).trans last)
  obtain ⟨_, _, _, _, _, recorded, _⟩ :=
    processAttestation_records (Nat.lt_of_not_le altair) computed
  have kept := recordPendingAttestation_ok recorded
  split at kept <;>
  · obtain ⟨_, rest⟩ := kept
    rw [← rest]
    exact ⟨rfl, rfl⟩

/-- A deposit keeps the inputs of a payload. -/
theorem envelopeKept_processDeposit {before : fork < .hegota} {deposit : Deposit}
    (computed : processDeposit config checks before state deposit = .ok after) :
    EnvelopeKept state after :=
  .of_writes (writesRegistry_processDeposit computed)

/-- The operations of a block keep the inputs of a payload, at every fork. -/
theorem envelopeKept_processOperations {body : BeaconBlockBody preset fork} {parentSlot : Slot}
    (computed : processOperations config checks state body parentSlot = .ok after) :
    EnvelopeKept state after := by
  obtain ⟨_, _, _, proposersOk, attestersOk, attestedOk, rest⟩ :=
    processOperations_folds_of EnvelopeKept EnvelopeKept.refl (fun one two => one.trans two)
      (fun ok => envelopeKept_processDeposit ok)
      (fun ok => envelopeKeptLaws.processVoluntaryExit ok)
      (fun ok => envelopeKeptLaws.processBlsToExecutionChange ok)
      (fun ok => envelopeKept_processExecutionRequests ok) computed
  exact (EnvelopeKept.foldlM (fun _ _ _ ok => envelopeKept_processProposerSlashing ok)
      proposersOk).trans <|
    (EnvelopeKept.foldlM (fun _ _ _ ok => envelopeKept_processAttesterSlashing ok)
      attestersOk).trans <|
    (EnvelopeKept.foldlM (fun _ _ _ ok => envelopeKept_processAttestation ok)
      attestedOk).trans rest

/-- The vote on the deposit contract keeps the inputs of a payload. -/
theorem envelopeKept_processEth1Data {before : fork < .hegota}
    {body : BeaconBlockBody preset fork}
    (computed : processEth1Data before state body = .ok after) : EnvelopeKept state after := by
  obtain ⟨_, _, rest⟩ := processEth1Data_eq computed
  rw [← rest]
  exact ⟨rfl, rfl⟩

/-! ## A block from Gloas -/

theorem envelopeKept_processParentExecutionPayload {body : BeaconBlockBody preset fork}
    (computed : processParentExecutionPayload config checks state gloas body = .ok after) :
    EnvelopeKept state after := by
  rcases processParentExecutionPayload_ok computed with ⟨-, -, rfl⟩ |
    ⟨-, _, _, _, _, _, exited, bits, settledOk, depositsOk, withdrawalsOk, consolidationsOk, buildersOk,
      exitsOk, -, rfl⟩
  · exact EnvelopeKept.refl _
  · have kept : EnvelopeKept state exited := (envelopeKept_settleParentPayment settledOk).trans <|
      (EnvelopeKept.foldlM (fun _ _ _ ok => envelopeKept_processDepositRequest ok) depositsOk).trans <|
      (EnvelopeKept.foldlM (fun _ _ _ ok => envelopeKept_processWithdrawalRequest ok) withdrawalsOk).trans <|
      (EnvelopeKept.foldlM (fun _ _ _ ok => envelopeKept_processConsolidationRequest ok)
        consolidationsOk).trans <|
      (EnvelopeKept.foldlM (fun _ _ _ ok => envelopeKept_processBuilderDepositRequest ok) buildersOk).trans <|
      EnvelopeKept.foldlM (fun _ _ _ ok => envelopeKept_processBuilderExitRequest ok) exitsOk
    exact ⟨kept.expected, kept.bid⟩

theorem envelopeKept_processBlockHeader {block : BeaconBlock preset fork}
    (computed : processBlockHeader state block = .ok after) : EnvelopeKept state after := by
  obtain ⟨_, _, rfl⟩ := processBlockHeader_eq computed
  exact ⟨rfl, rfl⟩

theorem envelopeKept_processRandao {body : BeaconBlockBody preset fork}
    (computed : processRandao config checks state body = .ok after) : EnvelopeKept state after := by
  obtain ⟨_, rfl⟩ := processRandao_eq computed
  exact ⟨rfl, rfl⟩

theorem processExecutionPayloadBid_expected {signed : SignedExecutionPayloadBid preset fork}
    (computed : processExecutionPayloadBid config checks state gloas signed = .ok after) :
    after.payloadExpectedWithdrawals = state.payloadExpectedWithdrawals := by
  obtain ⟨_, recorded, recordedOk, rfl⟩ := processExecutionPayloadBid_ok computed
  by_cases paid : 0 < signed.message.value
  · obtain ⟨_, _, _, _, rfl⟩ := recordBidPayment_of_pos paid recordedOk
    rfl
  · simp only [recordBidPayment, paid, ↓reduceIte, pure, Except.pure, Except.ok.injEq]
      at recordedOk
    subst recordedOk
    rfl

/-- The steps of a Gloas block other than the withdrawal step keep the expected withdrawals. -/
theorem processBlock_expectedKept (gloas : .glamsterdam ≤ fork) {block : BeaconBlock preset fork}
    (computed : processBlock config checks engine state block = .ok after) :
    ∃ parented headed withdrawn, ∃ payload,
      processParentExecutionPayload config checks state gloas block.body = .ok parented ∧
      processBlockHeader parented block = .ok headed ∧
      processWithdrawals headed (Nat.le_trans (by decide) gloas) payload = .ok withdrawn ∧
      EnvelopeKept state headed ∧
      after.payloadExpectedWithdrawals = withdrawn.payloadExpectedWithdrawals := by
  obtain ⟨parented, headed, withdrawn, bidded, revealed, voted, operated, payload, parentOk, headedOk,
    withdrawnOk, biddedOk, revealedOk, votedOk, kept, operatedOk, synced⟩ :=
    processBlock_gloas_ok gloas computed
  have voting : EnvelopeKept revealed voted := by
    by_cases before : fork < .hegota
    · exact envelopeKept_processEth1Data (votedOk before)
    · rw [kept (Nat.le_of_not_lt before)]
      exact EnvelopeKept.refl _
  exact ⟨parented, headed, withdrawn, payload, parentOk, headedOk, withdrawnOk,
    (envelopeKept_processParentExecutionPayload parentOk).trans (envelopeKept_processBlockHeader headedOk),
    ((envelopeKept_processRandao revealedOk).trans <| voting.trans <|
      (envelopeKept_processOperations operatedOk).trans <|
      envelopeKeptLaws.processSyncAggregate synced).expected.trans
      (processExecutionPayloadBid_expected biddedOk)⟩

/-- A Gloas block keeps the bound of 16 expected withdrawals on a mainnet state. -/
theorem processBlock_keeps_expected_size {fork : Fork} {config : Config} {checks : SignatureChecks}
    {engine : ExecutionEngine Preset.mainnet fork} {state after : BeaconState Preset.mainnet fork}
    (gloas : .glamsterdam ≤ fork) {block : BeaconBlock Preset.mainnet fork}
    (bounded : (state.payloadExpectedWithdrawals gloas).data.size ≤ 16)
    (computed : processBlock config checks engine state block = .ok after) :
    (after.payloadExpectedWithdrawals gloas).data.size ≤ 16 := by
  obtain ⟨_, headed, withdrawn, _, -, -, withdrawnOk, before, rest⟩ := processBlock_expectedKept gloas computed
  have start : headed.payloadExpectedWithdrawals = state.payloadExpectedWithdrawals := before.expected
  have finish : after.payloadExpectedWithdrawals = withdrawn.payloadExpectedWithdrawals := rest
  rw [finish]
  exact processWithdrawals_keeps_expected_size gloas (start ▸ bounded) withdrawnOk

/-- After a Gloas block on a mainnet state, the two bounds the envelope check assumes of the state hold. -/
theorem processBlock_envelope_bounds {fork : Fork} {config : Config} {checks : SignatureChecks}
    {engine : ExecutionEngine Preset.mainnet fork} {state after : BeaconState Preset.mainnet fork}
    (gloas : .glamsterdam ≤ fork) {block : BeaconBlock Preset.mainnet fork}
    (valid : config.blobScheduleValid Preset.mainnet = true)
    (electra : config.MAX_BLOBS_PER_BLOCK_ELECTRA ≤ Preset.mainnet.MAX_BLOB_COMMITMENTS_PER_BLOCK)
    (bounded : (state.payloadExpectedWithdrawals gloas).data.size ≤ 16)
    (computed : processBlock config checks engine state block = .ok after) :
    (after.payloadExpectedWithdrawals gloas).data.size ≤ 16 ∧
      (after.latestExecutionPayloadBid gloas).blobKzgCommitments.data.size ≤
        Preset.mainnet.MAX_BLOB_COMMITMENTS_PER_BLOCK.toNat :=
  ⟨processBlock_keeps_expected_size gloas bounded computed,
    Nat.le_trans (processBlock_commitments gloas computed)
      (UInt64.le_iff_toNat_le.mp (blob_limit_le valid electra _))⟩

/-! ## Slots -/

theorem envelopeKept_epochEdge {config : Config} {checks : SignatureChecks}
    {stage : EpochStage} {s t : BeaconState preset fork}
    (edge : EpochStage.Edge config checks stage s t) :
    EnvelopeKept s t := by
  cases stage <;> simp only [EpochStage.Edge] at edge
  case randaoReset =>
    obtain ⟨_, _, _, _, _, _, rfl⟩ := processRandaoMixesReset_eq edge
    exact ⟨rfl, rfl⟩
  case proposerLookahead =>
    split at edge
    · simp only [processProposerLookahead, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at edge
      obtain ⟨_, _, _, _, rfl⟩ := edge
      exact ⟨rfl, rfl⟩
    · exact edge ▸ EnvelopeKept.refl _
  case justification =>
    rw [processJustificationAndFinalization_eq edge]
    exact ⟨rfl, rfl⟩
  case rewards => exact envelopeKeptLaws.processRewardsAndPenalties edge
  case registry => exact envelopeKeptLaws.processRegistryUpdates edge
  case slashings => exact envelopeKeptLaws.processSlashings edge
  case effectiveBalances => exact envelopeKeptLaws.processEffectiveBalanceUpdates edge
  case slashingsReset => exact envelopeKeptLaws.processSlashingsReset edge
  case payments =>
    split at edge
    · rw [processBuilderPendingPayments_eq edge]
      exact ⟨rfl, rfl⟩
    · exact edge ▸ EnvelopeKept.refl _
  case history =>
    split at edge
    · exact envelopeKeptLaws.processHistoricalSummariesUpdate edge
    · exact envelopeKeptLaws.processHistoricalRootsUpdate edge
  case participation =>
    split at edge
    · subst edge
      exact ⟨rfl, rfl⟩
    · exact envelopeKeptLaws.processParticipationRecordUpdates edge
  all_goals
    split at edge
    · first
        | exact envelopeKeptLaws.processInactivityUpdates edge
        | exact envelopeKeptLaws.processEth1DataReset edge
        | exact envelopeKeptLaws.processPendingDeposits edge
        | exact envelopeKeptLaws.processPendingConsolidations edge
        | exact envelopeKeptLaws.processSyncCommitteeUpdates edge
        | exact envelopeKeptLaws.processPtcWindow edge
    · exact edge ▸ EnvelopeKept.refl _

theorem envelopeKept_processEpoch (computed : processEpoch config checks state = .ok after) :
    EnvelopeKept state after :=
  (processEpoch_trace computed).transport EnvelopeKept EnvelopeKept.refl (fun one two => one.trans two)
    fun _ _ _ _ ok => envelopeKept_epochEdge (EpochStage.action_cases.mp ok)

theorem envelopeKept_advanceSlot (computed : advanceSlot config checks state = .ok after) :
    EnvelopeKept state after := by
  obtain ⟨run, rfl⟩ := advanceSlot_steps computed
  obtain ⟨_, cachedEq⟩ := processSlot_ok run.cachedOk
  have cached : EnvelopeKept state run.cached := by rw [cachedEq]; exact ⟨rfl, rfl⟩
  have epoched : EnvelopeKept run.cached run.epoched := by
    obtain ⟨-, epochedOk⟩ | ⟨-, same⟩ := epochIfLast_cases run.epochedOk
    · exact envelopeKept_processEpoch epochedOk
    · rw [same]
      exact EnvelopeKept.refl _
  exact ⟨(cached.trans epoched).expected, (cached.trans epoched).bid⟩

theorem envelopeKept_advanceSlots {count : Nat} :
    ∀ {state after : BeaconState preset fork}, advanceSlots config checks count state = .ok after →
      EnvelopeKept state after := by
  induction count with
  | zero =>
    intro state after computed
    simp only [advanceSlots, pure, Except.pure, Except.ok.injEq] at computed
    rw [← computed]
    exact EnvelopeKept.refl _
  | succ count step =>
    intro state after computed
    simp only [advanceSlots, bind_ok_iff] at computed
    obtain ⟨next, advanced, rest⟩ := computed
    exact (envelopeKept_advanceSlot advanced).trans (step rest)

/-- Advancing the slots keeps the expected withdrawals and the latest bid. -/
theorem envelopeKept_processSlots {slot : Slot} (computed : processSlots config checks state slot = .ok after) :
    EnvelopeKept state after := by
  simp only [processSlots, bind_ok_iff] at computed
  obtain ⟨-, -, advanced⟩ := computed
  exact envelopeKept_advanceSlots advanced

/-- Advancing the slots and then applying a Gloas block keeps the bound of 16 expected withdrawals. -/
theorem slots_then_block_keep_expected_size {fork : Fork} {config : Config} {checks : SignatureChecks}
    {engine : ExecutionEngine Preset.mainnet fork} {state advanced after : BeaconState Preset.mainnet fork}
    (gloas : .glamsterdam ≤ fork) {slot : Slot} {block : BeaconBlock Preset.mainnet fork}
    (bounded : (state.payloadExpectedWithdrawals gloas).data.size ≤ 16)
    (slots : processSlots config checks state slot = .ok advanced)
    (computed : processBlock config checks engine advanced block = .ok after) :
    (after.payloadExpectedWithdrawals gloas).data.size ≤ 16 := by
  have kept : advanced.payloadExpectedWithdrawals = state.payloadExpectedWithdrawals :=
    (envelopeKept_processSlots slots).expected
  exact processBlock_keeps_expected_size gloas (kept ▸ bounded) computed

/-- Advancing the slots keeps the two bounds the envelope check assumes of the state. -/
theorem processSlots_envelope_bounds {fork : Fork} {config : Config} {checks : SignatureChecks}
    {state after : BeaconState Preset.mainnet fork} (gloas : .glamsterdam ≤ fork) {slot : Slot}
    (bounded : (state.payloadExpectedWithdrawals gloas).data.size ≤ 16 ∧
      (state.latestExecutionPayloadBid gloas).blobKzgCommitments.data.size ≤
        Preset.mainnet.MAX_BLOB_COMMITMENTS_PER_BLOCK.toNat)
    (computed : processSlots config checks state slot = .ok after) :
    (after.payloadExpectedWithdrawals gloas).data.size ≤ 16 ∧
      (after.latestExecutionPayloadBid gloas).blobKzgCommitments.data.size ≤
        Preset.mainnet.MAX_BLOB_COMMITMENTS_PER_BLOCK.toNat := by
  have kept := envelopeKept_processSlots computed
  rw [kept.expected, kept.bid]
  exact bounded

/-- The upgrade to Gloas starts with no expected withdrawals and a latest bid with no blobs. -/
theorem upgradeToGloas_envelope_bounds {pre : BeaconState preset .fusaka} {after : BeaconState preset .glamsterdam}
    (computed : upgradeToGloas config checks pre = .ok after) :
    (after.payloadExpectedWithdrawals (by decide)).data = #[] ∧
      (after.latestExecutionPayloadBid (by decide)).blobKzgCommitments.data = #[] := by
  unfold upgradeToGloas at computed
  obtain ⟨root, -, rest⟩ := bind_ok_iff.mp computed
  obtain ⟨window, -, onboarded⟩ := bind_ok_iff.mp rest
  obtain ⟨⟨builders, pending, rfl⟩, -⟩ := onboardBuildersFromPendingDeposits_spec onboarded
  exact ⟨rfl, rfl⟩

/-- The upgrade to Heze keeps the expected withdrawals and the blob commitments of the latest bid. -/
theorem upgradeToHeze_envelope_lists {pre : BeaconState preset .glamsterdam} {after : BeaconState preset .hegota}
    (computed : upgradeToHeze config pre = .ok after) :
    (after.payloadExpectedWithdrawals (by decide)).data = (pre.payloadExpectedWithdrawals (by decide)).data ∧
      (after.latestExecutionPayloadBid (by decide)).blobKzgCommitments.data =
        (pre.latestExecutionPayloadBid (by decide)).blobKzgCommitments.data := by
  simp only [upgradeToHeze, pure, Except.pure, Except.ok.injEq] at computed
  subst computed
  exact ⟨rfl, rfl⟩

end LeanLh.Spec
