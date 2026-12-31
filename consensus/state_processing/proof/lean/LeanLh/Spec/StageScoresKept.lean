module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.HeaderFrame
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.SlashValidator
public import LeanLh.Spec.TargetKept
public import EthLib.Base.Proofs.ByteOrder
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Containers.Bid
public import EthLib.Consensus.Proofs.Containers.Misc
public import EthLib.Consensus.Proofs.Containers.State
public import EthLib.Consensus.Proofs.ForkSchedule
public import EthLib.Consensus.Proofs.Participation
public import EthLib.Consensus.Proofs.Shuffle
public import EthLib.Consensus.Proofs.ShufflePermutation
public import EthLib.Consensus.Proofs.Signing
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.AttesterSlashingEpoch
public import EthLib.Consensus.Proofs.Transition.BalanceNotRaisedBlock
public import EthLib.Consensus.Proofs.Transition.Block
public import EthLib.Consensus.Proofs.Transition.BlockLedger
public import EthLib.Consensus.Proofs.Transition.BuilderDebtWithdrawals
public import EthLib.Consensus.Proofs.Transition.BuilderPayments
public import EthLib.Consensus.Proofs.Transition.BuilderRequests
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
public import EthLib.Consensus.Proofs.Transition.ParticipationFrames
public import EthLib.Consensus.Proofs.Transition.PayloadInputs
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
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
public import EthLib.Consensus.Proofs.Transition.Totality.SupplyBlock
public import EthLib.Consensus.Proofs.Transition.Upgrade
public import EthLib.Consensus.Proofs.Transition.Withdrawals
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.BuilderRequests
public import EthLib.Consensus.Transition.ParentPayload
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# The slashed balances and the inactivity scores across the Gloas payload stage

The payload of the parent can start exits, so the registry changes before the operations.
`ScoresKept` states that the slashed balances and the inactivity scores stay the same.

Source: `Refines/StageScoresKept.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

variable {fork : Fork}

def ScoresKept (s t : BeaconState Preset.mainnet fork) : Prop :=
  t.slashings = s.slashings ∧ t.inactivityScores = s.inactivityScores

theorem ScoresKept.refl (s : BeaconState Preset.mainnet fork) : ScoresKept s s := ⟨rfl, rfl⟩

theorem ScoresKept.trans {a b c : BeaconState Preset.mainnet fork} (one : ScoresKept a b) (two : ScoresKept b c) :
    ScoresKept a c :=
  ⟨two.1.trans one.1, two.2.trans one.2⟩

theorem ScoresKept.foldlM {α ε : Type} {step : BeaconState Preset.mainnet fork → α → Except ε _}
    {first second : BeaconState Preset.mainnet fork}
    (each : ∀ a x b, step a x = .ok b → ScoresKept a b) {items : List α}
    (computed : items.foldlM step first = .ok second) : ScoresKept first second :=
  foldlM_ok_rel ScoresKept ScoresKept.refl ScoresKept.trans each computed

theorem scoresKept_exit {config : Config} {s t : BeaconState Preset.mainnet fork} {i : ValidatorIndex}
    (ok : initiateValidatorExit config s i = .ok t) : ScoresKept s t := by
  obtain ⟨_, _, ⟨_, rfl⟩ | ⟨_, _, _, _, queue, _, set⟩⟩ := initiateValidatorExit_ok ok
  · exact ScoresKept.refl _
  · obtain ⟨_, _, rfl⟩ := exitEpochAndUpdateChurnAtFork_eq queue
    obtain ⟨_, rfl⟩ := setValidator_ok set
    exact ⟨rfl, rfl⟩

theorem scoresKept_depositRequest {s t : BeaconState Preset.mainnet fork} {electra : .pectra ≤ fork}
    {request : DepositRequest} (ok : processDepositRequest s electra request = .ok t) : ScoresKept s t := by
  unfold processDepositRequest liftAccessor addPendingDeposit at ok
  simp only [bind_ok_iff, mapError_ok_iff, pure, Except.pure, Except.ok.injEq] at ok
  obtain ⟨a, -, rfl⟩ := ok
  show ScoresKept s (recordDepositRequestsStart s request.index)
  unfold recordDepositRequestsStart
  repeat' split
  all_goals exact ⟨rfl, rfl⟩

theorem scoresKept_withdrawalRequest {config : Config} {s t : BeaconState Preset.mainnet fork}
    {electra : .pectra ≤ fork} {request : WithdrawalRequest}
    (ok : processWithdrawalRequest config s electra request = .ok t) : ScoresKept s t := by
  unfold processWithdrawalRequest at ok
  simp only [bind, Except.bind, pure, Except.pure] at ok
  repeat' split at ok
  all_goals try first
    | (cases ok; exact ⟨rfl, rfl⟩)
    | cases ok
  · exact scoresKept_exit (liftAccessor_ok.mp ok)
  · simp only [requestPartialWithdrawal, bind_ok_iff, liftAccessor_ok, pure, Except.pure] at ok
    obtain ⟨_, _, _, _, ok⟩ := ok
    split at ok
    · simp only [bind_ok_iff, liftAccessor_ok, Except.ok.injEq] at ok
      obtain ⟨⟨_, _⟩, churned, _, _, pending, appended, rfl⟩ := ok
      obtain ⟨run, ⟨⟩⟩ := computeExitEpochAndUpdateChurn_steps churned
      exact ⟨rfl, rfl⟩
    · cases ok
      exact ⟨rfl, rfl⟩

theorem scoresKept_consolidationRequest {config : Config} {s t : BeaconState Preset.mainnet fork}
    {electra : .pectra ≤ fork} {request : ConsolidationRequest}
    (ok : processConsolidationRequest config s electra request = .ok t) : ScoresKept s t := by
  unfold processConsolidationRequest at ok
  simp only [bind, Except.bind, pure, Except.pure] at ok
  repeat' split at ok
  all_goals try first
    | (cases ok; exact ⟨rfl, rfl⟩)
    | cases ok
  · have ok := liftAccessor_ok.mp ok
    obtain ⟨run, rfl⟩ := switchToCompoundingValidator_steps ok
    obtain ⟨_, switched⟩ := setValidator_ok run.switchedOk
    obtain ⟨_, queued⟩ := queueExcessActiveBalance_writes run.queuedOk
    rw [SwitchToCompoundingValidatorRun.result, queued, switched]
    exact ⟨rfl, rfl⟩
  · obtain ⟨run, rfl⟩ := queueConsolidation_steps ok
    obtain ⟨_, written⟩ := setValidator_ok run.writtenOk
    show ScoresKept s run.written
    rw [written]
    exact ⟨rfl, rfl⟩

theorem scoresKept_parentPayload {config : Config} {checks : SignatureChecks}
    {s t : BeaconState Preset.mainnet fork} {gloas : .glamsterdam ≤ fork} {body : BeaconBlockBody Preset.mainnet fork}
    (ok : processParentExecutionPayload config checks s gloas body = .ok t) : ScoresKept s t := by
  rcases processParentExecutionPayload_ok ok with ⟨-, -, rfl⟩ |
    ⟨-, settled, _, _, _, _, _, _, hs, hd, hw, hc, hb, he, -, rfl⟩
  · exact ScoresKept.refl _
  have settle : ScoresKept s settled := by
    rw [settleParentPayment_eq hs]
    exact ⟨rfl, rfl⟩
  exact settle.trans <|
    (ScoresKept.foldlM (fun _ _ _ ok => scoresKept_depositRequest ok) hd).trans <|
    (ScoresKept.foldlM (fun _ _ _ ok => scoresKept_withdrawalRequest ok) hw).trans <|
    (ScoresKept.foldlM (fun _ _ _ ok => scoresKept_consolidationRequest ok) hc).trans <|
    (ScoresKept.foldlM (fun _ _ _ ok => by
      obtain ⟨_, rfl⟩ := processBuilderDepositRequest_builders ok
      exact ⟨rfl, rfl⟩) hb).trans <|
    (ScoresKept.foldlM (fun _ _ _ ok => by
      obtain ⟨_, rfl⟩ := processBuilderExitRequest_builders ok
      exact ⟨rfl, rfl⟩) he).trans ⟨rfl, rfl⟩

theorem scoresKept_parentPayloadAt {config : Config} {checks : SignatureChecks}
    {s t : BeaconState Preset.mainnet fork} {gloas : .glamsterdam ≤ fork} {body : BeaconBlockBody Preset.mainnet fork}
    {parentSlot : Consensus.Slot}
    (ok : processParentExecutionPayloadAt config checks s gloas body parentSlot = .ok t) : ScoresKept s t := by
  have run := (processParentExecutionPayloadAt_ok ok { s.latestBlockHeader with slot := parentSlot } rfl).1
  have kept := scoresKept_parentPayload run
  exact ⟨kept.1, kept.2⟩

theorem scoresKept_withdrawals {s t : BeaconState Preset.mainnet fork} {capella : .shapella ≤ fork}
    {payload : Until .glamsterdam fork (ExecutionPayload Preset.mainnet fork)}
    (computed : processWithdrawals s capella payload = .ok t) : ScoresKept s t := by
  have withdraw {a b : BeaconState Preset.mainnet fork} {w : Withdrawal} (applied : applyWithdrawal a w = .ok b) :
      ScoresKept a b := by
    have shape := applyWithdrawal_eq applied
    exact ⟨by rw [shape], by rw [shape]⟩
  have expected {a b : BeaconState Preset.mainnet fork} {expected : ExpectedWithdrawals}
      (applied : applyExpectedWithdrawals a capella expected = .ok b) : ScoresKept a b := by
    apply applyExpectedWithdrawals_of_setters ScoresKept ScoresKept.refl
      (fun one two => one.trans two) withdraw _ _ _ _ _ _ applied
    all_goals exact fun _ _ => ⟨rfl, rfl⟩
  exact processWithdrawals_of ScoresKept (ScoresKept.refl _) (fun _ => expected) computed

theorem scoresKept_blockExecution {config : Config} {checks : SignatureChecks}
    {engine : ExecutionEngine Preset.mainnet fork} {s t : BeaconState Preset.mainnet fork}
    {body : BeaconBlockBody Preset.mainnet fork} {bellatrix : .bellatrix ≤ fork}
    (computed : processBlockExecution config checks engine s body bellatrix = .ok t) : ScoresKept s t :=
  processBlockExecution_of_writes ScoresKept (ScoresKept.refl _) (fun one two => one.trans two)
    scoresKept_withdrawals (fun _ _ => ⟨rfl, rfl⟩) computed

end LeanLh.Spec
