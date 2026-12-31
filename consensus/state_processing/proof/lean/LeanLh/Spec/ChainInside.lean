module

public import LeanLh.Spec.AttestationApplied
public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.AttesterSlashings
public import LeanLh.Spec.ChainKept
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.EpochNeedsBefore
public import LeanLh.Spec.EpochTargetBefore
public import LeanLh.Spec.HeaderFrame
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.Loop
public import LeanLh.Spec.PendingSum
public import LeanLh.Spec.PtcWindowInside
public import LeanLh.Spec.PtcWindowKept
public import LeanLh.Spec.QueuesFitWalk
public import LeanLh.Spec.RequestsTotal
public import LeanLh.Spec.SlashValidator
public import LeanLh.Spec.StageScoresKept
public import LeanLh.Spec.TargetKept
public import LeanLh.Spec.TargetTotal
public import LeanLh.Spec.TransitionFirst
public import EthLib.Base.Proofs.ByteOrder
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Containers.Bid
public import EthLib.Consensus.Proofs.Containers.Builder
public import EthLib.Consensus.Proofs.Containers.Misc
public import EthLib.Consensus.Proofs.Containers.State
public import EthLib.Consensus.Proofs.ForkSchedule
public import EthLib.Consensus.Proofs.Participation
public import EthLib.Consensus.Proofs.PayloadTimeliness
public import EthLib.Consensus.Proofs.Shuffle
public import EthLib.Consensus.Proofs.ShufflePermutation
public import EthLib.Consensus.Proofs.Signing
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.AttesterSlashingEpoch
public import EthLib.Consensus.Proofs.Transition.BalanceNotRaised
public import EthLib.Consensus.Proofs.Transition.BalanceNotRaisedBlock
public import EthLib.Consensus.Proofs.Transition.Block
public import EthLib.Consensus.Proofs.Transition.BlockLedger
public import EthLib.Consensus.Proofs.Transition.BuilderDebtWithdrawals
public import EthLib.Consensus.Proofs.Transition.BuilderPayments
public import EthLib.Consensus.Proofs.Transition.BuilderRequests
public import EthLib.Consensus.Proofs.Transition.ChainRoots
public import EthLib.Consensus.Proofs.Transition.EffectiveKept
public import EthLib.Consensus.Proofs.Transition.EpochDecomposition
public import EthLib.Consensus.Proofs.Transition.EpochJustification
public import EthLib.Consensus.Proofs.Transition.EpochParticipation
public import EthLib.Consensus.Proofs.Transition.EpochPending
public import EthLib.Consensus.Proofs.Transition.EpochReads
public import EthLib.Consensus.Proofs.Transition.EpochRewards
public import EthLib.Consensus.Proofs.Transition.EpochUpdates
public import EthLib.Consensus.Proofs.Transition.FfgStake
public import EthLib.Consensus.Proofs.Transition.ForkBoundary
public import EthLib.Consensus.Proofs.Transition.InactivityLeakVoter
public import EthLib.Consensus.Proofs.Transition.Invariants
public import EthLib.Consensus.Proofs.Transition.Operations
public import EthLib.Consensus.Proofs.Transition.PartialWithdrawalQueue
public import EthLib.Consensus.Proofs.Transition.ParticipationFrames
public import EthLib.Consensus.Proofs.Transition.PayloadInputs
public import EthLib.Consensus.Proofs.Transition.ProposerLookahead
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.Requests
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.SlashingsHistory
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.SyncAggregate
public import EthLib.Consensus.Proofs.Transition.Totality.Bound
public import EthLib.Consensus.Proofs.Transition.Totality.ChainBlock
public import EthLib.Consensus.Proofs.Transition.Totality.ChainRun
public import EthLib.Consensus.Proofs.Transition.Totality.EpochBounds
public import EthLib.Consensus.Proofs.Transition.Totality.ExitsBlock
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.PendingDeposits
public import EthLib.Consensus.Proofs.Transition.Totality.PotentialSteps
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryElectra
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoad
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadChain
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proofs.Transition.Totality.Shape
public import EthLib.Consensus.Proofs.Transition.Totality.SlashValidator
public import EthLib.Consensus.Proofs.Transition.Totality.SlashedBlock
public import EthLib.Consensus.Proofs.Transition.Totality.Supply
public import EthLib.Consensus.Proofs.Transition.Totality.SupplyBlock
public import EthLib.Consensus.Proofs.Transition.Upgrade
public import EthLib.Consensus.Proofs.Transition.ValidatorCaps
public import EthLib.Consensus.Proofs.Transition.Withdrawals
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.BuilderRequests
public import EthLib.Consensus.Transition.ForkBoundary
public import EthLib.Consensus.Transition.ParentPayload
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted
import all EthLib.Consensus.Proofs.Transition.Totality.SupplyBlock
import all EthLib.Consensus.Proofs.Transition.Totality.ExitsBlock
import all EthLib.Consensus.Proofs.Transition.Totality.SlashedBlock
import all EthLib.Consensus.Proofs.Transition.Totality.ChainBlock
import all EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock

/-!
# EthLib's chain bounds at a state inside a block

EthLib proves that a block keeps the bounds of a chain, with one relation per bound and one lemma per operation.
Those lemmas are private to EthLib, hence the `import all`.
This file chains them up to a state inside a block, where EthLib stops at the end of the block.
The spec's arithmetic then succeeds at that state.

Source: `Refines/ChainInside.lean` of the Silver proof.
-/

public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

variable {config : Config} {fork : Fork}

/-- EthLib's facts of a chain at the state a block starts from, after the slots before it. -/
structure ChainAt (config : Config) (frame : ChainFrame) (spent : ChainSpend)
    (st : BeaconState Preset.mainnet fork) : Prop where
  conditions : ChainConditions Preset.mainnet config (frame.start.spend spent) (frame.step.spend spent) frame.budget
    frame.epochs frame.lastEpoch
  fits : frame.startEpoch + frame.epochs ≤ frame.lastEpoch
  covers : (frame.step.spend spent).Covers Preset.mainnet frame.limits (frame.start.spend spent) frame.budget
    frame.epochs
  counted : ∃ blocks, ChainHolds config (frame.start.spend spent) (frame.step.spend spent) frame.budget
    frame.startEpoch blocks st ∧ blocks + 1 ≤ Preset.mainnet.chainBlocks frame.epochs
  le : (getCurrentEpoch st).toNat - frame.startEpoch ≤ frame.epochs
  period : frame.lastEpoch + config.SHARD_COMMITTEE_PERIOD.toNat < 2 ^ 64

/-! ## The relations of one step -/

/-- A step keeps the registry size, the effective balances, the frame and the proposer lookahead.

It keeps EthLib's exit bounds from `st`, and spends at most `cost` of their budget. -/
private structure Moved (config : Config) (st : BeaconState Preset.mainnet fork) (cost : Nat)
    (a b : BeaconState Preset.mainnet fork) : Prop where
  size : b.validators.data.size = a.validators.data.size
  kept : EffectiveKept a b
  frame : Frame a b
  lookahead : b.proposerLookahead = a.proposerLookahead
  moves : ∀ ceiling, Moves config st ceiling cost a b

private theorem Moved.refl (st a : BeaconState Preset.mainnet fork) : Moved config st 0 a a :=
  ⟨rfl, EffectiveKept.refl a, Frame.refl a, rfl, fun _ => Moves.refl a⟩

private theorem Moved.trans {st a b c : BeaconState Preset.mainnet fork} {one two : Nat}
    (first : Moved config st one a b) (second : Moved config st two b c) : Moved config st (one + two) a c :=
  ⟨second.size.trans first.size, EffectiveKept.trans first.kept second.kept (Nat.le_of_eq first.size.symm),
    first.frame.trans second.frame, second.lookahead.trans first.lookahead,
    fun ceiling => (first.moves ceiling).trans (second.moves ceiling)⟩

private theorem Moved.step {st a b c : BeaconState Preset.mainnet fork} {cost : Nat}
    (first : Moved config st cost a b) (second : Moved config st 0 b c) : Moved config st cost a c := by
  simpa using first.trans second

private theorem Moved.mono {st a b : BeaconState Preset.mainnet fork} {small large : Nat}
    (moved : Moved config st small a b) (le : small ≤ large) : Moved config st large a b :=
  { moved with moves := fun ceiling => (moved.moves ceiling).mono le }

private theorem Moved.foldlM {α ε : Type} {st : BeaconState Preset.mainnet fork}
    {step : BeaconState Preset.mainnet fork → α → Except ε _}
    (each : ∀ a x b, step a x = .ok b → Moved config st 0 a b) {items : List α}
    {a b : BeaconState Preset.mainnet fork} (computed : items.foldlM step a = .ok b) : Moved config st 0 a b :=
  foldlM_ok_rel (Moved config st 0) (Moved.refl st) (fun one two => by simpa using one.trans two) each computed

/-- A step raises the supply by at most `amount`, beyond the whistleblower share.

It raises the slashed balances by at most the largest effective balance for each of `names` validators. -/
private structure Raised (names amount : Nat) (a b : BeaconState Preset.mainnet fork) : Prop where
  rise : Rise amount a b
  slashed : Bounded a → Bounded b ∧
    slashedBalanceSum b ≤ slashedBalanceSum a + names * Preset.mainnet.largestEffectiveBalance

private theorem Raised.refl (a : BeaconState Preset.mainnet fork) : Raised 0 0 a a :=
  ⟨Rise.refl a, fun bounded => ⟨bounded, by omega⟩⟩

private theorem Raised.trans {a b c : BeaconState Preset.mainnet fork} {n m x y : Nat}
    (first : Raised n x a b) (second : Raised m y b c) : Raised (n + m) (x + y) a c :=
  ⟨first.rise.trans second.rise, fun bounded => by
    obtain ⟨middle, one⟩ := first.slashed bounded
    obtain ⟨last, two⟩ := second.slashed middle
    refine ⟨last, ?_⟩
    rw [Nat.add_mul]
    omega⟩

private theorem Raised.step {a b c : BeaconState Preset.mainnet fork} {n x : Nat}
    (first : Raised n x a b) (second : Raised 0 0 b c) : Raised n x a c := by
  simpa using first.trans second

private theorem Raised.mono {a b : BeaconState Preset.mainnet fork} {n m x : Nat} (raised : Raised n x a b)
    (le : n ≤ m) : Raised m x a b :=
  ⟨raised.rise, fun bounded => by
    obtain ⟨after, slashed⟩ := raised.slashed bounded
    have := Nat.mul_le_mul_right Preset.mainnet.largestEffectiveBalance le
    exact ⟨after, by omega⟩⟩

/-- A fold raises the slashed balances by the names its steps count, and brings in no deposit. -/
private theorem Raised.foldlM {α ε : Type} {step : BeaconState Preset.mainnet fork → α → Except ε _}
    {count : α → Nat} (each : ∀ a x b, step a x = .ok b → Raised (count x) 0 a b) {items : List α}
    {a b : BeaconState Preset.mainnet fork} (computed : items.foldlM step a = .ok b) :
    Raised (items.map count).sum 0 a b := by
  simpa using foldlM_ok_weighted (fun s c => Raised c 0 a s) count
    (fun _ x _ _ held ok => by simpa using held.trans (each _ x _ ok)) (c := 0) (Raised.refl a) computed

private theorem Raised.foldlM_fixed {α ε : Type} {step : BeaconState Preset.mainnet fork → α → Except ε _}
    (each : ∀ a x b, step a x = .ok b → Raised 0 0 a b) {items : List α}
    {a b : BeaconState Preset.mainnet fork} (computed : items.foldlM step a = .ok b) : Raised 0 0 a b :=
  foldlM_ok_rel (Raised 0 0) Raised.refl (fun one two => by simpa using one.trans two) each computed

/-- A step that keeps the supply, the slashed balances and the effective balances raises nothing. -/
private theorem Raised.of_fixed {a b : BeaconState Preset.mainnet fork} (fixed : Fixed a b)
    (size : b.validators.data.size = a.validators.data.size) (kept : EffectiveKept a b) : Raised 0 0 a b :=
  ⟨fixed.rise, fun bounded => ⟨bounded.of_kept kept (Nat.le_of_eq size), by
    have same : slashedBalanceSum b = slashedBalanceSum a := by
      unfold slashedBalanceSum
      rw [fixed.2.2.1]
    omega⟩⟩

/-! ## The operations of a block -/

private theorem Moved.of_plain {st a b : BeaconState Preset.mainnet fork} (plain : Plain a b)
    (validators : b.validators = a.validators) (frame : Frame a b)
    (lookahead : b.proposerLookahead = a.proposerLookahead) : Moved config st 0 a b :=
  ⟨by rw [validators], effectiveKept_data (congrArg (·.data) validators), frame, lookahead, fun _ => plain.moves⟩

private theorem moved_header {st a b : BeaconState Preset.mainnet fork} {block : BeaconBlock Preset.mainnet fork}
    (ok : processBlockHeader a block = .ok b) : Moved config st 0 a b ∧ Raised 0 0 a b := by
  have frame := (frame_processBlockHeader ok).toFrame
  have fixed := fixed_header ok
  obtain ⟨_, _, rfl⟩ := processBlockHeader_eq ok
  exact ⟨Moved.of_plain Plain.of_validators rfl frame rfl, Raised.of_fixed fixed rfl (effectiveKept_data rfl)⟩

private theorem moved_randao {st a b : BeaconState Preset.mainnet fork} {checks : SignatureChecks}
    {body : BeaconBlockBody Preset.mainnet fork} (ok : processRandao config checks a body = .ok b) :
    Moved config st 0 a b ∧ Raised 0 0 a b := by
  have frame := (frame_processRandao ok).toFrame
  have fixed := fixed_randao ok
  obtain ⟨_, rfl⟩ := processRandao_eq ok
  exact ⟨Moved.of_plain Plain.of_validators rfl frame rfl, Raised.of_fixed fixed rfl (effectiveKept_data rfl)⟩

private theorem moved_eth1 {st a b : BeaconState Preset.mainnet fork}
    {body : BeaconBlockBody Preset.mainnet fork} (ok : processEth1Data a body = .ok b) :
    Moved config st 0 a b ∧ Raised 0 0 a b := by
  have frame := (frame_processEth1Data ok).toFrame
  have fixed := fixed_eth1 ok
  obtain ⟨_, _, rest⟩ := processEth1Data_eq ok
  have validators : b.validators = a.validators := by rw [← rest]
  exact ⟨Moved.of_plain (by rw [← rest]; exact Plain.of_validators) validators frame (by rw [← rest]),
    Raised.of_fixed fixed (by rw [validators]) (effectiveKept_data (congrArg (·.data) validators))⟩

private theorem moved_blockExecution {st a b : BeaconState Preset.mainnet fork} {checks : SignatureChecks}
    {engine : ExecutionEngine Preset.mainnet fork} {body : BeaconBlockBody Preset.mainnet fork}
    {bellatrix : .bellatrix ≤ fork} (ok : processBlockExecution config checks engine a body bellatrix = .ok b) :
    Moved config st 0 a b ∧ Raised 0 0 a b := by
  have validators := processBlockExecution_validators ok
  have kept : EffectiveKept a b := effectiveKept_data (congrArg (·.data) validators)
  have lookahead : b.proposerLookahead = a.proposerLookahead :=
    processBlockExecution_of_writes (fun a b => b.proposerLookahead = a.proposerLookahead) rfl
      (fun one two => two.trans one) (fun withdrawn => (payloadInputs_processWithdrawals withdrawn).proposerLookahead)
      (fun _ _ => rfl) ok
  refine ⟨Moved.of_plain (Plain.blockExecution ok) validators (frame_processBlockExecution ok).toFrame lookahead,
    rise_blockExecution ok, fun bounded => ⟨bounded.of_kept kept (Nat.le_of_eq (by rw [validators])), ?_⟩⟩
  have same : slashedBalanceSum b = slashedBalanceSum a := by
    unfold slashedBalanceSum
    rw [same_blockExecution ok]
  omega

private theorem moved_slash {st a b : BeaconState Preset.mainnet fork} (rates : Rates Preset.mainnet config)
    {index : ValidatorIndex} (ok : slashValidator config a index = .ok b) :
    Moved config st 0 a b ∧ Raised 1 0 a b :=
  ⟨⟨(sameSizes_slashValidator ok).1, effectiveKept_slash ok, (frame_slashValidator ok).toBlockFrame.toFrame,
      (payloadInputs_slashValidator ok).proposerLookahead, fun _ => moves_slash rates ok⟩,
    rise_slashValidator ok, fun bounded => Bounded.slash ok bounded⟩

private theorem moved_proposerSlashing {st a b : BeaconState Preset.mainnet fork}
    (rates : Rates Preset.mainnet config) {checks : SignatureChecks} {slashing : ProposerSlashing}
    (ok : processProposerSlashing config checks a slashing = .ok b) : Moved config st 0 a b ∧ Raised 1 0 a b :=
  moved_slash rates (slashValidator_of_processProposerSlashing ok)

private theorem moved_attesterSlashing {st a b : BeaconState Preset.mainnet fork}
    (rates : Rates Preset.mainnet config) {checks : SignatureChecks}
    {slashing : AttesterSlashing Preset.mainnet fork}
    (ok : processAttesterSlashing config checks a slashing = .ok b) :
    Moved config st 0 a b ∧ Raised slashing.attestation1.attestingIndices.data.size 0 a b := by
  have folded := foldlM_slashIfSlashable_of_processAttesterSlashing ok
  refine ⟨foldlM_slashIfSlashable_rel (Moved config st 0) (Moved.refl st)
      (fun one two => by simpa using one.trans two) (fun _ _ slashed => (moved_slash rates slashed).1) folded,
    rise_attesterSlashing ok, fun bounded => Bounded.attesterSlashing ok bounded⟩

private theorem moved_attestation {st a b : BeaconState Preset.mainnet fork} {checks : SignatureChecks}
    {parentSlot : Consensus.Slot} {attestation : Attestation Preset.mainnet fork}
    (ok : processAttestation config checks a parentSlot attestation = .ok b) : Moved config st 0 a b := by
  have validators := (processAttestation_registry ok).1
  exact Moved.of_plain (Plain.attestation ok) validators (frame_processAttestation ok)
    (payloadInputs_processAttestation ok).proposerLookahead

private theorem moved_voluntaryExit {st a b : BeaconState Preset.mainnet fork}
    (rates : Rates Preset.mainnet config) {checks : SignatureChecks} {signed : SignedVoluntaryExit}
    (ok : processVoluntaryExit config checks a signed = .ok b) : Moved config st 0 a b := by
  have exited := processVoluntaryExit_initiates ok
  exact ⟨(sameSizes_initiateValidatorExit exited).1, effectiveKept_exit exited,
    (frame_processVoluntaryExit ok).toFrame, (payloadInputs_initiateValidatorExit exited).proposerLookahead,
    fun _ => moves_exit rates exited⟩

private theorem raised_voluntaryExit {a b : BeaconState Preset.mainnet fork} {checks : SignatureChecks}
    {signed : SignedVoluntaryExit} (ok : processVoluntaryExit config checks a signed = .ok b) : Raised 0 0 a b := by
  have exited := processVoluntaryExit_initiates ok
  exact Raised.of_fixed (fixed_voluntaryExit ok) (sameSizes_initiateValidatorExit exited).1 (effectiveKept_exit exited)

private theorem moved_blsChange {st a b : BeaconState Preset.mainnet fork} {checks : SignatureChecks}
    {signed : SignedBLSToExecutionChange} (ok : processBlsToExecutionChange config checks a signed = .ok b) :
    Moved config st 0 a b ∧ Raised 0 0 a b := by
  have size := (sameSizes_processBlsToExecutionChange ok).1
  have kept := effectiveKept_blsChange ok
  have frame := (frame_processBlsToExecutionChange ok).toFrame
  have lookahead : b.proposerLookahead = a.proposerLookahead := by rw [processBlsToExecutionChange_frame ok]
  have fixed := fixed_blsChange ok
  obtain ⟨run, rfl⟩ := processBlsToExecutionChange_ok ok
  have found := run.validatorOk
  have set := run.nextOk
  exact ⟨⟨size, kept, frame, lookahead, fun _ => (Plain.of_setValidator found set rfl rfl).moves⟩,
    Raised.of_fixed fixed size kept⟩

private theorem moved_depositRequest {st a b : BeaconState Preset.mainnet fork} {electra : .pectra ≤ fork}
    {request : DepositRequest} (ok : processDepositRequest a electra request = .ok b) : Moved config st 0 a b :=
  Moved.of_plain (Plain.depositRequest ok) (depositRequest_ok ok).2.1 (frame_processDepositRequest ok).toFrame
    (payloadInputs_processDepositRequest ok).proposerLookahead

/-- A withdrawal request spends the cost of the largest partial withdrawal that the supply allows. -/
private theorem moved_withdrawalRequest {st a b : BeaconState Preset.mainnet fork}
    (rates : Rates Preset.mainnet config) {electra : .pectra ≤ fork} {request : WithdrawalRequest} {cap : Nat}
    (capped : balanceSum a ≤ cap) (ok : processWithdrawalRequest config a electra request = .ok b) :
    Moved config st (cap / Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat + 1) a b :=
  ⟨(sameSizes_processWithdrawalRequest ok).1, effectiveKept_withdrawalRequest ok,
    (frame_processWithdrawalRequest ok).toFrame, (payloadInputs_processWithdrawalRequest ok).proposerLookahead,
    fun _ => (moves_withdrawalRequest rates capped ok).mono
      (Nat.succ_le_succ (Nat.div_le_div_right (Nat.min_le_right _ _)))⟩

private theorem moved_consolidationRequest {st a b : BeaconState Preset.mainnet fork}
    (rates : Rates Preset.mainnet config) {electra : .pectra ≤ fork} {request : ConsolidationRequest}
    (ok : processConsolidationRequest config a electra request = .ok b) : Moved config st 0 a b :=
  ⟨(sameSizes_processConsolidationRequest ok).1, effectiveKept_consolidationRequest ok,
    (frame_processConsolidationRequest ok).toFrame, (payloadInputs_processConsolidationRequest ok).proposerLookahead,
    fun _ => moves_consolidationRequest rates ok⟩

/-- The attestations of a block raise the supply by at most the share of the flags.

The share is the weight of the flags of both recent epochs, over 448. -/
private theorem raised_attestations {first attested : BeaconState Preset.mainnet fork} {budget : Nat}
    {checks : SignatureChecks} {parentSlot : Consensus.Slot}
    {attestations : List (Attestation Preset.mainnet fork)} (altair : .altair ≤ fork)
    (within : first.RegistryWithinLimit) (summed : effectiveBalanceSum first ≤ budget) (fits : budget < 2 ^ 64)
    (ok : attestations.foldlM (fun st a => processAttestation config checks st parentSlot a) first = .ok attested) :
    Raised 0 (flagWeightBound Preset.mainnet budget / 448) first attested := by
  obtain ⟨total, totalOk, low, -⟩ := getTotalActiveBalance_exists_ok within (Nat.lt_of_le_of_lt summed fits)
  obtain ⟨per, perOk, -⟩ := getBaseRewardPerIncrement_le (preset := Preset.mainnet) (by decide) (by decide) low
  obtain ⟨validators, grown, rise⟩ := rise_attestations altair totalOk perOk ok
  have perLe := baseRewardPerIncrement_bound perOk (UInt64.le_iff_toNat_le.mp low)
  have weight : potential altair first per.toNat attested ≤ flagWeightBound Preset.mainnet budget := by
    refine (potential_le altair first per.toNat attested).trans ?_
    unfold flagWeightBound
    exact Nat.mul_le_mul_right 54
      (Nat.mul_le_mul (Nat.mul_le_mul_left 2 (Nat.div_le_div_right summed)) perLe)
  refine ⟨rise.mono (Nat.div_le_div_right (by omega)), fun bounded =>
    ⟨bounded.of_kept (effectiveKept_data (congrArg (·.data) validators)) (Nat.le_of_eq (by rw [validators])), ?_⟩⟩
  have same : slashedBalanceSum attested = slashedBalanceSum first :=
    slashedBalanceSum_eq_of_slashings (attestations_slashings ok)
  omega

/-! ## The spec's arithmetic at a state inside a block -/

/-- The parameters of mainnet that EthLib's exit bounds need. -/
private theorem rates_of_run {start : RunStart} {budget epochs lastEpoch : Nat}
    (run : RunConditions Preset.mainnet config start budget epochs lastEpoch) : Rates Preset.mainnet config :=
  ⟨UInt64.pos_iff_ne_zero.mpr run.positive.increment, run.minimum, run.maximum, by decide, run.withdrawable⟩

/-- The bounds of a request of the execution layer hold at a state inside a block.

The steps so far spent `cost` of the cost of the withdrawal requests that the limits allow.
`extra` more stays within that cost. -/
private theorem room_inside {frame : ChainFrame} {spent : ChainSpend} {st u : BeaconState Preset.mainnet fork}
    {cost : Nat} (fulu : .fusaka ≤ fork) (chain : ChainAt config frame spent st)
    (moved : Moved config st cost st u) (extra : Nat)
    (costLe : cost + extra ≤ frame.limits.withdrawals *
      (frame.budget / Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat + 1)) :
    ∃ reached, RequestRoom config u (Nat.le_trans (by decide) fulu) reached ∧
      reached + extra + exitCost Preset.mainnet u + config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY.toNat <
        2 ^ 64 - 1 ∧
      frame.budget + exitChurnCeiling config u ≤ 2 ^ 64 := by
  obtain ⟨blocks, holds, raised⟩ := chain.counted
  have le := chain.le
  have electra : Fork.pectra ≤ fork := Nat.le_trans (by decide) fulu
  have baseRun := chain.conditions.at (elapsed := (getCurrentEpoch st).toNat - frame.startEpoch)
    (Nat.le_of_succ_le raised) (by omega)
  have raisedRun := chain.conditions.at (elapsed := (getCurrentEpoch st).toNat - frame.startEpoch) raised
    (by omega)
  have runBounded := holds.bounded
  have increment : 0 < Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT := by decide
  have sumTurn : effectiveBalanceSum u = effectiveBalanceSum st :=
    effectiveBalanceSum_eq_of_effectiveKept moved.size moved.kept
  have effectiveLe := runBounded.effective_le baseRun le
  have tripled := baseRun.tripled
  have slotTurn : u.slot = st.slot := moved.frame.slot
  have epochTurn : getCurrentEpoch u = getCurrentEpoch st := by
    unfold getCurrentEpoch
    rw [slotTurn]
  obtain ⟨reached, final⟩ := moved.moves
    (((frame.start.spend spent).afterChain (frame.step.spend spent) blocks
      ((getCurrentEpoch st).toNat - frame.startEpoch)).ceilingAt Preset.mainnet frame.budget
      ((getCurrentEpoch st).toNat - frame.startEpoch) + 1) _ 0
    (Holds.initial (by have := baseRun.first_le_ceilingAt chain.fits holds.started; omega)
      (fun validator member set => (runBounded.exits validator member set).trans (Nat.le_succ _))
      (fun electra => ⟨runBounded.queue electra, (runBounded.consolidations electra).trans (Nat.le_succ _)⟩))
  have costReached := final.potential
  have firstReached := final.opens
  have exitsReached : ExitsBelow u reached := fun validator member finite =>
    final.exits _ (List.mem_map_of_mem (Array.mem_toList_iff.mpr member)) finite
  have joined : exitCostFrom Preset.mainnet u st.validators.data.size = 0 := by
    rw [← moved.size]
    unfold exitCostFrom
    rw [List.drop_eq_nil_of_le (by simp)]
    rfl
  rw [joined, Nat.zero_add, Nat.add_zero] at costReached
  have reachedLe := reached_le_ceilingAt chain.covers.ceiling effectiveLe (RunBounded.size_le runBounded)
    (elapsed := (getCurrentEpoch st).toNat - frame.startEpoch) (reached := reached + extra)
    (cost := exitCost Preset.mainnet u) (joined := 0) (withdrawn := cost + extra) (by omega) (Nat.zero_le _)
    costLe 0
  rw [RunStart.spend_zero] at reachedLe
  have ceilingLe : ((frame.start.spend spent).afterChain (frame.step.spend spent) (blocks + 1)
        ((getCurrentEpoch st).toNat - frame.startEpoch)).ceilingAt Preset.mainnet frame.budget
        ((getCurrentEpoch st).toNat - frame.startEpoch) ≤
      ((frame.start.spend spent).afterChain (frame.step.spend spent) (blocks + 1)
        ((getCurrentEpoch st).toNat - frame.startEpoch)).ceilingAt Preset.mainnet frame.budget frame.epochs := by
    unfold RunStart.ceilingAt
    exact Nat.add_le_add_left (Nat.mul_le_mul_right _ le) _
  have exitRoom := raisedRun.exitRoom
  have registryLe : u.validators.data.size ≤ Preset.mainnet.VALIDATOR_REGISTRY_LIMIT.toNat := by
    rw [moved.size]
    exact (RunBounded.size_le runBounded).trans baseRun.load.1
  have carriedLe := final.churn electra
  have carriedBefore := runBounded.exitChurn electra
  have ceilingChurn : exitChurnCeiling config u ≤ exitChurnBound Preset.mainnet config frame.budget := by
    unfold exitChurnCeiling exitChurnBound
    omega
  have churnRoom := baseRun.churnRoom
  have carried : (u.exitBalanceToConsume electra).toNat + 3 * exitChurnCeiling config u < 2 ^ 64 := by
    have maxLe : max (st.exitBalanceToConsume electra).toNat (exitChurnCeiling config u) ≤
        max ((frame.start.spend spent).afterChain (frame.step.spend spent) blocks
          ((getCurrentEpoch st).toNat - frame.startEpoch)).exitChurn
          (exitChurnBound Preset.mainnet config frame.budget) :=
      max_le carriedBefore (ceilingChurn.trans (le_max_right _ _))
    omega
  have budgetLe : frame.budget ≤ exitChurnBound Preset.mainnet config frame.budget := by
    unfold exitChurnBound
    omega
  have period : (getCurrentEpoch u).toNat + config.SHARD_COMMITTEE_PERIOD.toNat < 2 ^ 64 := by
    have := chain.fits
    have := chain.period
    have := holds.started
    rw [epochTurn]
    omega
  exact ⟨reached, ⟨baseRun.configPositive.exitQuotient, registryLe, increment, baseRun.minimum, baseRun.maximum,
    by decide, moved.frame.balancesMatch holds.invariant.balancesMatch, period, firstReached,
    final.exitQueue electra, final.consolidationQueue electra, exitsReached, carried, by omega⟩, by omega,
    by omega⟩

/-- Starting an exit succeeds at a state inside a block.

The steps so far spent at most the cost of the withdrawal requests that the limits allow. -/
private theorem exit_total {frame : ChainFrame} {spent : ChainSpend} {st u : BeaconState Preset.mainnet fork}
    {cost : Nat} (fulu : .fusaka ≤ fork) (chain : ChainAt config frame spent st)
    (moved : Moved config st cost st u)
    (costLe : cost ≤ frame.limits.withdrawals *
      (frame.budget / Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat + 1))
    {index : ValidatorIndex} (inside : index.toNat < u.validators.data.size) :
    ∃ exited, initiateValidatorExit config u index = .ok exited := by
  obtain ⟨reached, facts, -, -⟩ := room_inside fulu chain moved 0 (by simpa using costLe)
  exact initiateValidatorExit_total_of_electra (Nat.le_trans (by decide) fulu) facts.quotient facts.within
    facts.summed facts.increment facts.minimum facts.maximum inside facts.first facts.exitQueue facts.exits
    facts.carried facts.room

/-- The supply at a state inside a block is within the budget.

The steps so far slashed at most `names` validators and brought in at most `amount` Gwei of deposits.
Both are within the limits. -/
private theorem supply_le_budget {frame : ChainFrame} {spent : ChainSpend} {st u : BeaconState Preset.mainnet fork}
    {names amount : Nat} (chain : ChainAt config frame spent st) (raisedBy : Raised names amount st u)
    (namesLe : names ≤ frame.limits.slashings)
    (amountLe : amount ≤ frame.limits.deposits + (frame.step.spend spent).cap) :
    balanceSum u + pendingDepositSum u ≤ frame.budget := by
  obtain ⟨blocks, holds, raised⟩ := chain.counted
  have le := chain.le
  have covers := chain.covers
  have conditions := chain.conditions
  obtain ⟨limits, start, step, budget, epochs, lastEpoch, startEpoch⟩ := frame
  dsimp only at holds raised le covers conditions namesLe amountLe ⊢
  generalize start.spend spent = start at holds covers conditions
  generalize step.spend spent = step at holds covers conditions amountLe
  have raisedRun := conditions.atSpend (elapsed := (getCurrentEpoch st).toNat - startEpoch)
    raised (by omega) (spent := step.reserve) ⟨Nat.le_add_left _ _, Nat.le_add_left _ _⟩
  have runBounded := holds.bounded
  have namesCap := Nat.mul_le_mul_right Preset.mainnet.largestEffectiveBalance namesLe
  obtain ⟨-, slashedTurn⟩ := raisedBy.slashed (Bounded.of_capped holds.shaped.capped)
  -- What the slashings charged before the block stays within the top of the potential.
  obtain ⟨whistled, raised', charge⟩ := holds.charged
  have departed := departed_le_departures (first := startEpoch) covers runBounded
  have top := charge.le_top (Nat.le_of_succ_le raised) le departed
  rw [Nat.mul_add] at departed
  have whistleCover := covers.whistle
  have supplyEq : ((start.afterChain step (blocks + 1) ((getCurrentEpoch st).toNat - startEpoch)).spend
        step.reserve).supply =
      start.supply + (blocks + 1) * step.supply +
        ((getCurrentEpoch st).toNat - startEpoch + 1) * step.rewards + step.departures + step.cap +
        step.whistle + step.reserve.deposits := by
    simp only [RunStart.spend, RunStart.afterChain, RunStart.afterBlocks]
  have whistle := covers.whistle_le fork (slashedBalanceSum u - slashedBalanceSum st)
  have depositsCover := covers.deposits
  have supplyBefore := charge.supply
  have capped := Nat.min_le_right
    (flagRewardWeight Preset.mainnet (blockPerIncrement Preset.mainnet st) st)
    (448 * (step.rewards +
      Preset.mainnet.departureReward * departingAt st (getCurrentEpoch st).toNat))
  simp only [RunStart.afterBlocks] at supplyBefore
  have split := Nat.mul_add ((getCurrentEpoch st).toNat - startEpoch) step.rewards
    (Preset.mainnet.epochIssuanceBeforeAltair budget)
  have succ := Nat.add_one_mul ((getCurrentEpoch st).toNat - startEpoch) step.rewards
  have blocksSucc := Nat.add_one_mul blocks step.supply
  have budgetSupply := raisedRun.supply_le_budget
  have issuanceLe := Nat.mul_le_mul_right (Preset.mainnet.epochIssuanceBeforeAltair budget) le
  have mono := raisedBy.rise.1
  have supplyTurn := raisedBy.rise.2
  unfold supply quotient at supplyTurn
  omega

/-- Slashing a validator succeeds at a state inside a block.

The steps so far slashed at most `names` validators, and the limit allows one more.
They brought in at most `amount` Gwei of deposits. -/
private theorem slash_total {frame : ChainFrame} {spent : ChainSpend} {st u : BeaconState Preset.mainnet fork}
    {cost names amount : Nat} (fulu : .fusaka ≤ fork) (chain : ChainAt config frame spent st)
    (moved : Moved config st cost st u) (raisedBy : Raised names amount st u)
    (costLe : cost ≤ frame.limits.withdrawals *
      (frame.budget / Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat + 1))
    (namesLe : names + 1 ≤ frame.limits.slashings) (amountLe : amount ≤ frame.limits.deposits)
    {proposer : ValidatorIndex} (proposed : getBeaconProposerIndex u = .ok proposer)
    (registered : proposer.toNat < u.validators.data.size)
    {index : ValidatorIndex} (inside : index.toNat < u.validators.data.size) :
    ∃ after, slashValidator config u index = .ok after := by
  have exitTurn := exit_total fulu chain moved costLe inside
  have supplyLe := supply_le_budget chain raisedBy (by omega) (Nat.le_trans amountLe (Nat.le_add_right _ _))
  obtain ⟨blocks, holds, raised⟩ := chain.counted
  have le := chain.le
  have covers := chain.covers
  have conditions := chain.conditions
  have fits := chain.fits
  obtain ⟨limits, start, step, budget, epochs, lastEpoch, startEpoch⟩ := frame
  dsimp only at holds raised le covers conditions fits costLe namesLe amountLe supplyLe
  generalize start.spend spent = start at holds covers conditions
  generalize step.spend spent = step at holds covers conditions
  have baseRun := conditions.at (elapsed := (getCurrentEpoch st).toNat - startEpoch)
    (Nat.le_of_succ_le raised) (by omega)
  have runBounded := holds.bounded
  have epochTurn : getCurrentEpoch u = getCurrentEpoch st := by
    unfold getCurrentEpoch
    rw [moved.frame.slot]
  have balancesMatch : BalancesMatch u := moved.frame.balancesMatch holds.invariant.balancesMatch
  have read : u.validators.data[index.toNat]? = some u.validators.data[index.toNat] :=
    Array.getElem?_eq_getElem inside
  have found := getValidator_eq_ok_iff.mpr read
  generalize u.validators.data[index.toNat] = validator at read found
  -- The validator keeps its effective balance, within the largest cap and the budget.
  have insideStart : index.toNat < st.validators.data.size := moved.size ▸ inside
  have effectiveSame := moved.kept index.toNat insideStart
  simp only [effectiveAt, read, Array.getElem?_eq_getElem insideStart, Option.map_some,
    Option.getD_some] at effectiveSame
  have capLe : validator.effectiveBalance.toNat ≤ Preset.mainnet.largestEffectiveBalance :=
    effectiveSame.trans_le ((UInt64.le_iff_toNat_le.mp (holds.shaped.capped _
      (Array.getElem_mem insideStart))).trans
        (maxEffectiveBalanceAtFork_le_largestEffectiveBalance Preset.mainnet fork _))
  have sumTurn : effectiveBalanceSum u = effectiveBalanceSum st :=
    effectiveBalanceSum_eq_of_effectiveKept moved.size moved.kept
  have effectiveLe := runBounded.effective_le baseRun le
  have validatorLe : validator.effectiveBalance.toNat ≤ budget :=
    (effectiveBalance_le_effectiveBalanceSum (Array.mem_of_getElem? read)).trans (sumTurn ▸ effectiveLe)
  have tripled := baseRun.tripled
  have namesCap : names * Preset.mainnet.largestEffectiveBalance + Preset.mainnet.largestEffectiveBalance ≤
      limits.slashings * Preset.mainnet.largestEffectiveBalance := by
    rw [← Nat.succ_mul]
    exact Nat.mul_le_mul_right _ namesLe
  obtain ⟨-, slashedTurn⟩ := raisedBy.slashed (Bounded.of_capped holds.shaped.capped)
  -- What the slashings charged before the block stays within the top of the potential.
  obtain ⟨whistled, raised', charge⟩ := holds.charged
  have departed := departed_le_departures (first := startEpoch) covers runBounded
  have top := charge.le_top (Nat.le_of_succ_le raised) le departed
  rw [Nat.mul_add] at departed
  have slashedBefore := charge.slashed
  have whistleCover := covers.whistle
  have slashedCover := covers.slashed
  have slashedRoom : (start.afterChain step blocks ((getCurrentEpoch st).toNat - startEpoch)).slashed <
      2 ^ 64 :=
    Nat.lt_of_le_of_lt (Nat.le_mul_of_pos_right _ (Nat.succ_pos _)) (baseRun.slashed fork)
  have slashedEq : (start.afterChain step blocks ((getCurrentEpoch st).toNat - startEpoch)).slashed =
      start.slashed + step.slashed := rfl
  have balanceSumLe : balanceSum u ≤ budget := by omega
  have proposerInside : proposer.toNat < u.balances.data.size := by
    rw [balancesMatch]
    exact registered
  have : NeZero Preset.mainnet.EPOCHS_PER_SLASHINGS_VECTOR.toNat := ⟨by decide⟩
  refine slashValidator_total_of_room (Preset.slashingDivisorsPositive_mainnet fork) found
    ⟨exitTurn, ?_, Uint64.ne_zero_of_neZero_toNat, fun amount read => ?_,
    fun altair => ?_, ⟨proposer, _, proposed,
      getBalance_eq_ok_iff.mpr (Array.getElem?_eq_getElem proposerInside), ?_⟩,
    ⟨_, getBalance_eq_ok_iff.mpr (Array.getElem?_eq_getElem (balancesMatch ▸ inside))⟩⟩
  · -- The epoch of the state is at most the last epoch of the chain.
    have epochRoom := baseRun.epochRoom
    have started := holds.started
    rw [epochTurn]
    omega
  · -- The slashed balances plus one more largest cap are within the slashed bound.
    have entryLe : amount.toNat ≤ slashedBalanceSum u := by
      unfold readCircular at read
      split at read
      · cases read
      · cases read
        unfold slashedBalanceSum
        exact List.le_sum_of_mem (List.mem_map_of_mem (Vector.mem_toList_iff.mpr
          (Vector.getElem_mem _)))
    omega
  · -- The whistleblower reward of one largest cap, times the proposer weight, fits.
    rw [UInt64.toNat_div]
    have weight : PROPOSER_WEIGHT.toNat = 8 := rfl
    rw [weight]
    have divLe := covers.whistle_le fork validator.effectiveBalance.toNat
    omega
  · -- Each balance is at most their sum, within the budget.
    have balanceLe := balance_le_balanceSum u proposerInside
    omega

/-! ## The start of the operations -/

/-- EthLib's bounds of a block hold from `st` up to `u`, the state that the operations of a block start from.

`st` is the state before the block.
The steps up to `u` slashed no validator.
They spent and brought in at most what the limits of `frame` allow. -/
def OperationsStart (config : Config) (frame : ChainFrame) (st u : BeaconState Preset.mainnet fork) : Prop :=
  ∃ cost amount, Moved config st cost st u ∧ Raised 0 amount st u ∧
    cost ≤ frame.limits.withdrawals * (frame.budget / Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat + 1) ∧
    amount ≤ frame.limits.deposits

/-- Before Gloas, the operations start after the header, the execution part, the RANDAO reveal and the vote. -/
theorem OperationsStart.of_fulu {frame : ChainFrame} {engine : ExecutionEngine Preset.mainnet fork}
    {block : BeaconBlock Preset.mainnet fork} {st t u : BeaconState Preset.mainnet fork} {checks : SignatureChecks}
    (bellatrix : .bellatrix ≤ fork) (headed : processBlockHeader st block = .ok t)
    (reached : processBlockExecution config checks engine t block.body bellatrix >>=
      (fun t => processRandao config checks t block.body) >>=
      (fun t => processEth1Data t block.body) = .ok u) :
    OperationsStart config frame st u := by
  simp only [bind_ok_iff] at reached
  obtain ⟨_, ⟨_, executed, revealed⟩, voted⟩ := reached
  have header := moved_header (config := config) (st := st) headed
  have execution := moved_blockExecution (st := st) executed
  have randao := moved_randao (st := st) revealed
  have eth1 := moved_eth1 (config := config) (st := st) voted
  exact ⟨0, 0, ((header.1.step execution.1).step randao.1).step eth1.1,
    ((header.2.step execution.2).step randao.2).step eth1.2, Nat.zero_le _, Nat.zero_le _⟩

/-- From Fulu the proposer of a state is read from its slot and its lookahead. -/
private theorem proposer_of_moved {st u : BeaconState Preset.mainnet fork} {cost : Nat} (fulu : .fusaka ≤ fork)
    (moved : Moved config st cost st u) : getBeaconProposerIndex u = getBeaconProposerIndex st := by
  unfold getBeaconProposerIndex
  simp only [fulu, ↓reduceDIte, moved.frame.slot, moved.lookahead]

/-- The slashings of one attester slashing succeed from a state inside a block.

The limit allows one more slashing for each index. -/
private theorem slashings_total {frame : ChainFrame} {spent : ChainSpend} {st : BeaconState Preset.mainnet fork}
    {cost amount : Nat} (fulu : .fusaka ≤ fork) (chain : ChainAt config frame spent st)
    (costLe : cost ≤ frame.limits.withdrawals *
      (frame.budget / Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat + 1))
    (amountLe : amount ≤ frame.limits.deposits)
    {proposer : ValidatorIndex} (proposed : getBeaconProposerIndex st = .ok proposer)
    (registered : proposer.toNat < st.validators.data.size) :
    ∀ (indices : List ValidatorIndex) (u : BeaconState Preset.mainnet fork) (names : Nat) (any : Bool),
      Moved config st cost st u → Raised names amount st u → names + indices.length ≤ frame.limits.slashings →
      (∀ i ∈ indices, i.toNat < u.validators.data.size) →
      ∃ b, indices.foldlM (slashIfSlashable config) (u, any) = .ok b := by
  obtain ⟨blocks, holds, raised⟩ := chain.counted
  have rates := rates_of_run (chain.conditions.at (elapsed := (getCurrentEpoch st).toNat - frame.startEpoch)
    (Nat.le_of_succ_le raised) (by have := chain.le; omega))
  intro indices
  induction indices with
  | nil => exact fun u _ any _ _ _ _ => ⟨_, rfl⟩
  | cons index rest ih =>
    intro u names any moved raisedBy namesLe range
    have inside := range index (List.mem_cons_self ..)
    have found : getValidator u index = .ok u.validators.data[index.toNat] :=
      getValidator_eq_ok_iff.mpr (Array.getElem?_eq_getElem inside)
    rw [List.length_cons] at namesLe
    rw [List.foldlM_cons]
    by_cases slashable : isSlashableValidator u.validators.data[index.toNat] (getCurrentEpoch u) = true
    · obtain ⟨next, slashed⟩ := slash_total fulu chain moved raisedBy costLe (by omega) amountLe
        ((proposer_of_moved fulu moved).trans proposed) (moved.size ▸ registered) inside
      have step := moved_slash (st := st) rates slashed
      have first : slashIfSlashable config (u, any) index = .ok (next, true) := by
        simp only [slashIfSlashable, found, slashed, liftAccessor, Except.mapError, bind, Except.bind, slashable,
          ↓reduceIte, pure, Except.pure]
      rw [first]
      exact ih next (names + 1) true (moved.step step.1) (by simpa using raisedBy.trans step.2) (by omega)
        fun i member => by rw [step.1.size]; exact range i (List.mem_cons_of_mem _ member)
    · have first : slashIfSlashable config (u, any) index = .ok (u, any) := by
        simp only [slashIfSlashable, found, liftAccessor, Except.mapError, bind, Except.bind, slashable,
          Bool.false_eq_true, ↓reduceIte, pure, Except.pure]
      rw [first]
      exact ih u names any moved raisedBy (by omega) fun i member => range i (List.mem_cons_of_mem _ member)

private theorem sum_take_add_le (xs : List Nat) {j : Nat} (hj : j < xs.length) :
    (xs.take j).sum + xs[j] ≤ xs.sum := by
  have split : xs = xs.take j ++ xs[j] :: xs.drop (j + 1) := by simp
  conv_rhs => rw [split]
  simp only [List.sum_append, List.sum_cons]
  omega

/-- The proposer that the header names, and its place in the registry. -/
private theorem proposer_of_header {block : BeaconBlock Preset.mainnet fork} {st t : BeaconState Preset.mainnet fork}
    (headed : processBlockHeader st block = .ok t) :
    getBeaconProposerIndex st = .ok block.proposerIndex ∧ block.proposerIndex.toNat < st.validators.data.size := by
  obtain ⟨-, -, proposed, -, proposer, found, -⟩ := processBlockHeader_checks headed
  exact ⟨proposed, (Array.getElem?_eq_some_iff.mp (getValidator_eq_ok_iff.mp found)).1⟩

/-- Each proposer slashing of a block slashes its validator without an arithmetic error. -/
theorem OperationsStart.proposers {frame : ChainFrame} {spent : ChainSpend} {block : BeaconBlock Preset.mainnet fork}
    {st t u : BeaconState Preset.mainnet fork} {checks : SignatureChecks} (fulu : .fusaka ≤ fork)
    (chain : ChainAt config frame spent st) (bounded : BlockBounded frame.limits block.body)
    (headed : processBlockHeader st block = .ok t) (start : OperationsStart config frame st u) :
    FoldRoom (processProposerSlashing config checks)
      (fun t sl => SlashTotal config t sl.signedHeader1.message.proposerIndex)
      block.body.proposerSlashings.data.toList u := by
  obtain ⟨cost, amount, moved, raisedBy, costLe, amountLe⟩ := start
  obtain ⟨blocks, holds, raised⟩ := chain.counted
  have rates := rates_of_run (chain.conditions.at (elapsed := (getCurrentEpoch st).toNat - frame.startEpoch)
    (Nat.le_of_succ_le raised) (by have := chain.le; omega))
  obtain ⟨proposed, registered⟩ := proposer_of_header headed
  intro j turn hj reached inside
  have movedTurn := moved.step (Moved.foldlM (fun _ _ _ ok => (moved_proposerSlashing rates ok).1) reached)
  have raisedTurn := raisedBy.trans
    (Raised.foldlM (count := fun _ => 1) (fun _ _ _ ok => (moved_proposerSlashing (st := st) rates ok).2) reached)
  have counted := bounded.slashings
  unfold blockSlashingCount at counted
  rw [← Array.length_toList] at counted
  refine slash_total fulu chain movedTurn raisedTurn costLe ?_ (by omega)
    ((proposer_of_moved fulu movedTurn).trans proposed) (movedTurn.size ▸ registered) inside
  simp only [List.map_const', List.sum_replicate, List.length_take, smul_eq_mul, Nat.mul_one]
  omega

/-- Each attester slashing of a block slashes its validators without an arithmetic error. -/
theorem OperationsStart.attesters {frame : ChainFrame} {spent : ChainSpend} {block : BeaconBlock Preset.mainnet fork}
    {st t u : BeaconState Preset.mainnet fork} {checks : SignatureChecks} (fulu : .fusaka ≤ fork)
    (chain : ChainAt config frame spent st) (bounded : BlockBounded frame.limits block.body)
    (headed : processBlockHeader st block = .ok t) (start : OperationsStart config frame st u) :
    ∀ proposed, block.body.proposerSlashings.data.toList.foldlM (processProposerSlashing config checks) u =
        .ok proposed →
      FoldRoom (processAttesterSlashing config checks) (SlashingTotal config)
        block.body.attesterSlashings.data.toList proposed := by
  obtain ⟨cost, amount, moved, raisedBy, costLe, amountLe⟩ := start
  obtain ⟨blocks, holds, raised⟩ := chain.counted
  have rates := rates_of_run (chain.conditions.at (elapsed := (getCurrentEpoch st).toNat - frame.startEpoch)
    (Nat.le_of_succ_le raised) (by have := chain.le; omega))
  obtain ⟨proposer, registered⟩ := proposer_of_header headed
  intro proposed proposersOk j turn hj reached range
  have movedTurn := (moved.step (Moved.foldlM (fun _ _ _ ok => (moved_proposerSlashing rates ok).1)
    proposersOk)).step (Moved.foldlM (fun _ _ _ ok => (moved_attesterSlashing rates ok).1) reached)
  have raisedTurn := (raisedBy.trans (Raised.foldlM (count := fun _ => 1)
    (fun _ _ _ ok => (moved_proposerSlashing (st := st) rates ok).2) proposersOk)).trans
    (Raised.foldlM (count := fun slashing : AttesterSlashing Preset.mainnet fork =>
      slashing.attestation1.attestingIndices.data.size)
      (fun _ _ _ ok => (moved_attesterSlashing (st := st) rates ok).2) reached)
  have counted := bounded.slashings
  unfold blockSlashingCount at counted
  rw [← Array.length_toList] at counted
  have entry := sum_take_add_le (block.body.attesterSlashings.data.toList.map fun slashing =>
    slashing.attestation1.attestingIndices.data.size) (j := j) (by simpa using hj)
  rw [List.getElem_map, ← List.map_take] at entry
  have named : (slashingIndices block.body.attesterSlashings.data.toList[j]).length ≤
      block.body.attesterSlashings.data.toList[j].attestation1.attestingIndices.data.size :=
    (length_sortedSet_le _).trans ((List.length_filter_le _ _).trans (by simp))
  refine slashings_total fulu chain costLe (by omega) proposer registered _ turn _ false movedTurn raisedTurn ?_
    range
  simp only [List.map_const', List.sum_replicate, smul_eq_mul, Nat.mul_one]
  omega

/-- Each voluntary exit of a block starts its exit without an arithmetic error. -/
theorem OperationsStart.exits {frame : ChainFrame} {spent : ChainSpend} {block : BeaconBlock Preset.mainnet fork}
    {st u : BeaconState Preset.mainnet fork} {checks : SignatureChecks} {parentSlot : Consensus.Slot}
    (fulu : .fusaka ≤ fork) (chain : ChainAt config frame spent st) (start : OperationsStart config frame st u) :
    ∀ attested, block.body.proposerSlashings.data.toList.foldlM (processProposerSlashing config checks) u >>=
        block.body.attesterSlashings.data.toList.foldlM (processAttesterSlashing config checks) >>=
        block.body.attestations.data.toList.foldlM (fun st a => processAttestation config checks st parentSlot a) =
          .ok attested →
      FoldRoom (processVoluntaryExit config checks)
        (fun x e => (getCurrentEpoch x).toNat + config.SHARD_COMMITTEE_PERIOD.toNat < 2 ^ 64 ∧
          (e.message.validatorIndex.toNat < x.validators.data.size →
            ∃ after, initiateValidatorExit config x e.message.validatorIndex = .ok after))
        block.body.voluntaryExits.data.toList attested := by
  obtain ⟨cost, amount, moved, -, costLe, -⟩ := start
  obtain ⟨blocks, holds, raised⟩ := chain.counted
  have rates := rates_of_run (chain.conditions.at (elapsed := (getCurrentEpoch st).toNat - frame.startEpoch)
    (Nat.le_of_succ_le raised) (by have := chain.le; omega))
  intro attested reached j turn hj exited
  simp only [bind_ok_iff] at reached
  obtain ⟨_, ⟨_, proposersOk, attestersOk⟩, attestedOk⟩ := reached
  have movedTurn := (((moved.step (Moved.foldlM (fun _ _ _ ok => (moved_proposerSlashing rates ok).1)
    proposersOk)).step (Moved.foldlM (fun _ _ _ ok => (moved_attesterSlashing rates ok).1) attestersOk)).step
    (Moved.foldlM (fun _ _ _ ok => moved_attestation ok) attestedOk)).step
    (Moved.foldlM (fun _ _ _ ok => moved_voluntaryExit rates ok) exited)
  refine ⟨?_, fun inside => exit_total fulu chain movedTurn costLe inside⟩
  have epochTurn : getCurrentEpoch turn = getCurrentEpoch st := by
    unfold getCurrentEpoch
    rw [movedTurn.frame.slot]
  have := chain.le
  have := chain.fits
  have := chain.period
  have := holds.started
  rw [epochTurn]
  omega

/-! ## The requests of the execution layer -/

/-- The effective balances at a state inside a block are within the budget. -/
private theorem effective_inside {frame : ChainFrame} {spent : ChainSpend} {st u : BeaconState Preset.mainnet fork}
    {cost : Nat} (chain : ChainAt config frame spent st) (moved : Moved config st cost st u) :
    effectiveBalanceSum u ≤ frame.budget ∧ frame.budget < 2 ^ 64 := by
  obtain ⟨blocks, holds, raised⟩ := chain.counted
  have le := chain.le
  have baseRun := chain.conditions.at (elapsed := (getCurrentEpoch st).toNat - frame.startEpoch)
    (Nat.le_of_succ_le raised) (by omega)
  have sumTurn : effectiveBalanceSum u = effectiveBalanceSum st :=
    effectiveBalanceSum_eq_of_effectiveKept moved.size moved.kept
  have effectiveLe := holds.bounded.effective_le baseRun le
  have tripled := baseRun.tripled
  exact ⟨by omega, by omega⟩

/-- The queue of pending deposits leaves room for the requests of a block.

The steps so far kept the registry size and the queue. -/
private theorem pending_room {frame : ChainFrame} {spent : ChainSpend} {st t : BeaconState Preset.mainnet fork}
    {body : BeaconBlockBody Preset.mainnet fork} (electra : .pectra ≤ fork) (chain : ChainAt config frame spent st)
    (bounded : BlockBounded frame.limits body) (kept : LoadKept st t) :
    (t.pendingDeposits electra).data.size + blockRequestCount body ≤
      Preset.mainnet.PENDING_DEPOSITS_LIMIT.toNat := by
  obtain ⟨blocks, holds, raised⟩ := chain.counted
  have le := chain.le
  have covers := chain.covers
  have conditions := chain.conditions
  have blockLe := bounded.load
  obtain ⟨limits, start, step, budget, epochs, lastEpoch, startEpoch⟩ := frame
  dsimp only at holds raised le covers conditions blockLe
  generalize start.spend spent = start at holds covers conditions
  generalize step.spend spent = step at holds covers conditions
  have raisedRun := conditions.atSpend (elapsed := (getCurrentEpoch st).toNat - startEpoch)
    raised (by omega) (spent := step.reserve) ⟨Nat.le_add_left _ _, Nat.le_add_left _ _⟩
  have top := raisedRun.load.2.1
  have load := (Nat.le_mul_of_pos_left (registryLoad st) (one_le_registryLoadFactor fork)).trans holds.bounded.load
  have covered := covers.load
  have same := kept.registryLoad_eq
  have loadEq : ((start.afterChain step (blocks + 1) ((getCurrentEpoch st).toNat - startEpoch)).spend
        step.reserve).load =
      (start.afterChain step blocks ((getCurrentEpoch st).toNat - startEpoch)).load + 2 * step.reserve.load := by
    simp only [RunStart.spend, RunStart.afterChain, RunStart.afterBlocks]
  unfold blockLoadBound at blockLe
  unfold registryLoad at same load
  simp only [electra, ↓reduceDIte, ↓reduceIte] at same load blockLe
  omega

/-- The withdrawal requests of a list succeed from a state inside a block.

Each request spends the cost of one partial withdrawal, and the limits allow the cost of them all. -/
private theorem withdrawalRequests_total {frame : ChainFrame} {spent : ChainSpend}
    {st : BeaconState Preset.mainnet fork} (fulu : .fusaka ≤ fork) (chain : ChainAt config frame spent st)
    (rates : Rates Preset.mainnet config) (requests : List WithdrawalRequest) :
    ∀ {a : BeaconState Preset.mainnet fork} {cost : Nat}, Moved config st cost st a →
      cost + requests.length * (frame.budget / Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat + 1) ≤
        frame.limits.withdrawals * (frame.budget / Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat + 1) →
      balanceSum a ≤ frame.budget → PendingFits a (Nat.le_trans (by decide) fulu) →
      ∃ b, requests.foldlM (processWithdrawalRequest config · (Nat.le_trans (by decide) fulu) ·) a = .ok b ∧
        Moved config st
          (cost + requests.length * (frame.budget / Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat + 1)) st b ∧
        PendingFits b (Nat.le_trans (by decide) fulu) ∧ LoadKept a b := by
  induction requests with
  | nil =>
    intro a cost moved _ _ fits
    exact ⟨a, rfl, by simpa using moved, fits, LoadKept.refl a⟩
  | cons request rest ih =>
    intro a cost moved costLe capped fits
    rw [List.length_cons, Nat.add_one_mul] at costLe
    obtain ⟨reached, facts, room, churnRoom⟩ := room_inside fulu chain moved
      (frame.budget / Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat + 1) (by omega)
    obtain ⟨middle, ok⟩ := processWithdrawalRequest_total facts fits request (cap := frame.budget)
      (fun balance member => by
        obtain ⟨i, inside, rfl⟩ := Array.mem_iff_getElem.mp member
        exact (balance_le_balanceSum a inside).trans capped)
      churnRoom (by omega)
    have balances : balanceSum middle = balanceSum a := by
      simp only [balanceSum, processWithdrawalRequest_balances ok]
    obtain ⟨b, folded, movedEnd, fitsEnd, loadEnd⟩ := ih (moved.trans (moved_withdrawalRequest rates capped ok))
      (by omega) (by omega) (pendingFits_withdrawalRequest ok fits)
    refine ⟨b, ?_, movedEnd.mono (by rw [List.length_cons, Nat.add_one_mul]; omega), fitsEnd,
      (loadKept_processWithdrawalRequest ok).trans loadEnd⟩
    simp only [List.foldlM_cons, ok, bind, Except.bind]
    exact folded

/-- The consolidation requests of a list succeed from a state inside a block.

Each request adds at most one pending deposit, and the queue has room for each. -/
private theorem consolidationRequests_total {frame : ChainFrame} {spent : ChainSpend}
    {st : BeaconState Preset.mainnet fork} (fulu : .fusaka ≤ fork) (before : fork < .glamsterdam)
    (chain : ChainAt config frame spent st) (rates : Rates Preset.mainnet config)
    (requests : List ConsolidationRequest) :
    ∀ {a : BeaconState Preset.mainnet fork} {cost : Nat}, Moved config st cost st a →
      cost ≤ frame.limits.withdrawals * (frame.budget / Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat + 1) →
      PendingFits a (Nat.le_trans (by decide) fulu) →
      (a.pendingDeposits (Nat.le_trans (by decide) fulu)).data.size + requests.length ≤
        Preset.mainnet.PENDING_DEPOSITS_LIMIT.toNat →
      ∃ b, requests.foldlM (processConsolidationRequest config · (Nat.le_trans (by decide) fulu) ·) a = .ok b := by
  have electra : Fork.pectra ≤ fork := Nat.le_trans (by decide) fulu
  induction requests with
  | nil => exact fun _ _ _ _ => ⟨_, rfl⟩
  | cons request rest ih =>
    intro a cost moved costLe fits room
    rw [List.length_cons] at room
    obtain ⟨reached, facts, -, -⟩ := room_inside fulu chain moved 0 (by simpa using costLe)
    obtain ⟨middle, ok⟩ := processConsolidationRequest_total facts fits before request (by omega)
    have load := processConsolidationRequest_registryLoad_le ok
    have size := (sameSizes_processConsolidationRequest ok).1
    unfold registryLoad at load
    simp only [electra, ↓reduceDIte] at load
    obtain ⟨b, folded⟩ := ih (moved.step (moved_consolidationRequest rates ok)) costLe
      (pendingFits_consolidationRequest ok fits) (by omega)
    refine ⟨b, ?_⟩
    simp only [List.foldlM_cons, ok, bind, Except.bind]
    exact folded

/-- From Fulu and before Gloas, the requests of the execution layer of a block succeed.

They run after the slashings, the attestations, the voluntary exits and the changes of BLS credentials. -/
theorem requests_total_of_fulu {frame : ChainFrame} {spent : ChainSpend}
    {engine : ExecutionEngine Preset.mainnet fork} {block : BeaconBlock Preset.mainnet fork}
    {st t u : BeaconState Preset.mainnet fork} {checks : SignatureChecks} {parentSlot : Consensus.Slot}
    (fulu : .fusaka ≤ fork) (before : fork < .glamsterdam) (chain : ChainAt config frame spent st)
    (bounded : BlockBounded frame.limits block.body) (fits : PendingFits st (Nat.le_trans (by decide) fulu))
    (headed : processBlockHeader st block = .ok t)
    (reached : processBlockExecution config checks engine t block.body (Nat.le_trans (by decide) fulu) >>=
      (fun t => processRandao config checks t block.body) >>=
      (fun t => processEth1Data t block.body) = .ok u) :
    ∀ x, block.body.proposerSlashings.data.toList.foldlM (processProposerSlashing config checks) u >>=
        block.body.attesterSlashings.data.toList.foldlM (processAttesterSlashing config checks) >>=
        block.body.attestations.data.toList.foldlM (fun st a => processAttestation config checks st parentSlot a) >>=
        block.body.voluntaryExits.data.toList.foldlM (processVoluntaryExit config checks) >>=
        (block.body.blsToExecutionChanges (Nat.le_trans (by decide) fulu)).data.toList.foldlM
          (processBlsToExecutionChange config checks) = .ok x →
      ∃ after, processExecutionRequests config x block.body ⟨Nat.le_trans (by decide) fulu, before⟩ = .ok after := by
  intro x operated
  have electra : Fork.pectra ≤ fork := Nat.le_trans (by decide) fulu
  have fitsStart : PendingFits u electra := pendingFits_input electra headed reached fits
  simp only [bind_ok_iff] at operated reached
  obtain ⟨revealedState, ⟨executedState, executed, revealed⟩, voted⟩ := reached
  obtain ⟨exited, ⟨attested, ⟨slashed, ⟨proposed, proposersOk, attestersOk⟩, attestedOk⟩, exitedOk⟩, changedOk⟩ :=
    operated
  obtain ⟨blocks, holds, raised⟩ := chain.counted
  have rates := rates_of_run (chain.conditions.at (elapsed := (getCurrentEpoch st).toNat - frame.startEpoch)
    (Nat.le_of_succ_le raised) (by have := chain.le; omega))
  have header := moved_header (config := config) (st := st) headed
  have execution := moved_blockExecution (st := st) executed
  have randao := moved_randao (st := st) revealed
  have eth1 := moved_eth1 (config := config) (st := st) voted
  have movedSlashed : Moved config st 0 st slashed :=
    ((((header.1.step execution.1).step randao.1).step eth1.1).step
      (Moved.foldlM (fun _ _ _ ok => (moved_proposerSlashing rates ok).1) proposersOk)).step
      (Moved.foldlM (fun _ _ _ ok => (moved_attesterSlashing rates ok).1) attestersOk)
  have movedChanged : Moved config st 0 st x :=
    ((movedSlashed.step (Moved.foldlM (fun _ _ _ ok => moved_attestation ok) attestedOk)).step
      (Moved.foldlM (fun _ _ _ ok => moved_voluntaryExit rates ok) exitedOk)).step
      (Moved.foldlM (fun _ _ _ ok => (moved_blsChange ok).1) changedOk)
  -- The supply after the attestations is within the budget, so each balance is.
  obtain ⟨_, facts, -, -⟩ := room_inside fulu chain movedSlashed 0 (Nat.zero_le _)
  obtain ⟨effectiveLe, budgetLt⟩ := effective_inside chain movedSlashed
  have raisedChanged :=
    ((((((header.2.step execution.2).step randao.2).step eth1.2).trans
      (Raised.foldlM (count := fun _ => 1) (fun _ _ _ ok => (moved_proposerSlashing (st := st) rates ok).2)
        proposersOk)).trans
      (Raised.foldlM (count := fun slashing : AttesterSlashing Preset.mainnet fork =>
        slashing.attestation1.attestingIndices.data.size)
        (fun _ _ _ ok => (moved_attesterSlashing (st := st) rates ok).2) attestersOk)).trans
      (raised_attestations (Nat.le_trans (by decide) fulu) facts.within effectiveLe budgetLt attestedOk)).step
      (Raised.foldlM_fixed (fun _ _ _ ok => raised_voluntaryExit ok) exitedOk) |>.step
      (Raised.foldlM_fixed (fun _ _ _ ok => (moved_blsChange (st := st) ok).2) changedOk)
  have counted := bounded.slashings
  unfold blockSlashingCount at counted
  rw [← Array.length_toList] at counted
  have flagsShare := Nat.div_le_of_le_mul chain.covers.cap
  have supplied := supply_le_budget chain raisedChanged
    (by simp only [List.map_const', List.sum_replicate, smul_eq_mul, Nat.mul_one]; omega) (by omega)
  -- The partial withdrawals queued still fit.
  have fitsExited : PendingFits exited electra :=
    pendingFits_exits (count := block.body.voluntaryExits.data.toList.length) electra
      (bind_ok_iff.mpr ⟨_, bind_ok_iff.mpr ⟨_, proposersOk, attestersOk⟩, attestedOk⟩)
      (by rw [List.take_length]; exact exitedOk) fitsStart
  have fitsChanged : PendingFits x electra :=
    foldlM_ok_invariant (PendingFits · electra) (fun _ _ _ held ok => pendingFits_blsChange electra ok held)
      fitsExited changedOk
  -- The steps so far added no pending deposit.
  have loadHeader : LoadKept st t := by
    obtain ⟨_, _, rfl⟩ := processBlockHeader_eq headed
    exact LoadKept.of_validators
  have loadRandao : LoadKept executedState revealedState := by
    obtain ⟨_, rfl⟩ := processRandao_eq revealed
    exact LoadKept.of_validators
  have loadEth1 : LoadKept revealedState u := by
    obtain ⟨_, _, rest⟩ := processEth1Data_eq voted
    rw [← rest]
    exact LoadKept.of_validators
  have loadChanged : LoadKept st x :=
    (((((((loadHeader.trans (loadKept_processBlockExecution executed)).trans loadRandao).trans loadEth1).trans
      (LoadKept.foldlM (fun _ _ _ ok => loadKept_processProposerSlashing ok) proposersOk)).trans
      (LoadKept.foldlM (fun _ _ _ ok => loadKept_processAttesterSlashing ok) attestersOk)).trans
      (LoadKept.foldlM (fun _ _ _ ok => loadKept_processAttestation ok) attestedOk)).trans
      (LoadKept.foldlM (fun _ _ _ ok => loadKeptLaws.processVoluntaryExit ok) exitedOk)).trans
      (LoadKept.foldlM (fun _ _ _ ok => loadKeptLaws.processBlsToExecutionChange ok) changedOk)
  have pendingRoom := pending_room electra chain bounded loadChanged
  unfold blockRequestCount at pendingRoom
  simp only [electra, before, and_self, ↓reduceDIte] at pendingRoom
  obtain ⟨deposited, depositsOk, depositedSize⟩ := depositRequests_total (electra := electra)
    (block.body.executionRequests ⟨electra, before⟩).deposits.data.toList (s := x)
    (by rw [Array.length_toList]; omega)
  have movedDeposited := movedChanged.step (Moved.foldlM (fun _ _ _ ok => moved_depositRequest ok) depositsOk)
  have balanceDeposited := depositRequests_balanceSum depositsOk
  have fitsDeposited : PendingFits deposited electra :=
    foldlM_ok_invariant (PendingFits · electra) (fun _ _ _ held ok => pendingFits_depositRequest ok held)
      fitsChanged depositsOk
  have withdrawalsLe := bounded.withdrawals
  unfold blockWithdrawalRequests at withdrawalsLe
  have notGloas : ¬ Fork.glamsterdam ≤ fork := Nat.not_le.mpr before
  simp only [notGloas, electra, ↓reduceDIte, Array.length_toList] at withdrawalsLe
  have costLe := Nat.mul_le_mul_right
    (frame.budget / Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat + 1) withdrawalsLe
  obtain ⟨withdrawn, withdrawalsOk, movedWithdrawn, fitsWithdrawn, loadWithdrawn⟩ :=
    withdrawalRequests_total fulu chain rates (block.body.executionRequests ⟨electra, before⟩).withdrawals.data.toList
      movedDeposited (by rw [Nat.zero_add, Array.length_toList]; exact costLe) (by omega) fitsDeposited
  obtain ⟨final, consolidationsOk⟩ := consolidationRequests_total fulu before chain rates
    (block.body.executionRequests ⟨electra, before⟩).consolidations.data.toList movedWithdrawn
    (by rw [Nat.zero_add, Array.length_toList]; exact costLe) fitsWithdrawn
    (by rw [loadWithdrawn.2, depositedSize, Array.length_toList, Array.length_toList]; omega)
  refine ⟨final, ?_⟩
  unfold processExecutionRequests
  simp only [← Array.foldlM_toList, depositsOk, withdrawalsOk, bind, Except.bind]
  exact consolidationsOk

/-- The facts of a chain after the slots before a block. -/
theorem ChainStart.at_block {bf : Fork} {frame : ChainFrame} {spent : ChainSpend}
    {s : BeaconState Preset.mainnet fork} {st : BeaconState Preset.mainnet bf} {slot : Consensus.Slot}
    (chain : ChainStart config frame spent s) (altair : .altair ≤ fork) (later : s.slot < slot)
    (inside : slot.toNat / 32 ≤ frame.startEpoch + frame.epochs)
    (signers : SignersAtEnds config SignatureChecks.bls ⟨fork, s⟩ (slot.toNat - s.slot.toNat))
    (draws : DrawsEnd config SignatureChecks.bls ⟨fork, s⟩ (slot.toNat - s.slot.toNat))
    (sized : StatesSized config SignatureChecks.bls ⟨fork, s⟩ (slot.toNat - s.slot.toNat))
    (slots : processSlotsAcross config SignatureChecks.bls ⟨fork, s⟩ slot = .ok ⟨bf, st⟩) (landed : st.slot = slot) :
    ChainAt config frame spent st := by
  obtain ⟨blocks, holds⟩ := chain.holds
  have conditions := chain.conditions.spend chain.within
  obtain ⟨after, computed, advanced⟩ := chainHolds_processSlotsAcross conditions chain.fits holds altair later
    inside signers draws sized
  cases computed.symm.trans slots
  have raised : blocks + 1 ≤ Preset.mainnet.chainBlocks frame.epochs := by
    have counted : blocks ≤ s.slot.toNat + 1 - frame.startEpoch * 32 := holds.counted
    have started := advanced.started
    have before := UInt64.lt_iff_toNat_lt.mp later
    rw [getCurrentEpoch_toNat, landed] at started
    show blocks + 1 ≤ (frame.epochs + 1) * 32
    omega
  refine ⟨conditions, chain.fits, chain.covers.spend chain.within, ⟨blocks, advanced, raised⟩, ?_, chain.period⟩
  have epoch := getCurrentEpoch_toNat st
  rw [landed, show Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 from rfl] at epoch
  omega

/-- Swapping the latest block header moves nothing. -/
private theorem moved_withHeader {st : BeaconState Preset.mainnet fork} (h : BeaconBlockHeader)
    (a : BeaconState Preset.mainnet fork) : Moved config st 0 a (withHeader h a) ∧ Raised 0 0 a (withHeader h a) :=
  ⟨Moved.of_plain Plain.of_validators rfl
      (BlockFrame.of_validators (state := a) (after := withHeader h a) ⟨rfl, rfl⟩).toFrame rfl,
    Raised.of_fixed ⟨rfl, rfl, rfl, rfl, rfl⟩ rfl (effectiveKept_data rfl)⟩

private theorem moved_parentPayload {st a b : BeaconState Preset.mainnet fork}
    (rates : Rates Preset.mainnet config) {checks : SignatureChecks} {gloas : .glamsterdam ≤ fork}
    {body : BeaconBlockBody Preset.mainnet fork} {cap : Nat} (capped : balanceSum a ≤ cap)
    (ok : processParentExecutionPayload config checks a gloas body = .ok b) :
    Moved config st (partialExitCost Preset.mainnet cap body) a b ∧
      Raised 0 ((body.parentExecutionRequests gloas).deposits.data.toList.map (·.amount.toNat)).sum a b := by
  obtain ⟨kept, size⟩ := effectiveKept_parentPayload ok
  refine ⟨⟨size, kept, (frame_processParentExecutionPayload ok).toFrame,
    (payloadInputs_processParentExecutionPayload ok).proposerLookahead,
    fun _ => moves_parentPayload rates capped ok⟩, rise_parentPayload ok,
    fun bounded => ⟨bounded.of_kept kept (Nat.le_of_eq size), ?_⟩⟩
  have same : slashedBalanceSum b = slashedBalanceSum a := by
    unfold slashedBalanceSum
    rw [same_parentPayload ok]
  omega

/-- The payload of the parent, with the slot of the parent given. -/
private theorem moved_parentPayloadAt {st a b : BeaconState Preset.mainnet fork}
    (rates : Rates Preset.mainnet config) {checks : SignatureChecks} {gloas : .glamsterdam ≤ fork}
    {body : BeaconBlockBody Preset.mainnet fork} {parentSlot : Consensus.Slot} {cap : Nat}
    (capped : balanceSum a ≤ cap)
    (ok : processParentExecutionPayloadAt config checks a gloas body parentSlot = .ok b) :
    Moved config st (partialExitCost Preset.mainnet cap body) a b ∧
      Raised 0 ((body.parentExecutionRequests gloas).deposits.data.toList.map (·.amount.toNat)).sum a b := by
  obtain ⟨header, slot⟩ : ∃ header : BeaconBlockHeader, header.slot = parentSlot :=
    ⟨{ a.latestBlockHeader with slot := parentSlot }, rfl⟩
  obtain ⟨run, -⟩ := processParentExecutionPayloadAt_ok ok header slot
  have first := moved_withHeader (config := config) (st := st) header a
  have same : balanceSum (withHeader header a) = balanceSum a := rfl
  have middle := moved_parentPayload (st := st) rates (cap := cap) (same ▸ capped) run
  have last := moved_withHeader (config := config) (st := st) b.latestBlockHeader (withHeader header b)
  rw [show withHeader b.latestBlockHeader (withHeader header b) = b from rfl] at last
  exact ⟨by simpa using (first.1.trans middle.1).step last.1, by simpa using (first.2.trans middle.2).step last.2⟩

/-- From Gloas, the operations start after the header, the payload of the parent and the steps before Gloas.

The signatures of the payload of the parent may be checked on their own. -/
theorem OperationsStart.of_gloas {frame : ChainFrame} {spent : ChainSpend}
    {engine : ExecutionEngine Preset.mainnet fork} {block : BeaconBlock Preset.mainnet fork}
    {st t u : BeaconState Preset.mainnet fork} {early checks : SignatureChecks} {parentSlot : Consensus.Slot}
    (gloas : .glamsterdam ≤ fork) (chain : ChainAt config frame spent st)
    (bounded : BlockBounded frame.limits block.body) (headed : processBlockHeader st block = .ok t)
    (reached : (processParentExecutionPayloadAt config early t gloas block.body parentSlot >>= fun u =>
        processBlockExecution config checks engine u block.body (Nat.le_trans (by decide) gloas)) >>=
      (fun t => processRandao config checks t block.body) >>=
      (fun t => processEth1Data t block.body) = .ok u) :
    OperationsStart config frame st u := by
  simp only [bind_ok_iff] at reached
  obtain ⟨_, ⟨_, ⟨_, parented, executed⟩, revealed⟩, voted⟩ := reached
  obtain ⟨blocks, holds, raised⟩ := chain.counted
  have rates := rates_of_run (chain.conditions.at (elapsed := (getCurrentEpoch st).toNat - frame.startEpoch)
    (Nat.le_of_succ_le raised) (by have := chain.le; omega))
  have header := moved_header (config := config) (st := st) headed
  have capped : balanceSum t ≤ frame.budget := by
    have := supply_le_budget chain header.2 (Nat.zero_le _) (Nat.zero_le _)
    omega
  have parent := moved_parentPayloadAt (st := st) rates capped parented
  have execution := moved_blockExecution (st := st) executed
  have randao := moved_randao (st := st) revealed
  have eth1 := moved_eth1 (config := config) (st := st) voted
  refine ⟨_, _, (((header.1.trans parent.1).step execution.1).step randao.1).step eth1.1,
    (((header.2.trans parent.2).step execution.2).step randao.2).step eth1.2, ?_, ?_⟩
  · rw [Nat.zero_add]
    exact (partialExitCost_le frame.budget block.body).trans (Nat.mul_le_mul_right _ bounded.withdrawals)
  · refine Nat.le_trans ?_ bounded.deposits
    simp only [blockDepositAmount, gloas, ↓reduceDIte, Nat.zero_add]
    omega

end LeanLh.Spec
