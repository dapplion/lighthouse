module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.AttestationProcess
public import LeanLh.Spec.BodyGloas
public import LeanLh.Spec.ChainInside
public import LeanLh.Spec.ChainKept
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.Eth1Votes
public import LeanLh.Spec.HeaderFrame
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.Loop
public import LeanLh.Spec.PayloadStageGloasRefines
public import LeanLh.Spec.PendingSum
public import LeanLh.Spec.StageScoresKept
public import LeanLh.Spec.TargetKept
public import LeanLh.Spec.Transition
public import LeanLh.Spec.TransitionFirst
public import LeanLh.Spec.WithdrawalIndex
public import LeanLh.Spec.WithdrawalIndexKept
public import LeanLh.Spec.WithdrawalsBeforeGloas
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
public import EthLib.Consensus.Proofs.Transition.RootLinks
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
public import EthLib.Consensus.Proofs.Transition.WithdrawalsPass
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.BuilderRequests
public import EthLib.Consensus.Transition.ForkBoundary
public import EthLib.Consensus.Transition.ParentPayload
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# The room hypotheses of a block, from EthLib's chain facts

`FuluRoom` and `GloasRoom` say that the spec's arithmetic succeeds at each step of a block.
EthLib's chain facts give the fields about slashings and about starting an exit.
`FuluRest` and `GloasRest` hold the fields they do not give.

Source: `Refines/ChainRooms.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

variable {config : Config} {fork : Fork}

/-- The spec sums the pending partial withdrawals of a validator without an arithmetic error. -/
def PendingRoom (s : BeaconState Preset.mainnet fork) (index : ValidatorIndex) : Prop :=
  ∀ electra : .pectra ≤ fork, ((s.pendingPartialWithdrawals electra).data.toList.map fun w =>
    if w.validatorIndex = index then w.amount.toNat else 0).sum < 2 ^ 64

theorem PendingFits.room {s : BeaconState Preset.mainnet fork} {electra : .pectra ≤ fork}
    (fits : PendingFits s electra) (index : ValidatorIndex) : PendingRoom s index := by
  intro _
  have bound := fits index
  unfold pendingWithdrawalSum at bound
  simp only [EthLib.Base.sum_map_ite_eq_sum_filter
    fun withdrawal : PendingPartialWithdrawal => withdrawal.validatorIndex = index]
  exact Nat.lt_of_le_of_lt (Nat.le_add_right _ _) bound

/-- The payload of the parent keeps `PendingFits`, with the slot of the parent given. -/
theorem pendingFits_parentPayloadAt {a b : BeaconState Preset.mainnet fork} {checks : SignatureChecks}
    {gloas : .glamsterdam ≤ fork} {body : BeaconBlockBody Preset.mainnet fork} {parentSlot : Consensus.Slot}
    (electra : .pectra ≤ fork) (ok : processParentExecutionPayloadAt config checks a gloas body parentSlot = .ok b)
    (fits : PendingFits a electra) : PendingFits b electra := by
  obtain ⟨header, slot⟩ : ∃ header : BeaconBlockHeader, header.slot = parentSlot :=
    ⟨{ a.latestBlockHeader with slot := parentSlot }, rfl⟩
  obtain ⟨run, -⟩ := processParentExecutionPayloadAt_ok ok header slot
  have before : PendingFits (withHeader header a) electra := fits.of_queue rfl
  exact (pendingStep_parentPayload electra run before).of_queue rfl

/-- The payload of the parent keeps the slot and the eth1 votes, with the slot of the parent given. -/
theorem votesKept_parentPayloadAt {a b : BeaconState Preset.mainnet fork} {checks : SignatureChecks}
    {gloas : .glamsterdam ≤ fork} {body : BeaconBlockBody Preset.mainnet fork} {parentSlot : Consensus.Slot}
    (ok : processParentExecutionPayloadAt config checks a gloas body parentSlot = .ok b) : VotesKept a b := by
  obtain ⟨header, slot⟩ : ∃ header : BeaconBlockHeader, header.slot = parentSlot :=
    ⟨{ a.latestBlockHeader with slot := parentSlot }, rfl⟩
  obtain ⟨run, -⟩ := processParentExecutionPayloadAt_ok ok header slot
  have before : VotesKept a (withHeader header a) := rfl
  have after : VotesKept (withHeader header a) (withHeader header b) := votesKept_parentPayload run
  exact before.trans after

private theorem votingPeriod_mainnet : 0 < votingPeriod Preset.mainnet ∧ votingPeriod Preset.mainnet < 2 ^ 64 := by
  decide

/-- From Fulu and before Gloas, the withdrawals of a block succeed on the state after its header.

The expected withdrawals pass, and they apply. -/
theorem withdrawals_after_header {bf : Fork} {block : BeaconBlock Preset.mainnet bf} {fulu : .fusaka ≤ bf}
    {st t : BeaconState Preset.mainnet bf} (before : bf < .glamsterdam) (counted : CountedOk ⟨bf, st⟩)
    (invariant : Invariant st) (registry : st.validators.data.size ≤ 2 ^ 40)
    (slotted : Preset.mainnet.MAX_WITHDRAWALS_PER_PAYLOAD.toNat * block.slot.toNat < 2 ^ 64)
    (headed : processBlockHeader st block = .ok t) :
    ∃ exp, getExpectedWithdrawals t (Nat.le_trans (by decide) fulu) = .ok exp ∧
      ∃ after, applyExpectedWithdrawals t (Nat.le_trans (by decide) fulu) exp = .ok after := by
  have electra : Fork.pectra ≤ bf := Nat.le_trans (by decide) fulu
  obtain ⟨-, -, -, -, _, found, -⟩ := processBlockHeader_checks headed
  have nonempty : 0 < st.validators.data.size :=
    Nat.zero_lt_of_lt (Array.getElem?_eq_some_iff.mp (getValidator_eq_ok_iff.mp found)).1
  have room := WithdrawalsCounted.room counted headed (WithdrawalIndexKept.refl st)
    (Nat.le_trans (by decide) electra) slotted
  have partials : (st.pendingPartialWithdrawals electra).data.size < 2 ^ 64 :=
    Nat.lt_of_le_of_lt ((st.pendingPartialWithdrawals electra).bound before) (by decide)
  obtain ⟨bodyRoot, _, rfl⟩ := processBlockHeader_eq headed
  let headedState : BeaconState Preset.mainnet bf := { st with latestBlockHeader :=
    ⟨block.slot, block.proposerIndex, block.parentRoot, Vector.replicate 32 0, bodyRoot⟩ }
  obtain ⟨exp, expected, -⟩ := getExpectedWithdrawals_ok_before_gloas (state := headedState)
    Preset.mainnet_withdrawalsFit electra before nonempty registry invariant.balancesMatch
    invariant.sweepStartInside invariant.partialWithdrawalsInside room partials
  exact ⟨exp, expected, applyExpectedWithdrawals_ok_before_gloas (state := headedState)
    Preset.mainnet_withdrawalsFit electra before nonempty registry invariant.balancesMatch
    invariant.sweepStartInside invariant.partialWithdrawalsInside room partials expected⟩

/-- From Fulu and before Gloas, one value is the expected withdrawals of the state after the header of a block. -/
theorem expected_after_header {bf : Fork} {block : BeaconBlock Preset.mainnet bf} {fulu : .fusaka ≤ bf}
    {st : BeaconState Preset.mainnet bf} (before : bf < .glamsterdam) (counted : CountedOk ⟨bf, st⟩)
    (invariant : Invariant st) (registry : st.validators.data.size ≤ 2 ^ 40)
    (slotted : Preset.mainnet.MAX_WITHDRAWALS_PER_PAYLOAD.toNat * block.slot.toNat < 2 ^ 64) :
    ∃ exp, ∀ t, processBlockHeader st block = .ok t →
      getExpectedWithdrawals t (Nat.le_trans (by decide) fulu) = .ok exp := by
  cases headed : processBlockHeader st block with
  | error _ => exact ⟨⟨#[], 0, 0, 0, 0⟩, fun _ ok => by cases ok⟩
  | ok t =>
    obtain ⟨exp, expected, -⟩ := withdrawals_after_header (fulu := fulu) before counted invariant registry slotted
      headed
    exact ⟨exp, fun _ ok => by cases ok; exact expected⟩

/-- `FuluRoom`, from EthLib's chain facts at the state before the block. -/
theorem FuluRoom.of_chain {bf : Fork} {frame : ChainFrame} {spent : ChainSpend}
    {engine : ExecutionEngine Preset.mainnet bf} {block : BeaconBlock Preset.mainnet bf} {fulu : .fusaka ≤ bf}
    {before : bf < .glamsterdam} {st t : BeaconState Preset.mainnet bf} (chain : ChainAt config frame spent st)
    (pending : PendingOk ⟨bf, st⟩) (votes : VotesOk ⟨bf, st⟩) (counted : CountedOk ⟨bf, st⟩)
    (invariant : Invariant st) (registry : st.validators.data.size ≤ 2 ^ 40)
    (slotted : Preset.mainnet.MAX_WITHDRAWALS_PER_PAYLOAD.toNat * block.slot.toNat < 2 ^ 64)
    (bounded : BlockBounded frame.limits block.body) (headed : processBlockHeader st block = .ok t) :
    FuluRoom config engine block fulu before st t where
  withdrawn exp expected := by
    obtain ⟨other, otherOk, applied⟩ := withdrawals_after_header (fulu := fulu) before counted invariant registry
      slotted headed
    cases otherOk.symm.trans expected
    exact applied
  voted u reached := by
    simp only [bind_ok_iff] at reached
    obtain ⟨_, executed, revealed⟩ := reached
    exact (votes _).voted headed ((votesKept_blockExecution executed).trans (votesKept_randao revealed))
      votingPeriod_mainnet.1 votingPeriod_mainnet.2
  operations u reached :=
    have start : OperationsStart config frame st u := .of_fulu _ _ headed reached
    have electra : Fork.pectra ≤ bf := Nat.le_trans (by decide) fulu
    have fits : PendingFits u electra := pendingFits_input electra headed reached (pending electra)
    { proposers := start.proposers fulu chain bounded headed
      attesters := start.attesters fulu chain bounded headed
      exits := fun v ok j x hj hx =>
        have exit := start.exits (block := block) fulu chain v ok j x hj hx
        ⟨exit.1, (pendingFits_exits electra ok hx fits).room _, exit.2⟩
      requests := requests_total_of_fulu fulu before chain bounded (pending electra) headed reached }

/-- The fields of `GloasOperationsRoom` that EthLib's chain facts do not give. -/
structure GloasOperationsRest (config : Config) (s : BeaconState Preset.mainnet fork)
    (body : BeaconBlockBody Preset.mainnet fork) (parentSlot : UInt64) (altair : .altair ≤ fork) : Prop where
  attestations : ∀ t, body.proposerSlashings.data.toList.foldlM (processProposerSlashing config .acceptAll) s >>=
      body.attesterSlashings.data.toList.foldlM (processAttesterSlashing config .acceptAll) = .ok t →
    FoldRoom (fun st a => processAttestation config .acceptAll st parentSlot a)
      (fun u a => PaymentRoom u a altair parentSlot) body.attestations.data.toList t

/-- The fields of `GloasRoom` that EthLib's chain facts do not give. -/
structure GloasRest (config : Config) (engine : ExecutionEngine Preset.mainnet fork)
    (block : BeaconBlock Preset.mainnet fork) (gloas : .glamsterdam ≤ fork) (before : fork < .hegota)
    (st t : BeaconState Preset.mainnet fork) : Prop where
  payload : PayloadRoom config t gloas block.body st.latestBlockHeader.slot
  operations : ∀ u, (processParentExecutionPayloadAt config .bls t gloas block.body st.latestBlockHeader.slot >>= fun u =>
        processBlockExecution config .acceptAll engine u block.body (Nat.le_trans (by decide) gloas)) >>=
      (fun t => processRandao config .acceptAll t block.body) >>=
      (fun t => processEth1Data before t block.body) = .ok u →
    GloasOperationsRest config u block.body st.latestBlockHeader.slot (Nat.le_trans (by decide) gloas)

/-- `GloasRoom`, from EthLib's chain facts at the state before the block and the fields they do not give. -/
theorem GloasRest.room {frame : ChainFrame} {spent : ChainSpend} {engine : ExecutionEngine Preset.mainnet fork}
    {block : BeaconBlock Preset.mainnet fork} {gloas : .glamsterdam ≤ fork} {before : fork < .hegota}
    {st t : BeaconState Preset.mainnet fork} (rest : GloasRest config engine block gloas before st t)
    (chain : ChainAt config frame spent st) (pending : PendingOk ⟨fork, st⟩) (votes : VotesOk ⟨fork, st⟩)
    (bounded : BlockBounded frame.limits block.body) (headed : processBlockHeader st block = .ok t) :
    GloasRoom config engine block gloas before st t where
  payload := rest.payload
  voted u reached := by
    simp only [bind_ok_iff] at reached
    obtain ⟨_, ⟨_, parented, executed⟩, revealed⟩ := reached
    exact (votes _).voted headed
      ((votesKept_parentPayloadAt parented).trans ((votesKept_blockExecution executed).trans (votesKept_randao revealed)))
      votingPeriod_mainnet.1 votingPeriod_mainnet.2
  operations u reached :=
    have fulu : Fork.fusaka ≤ fork := Nat.le_trans (by decide) gloas
    have start : OperationsStart config frame st u := .of_gloas gloas before chain bounded headed reached
    have electra : Fork.pectra ≤ fork := Nat.le_trans (by decide) gloas
    have fits : PendingFits u electra := by
      have laws := pendingInputLaws (config := config) (checks := .acceptAll) (preset := Preset.mainnet) electra
      have walked := reached
      simp only [bind_ok_iff] at walked
      obtain ⟨_, ⟨_, ⟨_, parented, executed⟩, revealed⟩, voted⟩ := walked
      exact laws.eth1 voted (laws.randao revealed (laws.execution executed
        (pendingFits_parentPayloadAt electra parented (laws.header headed (pending electra)))))
    { proposers := start.proposers fulu chain bounded headed
      attesters := start.attesters fulu chain bounded headed
      attestations := (rest.operations u reached).attestations
      exits := fun v ok j x hj hx =>
        have exit := start.exits (block := block) fulu chain v ok j x hj hx
        ⟨exit.1, (pendingFits_exits electra ok hx fits).room _, exit.2⟩ }

end LeanLh.Spec
