module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.AttestationCommittees
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.ListShuffle
public import LeanLh.Spec.ParentPayloadFrame
public import LeanLh.Spec.QueuesFit
public import LeanLh.Spec.QueuesKept
public import LeanLh.Spec.SlashValidator
public import LeanLh.Spec.StepKept
public import LeanLh.Spec.TargetKept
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
public import EthLib.Consensus.Proofs.Transition.Totality.EpochBounds
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.PendingDeposits
public import EthLib.Consensus.Proofs.Transition.Totality.PotentialSteps
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoad
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadChain
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proofs.Transition.Totality.Shape
public import EthLib.Consensus.Proofs.Transition.Totality.SlashValidator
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

/-!
# The request queues stay within their limits along a chain

`QueuesOk` is a field of `Carried`.

Source: `Refines/QueuesFitWalk.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open Uint64 EpochStage EpochTrace

variable {fork : Fork} {checks : SignatureChecks} {config : Config}

/-- A step that keeps `QueuesFit`. -/
def QueuesStep (electra : .pectra ≤ fork) (s t : BeaconState Preset.mainnet fork) : Prop :=
  QueuesFit s electra → QueuesFit t electra

theorem QueuesKept.step {s t : BeaconState Preset.mainnet fork} {electra : .pectra ≤ fork} (kept : QueuesKept s t) :
    QueuesStep electra s t := by
  intro fit
  have partials : t.pendingPartialWithdrawals = s.pendingPartialWithdrawals := congrArg Prod.fst kept
  have consolidations : t.pendingConsolidations = s.pendingConsolidations := congrArg Prod.snd kept
  unfold QueuesFit
  rw [partials, consolidations]
  exact fit

/-- Each stage of an epoch keeps `QueuesFit`: one stage consumes consolidations, and the others keep both queues. -/
theorem queuesStep_action {stage : EpochStage} {s t : BeaconState Preset.mainnet fork} (electra : .pectra ≤ fork)
    (computed : action config checks stage s = .ok t) : QueuesStep electra s t := by
  by_cases consolidations : stage = .pendingConsolidations
  · subst consolidations
    intro fit
    have edge := action_cases.mp computed
    simp only [Edge] at edge
    split at edge
    · simp only [processPendingConsolidations, bind_ok_iff, liftAccessor_ok, pure, Except.pure,
        Except.ok.injEq] at edge
      obtain ⟨_, _, ⟨passed, read⟩, pass, rfl⟩ := edge
      have kept := (passPendingConsolidations_of QueuesKept QueuesKept.refl (fun one two => one.trans two)
        (fun _ => True)
        (fun _ _ _ lowered raised =>
          ((stepKept_decreaseBalance lowered).toQueues).trans ((stepKept_increaseBalance raised).toQueues))
        (fun _ _ => trivial) pass).2
      have base := kept.step (electra := electra) fit
      refine ⟨base.1, ?_⟩
      have bound := fit.2
      show (Array.extract _ _ _).size ≤ _
      simp only [Array.size_extract]
      omega
    · exact absurd electra (by assumption)
  · exact (queuesKept_action consolidations computed).step

/-- One slot keeps `QueuesFit`, with the epoch at its end when one is due. -/
theorem advanceSlot_queuesFit {s t : BeaconState Preset.mainnet fork} (electra : .pectra ≤ fork)
    (computed : advanceSlot config .bls s = .ok t) (fit : QueuesFit s electra) : QueuesFit t electra := by
  obtain ⟨run, rfl⟩ := advanceSlot_steps computed
  obtain ⟨writes, cachedEq⟩ := processSlot_ok run.cachedOk
  have cached : QueuesFit run.cached electra := by
    rw [cachedEq]
    exact fit
  have epoched : QueuesFit run.epoched electra := by
    obtain ⟨_, epochedOk⟩ | ⟨_, same⟩ := epochIfLast_cases run.epochedOk
    · exact (processEpoch_trace epochedOk).transport (QueuesStep electra) (fun _ => id)
        (fun one two => two ∘ one) (fun _ _ _ _ ok => queuesStep_action electra ok) cached
    · rw [same]
      exact cached
  exact epoched

/-- `QueuesFit` of a state at some fork, from Electra. -/
def QueuesOk (forked : ForkedBeaconState Preset.mainnet) : Prop :=
  ∀ electra : .pectra ≤ forked.fork, QueuesFit forked.state electra

/-- The upgrades due at a slot keep `QueuesOk`. -/
theorem processUpgrades_queuesOk {forked after : ForkedBeaconState Preset.mainnet}
    (computed : processUpgrades config .bls forked = .ok after) (holds : QueuesOk forked) : QueuesOk after := by
  refine processUpgrades_induction (property := QueuesOk) ?_ holds computed
  intro pre post held stepOk electra
  by_cases early : post.val.fork < .glamsterdam
  · exact QueuesFit.of_pre _ electra early
  obtain ⟨preFork, preState⟩ := pre
  cases preFork <;>
    simp only [upgradeNext, bind_ok_iff, pure, Except.pure, Except.ok.injEq, throw, throwThe,
      MonadExceptOf.throw, reduceCtorEq] at stepOk
  all_goals first
    | (obtain ⟨a, ok, rfl⟩ := stepOk
       first
         | (dsimp only at early
            exact absurd (by decide) early)
         | (unfold upgradeToGloas at ok
            obtain ⟨root, -, rest⟩ := bind_ok_iff.mp ok
            obtain ⟨window, -, onboarded⟩ := bind_ok_iff.mp rest
            obtain ⟨⟨builders, pending, rfl⟩, -⟩ := onboardBuildersFromPendingDeposits_spec onboarded
            exact ⟨(preState.pendingPartialWithdrawals (by decide)).bound (by decide),
              (preState.pendingConsolidations (by decide)).bound (by decide)⟩)
         | (obtain rfl := upgradeToHeze_ok_iff.mp ok
            have fit : QueuesFit preState (show Fork.pectra ≤ Fork.glamsterdam by decide) :=
              held (show Fork.pectra ≤ Fork.glamsterdam by decide)
            exact fit))

/-- A walk of slots keeps `QueuesOk`. -/
theorem advanceSlotsAcross_queuesOk :
    ∀ {count : Nat} {forked after : ForkedBeaconState Preset.mainnet},
      advanceSlotsAcross config .bls count forked = .ok after → QueuesOk forked → QueuesOk after
  | 0, forked, after, computed, holds => by
    simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at computed
    exact computed ▸ holds
  | count + 1, forked, after, computed, holds => by
    simp only [advanceSlotsAcross, bind_ok_iff] at computed
    obtain ⟨next, nextOk, rest⟩ := computed
    obtain ⟨advanced, advancedOk, upgraded⟩ := bind_ok_iff.mp nextOk
    have stepped : QueuesOk ⟨forked.fork, advanced⟩ := fun electra =>
      advanceSlot_queuesFit electra advancedOk (holds electra)
    exact advanceSlotsAcross_queuesOk rest (processUpgrades_queuesOk upgraded stepped)

/-- The slots before a block keep `QueuesOk`, with the upgrades on the way. -/
theorem processSlotsAcross_queuesOk {forked after : ForkedBeaconState Preset.mainnet} {slot : Consensus.Slot}
    (computed : processSlotsAcross config .bls forked slot = .ok after) (holds : QueuesOk forked) : QueuesOk after := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at computed
  obtain ⟨_, _, advanced⟩ := computed
  exact advanceSlotsAcross_queuesOk advanced holds

/-- The withdrawals keep `QueuesFit`: they only drop a prefix of the partial withdrawals. -/
theorem queuesStep_processWithdrawals {s t : BeaconState Preset.mainnet fork} {capella : .shapella ≤ fork}
    (electra : .pectra ≤ fork) {payload : Until .glamsterdam fork (ExecutionPayload Preset.mainnet fork)}
    (computed : processWithdrawals s capella payload = .ok t) : QueuesStep electra s t :=
  processWithdrawals_of (QueuesStep electra) (fun fit => fit) (fun _ applied =>
    applyExpectedWithdrawals_of_updates (QueuesStep electra) (fun _ => id) (fun one two => two ∘ one)
      (fun step => QueuesKept.step (by rw [applyWithdrawal_eq step]; rfl)) (fun _ _ => QueuesKept.step rfl)
      (fun _ _ _ => QueuesKept.step rfl) (fun _ _ _ _ => QueuesKept.step rfl) (fun _ _ => QueuesKept.step rfl)
      (fun _ _ => QueuesKept.step rfl)
      (fun s _ count fit => by
        refine ⟨?_, fit.2⟩
        have bound := fit.1
        unfold updatePendingPartialWithdrawals
        simp only [Array.size_extract]
        omega) applied) computed

/-- A block keeps `QueuesFit`, from Gloas. -/
theorem queuesFit_processBlock {s t : BeaconState Preset.mainnet fork} {engine : ExecutionEngine Preset.mainnet fork}
    {block : BeaconBlock Preset.mainnet fork} (gloas : .glamsterdam ≤ fork)
    (computed : processBlock config checks engine s block = .ok t)
    (fit : QueuesFit s (Nat.le_trans (by decide) gloas)) : QueuesFit t (Nat.le_trans (by decide) gloas) := by
  have electra : Fork.pectra ≤ fork := Nat.le_trans (by decide) gloas
  let laws : BlockOperationLaws config checks (QueuesStep (fork := fork) electra) :=
    { refl := fun _ => id
      trans := fun one two => two ∘ one
      proposerSlashing := fun ok =>
        ((stepKept_slashValidator (slashValidator_of_processProposerSlashing ok)).toQueues).step
      attesterSlashing := fun ok =>
        (foldlM_slashIfSlashable_rel QueuesKept QueuesKept.refl (fun one two => one.trans two)
          (fun _ _ slashed => (stepKept_slashValidator slashed).toQueues)
          (foldlM_slashIfSlashable_of_processAttesterSlashing ok)).step
      attestation := fun ok => ((stepKept_processAttestation ok).toQueues).step
      deposit := fun ok => ((stepKept_processDeposit ok).toQueues).step
      initiateValidatorExit := fun ok => ((stepKept_initiateValidatorExit ok).toQueues).step
      setValidatorAt := fun _ set _ _ => ((stepKept_setValidatorAt set).toQueues).step
      executionRequests := fun {_ _ _ pre} _ => absurd gloas (Nat.not_le_of_lt pre.2) }
  let input : BlockInputLaws config checks (QueuesStep (fork := fork) electra) :=
    { refl := fun _ => id
      trans := fun one two => two ∘ one
      parentPayload := fun paid => (parentPayloadFrame paid).fit
      header := fun headed => by
        obtain ⟨_, _, rfl⟩ := processBlockHeader_eq headed
        exact QueuesKept.step rfl
      execution := fun executed =>
        processBlockExecution_of_writes (QueuesStep electra) (fun fit => fit) (fun one two => two ∘ one)
          (queuesStep_processWithdrawals electra) (fun _ _ => QueuesKept.step rfl) executed
      randao := fun revealed => by
        obtain ⟨_, rfl⟩ := processRandao_eq revealed
        exact QueuesKept.step rfl
      eth1 := fun voted => by
        obtain ⟨_, _, rest⟩ := processEth1Data_eq voted
        rw [← rest]
        exact QueuesKept.step rfl }
  exact laws.processBlock (fun started => input.walk started)
    (fun synced => by obtain ⟨_, rfl⟩ := processSyncAggregate_eq synced; exact QueuesKept.step rfl) computed fit

end LeanLh.Spec
