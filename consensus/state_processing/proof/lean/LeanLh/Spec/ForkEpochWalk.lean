module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.PtcWindowKept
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
# A state is at Gloas no earlier than the Gloas fork epoch

Source: `Refines/ForkEpochWalk.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

variable {config : Config}

/-- A state from Fulu on whose slot is at or after the Gloas fork epoch when its fork is Gloas or later. -/
def ForkSlotOk (config : Config) (st : ForkedBeaconState Preset.mainnet) : Prop :=
  .fusaka ≤ st.fork ∧ (.glamsterdam ≤ st.fork → config.GLOAS_FORK_EPOCH.toNat * 32 ≤ st.state.slot.toNat)

theorem processUpgrades_forkSlotOk {checks : SignatureChecks} {forked after : ForkedBeaconState Preset.mainnet}
    (computed : processUpgrades config checks forked = .ok after) (holds : ForkSlotOk config forked) :
    ForkSlotOk config after := by
  refine processUpgrades_induction_due (property := ForkSlotOk config) ?_ holds computed
  intro pre post due held stepOk
  have slot := (upgradeFrame_upgradeNext stepOk).slot
  refine ⟨Nat.le_trans held.1 (Nat.le_of_lt post.property), fun _ => ?_⟩
  rw [slot]
  by_cases early : .glamsterdam ≤ pre.fork
  · exact held.2 early
  · obtain ⟨preFork, preState⟩ := pre
    have fulu := held.1
    dsimp only at fulu early ⊢
    cases preFork <;> try first
      | exact absurd fulu (by decide)
      | exact absurd (by decide) early
      | (simp only [upgradeNext, throw, throwThe, MonadExceptOf.throw, reduceCtorEq] at stepOk; done)
    simp [upgradeDue, Config.nextConsensusFork] at due
    have epoch : (computeEpochAtSlot Preset.mainnet preState.slot).toNat = preState.slot.toNat / 32 := by
      simp only [computeEpochAtSlot, UInt64.toNat_div]
      rfl
    rw [← due.2, epoch]
    exact Nat.div_mul_le_self _ _

/-- A walk of slots from Fulu reaches Gloas no earlier than the Gloas fork epoch. -/
theorem advanceSlotsAcross_forkSlotOk {checks : SignatureChecks} :
    ∀ {count : Nat} {forked after : ForkedBeaconState Preset.mainnet},
      advanceSlotsAcross config checks count forked = .ok after → ForkSlotOk config forked → ForkSlotOk config after
  | 0, forked, after, computed, holds => by
    simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at computed
    exact computed ▸ holds
  | count + 1, forked, after, computed, holds => by
    simp only [advanceSlotsAcross, bind_ok_iff] at computed
    obtain ⟨next, nextOk, rest⟩ := computed
    obtain ⟨advanced, advancedOk, upgraded⟩ := bind_ok_iff.mp nextOk
    have stepped : ForkSlotOk config ⟨forked.fork, advanced⟩ := by
      obtain ⟨run, rfl⟩ := advanceSlot_steps advancedOk
      have summed := Uint64.addChecked_ok_iff.mp run.nextOk
      have slot : run.result.slot = run.next := rfl
      refine ⟨holds.1, fun gloas => ?_⟩
      have before := holds.2 gloas
      show _ ≤ run.result.slot.toNat
      rw [slot, summed.2]
      omega
    exact advanceSlotsAcross_forkSlotOk rest (processUpgrades_forkSlotOk upgraded stepped)

/-- The slots before a Gloas block end at or after the Gloas fork epoch. -/
theorem processSlotsAcross_forkEpoch {checks : SignatureChecks} {forked after : ForkedBeaconState Preset.mainnet}
    {slot : Consensus.Slot} (computed : processSlotsAcross config checks forked slot = .ok after)
    (holds : ForkSlotOk config forked) (gloas : .glamsterdam ≤ after.fork) :
    config.GLOAS_FORK_EPOCH.toNat * 32 ≤ after.state.slot.toNat := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at computed
  obtain ⟨_, _, advanced⟩ := computed
  exact (advanceSlotsAcross_forkSlotOk advanced holds).2 gloas

end LeanLh.Spec
