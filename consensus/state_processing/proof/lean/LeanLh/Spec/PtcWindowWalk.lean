module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.EpochNeedsBefore
public import LeanLh.Spec.EpochTargetBefore
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.PayloadAttestationValid
public import LeanLh.Spec.PtcWindowInside
public import LeanLh.Spec.PtcWindowKept
public import LeanLh.Spec.TargetTotal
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
# The window of payload committees across slots

`WindowOk` is a field of `Carried`.

Source: `Refines/PtcWindowWalk.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

variable {config : Config}

/-- One slot keeps the window invariant, with the epoch at its end when one is due. -/
theorem advanceSlot_ptcWindowInside {fork : Fork} {state after : BeaconState Preset.mainnet fork}
    (gloas : .glamsterdam ≤ fork) (computed : advanceSlot config .bls state = .ok after)
    (within : after.RegistryWithinLimit) (inside : PtcWindowInside state gloas) : PtcWindowInside after gloas := by
  obtain ⟨run, rfl⟩ := advanceSlot_steps computed
  obtain ⟨writes, cachedEq⟩ := processSlot_ok run.cachedOk
  have cached : PtcWindowInside run.cached gloas :=
    inside.of_kept (by rw [cachedEq]) (by rw [cachedEq])
  have epoched : PtcWindowInside run.epoched gloas := by
    obtain ⟨_, epochedOk⟩ | ⟨_, same⟩ := epochIfLast_cases run.epochedOk
    · exact PtcWindowInside.epoch gloas within cached (processEpoch_trace epochedOk)
    · rw [same]
      exact cached
  exact epoched.of_kept rfl (Nat.le_refl _)

/-- The window invariant of a state at some fork: it holds at Gloas, and says nothing elsewhere. -/
def WindowOk (forked : ForkedBeaconState Preset.mainnet) : Prop :=
  ∀ gloas : .glamsterdam ≤ forked.fork, forked.fork < .hegota → PtcWindowInside forked.state gloas

/-- The upgrades due at a slot keep the window invariant, and the upgrade to Gloas establishes it. -/
theorem processUpgrades_windowOk {forked after : ForkedBeaconState Preset.mainnet}
    (computed : processUpgrades config .bls forked = .ok after) (within : after.state.RegistryWithinLimit)
    (nonempty : 0 < forked.state.validators.data.size) (holds : WindowOk forked) : WindowOk after := by
  have both : 0 < after.state.validators.data.size ∧ (after.state.RegistryWithinLimit → WindowOk after) := by
    refine processUpgrades_induction
      (property := fun st => 0 < st.state.validators.data.size ∧ (st.state.RegistryWithinLimit → WindowOk st))
      ?_ ⟨nonempty, fun _ => holds⟩ computed
    intro pre post ⟨pos, held⟩ stepOk
    have grows := (upgradeFrame_upgradeNext stepOk).registryGrows
    refine ⟨Nat.lt_of_lt_of_le pos grows, fun limit gloas notHeze => ?_⟩
    have preLimit : pre.state.RegistryWithinLimit := Nat.le_trans grows limit
    obtain ⟨preFork, preState⟩ := pre
    cases preFork <;>
      simp only [upgradeNext, bind_ok_iff, pure, Except.pure, Except.ok.injEq, throw, throwThe,
        MonadExceptOf.throw, reduceCtorEq] at stepOk
    all_goals first
      | (obtain ⟨a, ok, rfl⟩ := stepOk
         first
           | exact upgradeToGloas_ptcWindowInside preLimit pos ok
           | (dsimp only at gloas notHeze
              first
                | exact absurd gloas (by decide)
                | exact absurd notHeze (by decide)))
  exact both.2 within

/-- A walk of slots never shrinks the registry, with the upgrades on the way. -/
theorem advanceSlotsAcross_registryGrows {checks : SignatureChecks} :
    ∀ {count : Nat} {forked after : ForkedBeaconState Preset.mainnet},
      advanceSlotsAcross config checks count forked = .ok after →
      forked.state.validators.data.size ≤ after.state.validators.data.size
  | 0, forked, after, computed => by
    simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at computed
    exact computed ▸ Nat.le_refl _
  | count + 1, forked, after, computed => by
    simp only [advanceSlotsAcross, bind_ok_iff] at computed
    obtain ⟨next, nextOk, rest⟩ := computed
    obtain ⟨advanced, advancedOk, upgraded⟩ := bind_ok_iff.mp nextOk
    exact Nat.le_trans (advanceSlot_registryGrows advancedOk)
      (Nat.le_trans (processUpgrades_registryGrows upgraded) (advanceSlotsAcross_registryGrows rest))

/-- A walk of slots keeps the window invariant, and establishes it where it crosses into Gloas.

The registry must be within its limit at the end, and must not start empty. -/
theorem advanceSlotsAcross_windowOk :
    ∀ {count : Nat} {forked after : ForkedBeaconState Preset.mainnet},
      advanceSlotsAcross config .bls count forked = .ok after → after.state.RegistryWithinLimit →
      0 < forked.state.validators.data.size → WindowOk forked → WindowOk after
  | 0, forked, after, computed, _, _, holds => by
    simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at computed
    exact computed ▸ holds
  | count + 1, forked, after, computed, within, nonempty, holds => by
    simp only [advanceSlotsAcross, bind_ok_iff] at computed
    obtain ⟨next, nextOk, rest⟩ := computed
    obtain ⟨advanced, advancedOk, upgraded⟩ := bind_ok_iff.mp nextOk
    have nextLimit : next.state.RegistryWithinLimit :=
      Nat.le_trans (advanceSlotsAcross_registryGrows rest) within
    have advancedLimit : advanced.RegistryWithinLimit :=
      Nat.le_trans (processUpgrades_registryGrows upgraded) nextLimit
    have grown := advanceSlot_registryGrows advancedOk
    have stepped : WindowOk ⟨forked.fork, advanced⟩ := fun gloas notHeze =>
      advanceSlot_ptcWindowInside gloas advancedOk advancedLimit (holds gloas notHeze)
    exact advanceSlotsAcross_windowOk rest within
      (Nat.lt_of_lt_of_le nonempty (Nat.le_trans grown (processUpgrades_registryGrows upgraded)))
      (processUpgrades_windowOk upgraded nextLimit (Nat.lt_of_lt_of_le nonempty grown) stepped)

/-- The slots before a block keep the window invariant, with the upgrades on the way. -/
theorem processSlotsAcross_windowOk {forked after : ForkedBeaconState Preset.mainnet} {slot : Consensus.Slot}
    (computed : processSlotsAcross config .bls forked slot = .ok after) (within : after.state.RegistryWithinLimit)
    (nonempty : 0 < forked.state.validators.data.size) (holds : WindowOk forked) : WindowOk after := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at computed
  obtain ⟨_, _, advanced⟩ := computed
  exact advanceSlotsAcross_windowOk advanced within nonempty holds

/-- The slots before a block never shrink the registry, with the upgrades on the way. -/
theorem processSlotsAcross_registryGrows {checks : SignatureChecks} {forked after : ForkedBeaconState Preset.mainnet}
    {slot : Consensus.Slot} (computed : processSlotsAcross config checks forked slot = .ok after) :
    forked.state.validators.data.size ≤ after.state.validators.data.size := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at computed
  obtain ⟨_, _, advanced⟩ := computed
  exact advanceSlotsAcross_registryGrows advanced

end LeanLh.Spec
