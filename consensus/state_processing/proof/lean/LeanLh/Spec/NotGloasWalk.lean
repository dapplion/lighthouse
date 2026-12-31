module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.ForkEpochWalk
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.PtcWindowKept
public import LeanLh.Spec.TargetKept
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
# The fork of a state follows its slot

`ForkTracks` says that a state is at Gloas exactly from the Gloas fork epoch on.
One transition keeps it.

Source: `Refines/NotGloasWalk.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

variable {config : Config}

/-- A state from Fulu on whose epoch is before the Gloas fork epoch while its fork is Fulu. -/
def NotGloasYet (config : Config) (st : ForkedBeaconState Preset.mainnet) : Prop :=
  .fusaka ≤ st.fork ∧ (st.fork = .fusaka → st.state.slot.toNat / 32 < config.GLOAS_FORK_EPOCH.toNat)

/-- A Fulu state that the upgrades leave at Fulu has no upgrade due. -/
theorem upgradeDue_of_stays {checks : SignatureChecks} {forked after : ForkedBeaconState Preset.mainnet}
    (computed : processUpgrades config checks forked = .ok after) (same : after.fork = forked.fork) :
    upgradeDue config forked = false := by
  by_cases due : upgradeDue config forked = true
  · rw [processUpgrades] at computed
    simp only [due, ↓reduceIte] at computed
    obtain ⟨next, -, rest⟩ := bind_ok_iff.mp computed
    have later : forked.fork < next.val.fork := next.property
    have kept := processUpgrades_fork_le rest
    rw [same] at kept
    exact absurd (Nat.lt_of_lt_of_le later kept) (Nat.lt_irrefl _)
  · simpa using due

/-- A walk of slots from Fulu stays before the Gloas fork epoch while it stays at Fulu. -/
theorem advanceSlotsAcross_notGloasYet {checks : SignatureChecks} :
    ∀ {count : Nat} {forked after : ForkedBeaconState Preset.mainnet},
      advanceSlotsAcross config checks count forked = .ok after → NotGloasYet config forked →
      NotGloasYet config after
  | 0, forked, after, computed, holds => by
    simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at computed
    exact computed ▸ holds
  | count + 1, forked, after, computed, holds => by
    simp only [advanceSlotsAcross, bind_ok_iff] at computed
    obtain ⟨next, nextOk, rest⟩ := computed
    obtain ⟨advanced, advancedOk, upgraded⟩ := bind_ok_iff.mp nextOk
    refine advanceSlotsAcross_notGloasYet rest ?_
    have grown := processUpgrades_fork_le upgraded
    refine ⟨Nat.le_trans holds.1 grown, fun fulu => ?_⟩
    have fuluPre : forked.fork = .fusaka := by
      have low := holds.1
      have high : forked.fork ≤ next.fork := grown
      rw [fulu] at high
      cases hf : forked.fork <;> rw [hf] at low high <;>
        first | exact absurd low (by decide) | exact absurd high (by decide)
    obtain ⟨ff, fs⟩ := forked
    dsimp only at fuluPre
    subst fuluPre
    have notDue := upgradeDue_of_stays upgraded fulu
    have slotKept := processUpgrades_slot upgraded
    obtain ⟨run, rfl⟩ := advanceSlot_steps advancedOk
    have summed := Uint64.addChecked_ok_iff.mp run.nextOk
    have slot : run.result.slot = run.next := rfl
    have before := holds.2 rfl
    rw [slotKept]
    show run.result.slot.toNat / 32 < _
    rw [slot]
    simp [upgradeDue, Config.nextConsensusFork] at notDue
    dsimp only at summed before
    have one : UInt64.toNat 1 = 1 := rfl
    have epoch : (computeEpochAtSlot Preset.mainnet run.next).toNat = run.next.toNat / 32 := by
      simp only [computeEpochAtSlot, UInt64.toNat_div]
      rfl
    have width : Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 := by decide
    by_cases start : run.next % Preset.mainnet.SLOTS_PER_EPOCH = 0
    · have differs := notDue start
      have ne : run.next.toNat / 32 ≠ config.GLOAS_FORK_EPOCH.toNat := fun same =>
        differs (UInt64.toNat_inj.mp (epoch.trans same))
      omega
    · have rem : run.next.toNat % 32 ≠ 0 := fun zero => start (UInt64.toNat_inj.mp (by
        rw [UInt64.toNat_mod, width, zero]; rfl))
      omega

/-- The slots before a Fulu block end before the Gloas fork epoch. -/
theorem processSlotsAcross_notGloas {checks : SignatureChecks} {forked after : ForkedBeaconState Preset.mainnet}
    {slot : Consensus.Slot} (computed : processSlotsAcross config checks forked slot = .ok after)
    (holds : NotGloasYet config forked) (fulu : after.fork = .fusaka) :
    after.state.slot.toNat / 32 < config.GLOAS_FORK_EPOCH.toNat := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at computed
  obtain ⟨_, _, advanced⟩ := computed
  exact (advanceSlotsAcross_notGloasYet advanced holds).2 fulu

/-- From Fulu, the fork of a state tracks its slot against the Gloas fork epoch. -/
structure ForkTracks (config : Config) (st : ForkedBeaconState Preset.mainnet) : Prop where
  late : ForkSlotOk config st
  early : NotGloasYet config st

/-- The slots and the block of one transition keep `ForkTracks`. -/
theorem ForkTracks.after_transition {checks : SignatureChecks} {forked : ForkedBeaconState Preset.mainnet}
    {bf : Fork} {st d : BeaconState Preset.mainnet bf} {engine : ExecutionEngine Preset.mainnet bf}
    {block : BeaconBlock Preset.mainnet bf} {slot : Consensus.Slot} (held : ForkTracks config forked)
    (slots : processSlotsAcross config .bls forked slot = .ok ⟨bf, st⟩)
    (applied : processBlock config checks engine st block = .ok d) : ForkTracks config ⟨bf, d⟩ := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at slots
  obtain ⟨_, _, advanced⟩ := slots
  have late := advanceSlotsAcross_forkSlotOk advanced held.late
  have early := advanceSlotsAcross_notGloasYet advanced held.early
  have same : d.slot = st.slot := (frame_processBlock applied).slot
  refine ⟨⟨late.1, fun gloas => ?_⟩, ⟨early.1, fun fulu => ?_⟩⟩
  · show _ ≤ d.slot.toNat
    rw [same]
    exact late.2 gloas
  · show d.slot.toNat / 32 < _
    rw [same]
    exact early.2 fulu

/-- At Fulu or from Gloas, `ForkTracks` decides the fork from the epoch of the state. -/
theorem ForkTracks.gloas_iff {fork : Fork} {s : BeaconState Preset.mainnet fork} (held : ForkTracks config ⟨fork, s⟩)
    (consensus : fork = .fusaka ∨ .glamsterdam ≤ fork) :
    config.GLOAS_FORK_EPOCH.toNat ≤ s.slot.toNat / 32 ↔ .glamsterdam ≤ fork := by
  constructor
  · intro reached
    rcases consensus with fulu | gloas
    · have := held.early.2 fulu
      dsimp only at this
      omega
    · exact gloas
  · intro gloas
    have := held.late.2 gloas
    dsimp only at this
    omega

end LeanLh.Spec
