module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.PayloadAttestationValid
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
public import EthLib.Consensus.Proofs.Transition.PartialWithdrawalQueue
public import EthLib.Consensus.Proofs.Transition.ParticipationFrames
public import EthLib.Consensus.Proofs.Transition.PayloadInputs
public import EthLib.Consensus.Proofs.Transition.ProposerLookahead
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.Requests
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.SyncAggregate
public import EthLib.Consensus.Proofs.Transition.Totality.Bound
public import EthLib.Consensus.Proofs.Transition.Totality.ChainBlock
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.PotentialSteps
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proofs.Transition.Totality.Shape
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
# The members of the payload committees are in the registry

The move of the window and the upgrade to Gloas give a window that has this.

Source: `Refines/PtcWindowInside.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

variable {fork : Fork}

/-- Each member of a computed payload committee is a validator of the registry. -/
theorem computePtc_inside {s : BeaconState Preset.mainnet fork} (within : s.RegistryWithinLimit)
    {slot : Consensus.Slot} {committee : PayloadTimelinessCommittee Preset.mainnet}
    (computed : computePtc s slot = .ok committee) :
    ∀ i ∈ committee.toList, i.toNat < s.validators.data.size := by
  intro i mem
  obtain ⟨members, found, all⟩ := mem_of_computePtc computed
  obtain ⟨_, _, beacon, beaconOk, held⟩ := (mem_slotCommitteeMembers found).1 (all i mem)
  obtain ⟨_, some, _⟩ := (mem_getActiveValidatorIndices within).1
    (mem_getActiveValidatorIndices_of_getBeaconCommittee beaconOk held)
  exact (Array.getElem?_eq_some_iff.1 some).1

/-- The window keeps its invariant while its committees stay and the registry does not shrink. -/
theorem PtcWindowInside.of_kept {s t : BeaconState Preset.mainnet fork} {gloas : .glamsterdam ≤ fork}
    (inside : PtcWindowInside s gloas) (window : t.ptcWindow gloas = s.ptcWindow gloas)
    (grown : s.validators.data.size ≤ t.validators.data.size) : PtcWindowInside t gloas := by
  intro committee mem i held
  rw [window] at mem
  exact Nat.lt_of_lt_of_le (inside committee mem i held) grown

/-- Moving the window at an epoch boundary keeps its invariant. -/
theorem PtcWindowInside.processPtcWindow {s after : BeaconState Preset.mainnet fork} {gloas : .glamsterdam ≤ fork}
    (within : s.RegistryWithinLimit) (inside : PtcWindowInside s gloas)
    (computed : processPtcWindow s gloas = .ok after) : PtcWindowInside after gloas := by
  have validators : after.validators = s.validators := by
    have run := computed
    rw [processPtcWindow_eq] at run
    simp only [bind_ok_iff, pure, Except.pure, Except.ok.injEq] at run
    obtain ⟨_, _, _, _, rfl⟩ := run
    rfl
  obtain ⟨kept, _, _, fresh⟩ := processPtcWindow_spec computed
  intro committee mem i held
  obtain ⟨position, inRange, rfl⟩ := Vector.getElem_of_mem mem
  rw [validators]
  by_cases early : position + Preset.mainnet.SLOTS_PER_EPOCH.toNat <
      (Preset.mainnet.MIN_SEED_LOOKAHEAD.toNat + 2) * Preset.mainnet.SLOTS_PER_EPOCH.toNat
  · have same := kept position early
    have same' : (after.ptcWindow gloas).elements[position] =
        (s.ptcWindow gloas).elements[position + Preset.mainnet.SLOTS_PER_EPOCH.toNat] := same
    rw [same'] at held
    exact inside _ (Vector.getElem_mem (by omega)) i held
  · obtain ⟨slot, _, ptc⟩ := fresh position inRange (by omega)
    exact computePtc_inside within ptc i held

/-- Each member of each committee of an initialized window is a validator of the registry.

The committees of the previous epoch seat validator 0, so the registry must not be empty. -/
theorem initializePtcWindow_inside {s : BeaconState Preset.mainnet fork} (within : s.RegistryWithinLimit)
    (nonempty : 0 < s.validators.data.size) {window : PayloadTimelinessCommitteeWindow Preset.mainnet}
    (initialized : initializePtcWindow s = .ok window) :
    ∀ committee ∈ window.elements, ∀ i ∈ committee.toList, i.toNat < s.validators.data.size := by
  rw [initializePtcWindow_eq] at initialized
  obtain ⟨committees, mapped, rfl⟩ := map_ok_iff.mp initialized
  intro committee mem i held
  obtain ⟨position, inRange, rfl⟩ := Vector.getElem_of_mem mem
  have entry := vector_mapM_ok_getElem mapped position inRange
  simp only [Vector.getElem_range] at entry
  split at entry
  · simp only [pure, Except.pure, Except.ok.injEq] at entry
    have zero : i = 0 := by
      rw [RootedVector.elements_ofVector, ← entry] at held
      simp only [Vector.toList_replicate, List.mem_replicate] at held
      exact held.2
    rw [zero]
    exact nonempty
  · simp only [bind_ok_iff] at entry
    obtain ⟨slot, _, ptc⟩ := entry
    exact computePtc_inside within ptc i held

/-- The Gloas upgrade gives a window whose committees hold only validators.

The registry must be within its limit and not empty. -/
theorem upgradeToGloas_ptcWindowInside {config : Config} {checks : SignatureChecks}
    {pre : BeaconState Preset.mainnet .fusaka} {after : BeaconState Preset.mainnet .glamsterdam}
    (within : pre.RegistryWithinLimit) (nonempty : 0 < pre.validators.data.size)
    (computed : upgradeToGloas config checks pre = .ok after) : PtcWindowInside after (by decide) := by
  unfold upgradeToGloas at computed
  obtain ⟨root, -, rest⟩ := bind_ok_iff.mp computed
  obtain ⟨window, windowOk, onboarded⟩ := bind_ok_iff.mp rest
  obtain ⟨⟨builders, pending, rfl⟩, -⟩ := onboardBuildersFromPendingDeposits_spec onboarded
  rw [liftAccessor_ok] at windowOk
  exact initializePtcWindow_inside (s := upgradeGloasFields config pre root) within nonempty windowOk

end LeanLh.Spec
