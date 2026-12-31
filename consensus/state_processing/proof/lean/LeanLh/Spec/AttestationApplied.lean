module

public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.Lemmas
public import EthLib.Base.Proofs.ByteOrder
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Containers.Misc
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
public import EthLib.Consensus.Proofs.Transition.Upgrade
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# The epoch an attestation targets

`TargetTimely` is what the spec checks of the target epoch.

Source: `Refines/AttestationApplied.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

variable {fork : Fork}

/-- The epoch a vote targets. -/
def targetEpochOf (s : BeaconState Preset.mainnet fork) (current : Bool) : Epoch :=
  if current then getCurrentEpoch s else getPreviousEpoch s

/-- The target epoch is that of the slot, and is the previous or the current epoch. -/
def TargetTimely (s : BeaconState Preset.mainnet fork) (a : Attestation Preset.mainnet fork) : Prop :=
  a.data.target.epoch = computeEpochAtSlot Preset.mainnet a.data.slot ∧
    (a.data.target.epoch = getPreviousEpoch s ∨ a.data.target.epoch = getCurrentEpoch s)

theorem TargetTimely.epochs {s : BeaconState Preset.mainnet fork} {a : Attestation Preset.mainnet fork}
    (h : TargetTimely s a) :
    computeEpochAtSlot Preset.mainnet a.data.slot ≤ getCurrentEpoch s ∧
      (getCurrentEpoch s).toNat ≤ (computeEpochAtSlot Preset.mainnet a.data.slot).toNat + 1 ∧
      a.data.target.epoch ≤ getCurrentEpoch s := by
  rw [← h.1]
  have hp := getPreviousEpoch_toNat s
  rcases h.2 with e | e <;> rw [e]
  · exact ⟨getPreviousEpoch_le s, by omega, getPreviousEpoch_le s⟩
  · exact ⟨UInt64.le_refl _, by omega, UInt64.le_refl _⟩

theorem TargetTimely.congr {s t : BeaconState Preset.mainnet fork} {a : Attestation Preset.mainnet fork}
    (hc : getCurrentEpoch t = getCurrentEpoch s) (hp : getPreviousEpoch t = getPreviousEpoch s)
    (h : TargetTimely t a) : TargetTimely s a := by
  unfold TargetTimely at h ⊢
  rw [hc, hp] at h
  exact h

end LeanLh.Spec
