module

public import LeanLh.Spec.AttestationCore
public import LeanLh.Spec.AttestationSpec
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
# The builder payment of an attestation

`PaymentRoom` says that the spec records the payment weight without an arithmetic error.

Source: `Refines/AttestationProcess.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

variable {fork : Fork}

/-- EthLib rejects an attestation whose payment step fails, whatever the proposer reward does. -/
theorem processAttestation_payment_error (config : Config) (checks : SignatureChecks)
    (s : BeaconState Preset.mainnet fork) (a : Attestation Preset.mainnet fork) (altair : .altair ≤ fork)
    (parentSlot : UInt64) (earned : List UInt64)
    (hearned : getAttestationParticipationFlagIndices s a.data (s.slot - a.data.slot) parentSlot = .ok earned)
    (total : Gwei) (htotal : getTotalActiveBalance s = .ok total)
    (attesters : List ValidatorIndex) (hattesters : getAttestingIndices s a = .ok attesters)
    (updated : EpochParticipation Preset.mainnet fork) (numerator : Gwei)
    (hfold : attesters.foldlM (addAttesterFlags s total earned)
      (participationFor s altair (a.data.target.epoch == getCurrentEpoch s), 0) = .ok (updated, numerator))
    (hpay : ∃ err, paymentStep (setEpochParticipation s (a.data.target.epoch == getCurrentEpoch s) updated) a.data
      (a.data.target.epoch == getCurrentEpoch s)
      (participationFor s altair (a.data.target.epoch == getCurrentEpoch s)) updated attesters = .error err) :
    ∃ err, processAttestation config checks s parentSlot a = .error err := by
  apply exists_error_of_not_ok
  intro final h
  have hmin : Preset.mainnet.MIN_ATTESTATION_INCLUSION_DELAY = 1 := rfl
  unfold processAttestation at h
  rw [dite_eq_left altair] at h
  unfold processAttestationAltair at h
  unfold participationFor at hfold hpay
  simp only [bind_ok_iff, ensure_ok_iff, liftAccessor, liftArith, mapError_ok_iff, addChecked_ok_iff, hmin, hearned,
    htotal, hattesters] at h
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, e7, he7, _, _, _, _, _, _, t11, ht11, l12, hl12, r13, hr13, proposer, _,
    st1, hst1, hfinal⟩ := h
  cases he7
  cases ht11
  cases hl12
  rw [hfold] at hr13
  cases hr13
  obtain ⟨err, herr⟩ := hpay
  have hshape := increase_balances _ st1 proposer _ hst1
  have hfinal' : paymentStep st1 a.data (a.data.target.epoch == getCurrentEpoch s)
      (if (a.data.target.epoch == getCurrentEpoch s) = true then s.currentEpochParticipation altair
        else s.previousEpochParticipation altair) updated attesters = .ok final := hfinal
  have hback := payment_balances st1 final _ _ _ _ _ hfinal'
    (setEpochParticipation s (a.data.target.epoch == getCurrentEpoch s) updated).balances
  rw [hshape] at hback
  rw [show ({ ({ setEpochParticipation s (a.data.target.epoch == getCurrentEpoch s) updated with
      balances := st1.balances } : BeaconState Preset.mainnet fork) with
      balances := (setEpochParticipation s (a.data.target.epoch == getCurrentEpoch s) updated).balances } :
      BeaconState Preset.mainnet fork) = setEpochParticipation s (a.data.target.epoch == getCurrentEpoch s) updated
    from rfl, herr] at hback
  cases hback

theorem set_participation_self (s : BeaconState Preset.mainnet fork) (altair : .altair ≤ fork) (current : Bool) :
    setEpochParticipation s current (participationFor s altair current) = s := by
  unfold setEpochParticipation participationFor
  cases current <;> rfl

/-- The spec records the builder payment weight of attestation `a` without an arithmetic error.

It speaks of the participation `processAttestation` computes for `a`. -/
def PaymentRoom (s : BeaconState Preset.mainnet fork) (a : Attestation Preset.mainnet fork) (altair : .altair ≤ fork)
    (parentSlot : UInt64) : Prop :=
  ∀ earned total attesters updated numerator,
    getAttestationParticipationFlagIndices s a.data (s.slot - a.data.slot) parentSlot = .ok earned →
    getTotalActiveBalance s = .ok total → getAttestingIndices s a = .ok attesters →
    attesters.foldlM (addAttesterFlags s total earned)
      (participationFor s altair (a.data.target.epoch == getCurrentEpoch s), 0) = .ok (updated, numerator) →
    ∃ st, paymentStep (setEpochParticipation s (a.data.target.epoch == getCurrentEpoch s) updated) a.data
      (a.data.target.epoch == getCurrentEpoch s)
      (participationFor s altair (a.data.target.epoch == getCurrentEpoch s)) updated attesters = .ok st

/-- Before Gloas there is no payment weight to record. -/
theorem PaymentRoom.before_gloas (s : BeaconState Preset.mainnet fork) (a : Attestation Preset.mainnet fork)
    (altair : .altair ≤ fork) (parentSlot : UInt64) (before : fork < .glamsterdam) :
    PaymentRoom s a altair parentSlot := by
  intro earned total attesters updated numerator _ _ _ _
  unfold paymentStep
  have later : ¬ Fork.glamsterdam ≤ fork := Nat.not_le.2 before
  rw [dite_eq_right later]
  exact ⟨_, rfl⟩

end LeanLh.Spec
