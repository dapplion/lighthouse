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
# EthLib's `processAttestation`, step by step

`processAttestation_ok` gives the state after an attestation from the result of each step.
The error lemmas show that a failed step fails the whole rule.

Source: `Refines/AttestationSpec.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

variable {fork : Fork}

/-- The flags of the epoch an attestation targets. -/
def participationFor (s : BeaconState Preset.mainnet fork) (altair : .altair ≤ fork) (current : Bool) :
    EpochParticipation Preset.mainnet fork :=
  if current then s.currentEpochParticipation altair else s.previousEpochParticipation altair

/-- The Gloas payment step, and nothing before Gloas. -/
def paymentStep (st : BeaconState Preset.mainnet fork) (data : AttestationData) (current : Bool)
    (before after : EpochParticipation Preset.mainnet fork) (attesters : List ValidatorIndex) :
    Except TransitionError (BeaconState Preset.mainnet fork) :=
  if gloas : .glamsterdam ≤ fork then recordPaymentWeight st gloas data current before after attesters
  else pure st

theorem processAttestation_ok (config : Config) (s : BeaconState Preset.mainnet fork)
    (a : Attestation Preset.mainnet fork) (altair : .altair ≤ fork) (dencun : .dencun ≤ fork) (parentSlot : UInt64)
    (hrecent : a.data.target.epoch = getPreviousEpoch s ∨ a.data.target.epoch = getCurrentEpoch s)
    (hepoch : a.data.target.epoch = computeEpochAtSlot Preset.mainnet a.data.slot)
    (hpast : a.data.slot.toNat < s.slot.toNat)
    (hcomm : checkAttestationCommittees s a = .ok ())
    (earned : List UInt64)
    (hearned : getAttestationParticipationFlagIndices s a.data (s.slot - a.data.slot) parentSlot = .ok earned)
    (indexed : IndexedAttestation Preset.mainnet fork) (hindexed : getIndexedAttestation s a = .ok indexed)
    (hvalid : isValidIndexedAttestation config .acceptAll s indexed = .ok true)
    (total : Gwei) (htotal : getTotalActiveBalance s = .ok total)
    (attesters : List ValidatorIndex) (hattesters : getAttestingIndices s a = .ok attesters)
    (updated : EpochParticipation Preset.mainnet fork) (numerator : Gwei)
    (hfold : attesters.foldlM (addAttesterFlags s total earned)
      (participationFor s altair (a.data.target.epoch == getCurrentEpoch s), 0) = .ok (updated, numerator))
    (proposer : ValidatorIndex)
    (hproposer : getBeaconProposerIndex
      (setEpochParticipation s (a.data.target.epoch == getCurrentEpoch s) updated) = .ok proposer)
    (st1 : BeaconState Preset.mainnet fork)
    (hreward : increaseBalance (setEpochParticipation s (a.data.target.epoch == getCurrentEpoch s) updated) proposer
      (numerator / ((WEIGHT_DENOMINATOR - PROPOSER_WEIGHT) * WEIGHT_DENOMINATOR / PROPOSER_WEIGHT)) = .ok st1)
    (final : BeaconState Preset.mainnet fork)
    (hpay : paymentStep st1 a.data (a.data.target.epoch == getCurrentEpoch s)
      (participationFor s altair (a.data.target.epoch == getCurrentEpoch s)) updated attesters = .ok final) :
    processAttestation config .acceptAll s parentSlot a = .ok final := by
  have hmin : Preset.mainnet.MIN_ATTESTATION_INCLUSION_DELAY = 1 := rfl
  have hslot := s.slot.toNat_lt
  have hadd : a.data.slot.toNat + (1 : UInt64).toNat < 2 ^ 64 := by
    show a.data.slot.toNat + 1 < 2 ^ 64
    omega
  have hle : a.data.slot + 1 ≤ s.slot := by
    rw [UInt64.le_iff_toNat_le, UInt64.toNat_add, Nat.mod_eq_of_lt hadd]
    show a.data.slot.toNat + 1 ≤ s.slot.toNat
    omega
  have hdead : checkInclusionDeadline s a.data.slot = .ok () := by
    unfold checkInclusionDeadline
    simp only [show ¬ fork < .dencun from Nat.not_lt.2 dencun, ↓reduceIte]
    rfl
  unfold participationFor at hfold hpay
  unfold paymentStep at hpay
  unfold processAttestation
  rw [dite_eq_left altair]
  unfold processAttestationAltair
  simp only [ensure_of _ hrecent, ensure_of _ hepoch, hmin, liftAccessor, liftArith, addChecked_of_lt hadd,
    ensure_of _ hle, hdead, hcomm, hearned, hindexed, hvalid, htotal, hattesters, hfold, hproposer, hreward,
    Except.mapError, Bind.bind, Except.bind, pure, Except.pure]
  exact hpay

/-- What a successful `processAttestation` passed on its way. -/
theorem processAttestation_inv (config : Config) (checks : SignatureChecks) (s : BeaconState Preset.mainnet fork)
    (a : Attestation Preset.mainnet fork) (altair : .altair ≤ fork) (parentSlot : UInt64)
    (final : BeaconState Preset.mainnet fork) (h : processAttestation config checks s parentSlot a = .ok final) :
    (a.data.target.epoch = getPreviousEpoch s ∨ a.data.target.epoch = getCurrentEpoch s) ∧
      a.data.target.epoch = computeEpochAtSlot Preset.mainnet a.data.slot ∧ a.data.slot.toNat < s.slot.toNat ∧
      checkAttestationCommittees s a = .ok () ∧
      (∃ earned, getAttestationParticipationFlagIndices s a.data (s.slot - a.data.slot) parentSlot = .ok earned) ∧
      ∃ indexed, getIndexedAttestation s a = .ok indexed ∧
        isValidIndexedAttestation config checks s indexed = .ok true := by
  have hmin : Preset.mainnet.MIN_ATTESTATION_INCLUSION_DELAY = 1 := rfl
  unfold processAttestation at h
  rw [dite_eq_left altair] at h
  unfold processAttestationAltair at h
  simp only [bind_ok_iff, ensure_ok_iff, liftAccessor, liftArith, mapError_ok_iff, addChecked_ok_iff, hmin] at h
  obtain ⟨_, hrecent, _, hepoch, earliest, ⟨hfit, hearliest⟩, _, hle, _, _, ⟨⟩, hcomm, earned, hearned, indexed,
    hindexed, valid, hvalid, _, hvt, _⟩ := h
  subst hvt
  refine ⟨hrecent, hepoch, ?_, hcomm, ⟨earned, hearned⟩, indexed, hindexed, hvalid⟩
  rw [UInt64.le_iff_toNat_le, hearliest] at hle
  have : (1 : UInt64).toNat = 1 := rfl
  omega

/-- A Silver error or panic matches any EthLib error: `processAttestation` fails unless each step passes. -/
theorem processAttestation_error (config : Config) (checks : SignatureChecks) (s : BeaconState Preset.mainnet fork)
    (a : Attestation Preset.mainnet fork) (altair : .altair ≤ fork) (parentSlot : UInt64)
    (h : ¬ ((a.data.target.epoch = getPreviousEpoch s ∨ a.data.target.epoch = getCurrentEpoch s) ∧
      a.data.target.epoch = computeEpochAtSlot Preset.mainnet a.data.slot ∧ a.data.slot.toNat < s.slot.toNat ∧
      checkAttestationCommittees s a = .ok () ∧
      (∃ earned, getAttestationParticipationFlagIndices s a.data (s.slot - a.data.slot) parentSlot = .ok earned) ∧
      ∃ indexed, getIndexedAttestation s a = .ok indexed ∧
        isValidIndexedAttestation config checks s indexed = .ok true)) :
    ∃ err, processAttestation config checks s parentSlot a = .error err :=
  exists_error_of_not_ok fun final hfinal => h (processAttestation_inv config checks s a altair parentSlot final hfinal)

/-- EthLib's bound on the index of the data: a payload vote from Gloas, zero before. -/
def IndexOk (fork : Fork) (index : UInt64) : Prop :=
  if .glamsterdam ≤ fork then index < 2 else index = 0

theorem check_committees_ok (s : BeaconState Preset.mainnet fork) (a : Attestation Preset.mainnet fork)
    (electra : .pectra ≤ fork) (hindex : IndexOk fork a.data.index)
    (hsize : attestationCommitteesSize s a.data a.aggregationBits.bits
      (getCommitteeIndices (a.committeeBits electra)) 0 = .ok a.aggregationBits.bits.size) :
    checkAttestationCommittees s a = .ok () := by
  unfold IndexOk at hindex
  unfold checkAttestationCommittees
  rw [dite_eq_left electra]
  by_cases hg : Fork.glamsterdam ≤ fork
  · rw [ite_eq_left hg] at hindex
    simp only [hg, ↓reduceIte, ensure_of _ hindex, hsize, Bind.bind, Except.bind]
    exact ensure_of _ trivial
  · rw [ite_eq_right hg] at hindex
    simp only [hg, ↓reduceIte, ensure_of _ hindex, hsize, Bind.bind, Except.bind]
    exact ensure_of _ trivial

/-- What a passed committee check says: the index bound, and one bit for each committee member. -/
theorem check_committees_inv (s : BeaconState Preset.mainnet fork) (a : Attestation Preset.mainnet fork)
    (electra : .pectra ≤ fork) (h : checkAttestationCommittees s a = .ok ()) :
    IndexOk fork a.data.index ∧ attestationCommitteesSize s a.data a.aggregationBits.bits
      (getCommitteeIndices (a.committeeBits electra)) 0 = .ok a.aggregationBits.bits.size := by
  unfold IndexOk
  unfold checkAttestationCommittees at h
  rw [dite_eq_left electra] at h
  by_cases hg : Fork.glamsterdam ≤ fork
  · simp only [hg, ↓reduceIte, bind_ok_iff, ensure_ok_iff] at h ⊢
    obtain ⟨_, hi, size, hsize, hbits⟩ := h
    exact ⟨hi, hbits ▸ hsize⟩
  · simp only [hg, ↓reduceIte, bind_ok_iff, ensure_ok_iff] at h ⊢
    obtain ⟨_, hi, size, hsize, hbits⟩ := h
    exact ⟨hi, hbits ▸ hsize⟩

/-- An attestation that names no committee has no attester, so its indexed form is invalid. -/
theorem no_committee_invalid (config : Config) (checks : SignatureChecks) (s : BeaconState Preset.mainnet fork)
    (a : Attestation Preset.mainnet fork) (electra : .pectra ≤ fork)
    (hempty : getCommitteeIndices (a.committeeBits electra) = [])
    (indexed : IndexedAttestation Preset.mainnet fork) (hindexed : getIndexedAttestation s a = .ok indexed) :
    isValidIndexedAttestation config checks s indexed = .ok false := by
  have hatt : getAttestingIndices s a = .ok [] := by
    unfold getAttestingIndices
    rw [ite_eq_left ⟨electra, hempty⟩]
  unfold getIndexedAttestation at hindexed
  simp only [hatt, Bind.bind, Except.bind, indexedAttestationOf] at hindexed
  split at hindexed
  · simp only [pure, Except.pure, Except.ok.injEq] at hindexed
    subst hindexed
    unfold isValidIndexedAttestation
    simp
    rfl
  · cases hindexed

end LeanLh.Spec
