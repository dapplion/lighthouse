module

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
# The proposer reward of an attestation, moved last

EthLib pays the proposer before it weighs the builder payment.
Silver's `process` weighs the payment, and its caller pays the proposer.
The two steps touch different fields, so `processAttestation_core` lets the reward come last.

Source: `Refines/AttestationCore.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

variable {fork : Fork}

/-- The payment step reads no balance. -/
theorem payment_balances (st core : BeaconState Preset.mainnet fork) (data : AttestationData) (current : Bool)
    (before after : EpochParticipation Preset.mainnet fork) (attesters : List ValidatorIndex)
    (h : paymentStep st data current before after attesters = .ok core) (b : Balances Preset.mainnet fork) :
    paymentStep { st with balances := b } data current before after attesters =
      .ok { core with balances := b } := by
  unfold paymentStep at h ⊢
  by_cases gloas : Fork.glamsterdam ≤ fork
  · rw [dite_eq_left gloas] at h ⊢
    have e1 : isAttestationSameSlot { st with balances := b } data = isAttestationSameSlot st data := rfl
    have e2 : addPaymentWeight { st with balances := b } before after = addPaymentWeight st before after := rfl
    unfold recordPaymentWeight at h ⊢
    rw [e1, e2]
    dsimp only at h ⊢
    split at h
    · rename_i inside
      rw [dite_eq_left inside]
      simp only [liftAccessor, Bind.bind, Except.bind, pure, Except.pure] at h ⊢
      generalize (isAttestationSameSlot st data).mapError TransitionError.accessor = x at h ⊢
      cases x with
      | error e => cases h
      | ok sameSlot =>
        simp only at h ⊢
        split at h
        · cases h
        · simp only [Except.ok.injEq] at h ⊢
          rw [← h]
    · cases h
  · rw [dite_eq_right gloas] at h ⊢
    cases h
    rfl

/-- A raised balance changes only the balances. -/
theorem increase_balances (st final : BeaconState Preset.mainnet fork) (index : ValidatorIndex) (delta : Gwei)
    (h : increaseBalance st index delta = .ok final) : final = { st with balances := final.balances } := by
  unfold increaseBalance at h
  simp only [Bind.bind, Except.bind] at h
  split at h
  · cases h
  · split at h
    · cases h
    · unfold BeaconState.setBalance at h
      split at h
      · cases h
        rfl
      · cases h

/-- A balance is raised the same way in any state with the same balances. -/
theorem increase_congr (st st' final : BeaconState Preset.mainnet fork) (index : ValidatorIndex) (delta : Gwei)
    (h : increaseBalance st index delta = .ok final) (hb : st'.balances = st.balances) :
    increaseBalance st' index delta = .ok { st' with balances := final.balances } := by
  unfold increaseBalance at h ⊢
  have hg : getBalance st' index = getBalance st index := by
    unfold getBalance
    rw [hb]
  rw [hg]
  simp only [Bind.bind, Except.bind] at h ⊢
  split at h
  · cases h
  · rename_i bal hbal
    split at h
    · cases h
    · rename_i sum hsum
      unfold BeaconState.setBalance at h ⊢
      split at h
      · rename_i inside
        rw [dite_eq_left (by rw [hb]; exact inside)]
        cases h
        simp only [BeaconState.putBalance, hb]
      · cases h

/-- `processAttestation` with the payment weighed before the proposer is paid. -/
theorem processAttestation_core (config : Config) (s : BeaconState Preset.mainnet fork)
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
    (core : BeaconState Preset.mainnet fork)
    (hpay : paymentStep (setEpochParticipation s (a.data.target.epoch == getCurrentEpoch s) updated) a.data
      (a.data.target.epoch == getCurrentEpoch s)
      (participationFor s altair (a.data.target.epoch == getCurrentEpoch s)) updated attesters = .ok core)
    (hbal : core.balances = s.balances)
    (final : BeaconState Preset.mainnet fork)
    (hreward : increaseBalance core proposer
      (numerator / ((WEIGHT_DENOMINATOR - PROPOSER_WEIGHT) * WEIGHT_DENOMINATOR / PROPOSER_WEIGHT)) = .ok final) :
    processAttestation config .acceptAll s parentSlot a = .ok final := by
  have hsb : (setEpochParticipation s (a.data.target.epoch == getCurrentEpoch s) updated).balances = s.balances := by
    unfold setEpochParticipation
    split <;> rfl
  have hst1 := increase_congr core (setEpochParticipation s (a.data.target.epoch == getCurrentEpoch s) updated) final
    proposer _ hreward (hsb.trans hbal.symm)
  refine processAttestation_ok config s a altair dencun parentSlot hrecent hepoch hpast hcomm earned hearned indexed
    hindexed hvalid total htotal attesters hattesters updated numerator hfold proposer hproposer _ hst1 final ?_
  rw [payment_balances _ core _ _ _ _ _ hpay final.balances]
  exact congrArg Except.ok (increase_balances core final proposer _ hreward).symm

end LeanLh.Spec
