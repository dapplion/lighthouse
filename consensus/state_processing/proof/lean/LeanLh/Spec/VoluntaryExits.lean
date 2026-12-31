module

public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.Registry
public import EthLib.Base.Proofs.ByteOrder
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Containers.Misc
public import EthLib.Consensus.Proofs.Signing
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.EffectiveKept
public import EthLib.Consensus.Proofs.Transition.Operations
public import EthLib.Consensus.Transition.StateTransition

/-!
# Voluntary exits

`processVoluntaryExit_of_checks` gives an exit as `initiateValidatorExit`, once its checks pass.
`ExitStep` is what an exit keeps for a later exit, and `ExitRoom` says that an exit has no arithmetic error.

Source: `Refines/VoluntaryExits.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64 EthLib.Serialization.Ssz.SszType

/-- The SSZ encoding of a signed exit: the epoch and the index in 8 little-endian bytes each, then the
signature. -/
def signedVoluntaryExitBytes (x : SignedVoluntaryExit) : List UInt8 :=
  (ByteOrder.toLE 8 x.message.epoch.toNat).toList ++ (ByteOrder.toLE 8 x.message.validatorIndex.toNat).toList ++
    x.signature.toList

theorem processVoluntaryExit_of_checks {fork : Fork} {config : Config} {state : BeaconState Preset.mainnet fork}
    {signed : SignedVoluntaryExit} {validator : Validator} (dencun : .dencun ≤ fork)
    (found : getValidator state signed.message.validatorIndex = .ok validator)
    (active : isActiveValidator validator (getCurrentEpoch state) = true)
    (notExiting : validator.exitEpoch = FAR_FUTURE_EPOCH)
    (notLater : signed.message.epoch ≤ getCurrentEpoch state)
    (longEnough : validator.activationEpoch.toNat + config.SHARD_COMMITTEE_PERIOD.toNat ≤
      (getCurrentEpoch state).toNat) :
    processVoluntaryExit config .acceptAll state signed =
      checkNoPendingWithdrawal state signed.message.validatorIndex >>= fun _ =>
        liftAccessor (initiateValidatorExit config state signed.message.validatorIndex) := by
  obtain ⟨domain, hdomain⟩ := computeDomain_total config DOMAIN_VOLUNTARY_EXIT config.CAPELLA_FORK_VERSION
    state.genesisValidatorsRoot
  obtain ⟨root, hroot⟩ := computeSigningRoot_total signed.message (sized_of_countsBounded (by decide) _) domain
  have hlt := (getCurrentEpoch state).toNat_lt
  have hsum : addChecked validator.activationEpoch config.SHARD_COMMITTEE_PERIOD =
      .ok (validator.activationEpoch + config.SHARD_COMMITTEE_PERIOD) := by
    rw [addChecked_ok_iff, UInt64.toNat_add]
    refine ⟨by omega, by omega⟩
  have hle : validator.activationEpoch + config.SHARD_COMMITTEE_PERIOD ≤ getCurrentEpoch state := by
    rw [UInt64.le_iff_toNat_le, UInt64.toNat_add]
    omega
  unfold processVoluntaryExit
  simp only [found, active, notExiting, notLater, hle, liftAccessor, liftArith, hsum, mapError_ok, except_ok_bind,
    ensure_of, voluntaryExitDomain_of_dencun dencun, liftSsz, hdomain, hroot, SignatureChecks.acceptAll]

theorem epoch_lt_far {fork : Fork} (s : BeaconState Preset.mainnet fork) :
    (getCurrentEpoch s).toNat < 2 ^ 64 - 1 := by
  rw [getCurrentEpoch_toNat]
  have := s.slot.toNat_lt
  show s.slot.toNat / 32 < _
  omega

section Exit

variable {fork : Fork}

/-- What an exit keeps of the state, as a later exit of the same block reads it. -/
structure ExitStep (s st : BeaconState Preset.mainnet fork) : Prop where
  slot : st.slot = s.slot
  size : st.validators.data.size = s.validators.data.size
  active : ActiveKept (getCurrentEpoch s) s st
  effective : ∀ i, effectiveAt ⟨fork, st⟩ i = effectiveAt ⟨fork, s⟩ i
  pending : ∀ h, st.pendingPartialWithdrawals h = s.pendingPartialWithdrawals h

theorem ExitStep.refl (s : BeaconState Preset.mainnet fork) : ExitStep s s :=
  ⟨rfl, rfl, ActiveKept.refl _ _, fun _ => rfl, fun _ => rfl⟩

theorem ExitStep.epoch_eq {s st : BeaconState Preset.mainnet fork} (h : ExitStep s st) :
    getCurrentEpoch st = getCurrentEpoch s := by
  unfold getCurrentEpoch
  rw [h.slot]

theorem ExitStep.trans {s st st' : BeaconState Preset.mainnet fork} (h1 : ExitStep s st) (h2 : ExitStep st st') :
    ExitStep s st' where
  slot := h2.slot.trans h1.slot
  size := h2.size.trans h1.size
  active := h1.active.trans (h1.epoch_eq ▸ h2.active)
  effective i := (h2.effective i).trans (h1.effective i)
  pending h := (h2.pending h).trans (h1.pending h)

theorem exitStep_initiate {config : Config} {st st' : BeaconState Preset.mainnet fork} {idx : ValidatorIndex}
    (h : initiateValidatorExit config st idx = .ok st') : ExitStep st st' := by
  obtain ⟨hslot, hsize, -, heff⟩ := initiate_form h
  refine ⟨hslot, hsize, (stepKeeps_initiateValidatorExit h).2.2.mono (getCurrentEpoch_le_activityFixedEpoch st),
    heff, fun h' => ?_⟩
  obtain ⟨v, found, ⟨_, rfl⟩ | ⟨_, queued, ee, we, queue, _, set⟩⟩ := initiateValidatorExit_ok h
  · rfl
  · obtain ⟨left, earliest, rfl⟩ := exitEpochAndUpdateChurnAtFork_eq queue
    obtain ⟨inside, rfl⟩ := setValidator_ok set
    rfl

/-- What the spec needs of a state to run one voluntary exit without an arithmetic error. -/
structure ExitRoom (config : Config) (s : BeaconState Preset.mainnet fork) (index : ValidatorIndex) : Prop where
  period : (getCurrentEpoch s).toNat + config.SHARD_COMMITTEE_PERIOD.toNat < 2 ^ 64
  pending : ∀ electra : .pectra ≤ fork, ((s.pendingPartialWithdrawals electra).data.toList.map fun w =>
    if w.validatorIndex = index then w.amount.toNat else 0).sum < 2 ^ 64
  initiate : index.toNat < s.validators.data.size → ∃ after, initiateValidatorExit config s index = .ok after

end Exit

end LeanLh.Spec
