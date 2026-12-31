module

public import LeanLh.Spec.Lemmas
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.EffectiveKept
public import EthLib.Consensus.Transition.StateTransition

/-!
# Reads and writes of one validator

`initiate_form` gives the state after `initiateValidatorExit`.

Source: `Refines/Registry.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

section EthLibSteps

variable {fork : Fork}

theorem getValidatorAt_of {st : BeaconState Preset.mainnet fork} {k : Nat} {w : Validator}
    (h : st.validators.data[k]? = some w) : getValidatorAt st k = .ok w := by
  unfold getValidatorAt
  simp only [h]

theorem getValidator_some {st : BeaconState Preset.mainnet fork} {idx : ValidatorIndex} {w : Validator}
    (h : getValidator st idx = .ok w) : st.validators.data[idx.toNat]? = some w := by
  unfold getValidator at h
  split at h
  · rename_i w' hw
    cases h
    exact hw
  · cases h

theorem setValidatorAt_of (st : BeaconState Preset.mainnet fork) (k : Nat) (w : Validator)
    (h : k < st.validators.data.size) : st.setValidatorAt k w = .ok (st.putValidator k h w) := by
  unfold BeaconState.setValidatorAt
  rw [dite_eq_left_of_eq_true (eq_true h)]

theorem putValidator_getElem? (st : BeaconState Preset.mainnet fork) (k : Nat) (h : k < st.validators.data.size)
    (w : Validator) (j : Nat) :
    (st.putValidator k h w).validators.data[j]? = if k = j then some w else st.validators.data[j]? := by
  show (st.validators.data.set k w h)[j]? = _
  rw [Array.getElem?_set]

theorem putValidator_size (st : BeaconState Preset.mainnet fork) (k : Nat) (h : k < st.validators.data.size)
    (w : Validator) : (st.putValidator k h w).validators.data.size = st.validators.data.size := by
  show (st.validators.data.set k w h).size = _
  simp

theorem activeKept_put (st : BeaconState Preset.mainnet fork) (k : Nat) (h : k < st.validators.data.size)
    (w : Validator) (bound : Epoch)
    (hw : ∀ epoch ≤ bound, isActiveValidator w epoch = isActiveValidator st.validators.data[k] epoch) :
    ActiveKept bound st (st.putValidator k h w) := by
  intro epoch hle pos
  unfold isActiveAt
  rw [putValidator_getElem?]
  split
  · rename_i hk
    subst hk
    rw [Array.getElem?_eq_getElem h]
    simp [hw epoch hle]
  · rfl

theorem effectiveAt_put (st : BeaconState Preset.mainnet fork) (k : Nat) (h : k < st.validators.data.size)
    (w : Validator) (hw : w.effectiveBalance = st.validators.data[k].effectiveBalance) (i : Nat) :
    effectiveAt ⟨fork, st.putValidator k h w⟩ i = effectiveAt ⟨fork, st⟩ i := by
  unfold effectiveAt
  dsimp only
  rw [putValidator_getElem?]
  split
  · rename_i hk
    subst hk
    rw [Array.getElem?_eq_getElem h]
    simp [hw]
  · rfl

theorem initiate_form {config : Config} {st st' : BeaconState Preset.mainnet fork} {idx : ValidatorIndex}
    (h : initiateValidatorExit config st idx = .ok st') :
    st'.slot = st.slot ∧ st'.validators.data.size = st.validators.data.size ∧
      (∀ j, idx.toNat ≠ j → st'.validators.data[j]? = st.validators.data[j]?) ∧
      (∀ i, effectiveAt ⟨fork, st'⟩ i = effectiveAt ⟨fork, st⟩ i) := by
  obtain ⟨v, found, ⟨_, rfl⟩ | ⟨_, queued, ee, we, queue, _, set⟩⟩ := initiateValidatorExit_ok h
  · exact ⟨rfl, rfl, fun _ _ => rfl, fun _ => rfl⟩
  · obtain ⟨left, earliest, rfl⟩ := exitEpochAndUpdateChurnAtFork_eq queue
    obtain ⟨inside, rfl⟩ := setValidator_ok set
    have hv := getValidator_some found
    have hlt : idx.toNat < st.validators.data.size := inside
    refine ⟨rfl, putValidator_size _ _ _ _, fun j hj => ?_, fun i => ?_⟩
    · rw [putValidator_getElem?]
      simp only [hj, ↓reduceIte]
    · rw [effectiveAt_put]
      · rfl
      · rw [Array.getElem?_eq_getElem hlt] at hv
        cases hv
        rfl

end EthLibSteps

/-- One registry update: the registry changes at `k` only, and activity and effective balances stay. -/
structure RegistryStep {fork : Fork} (k : Nat) (st st' : BeaconState Preset.mainnet fork) : Prop where
  slot : st'.slot = st.slot
  size : st'.validators.data.size = st.validators.data.size
  frame : ∀ j, k ≠ j → st'.validators.data[j]? = st.validators.data[j]?
  active : ActiveKept (getCurrentEpoch st) st st'
  effective : ∀ i, effectiveAt ⟨fork, st'⟩ i = effectiveAt ⟨fork, st⟩ i

theorem registryStep_put {fork : Fork} (st : BeaconState Preset.mainnet fork) (k : Nat)
    (h : k < st.validators.data.size) (w : Validator)
    (hact : ∀ epoch ≤ getCurrentEpoch st, isActiveValidator w epoch = isActiveValidator st.validators.data[k] epoch)
    (heff : w.effectiveBalance = st.validators.data[k].effectiveBalance) :
    RegistryStep k st (st.putValidator k h w) where
  slot := rfl
  size := putValidator_size _ _ _ _
  frame j hj := by
    rw [putValidator_getElem?]
    simp only [hj, ↓reduceIte]
  active := activeKept_put _ _ _ _ _ hact
  effective := effectiveAt_put _ _ _ _ heff

end LeanLh.Spec
