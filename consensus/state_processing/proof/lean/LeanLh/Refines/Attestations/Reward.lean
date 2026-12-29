module

public import LeanLh.Refines.Attestations.WeightLoop
public import LeanLh.Refines.Attestations.Verify

/-!
# After the checks of an attestation

`processAttestation_verified`: the spec after its checks. `increase_balance_run`: the reward of the proposer.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs LeanLh.Spec
open types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Attestations

/-! ## The attesters -/

/-- The attesters of a passed attestation are active in its target epoch, and none is there twice. -/
theorem attesters_ok (setting : Setting spec config) {v : View f} {a : AttestationOf f} {i : IndexedOf f} (h : Verified config v a i) :
    AttestersOk v a.data.target.epoch i.indices.val := by
  have sorted := getAttestingIndices_sorted h.indexed.attesting
  refine ⟨sorted.imp fun less same => absurd (same ▸ less) (UInt64.lt_irrefl _), fun x inside => ?_⟩
  have member := mem_getActiveValidatorIndices_of_getAttestingIndices h.indexed.attesting (List.mem_map_of_mem (f := u64) inside)
  obtain ⟨validator, here, active⟩ := (mem_getActiveValidatorIndices_of_indexable (registry_indexable setting v)).mp member
  refine ⟨validator, ⟨by rw [Hashing.cast_usize_val setting.h64, ← u64_toNat]; exact here, ?_⟩⟩
  rw [← h.vote.epoch] at active
  rw [AttestationOf.data_eq] at active
  exact active

/-! ## The spec after the checks -/

/-- The divisor of the reward of the proposer. -/
theorem denominator_eq : (WEIGHT_DENOMINATOR - PROPOSER_WEIGHT) * WEIGHT_DENOMINATOR / PROPOSER_WEIGHT = 448 := by decide

/-- The spec after its checks: the flags, the reward and the payment. -/
def applyAttestation (s : BeaconState Preset.mainnet f.fork) (data : AttestationData) (total : Gwei) (earned : List UInt64)
    (attesters : List ValidatorIndex) : Except TransitionError (BeaconState Preset.mainnet f.fork) := do
  let current := data.target.epoch == getCurrentEpoch s
  let (updated, numerator) ← attesters.foldlM (addAttesterFlags s total earned) (participationFor s f.altair current, 0)
  let proposer ← liftAccessor (getBeaconProposerIndex (setEpochParticipation s current updated))
  let next ← liftAccessor (increaseBalance (setEpochParticipation s current updated) proposer (numerator / 448))
  paymentStep next data current (participationFor s f.altair current) updated attesters

theorem processAttestation_verified {v : View f} {a : AttestationOf f} {i : IndexedOf f} (h : Verified config v a i) (parentSlot : Slot)
    {earned : List UInt64}
    (flags : getAttestationParticipationFlagIndices v.abs a.abs.data (v.abs.slot - a.abs.data.slot) parentSlot = .ok earned)
    {total : Gwei} (sum : getTotalActiveBalance v.abs = .ok total) :
    processAttestation config .bls v.abs parentSlot a.abs = applyAttestation v.abs a.abs.data total earned (i.indices.val.map u64) := by
  have hmin : Preset.mainnet.MIN_ATTESTATION_INCLUSION_DELAY = 1 := rfl
  have past := h.past
  have hslot := v.abs.slot.toNat_lt
  have hadd : a.abs.data.slot.toNat + (1 : UInt64).toNat < 2 ^ 64 := by
    show a.abs.data.slot.toNat + 1 < 2 ^ 64
    omega
  have hle : a.abs.data.slot + 1 ≤ v.abs.slot := by
    rw [UInt64.le_iff_toNat_le, UInt64.toNat_add, Nat.mod_eq_of_lt hadd]
    show a.abs.data.slot.toNat + 1 ≤ v.abs.slot.toNat
    omega
  have hdead : checkInclusionDeadline v.abs a.abs.data.slot = .ok () := by
    unfold checkInclusionDeadline
    have late : ¬ f.fork < .dencun := by cases f <;> decide
    simp only [late, ↓reduceIte]
    rfl
  have committees := (check_committees_iff v a).mpr ⟨h.index, h.indexed.checked⟩
  unfold processAttestation
  rw [dite_eq_left f.altair]
  unfold processAttestationAltair applyAttestation participationFor paymentStep
  simp only [ensure_of _ h.vote.recent, ensure_of _ h.vote.epoch, hmin, liftArith, addChecked_of_lt hadd,
    ensure_of _ hle, hdead, committees, flags, h.indexed.value, h.valid, sum, h.indexed.attesting, denominator_eq, liftAccessor,
    Except.mapError, Bind.bind, Except.bind, pure, Except.pure, show ∀ e : TransitionError, ensure True e = .ok () from fun e => ensure_of e trivial]

theorem processAttestation_no_flags {v : View f} {a : AttestationOf f} {parentSlot : Slot} {e : AccessorError}
    (flags : getAttestationParticipationFlagIndices v.abs a.abs.data (v.abs.slot - a.abs.data.slot) parentSlot = .error e) :
    ∃ e, processAttestation config .bls v.abs parentSlot a.abs = .error e := by
  refine processAttestation_error config .bls v.abs a.abs f.altair parentSlot ?_
  rintro ⟨_, _, _, _, ⟨earned, some_⟩, _⟩
  rw [flags] at some_
  cases some_

/-! ## The reward -/

/-- `increase_balance`, for the state and for each other state with the same balances. -/
theorem increase_balance_run (setting : Setting spec config) (v : View f) (i : Usize) (delta : U64) :
    (∃ balances : Model.BoundedList (f.limit 1099511627776) U64, state_processing.common.increase_balance v.state i delta =
        ok (.Ok (), ({ v with balances := balances } : View f).state) ∧ balances.vals.length = v.balances.vals.length ∧
        ∀ w : View f, w.balances = v.balances → increaseBalance w.abs (index i) (u64 delta) = .ok ({ w with balances := balances } : View f).abs) ∨
      ((∃ e state, state_processing.common.increase_balance v.state i delta = ok (.Err e, state)) ∧
        ∀ w : View f, w.balances = v.balances → ∃ e, increaseBalance w.abs (index i) (u64 delta) = .error e) := by
  simp only [state_processing.common.increase_balance, increaseBalance, getBalance_abs setting.h64, lh]
  cases entry : v.balances.vals[i.val]? with
  | none =>
    refine .inr ⟨⟨_, _, by simp only [lh]; rfl⟩, fun w same => ?_⟩
    simp only [same, entry, lh]
    exact ⟨_, rfl⟩
  | some balance =>
    have inside : i.val < v.balances.vals.length := (List.getElem?_eq_some_iff.mp entry).1
    simp only [state_processing.common.increase_balance_directly, lh]
    cases sum : addChecked (u64 balance) (u64 delta) with
    | error e =>
      obtain ⟨e', failed⟩ := checked_error e
      refine .inr ⟨⟨_, _, by simp only [failed, lh]; rfl⟩, fun w same => ?_⟩
      simp only [same, entry, sum, lh]
      exact ⟨_, rfl⟩
    | ok total =>
      refine .inl ⟨setAt v.balances i.val (toU64 total), by simp only [checked_ok, lh]; rfl, by simp, fun w same => ?_⟩
      simp only [same, entry, sum, lh]
      rw [← u64_toU64 total, setBalance_abs setting.h64 w i _ (by rw [same]; exact inside), View.setBalance, same]
      rfl

end Attestations

end LeanLh.Refines
