module

public import LeanLh.Refines.Attestations.ProcessFulu
public import LeanLh.Refines.Selection.WeightedStep

/-!
# The builder payment of an attested block

`payment_of_slot`: the code finds the payment at the place of the spec. `record_payment`: the payment step of the spec, on the
views of the code.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open lean_entry LeanLh.StateAbs LeanLh.Spec
open types.state.beacon_state

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Attestations

/-- The place of the payment of a slot. -/
def paymentPlace (current : Bool) (slot : types.core.slot_epoch.Slot) : Nat := (if current then 32 else 0) + slot.val % 32

theorem paymentPlace_lt (current : Bool) (slot : types.core.slot_epoch.Slot) : paymentPlace current slot < 64 := by
  unfold paymentPlace; split <;> omega

theorem paymentPlace_eq (current : Bool) (slot : types.core.slot_epoch.Slot) :
    attestationPaymentPosition Preset.mainnet current (u64 slot) = paymentPlace current slot := by
  have thirtytwo : (Preset.mainnet.SLOTS_PER_EPOCH : UInt64).toNat = 32 := rfl
  have small : slot.val % 32 < 32 := Nat.mod_lt _ (by decide)
  unfold attestationPaymentPosition paymentPlace
  rw [UInt64.toNat_add, UInt64.toNat_mod, thirtytwo, u64_toNat]
  cases current with
  | true =>
    simp only [↓reduceIte, thirtytwo]
    omega
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte, UInt64.toNat_zero]
    omega

/-- The two remainders and the sum of the code. -/
theorem place_run (h64 : System.Platform.numBits = 64) (slot : types.core.slot_epoch.Slot) :
    ∃ rest whole : Usize, Usize.Insts.Safe_arithSafeArithUsize.safe_rem (UScalar.cast .Usize slot) (UScalar.cast .Usize 32#u64) =
        ok (.Ok rest) ∧ rest.val = paymentPlace false slot ∧
      Usize.Insts.Safe_arithSafeArithUsize.safe_add (UScalar.cast .Usize 32#u64) rest = ok (.Ok whole) ∧
      whole.val = paymentPlace true slot := by
  have thirtytwo : (UScalar.cast .Usize 32#u64 : Usize).val = 32 := Hashing.cast_usize_val h64 _
  obtain ⟨rest, run, value⟩ := Selection.rem_run h64 (UScalar.cast .Usize slot) (UScalar.cast .Usize 32#u64) (by rw [thirtytwo]; decide)
  rw [thirtytwo, Hashing.cast_usize_val h64] at value
  obtain ⟨whole, run', value'⟩ := Selection.add_run h64 (UScalar.cast .Usize 32#u64) rest (by rw [thirtytwo, value]; omega)
  rw [thirtytwo, value] at value'
  exact ⟨rest, whole, run, by rw [value]; simp [paymentPlace], run', by rw [value']; simp [paymentPlace]⟩

theorem payment_exists (v : View .gloas) (current : Bool) (slot : types.core.slot_epoch.Slot) :
    ∃ p, v.extra.builder_pending_payments.vals[paymentPlace current slot]? = some p :=
  ⟨_, List.getElem?_eq_getElem (by rw [v.extra.builder_pending_payments.len_eq]; exact paymentPlace_lt current slot)⟩

/-- The view with another payment, in the spec. -/
theorem withPayment_abs (v : View .gloas) (k : Nat) (inside : k < 64) (p : types.builder.builder_pending_payment.BuilderPendingPayment) :
    (v.withPayment k p).abs = { v.abs with builderPendingPayments := fun gloas =>
      (v.abs.builderPendingPayments gloas).set k (builderPendingPayment p) inside } := by
  refine (View.abs_with_builder_pending_payments v _).trans ?_
  simp only [View.abs_builder_pending_payments]
  congr 1
  funext _
  refine RootedVector.ext ?_
  refine Eq.trans ?_ (RootedVector.elements_set _ _ _ _).symm
  simp only [rooted, RootedVector.elements_ofVector]
  refine Vector.toArray_inj.mp (Array.toList_inj.mp ?_)
  simp only [vec, List.map_set]
  rfl

theorem payment_at (v : View .gloas) (gloas) {k : Nat} (inside : k < 64) {p : types.builder.builder_pending_payment.BuilderPendingPayment}
    (here : v.extra.builder_pending_payments.vals[k]? = some p) :
    (v.abs.builderPendingPayments gloas)[k] = builderPendingPayment p := by
  obtain ⟨_, value⟩ := List.getElem?_eq_some_iff.mp here
  simp only [View.abs_builder_pending_payments]
  show (rooted builderPendingPayment v.extra.builder_pending_payments).elements[k] = _
  simp only [rooted, RootedVector.elements_ofVector, vec, Vector.getElem_mk, List.getElem_toArray, List.getElem_map, value]

/-- The state with another weight at the place `k`. -/
def withWeight (s : BeaconState Preset.mainnet Live.gloas.fork) (payments : BuilderPendingPayments Preset.mainnet) (k : Nat)
    (inside : k < payments.elements.size) (p : BuilderPendingPayment) (weight : Gwei) : BeaconState Preset.mainnet Live.gloas.fork :=
  { s with builderPendingPayments := fun _ => (payments.set k (⟨weight, p.withdrawal, p.proposerIndex⟩) inside) }

/-- The payment step of the spec from the weight of the attesters. The state `s` is the one after the flags and the reward. -/
theorem payment_eq (v : View .gloas) (s : BeaconState Preset.mainnet Live.gloas.fork)
    (payments : s.builderPendingPayments = v.abs.builderPendingPayments) (validators : s.validators = v.abs.validators)
    (data : types.attestation.attestation_data.AttestationData)
    (slots : isAttestationSameSlot s (attestationData data) = isAttestationSameSlot v.abs (attestationData data))
    (current : Bool) {k : Usize} (place : k.val = paymentPlace current data.slot)
    {p : types.builder.builder_pending_payment.BuilderPendingPayment} {same : Bool} (weighed : Weighed v data k p same)
    (before after : EpochParticipation Preset.mainnet Live.gloas.fork) (ids : List ValidatorIndex) :
    ∃ inside, paymentStep s (attestationData data) current before after ids =
      (weighAll v.abs (same && decide (p.withdrawal.amount > 0#u64)) before after ids (u64 p.weight) >>= fun weight =>
        .ok (withWeight s (v.abs.builderPendingPayments (by decide)) k.val inside (builderPendingPayment p) weight)) := by
  have gloas : Fork.glamsterdam ≤ Live.gloas.fork := by decide
  have low : k.val < 64 := place ▸ paymentPlace_lt current data.slot
  have position : attestationPaymentPosition Preset.mainnet current (attestationData data).slot = k.val := by
    rw [place]; exact paymentPlace_eq current data.slot
  have here := payment_at v gloas low weighed.payment
  have amount : (0 < (builderPendingPayment p).withdrawal.amount) = (p.withdrawal.amount > 0#u64) := rfl
  have weigh : addPaymentWeight s before after = addPaymentWeight v.abs before after := by
    funext weight i
    simp only [addPaymentWeight, getValidator, validators]
  have inside : k.val < (v.abs.builderPendingPayments gloas).elements.size := low
  refine ⟨inside, ?_⟩
  unfold paymentStep recordPaymentWeight
  rw [dite_eq_left gloas, payments]
  generalize attestationPaymentPosition Preset.mainnet current (attestationData data).slot = m at position ⊢
  subst position
  have here : (v.abs.builderPendingPayments gloas)[k.val]'inside = builderPendingPayment p := here
  simp only [inside, ↓reduceDIte, here, slots, weighed.sameSlot, liftAccessor, Except.mapError, amount, weigh, lh]
  have cond : (same = true ∧ p.withdrawal.amount > 0#u64) ↔ (same && decide (p.withdrawal.amount > 0#u64)) = true := by simp
  simp only [weighAll]
  by_cases weighs : (same && decide (p.withdrawal.amount > 0#u64)) = true
  · rw [ite_eq_left weighs]
    simp only [cond.mpr weighs, and_self, ↓reduceIte]
    rfl
  · rw [ite_eq_right weighs]
    simp only [mt cond.mp weighs, ↓reduceIte]
    rfl

theorem withWeight_abs (v w : View .gloas) (extra : w.extra = v.extra) {k : Nat} (inside : k < 64) (inside')
    (p : types.builder.builder_pending_payment.BuilderPendingPayment) (weight : Gwei) :
    withWeight w.abs (v.abs.builderPendingPayments (by decide)) k inside' (builderPendingPayment p) weight =
      (w.withPayment k { p with weight := toU64 weight }).abs := by
  rw [withPayment_abs w k inside]
  simp only [withWeight, builderPendingPayment, u64_toU64, View.abs_builder_pending_payments, extra]

end Attestations

end LeanLh.Refines
