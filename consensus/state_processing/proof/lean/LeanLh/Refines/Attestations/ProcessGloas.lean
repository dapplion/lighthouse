module

public import LeanLh.Refines.Attestations.PaymentWeight

/-!
# One attestation at Gloas

`gloas_process_attestation_corr`: `gloas::process_attestation` against `processAttestation`, with the weight of the builder
payment.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs LeanLh.Spec
open types.state.beacon_state state_processing.consensus_context

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Attestations

theorem increaseBalance_form {preset : Preset} {fork : Fork} {s t : BeaconState preset fork} {i : ValidatorIndex} {d : Gwei}
    (h : increaseBalance s i d = .ok t) : ∃ b, t = { s with balances := b } := by
  simp only [increaseBalance, bind_ok_iff] at h
  obtain ⟨_, _, _, _, h⟩ := h
  unfold BeaconState.setBalance at h
  split at h
  · cases h
    exact ⟨_, rfl⟩
  · cases h

/-- The spec knows whether a passed attestation is for the block of its slot. -/
theorem same_slot_known {f : Live} {v : View f} {a : AttestationOf f} {i : IndexedOf f} (votes : VotesReady config v)
    (h : Verified config v a i) : ∃ same, isAttestationSameSlot v.abs (attestationData a.data) = .ok same := by
  have known := block_root_known votes h
  have near := fun s => block_root_near (s := s) votes h
  rw [AttestationOf.data_eq] at known near
  obtain ⟨here, known⟩ := known
  unfold isAttestationSameSlot
  by_cases zero : (attestationData a.data).slot = 0
  · exact ⟨true, by simp only [zero, ↓reduceIte]; rfl⟩
  · have pos : (attestationData a.data).slot.toNat ≠ 0 := fun h => zero (UInt64.toNat_inj.mp h)
    have less : ((attestationData a.data).slot - 1).toNat = (attestationData a.data).slot.toNat - 1 := by
      rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by rw [UInt64.toNat_one]; omega)), UInt64.toNat_one]
    obtain ⟨before, read⟩ := near ((attestationData a.data).slot - 1) (by omega) (by omega)
    exact ⟨_, by simp only [zero, ↓reduceIte, known, read, lh]; rfl⟩

/-- The place of the payment, as the code computes it. -/
theorem place_code (h64 : System.Platform.numBits = 64) (slot : types.core.slot_epoch.Slot) :
    ∃ rest whole : Usize, (if (UScalar.cast .Usize 32#u64 : Usize).val = 0 then .Err .DivisionByZero
          else .Ok (usizeOf ((UScalar.cast .Usize slot : Usize).val % (UScalar.cast .Usize 32#u64 : Usize).val)) :
            core.result.Result Usize safe_arith.ArithError) = .Ok rest ∧ rest.val = paymentPlace false slot ∧
      (if (UScalar.cast .Usize 32#u64 : Usize).val + rest.val < 2 ^ System.Platform.numBits
          then .Ok (usizeOf ((UScalar.cast .Usize 32#u64 : Usize).val + rest.val)) else .Err .Overflow :
            core.result.Result Usize safe_arith.ArithError) = .Ok whole ∧ whole.val = paymentPlace true slot := by
  obtain ⟨rest, whole, one, value, two, value'⟩ := place_run h64 slot
  rw [usize_safe_rem_eq] at one
  rw [usize_safe_add_eq] at two
  rw [Result.ok.injEq] at one two
  exact ⟨rest, whole, one, value, two, value'⟩

/-- When the two loops in one fail, the spec fails, in its loop on the flags or in its loop on the weight. -/
theorem apply_error {v : View .gloas} {data : types.attestation.attestation_data.AttestationData} {total : Gwei} {earned : List UInt64}
    {ids : List ValidatorIndex} (distinct : ids.Nodup) {k : Usize}
    (place : k.val = paymentPlace (u64 data.target.epoch == getCurrentEpoch v.abs) data.slot)
    {p : types.builder.builder_pending_payment.BuilderPendingPayment} {same : Bool} (weighed : Weighed v data k p same) {e : TransitionError}
    (failed : ids.foldlM (attesterStep v.abs total earned (same && decide (p.withdrawal.amount > 0#u64)))
      (participationFor v.abs Live.gloas.altair (u64 data.target.epoch == getCurrentEpoch v.abs), 0, u64 p.weight) = .error e) :
    ∃ e, applyAttestation v.abs (attestationData data) total earned ids = .error e := by
  refine exists_error_of_not_ok fun final done => ?_
  have data_epoch : (attestationData data).target.epoch = u64 data.target.epoch := rfl
  simp only [applyAttestation, data_epoch, bind_ok_iff] at done
  obtain ⟨⟨after, n⟩, flags, proposer, _, next, reward, pay⟩ := done
  obtain ⟨e, weights⟩ := attesters_fold_error _ distinct failed after n flags
  simp only [liftAccessor, mapError_ok_iff] at reward
  obtain ⟨b, rfl⟩ := increaseBalance_form reward
  obtain ⟨inside, eq⟩ := payment_eq v
    { setEpochParticipation v.abs (u64 data.target.epoch == getCurrentEpoch v.abs) after with balances := b } (by unfold setEpochParticipation; split <;> rfl) (by unfold setEpochParticipation; split <;> rfl)
    data (by unfold setEpochParticipation; split <;> rfl) _ place weighed
    (participationFor v.abs Live.gloas.altair (u64 data.target.epoch == getCurrentEpoch v.abs)) after ids
  rw [eq, weights] at pay
  cases pay

/-- The spec, when the two loops in one end with the state of the code. -/
theorem apply_flags {v : View .gloas} {data : types.attestation.attestation_data.AttestationData} {total : Gwei} {earned : List UInt64}
    {ids : List ValidatorIndex} (distinct : ids.Nodup) {current : Bool} (now : (u64 data.target.epoch == getCurrentEpoch v.abs) = current)
    {k : Usize} {p : types.builder.builder_pending_payment.BuilderPendingPayment} {same : Bool} (weighed : Weighed v data k p same)
    {proposer : ValidatorIndex} (isProposer : getBeaconProposerIndex v.abs = .ok proposer) {values progressive} {weight numerator : U64}
    (loops : ids.foldlM (attesterStep v.abs total earned (same && decide (p.withdrawal.amount > 0#u64)))
        (participationFor v.abs Live.gloas.altair current, 0, u64 p.weight) =
      .ok (participationFor ((v.withPayment k.val { p with weight := weight }).withFlags values progressive current).abs
        Live.gloas.altair current, u64 numerator, u64 weight)) :
    applyAttestation v.abs (attestationData data) total earned ids =
      (do
        let next ← liftAccessor (increaseBalance (v.withFlags values progressive current).abs proposer (u64 numerator / 448))
        paymentStep next (attestationData data) current (participationFor v.abs Live.gloas.altair current)
          (participationFor (v.withFlags values progressive current).abs Live.gloas.altair current) ids) ∧
    weighAll v.abs (same && decide (p.withdrawal.amount > 0#u64)) (participationFor v.abs Live.gloas.altair current)
      (participationFor (v.withFlags values progressive current).abs Live.gloas.altair current) ids (u64 p.weight) = .ok (u64 weight) := by
  have base : participationFor ((v.withPayment k.val { p with weight := weight }).withFlags values progressive current).abs
      Live.gloas.altair current = participationFor (v.withFlags values progressive current).abs Live.gloas.altair current := by
    rw [participation_payment v k.val _ p, View.withPayment_self v k.val p weighed.payment]
  rw [base] at loops
  obtain ⟨flags, weights⟩ := (attesters_fold _ distinct).mp loops
  have epoch : (attestationData data).target.epoch = u64 data.target.epoch := rfl
  refine ⟨?_, weights⟩
  simp only [applyAttestation, epoch, now, flags, lh, setEpochParticipation_abs, proposer_with_flags, isProposer]

theorem apply_payment {v : View .gloas} {data : types.attestation.attestation_data.AttestationData} {ids : List ValidatorIndex}
    {current : Bool} {k : Usize} (place : k.val = paymentPlace current data.slot)
    {p : types.builder.builder_pending_payment.BuilderPendingPayment} {same : Bool} (weighed : Weighed v data k p same)
    {values progressive} {weight : U64} {balances} {before after : EpochParticipation Preset.mainnet Live.gloas.fork}
    (weights : weighAll v.abs (same && decide (p.withdrawal.amount > 0#u64)) before after ids (u64 p.weight) = .ok (u64 weight)) :
    paymentStep ({ v.withFlags values progressive current with balances := balances } : View .gloas).abs (attestationData data) current
        before after ids =
      .ok ({ (v.withPayment k.val { p with weight := weight }).withFlags values progressive current with balances := balances } : View .gloas).abs := by
  obtain ⟨inside, eq⟩ := payment_eq v ({ v.withFlags values progressive current with balances := balances } : View .gloas).abs
    (by cases current <;> rfl) (by cases current <;> rfl) data (by cases current <;> rfl) current place weighed before after ids
  rw [eq, weights]
  refine congrArg Except.ok ?_
  rw [withWeight_abs v _ (by cases current <;> rfl) (place ▸ paymentPlace_lt current data.slot), toU64_u64]
  cases current <;> rfl

open state_processing.per_block_processing.process_operations in
theorem gloas_process_attestation_corr (setting : Setting spec config) (v : View .gloas) (ready : BlockReady v)
    (votes : VotesReady config v) {attestations : List (AttestationOf .gloas)} (all : ∀ a ∈ attestations, a.Sized)
    (roots : RootsDiffer (attestations.map AttestationOf.abs)) (a : AttestationOf .gloas) (member : a ∈ attestations) (n : Usize)
    (ctxt : ConsensusContext) (context : ContextOk v ctxt) (indexed : IndexedOk v ctxt attestations)
    (parent_slot : Option types.core.slot_epoch.Slot) (parentSlot : Slot) (parent : parent_slot.map u64 = some parentSlot) :
    BlockStepCorr (gloas.process_attestation v.state a.ref n .True parent_slot ctxt spec)
      (processAttestation config .bls v.abs parentSlot a.abs)
      (fun _ w ctxt' => After config v w ctxt ctxt' attestations) := by
  obtain ⟨proposer, run, isProposer, context1⟩ := get_proposer_index_ok setting v ctxt context
  have indexed1 : IndexedOk v { ctxt with proposer_index := some proposer } attestations := indexed.congr rfl rfl rfl
  unfold gloas.process_attestation
  simp only [run, lh]
  rcases verify_attestation_for_block_inclusion_corr setting v ready.caches votes all roots a member _ indexed1 with
    ⟨i, map, verified, indexed2, run⟩ | ⟨⟨e, ctxt', run⟩, rejected⟩
  case inr =>
    obtain ⟨e', made⟩ := into_with_index_ok e n
    obtain ⟨err, eth⟩ := rejected parentSlot
    rw [eth]
    simp only [run, lh, made,
      gloas.process_attestation.closure.Insts.CoreOpsFunctionFnOnceTupleBlockOperationErrorAttestationInvalidBlockProcessingError.call_once]
    exact .stop ⟨_, rfl⟩
  have past : u64 a.data.slot ≤ u64 v.slot := by
    have := verified.past
    rw [AttestationOf.data_eq] at this
    exact UInt64.le_iff_toNat_le.mpr (Nat.le_of_lt this)
  have delay : subChecked (u64 v.slot) (u64 a.data.slot) = .ok (u64 v.slot - u64 a.data.slot) := by
    rw [subChecked, ite_eq_left past]
  simp only [run, lh, AttestationOf.ref_data, delay]
  have flags := earned_flags setting votes verified parent_slot parentSlot (fun _ => parent)
  rcases flags with ⟨r, earned, run, eth, flags, rfl, rfl⟩ | ⟨r, e, run, eth, err, rfl⟩
  case inr =>
    obtain ⟨err', eth⟩ := processAttestation_no_flags (config := config) eth
    rw [eth]
    simp only [run, lh]
    exact .stop ⟨_, rfl⟩
  obtain ⟨total, sum⟩ := total_known setting votes
  rw [processAttestation_verified verified parentSlot eth sum]
  have target : a.abs.data = attestationData a.data := AttestationOf.data_eq a
  have flagged := flagging ready votes verified
  rw [target] at flagged ⊢
  have flagged : Flagging config v a.data.target.epoch (u64 a.data.target.epoch == getCurrentEpoch v.abs) := flagged
  simp only [run, lh]
  -- The place of the payment.
  obtain ⟨rest, whole, one, restPlace, two, wholePlace⟩ := place_code setting.h64 a.data.slot
  obtain ⟨k, place, found⟩ : ∃ k : Usize, k.val = paymentPlace (u64 a.data.target.epoch == getCurrentEpoch v.abs) a.data.slot ∧
      k = if u64 a.data.target.epoch = getCurrentEpoch v.abs then whole else rest := by
    by_cases now : u64 a.data.target.epoch = getCurrentEpoch v.abs
    · exact ⟨whole, by rw [wholePlace, beq_iff_eq.mpr now], (ite_eq_left now).symm⟩
    · exact ⟨rest, by rw [restPlace, beq_eq_false_iff_ne.mpr now], (ite_eq_right now).symm⟩
  obtain ⟨p, payment⟩ := payment_exists v (u64 a.data.target.epoch == getCurrentEpoch v.abs) a.data.slot
  rw [← place] at payment
  -- The loop.
  obtain ⟨same, sameSlot⟩ := same_slot_known votes verified
  have weighed : Weighed v a.data k p same := ⟨payment, sameSlot⟩
  have ok_attesters := attesters_ok setting verified
  have loop := gloas_attester_loop setting a.data flagged context1.previous context1.current sum flags
    i.indices.deref (by simpa using ok_attesters) weighed 0#u64
  have attesters : i.indices.deref.val = i.indices.val := by simp
  rw [attesters] at loop
  have read : milhouse.vector.Vector.get.U64 v.extra.builder_pending_payments k = ok (some p) := by
    rw [milhouse.vector.Vector.get.U64, payment]
  -- Both cases of the place go on in the same way.
  by_cases now : u64 a.data.target.epoch = getCurrentEpoch v.abs
  case' pos =>
    have here := eq_true now
    simp only [one, here, ↓reduceIte, two, lh]
    rw [show whole = k from (found.trans (ite_eq_left now)).symm]
  case' neg =>
    have here := eq_false now
    simp only [one, here, ↓reduceIte, lh]
    rw [show rest = k from (found.trans (ite_eq_right now)).symm]
  all_goals
    simp only [read, lh]
    generalize isNow : (u64 a.data.target.epoch == getCurrentEpoch v.abs) = current at *
    rcases loop with ⟨r, ⟨after, numerator, w⟩, run, eth, values, progressive, numerator', weight, rfl, good, first, second, third⟩ |
      ⟨r, e, run, eth, err, stop⟩
    · simp only at first second third
      subst first second third
      obtain ⟨applied, weights⟩ := apply_flags ok_attesters.distinct isNow weighed isProposer eth
      obtain ⟨w1, w2, w3, w4, w5, share⟩ := weights_eq
      simp only [run, w1, w2, w3, w4, w5, share, checked_ok, u64_toU64, lh, applied]
      rcases increase_balance_run setting ((v.withPayment k.val { p with weight := weight }).withFlags values progressive current)
        (UScalar.cast .Usize proposer) (toU64 (u64 numerator' / 448)) with ⟨balances, run, size, reward⟩ | ⟨⟨e, state, run⟩, reward⟩
      · have reward := reward (v.withFlags values progressive current) (by cases current <;> rfl)
        rw [index_cast setting, u64_toU64] at reward
        simp only [run, reward, liftAccessor, Except.mapError, lh, apply_payment place weighed weights]
        refine .both ⟨_, _, _, rfl, rfl, after_flags (ctxt := ctxt) good ⟨_, rfl⟩ ⟨_, rfl⟩ ?_ indexed2 rfl
          (size.trans (by rw [View.withFlags_balances]; rfl))⟩
        exact ⟨context1.slot, context1.current, context1.previous, context1.proposer⟩
      · obtain ⟨err, reward⟩ := reward (v.withFlags values progressive current) (by cases current <;> rfl)
        rw [index_cast setting, u64_toU64] at reward
        simp only [run, reward, liftAccessor, Except.mapError, lh]
        exact .stop ⟨_, rfl⟩
    · obtain ⟨state', numerator', ret⟩ := r
      simp only at stop
      subst stop
      obtain ⟨err', eth⟩ := apply_error ok_attesters.distinct (isNow.symm ▸ place) weighed (isNow.symm ▸ eth)
      simp only [run, eth, lh]
      exact .stop ⟨_, rfl⟩

end Attestations

end LeanLh.Refines
