module

public import LeanLh.Refines.Attestations.AttesterLoop
public import LeanLh.Refines.Attestations.Flags

/-!
# The loop over the attesters at Gloas

`gloas_attester_loop`: as at Fulu, and the weight of the builder payment is that of the spec (`attesterStep`).
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Withdrawals LeanLh.Refines.Operations
open types.state.beacon_state types.state.progressive_balances_cache

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The view with another builder payment at the place `k`. -/
def View.withPayment (v : View .gloas) (k : Nat) (p : types.builder.builder_pending_payment.BuilderPendingPayment) : View .gloas :=
  { v with extra := { v.extra with builder_pending_payments :=
      ⟨v.extra.builder_pending_payments.vals.set k p, by simpa using v.extra.builder_pending_payments.len_eq⟩ } }

namespace View

variable (v : View .gloas) (k : Nat) (p q : types.builder.builder_pending_payment.BuilderPendingPayment)

theorem withPayment_payments : (v.withPayment k p).extra.builder_pending_payments.vals = v.extra.builder_pending_payments.vals.set k p := rfl

@[simp] theorem withPayment_withPayment : (v.withPayment k p).withPayment k q = v.withPayment k q := by
  simp [View.withPayment]

theorem withPayment_self (here : v.extra.builder_pending_payments.vals[k]? = some p) : v.withPayment k p = v := by
  obtain ⟨inside, value⟩ := List.getElem?_eq_some_iff.mp here
  have same : v.extra.builder_pending_payments.vals.set k p = v.extra.builder_pending_payments.vals := by
    rw [← value]; exact List.set_getElem_self inside
  simp only [View.withPayment, same]

theorem withPayment_withFlags (flags progressive current) :
    (v.withFlags flags progressive current).withPayment k p = (v.withPayment k p).withFlags flags progressive current := by
  cases current <;> rfl

end View

namespace Attestations

theorem Flagging.with_payment {v : View .gloas} {e current} (h : Flagging config v e current) (k p) :
    Flagging config (v.withPayment k p) e current :=
  ⟨h.ready.with_extra _, h.votes.congr rfl rfl rfl rfl (fun sized => sized), h.epoch⟩

/-- The same with another payment below the flags. -/
theorem Flagging.payment_changed {v : View .gloas} {e current k p flags progressive}
    (h : Flagging config ((v.withPayment k p).withFlags flags progressive current) e current) (q) :
    Flagging config ((v.withPayment k q).withFlags flags progressive current) e current := by
  have := h.with_payment k q
  rwa [View.withPayment_withFlags, View.withPayment_withPayment] at this

theorem participation_payment (v : View .gloas) (k p q flags progressive current current') :
    participationFor ((v.withPayment k p).withFlags flags progressive current).abs Live.gloas.altair current' =
      participationFor ((v.withPayment k q).withFlags flags progressive current).abs Live.gloas.altair current' := by
  cases current <;> rfl

theorem Attester.with_payment {v : View .gloas} {e i x} (h : Attester v e i x) (k p) : Attester (v.withPayment k p) e i x :=
  h.congr rfl

theorem same_slot_congr (v : View .gloas) (k p flags progressive current) (data : AttestationData) :
    isAttestationSameSlot ((v.withPayment k p).withFlags flags progressive current).abs data = isAttestationSameSlot v.abs data := by
  cases current <;> rfl

theorem bits_zero (raw : types.attestation.participation_flags.ParticipationFlags) : raw.bits = 0#u8 ↔ participation raw = 0 := by
  constructor
  · intro h; rw [participation, h]; rfl
  · intro h
    apply UScalar.eq_of_val_eq
    exact congrArg UInt8.toNat h

/-- The weight in the spec after an attester, from what the code has. -/
theorem weigh_eq (setting : Setting spec config) (v : View .gloas) (weigh : Bool) {before after : EpochParticipation Preset.mainnet Live.gloas.fork}
    {a : U64} {x : Validator} (here : v.abs.validators.data[(UScalar.cast .Usize a : Usize).val]? = some x) {b : U64}
    (balance : u64 b = x.effectiveBalance) {raw raw' : types.attestation.participation_flags.ParticipationFlags}
    (one : before.data[(u64 a).toNat]? = some (participation raw)) (two : after.data[(u64 a).toNat]? = some (participation raw'))
    {new : Bool} (change : (new = false ∧ raw' = raw) ∨ (new = true ∧ participation raw' ≠ 0)) (weight : U64) :
    weighOne v.abs weigh before after (u64 weight) (u64 a) =
      if weigh = true ∧ raw.bits = 0#u8 ∧ new = true then liftAccessor (liftArith (addChecked (u64 weight) (u64 b))) else .ok (u64 weight) := by
  have validator : getValidator v.abs (u64 a) = .ok x := by
    rw [getValidator, u64_toNat, ← Hashing.cast_usize_val setting.h64 a, here]
  cases weigh with
  | false => simp [weighOne]
  | true =>
    simp only [weighOne, ↓reduceIte, addPaymentWeight, one, two, validator, bits_zero, true_and, balance]
    by_cases zero : participation raw = 0
    · rcases change with ⟨rfl, rfl⟩ | ⟨rfl, some_⟩
      · simp [pure, Except.pure]
      · simp only [zero, some_, true_and, ne_eq, not_false_eq_true, ↓reduceIte]
        rfl
    · simp only [zero, false_and, ↓reduceIte]
      rfl

theorem vector_get_mut {U : Type} (xs : milhouse.vector.Vector.U64 types.builder.builder_pending_payment.BuilderPendingPayment U) {k : Usize}
    {q : types.builder.builder_pending_payment.BuilderPendingPayment} (here : xs.vals[k.val]? = some q) :
    ∃ back, milhouse.vector.Vector.get_mut.U64 xs k = ok (some q, back) ∧
      ∀ q', (back (some q')).vals = xs.vals.set k.val q' := by
  unfold milhouse.vector.Vector.get_mut.U64
  rw [here]
  exact ⟨_, rfl, fun _ => rfl⟩

/-- What the code does to the payment `q` at the place `k`: it writes it back with another weight. -/
theorem payment_access (v : View .gloas) {k : Usize} {q : types.builder.builder_pending_payment.BuilderPendingPayment}
    (inside : k.val < v.extra.builder_pending_payments.vals.length) (values progressive current) :
    ∃ back', milhouse.vector.Vector.get_mut.U64 ((v.withPayment k.val q).withFlags values progressive current).extra.builder_pending_payments k =
        ok (some q, back') ∧
      ∀ q', ({ (v.withPayment k.val q).withFlags values progressive current with
          extra := { ((v.withPayment k.val q).withFlags values progressive current).extra with
            builder_pending_payments := back' (some q') } } : View .gloas).state =
        ((v.withPayment k.val q').withFlags values progressive current).state := by
  obtain ⟨back', read, write⟩ := vector_get_mut ((v.withPayment k.val q).withFlags values progressive current).extra.builder_pending_payments
    (k := k) (q := q) (by rw [View.withFlags_extra, View.withPayment_payments, List.getElem?_set_self inside])
  refine ⟨back', read, fun q' => congrArg View.state ?_⟩
  rw [← View.withPayment_withPayment v k.val q q', ← View.withPayment_withFlags (v.withPayment k.val q), View.withPayment]
  have same : back' (some q') = ⟨((v.withPayment k.val q).withFlags values progressive current).extra.builder_pending_payments.vals.set k.val q',
      by simpa using ((v.withPayment k.val q).withFlags values progressive current).extra.builder_pending_payments.len_eq⟩ := by
    have := write q'
    cases h : back' (some q')
    rw [h] at this
    cases this
    rfl
  rw [same]
  rfl

/-- The payment of the attested block, and whether the attestation weighs it. -/
structure Weighed (v : View .gloas) (data : types.attestation.attestation_data.AttestationData) (k : Usize)
    (p : types.builder.builder_pending_payment.BuilderPendingPayment) (same : Bool) : Prop where
  payment : v.extra.builder_pending_payments.vals[k.val]? = some p
  sameSlot : isAttestationSameSlot v.abs (attestationData data) = .ok same

open state_processing.per_block_processing.process_operations in
theorem gloas_attester_loop (setting : Setting spec config) {v : View .gloas} {current : Bool}
    (data : types.attestation.attestation_data.AttestationData) (good : Flagging config v data.target.epoch current)
    {previous now : types.core.slot_epoch.Epoch}
    (hprevious : u64 previous = getPreviousEpoch v.abs) (hnow : u64 now = getCurrentEpoch v.abs)
    {total : Gwei} (sum : getTotalActiveBalance v.abs = .ok total)
    (flags : smallvec.SmallVec (Std.Array Usize 3#usize) Usize) (ids : Slice U64) (attesters : AttestersOk v data.target.epoch ids.val)
    {k : Usize} {p : types.builder.builder_pending_payment.BuilderPendingPayment} {same : Bool} (weighed : Weighed v data k p same)
    (numerator : U64) :
    Corr (gloas.process_attestation_loop0 ⟨ids, 0⟩ v.state previous now data.slot data.index data.beacon_block_root data.source
        data.target.epoch data.target.root flags k p.withdrawal.amount numerator)
      ((ids.val.map u64).foldlM (attesterStep v.abs total (flags.vec.val.map index) (same && decide (p.withdrawal.amount > 0#u64)))
        (participationFor v.abs Live.gloas.altair current, u64 numerator, u64 p.weight))
      (fun r t => ∃ values progressive numerator' weight,
        r = (((v.withPayment k.val { p with weight := weight }).withFlags values progressive current).state, numerator', none) ∧
        Flagging config ((v.withPayment k.val { p with weight := weight }).withFlags values progressive current) data.target.epoch current ∧
        participationFor ((v.withPayment k.val { p with weight := weight }).withFlags values progressive current).abs Live.gloas.altair current = t.1 ∧
        u64 numerator' = t.2.1 ∧ u64 weight = t.2.2)
      (fun r => ∃ e, r.2.2 = some (.Err e)) := by
  have start0 : v.withPayment k.val { p with weight := p.weight } = v := View.withPayment_self v k.val p weighed.payment
  unfold gloas.process_attestation_loop0
  rw [List.foldlM_map]
  refine Corr.loop_foldlM
    (Rel := fun left s t => Yields (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator U64) left s.1 ∧ (∀ a ∈ left, a ∈ ids.val) ∧
      ∃ values progressive weight, s.2.1 = ((v.withPayment k.val { p with weight := weight }).withFlags values progressive current).state ∧
        Flagging config ((v.withPayment k.val { p with weight := weight }).withFlags values progressive current) data.target.epoch current ∧
        participationFor ((v.withPayment k.val { p with weight := weight }).withFlags values progressive current).abs Live.gloas.altair current = t.1 ∧
        u64 s.2.2 = t.2.1 ∧ u64 weight = t.2.2) ?_ ?_ _ _ _
    ⟨slice_yields ids, fun _ h => h, v.flagsOf current, v.progressive_balances_cache, p.weight, by rw [start0, View.withFlags_self],
      by rw [start0, View.withFlags_self]; exact good, by rw [start0, View.withFlags_self], rfl, rfl⟩
  · rintro ⟨iter, state, numerator⟩ t ⟨⟨iter', next⟩, _, values, progressive, weight, same, good, one, two, three⟩
    simp only at same
    subst same
    refine ⟨_, ?_, values, progressive, numerator, weight, rfl, good, one, two, three⟩
    have next : core.slice.iter.IteratorSliceIter.next iter = ok (none, iter') := next
    simp only [gloas.process_attestation_loop0.body, next, lh]
  · rintro a left ⟨iter, state, numerator⟩ ⟨before, n, w⟩ ⟨⟨iter', next, rest⟩, within, values, progressive, weight, shape, good, one, two, three⟩
    simp only at shape one two three next rest
    subst shape one two three
    have next : core.slice.iter.IteratorSliceIter.next iter = ok (some a, iter') := next
    obtain ⟨x, attester0⟩ := attesters.attester a (within a List.mem_cons_self)
    have attester := (attester0.with_payment k.val { p with weight := weight }).congr
      (View.withFlags_validators (v.withPayment k.val { p with weight := weight }) values progressive current)
    generalize hw : (v.withPayment k.val { p with weight := weight }).withFlags values progressive current = w at good attester ⊢
    have validators : w.abs.validators = v.abs.validators := by rw [← hw, View.withFlags_abs_validators]; rfl
    obtain ⟨raw, b, start, balance, slashed⟩ := attester_start good attester
    have inner := gloas_flag_loop setting start (previous := previous) (now := now)
      (by rw [← hw, View.withFlags_previousEpoch]; exact hprevious) (by rw [← hw, View.withFlags_currentEpoch]; exact hnow)
      (by rw [← hw, total_with_flags setting, getTotalActiveBalance_abs setting, ← sum, getTotalActiveBalance_abs setting]; rfl) flags numerator
    rw [index_cast setting] at inner
    simp only [attesterStep]
    rw [← addAttesterFlags_congr validators]
    simp only [gloas.process_attestation_loop0.body, next, lh, balance, slashed, core.slice.Slice.iter,
      core.iter.traits.iterator.Iterator.enumerate.trait_default, core.iter.traits.iterator.Iterator.enumerate.default,
      flag_access good (previous := previous) (now := now) (by rw [← hw, View.withFlags_previousEpoch]; exact hprevious)
        (by rw [← hw, View.withFlags_currentEpoch]; exact hnow), start.flagged]
    rcases inner with ⟨r, ⟨flags', n'⟩, run, eth, state', numerator', new, rfl, raw', progressive', rfl, same, good', num, change⟩ | ⟨r, e', run, eth, err, stop⟩
    · have before := flags_at setting w current start.flagged
      have after := flags_at setting (w.withFlags (setAt (w.flagsOf current) (UScalar.cast .Usize a : Usize).val raw') progressive' current) current
        (raw := raw') (by rw [View.withFlags_flagsOf, setAt_vals, List.getElem?_set_self (List.getElem?_eq_some_iff.mp start.flagged).1])
      rw [attester_flags_ok setting w current start.flagged eth same progressive']
      simp only [View.ofMut1099511627776_mutOf, View.withFlags_self, run, lh,
        types.attestation.participation_flags.ParticipationFlags.into_u8,
        weigh_eq setting v _ attester0.here start.balance before after (by rw [same]; exact change)]
      rw [← hw, View.withFlags_flagsOf, View.withFlags_withFlags] at good' ⊢
      have left' : ∀ a ∈ left, a ∈ ids.val := fun a inside => within a (List.mem_cons_of_mem _ inside)
      obtain ⟨_, read, sameSlot, rfl, rfl⟩ := (is_attestation_same_slot_corr setting ((v.withPayment k.val { p with weight := weight }).withFlags
        (setAt values (UScalar.cast .Usize a : Usize).val raw') progressive' current) data).of_spec_ok
          ((same_slot_congr v _ _ _ _ _ _).trans weighed.sameSlot)
      obtain ⟨back', second, written⟩ := payment_access v (q := { p with weight := weight })
        (List.getElem?_eq_some_iff.mp weighed.payment).1 (setAt values (UScalar.cast .Usize a : Usize).val raw') progressive' current
      by_cases weighs : (sameSlot && decide (p.withdrawal.amount > 0#u64)) = true ∧ raw.bits = 0#u8 ∧ new = true
      · obtain ⟨paid, zero, rfl⟩ := weighs
        obtain ⟨rfl, amount⟩ := Bool.and_eq_true_iff.mp paid
        have amount := of_decide_eq_true amount
        have all : (true && decide (p.withdrawal.amount > 0#u64)) = true ∧ raw.bits = 0#u8 ∧ true = true := ⟨paid, zero, rfl⟩
        rw [ite_eq_left all]
        simp only [zero, amount, ↓reduceIte, read, second, lh]
        cases added : addChecked (u64 weight) (u64 b) with
        | error e =>
          obtain ⟨e', same⟩ := checked_error e
          simp only [same, lh, liftArith, liftAccessor, Except.mapError]
          exact .stop ⟨_, rfl, _, rfl⟩
        | ok sum =>
          simp only [checked_ok, lh, liftArith, liftAccessor, Except.mapError]
          exact .both ⟨(iter', _, _), congrArg (fun s => ControlFlow.cont (iter', s, numerator')) (written { p with weight := toU64 sum }), rest, left', _, _, _, rfl, good'.payment_changed _, participation_payment .., num, u64_toU64 _⟩
      · rw [ite_eq_right weighs]
        cases new with
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte, lh]
          exact .both ⟨_, rfl, rest, left', _, _, _, rfl, good', rfl, num, rfl⟩
        | true =>
          by_cases zero : raw.bits = 0#u8
          · cases sameSlot with
            | false =>
              simp only [zero, Bool.false_eq_true, ↓reduceIte, read, lh]
              exact .both ⟨_, rfl, rest, left', _, _, _, rfl, good', rfl, num, rfl⟩
            | true =>
              have amount : ¬ p.withdrawal.amount > 0#u64 := fun amount => weighs ⟨by simp [amount], zero, rfl⟩
              simp only [zero, amount, ↓reduceIte, read, lh]
              exact .both ⟨_, rfl, rest, left', _, _, _, rfl, good', rfl, num, rfl⟩
          · simp only [zero, ↓reduceIte, lh]
            exact .both ⟨_, rfl, rest, left', _, _, _, rfl, good', rfl, num, rfl⟩
    · rw [attester_flags_error setting w current start.flagged eth]
      obtain ⟨state', numerator', will, ret⟩ := r
      simp only at stop
      subst stop
      simp only [View.ofMut1099511627776_mutOf, View.withFlags_self, run, lh,
        types.attestation.participation_flags.ParticipationFlags.into_u8]
      exact .stop ⟨_, rfl, err, rfl⟩

end Attestations

end LeanLh.Refines
