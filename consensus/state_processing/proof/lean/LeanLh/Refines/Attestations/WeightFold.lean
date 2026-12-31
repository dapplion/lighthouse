module

public import LeanLh.Refines.Attestations.FlagLoop

/-!
# Two loops of the spec in one

The spec first gives the flags to all attesters and then sums the weight of the builder payment, with the flags before and
after. The code does both for each attester. `attesters_fold`: with no attester twice, this is the same.
-/

@[expose] public section

namespace LeanLh.Refines.Attestations

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.Spec

variable {preset : Preset} {fork : Fork}

/-- The weight after one attester, or the same weight when the attestation does not weigh. -/
def weighOne (state : BeaconState preset fork) (weigh : Bool) (before after : EpochParticipation preset fork) (weight : Gwei)
    (index : ValidatorIndex) : Except TransitionError Gwei :=
  if weigh then addPaymentWeight state before after weight index else .ok weight

/-- The flags, the numerator and the weight after one attester. -/
def attesterStep (state : BeaconState preset fork) (total : Gwei) (earned : List UInt64) (weigh : Bool)
    (s : EpochParticipation preset fork × Gwei × Gwei) (index : ValidatorIndex) :
    Except TransitionError (EpochParticipation preset fork × Gwei × Gwei) := do
  let (after, numerator) ← addAttesterFlags state total earned (s.1, s.2.1) index
  let weight ← weighOne state weigh s.1 after s.2.2 index
  return (after, numerator, weight)

variable {state : BeaconState preset fork} {total : Gwei} {earned : List UInt64}

theorem addAttesterFlags_other {s s' : EpochParticipation preset fork × Gwei} {i : ValidatorIndex}
    (h : addAttesterFlags state total earned s i = .ok s') {j : ValidatorIndex} (other : j ≠ i) :
    s'.1.data[j.toNat]? = s.1.data[j.toNat]? := by
  obtain ⟨p, n⟩ := s
  simp only [addAttesterFlags] at h
  split at h
  · rename_i inside
    obtain ⟨⟨flags, n'⟩, _, h⟩ := bind_ok_iff.mp h
    cases h
    exact Array.getElem?_set_ne inside (fun e => other (UInt64.toNat_inj.mp e.symm))
  · cases h

theorem flags_fold_other {ids : List ValidatorIndex} {s s' : EpochParticipation preset fork × Gwei}
    (h : ids.foldlM (addAttesterFlags state total earned) s = .ok s') {j : ValidatorIndex} (other : j ∉ ids) :
    s'.1.data[j.toNat]? = s.1.data[j.toNat]? := by
  induction ids generalizing s with
  | nil => cases h; rfl
  | cons i ids ih =>
    rw [List.foldlM_cons] at h
    obtain ⟨s1, one, rest⟩ := bind_ok_iff.mp h
    rw [ih rest (fun inside => other (List.mem_cons_of_mem _ inside)),
      addAttesterFlags_other one (fun same => other (same ▸ List.mem_cons_self))]

theorem addPaymentWeight_congr {before before' after after' : EpochParticipation preset fork} {i : ValidatorIndex}
    (one : before.data[i.toNat]? = before'.data[i.toNat]?) (two : after.data[i.toNat]? = after'.data[i.toNat]?) (weight : Gwei) :
    addPaymentWeight state before after weight i = addPaymentWeight state before' after' weight i := by
  simp only [addPaymentWeight, one, two]

theorem weight_fold_congr {before before' after after' : EpochParticipation preset fork} (ids : List ValidatorIndex)
    (one : ∀ i ∈ ids, before.data[i.toNat]? = before'.data[i.toNat]?) (two : ∀ i ∈ ids, after.data[i.toNat]? = after'.data[i.toNat]?)
    (weight : Gwei) :
    ids.foldlM (addPaymentWeight state before after) weight = ids.foldlM (addPaymentWeight state before' after') weight := by
  induction ids generalizing weight with
  | nil => rfl
  | cons i ids ih =>
    rw [List.foldlM_cons, List.foldlM_cons, addPaymentWeight_congr (one i List.mem_cons_self) (two i List.mem_cons_self)]
    exact congrArg (bind _) (funext fun w => ih (fun j h => one j (List.mem_cons_of_mem _ h)) (fun j h => two j (List.mem_cons_of_mem _ h)) w)

/-- The weight after all attesters, or the same weight when the attestation does not weigh. -/
def weighAll (state : BeaconState preset fork) (weigh : Bool) (before after : EpochParticipation preset fork)
    (ids : List ValidatorIndex) (weight : Gwei) : Except TransitionError Gwei :=
  if weigh then ids.foldlM (addPaymentWeight state before after) weight else .ok weight

theorem attesters_fold (weigh : Bool) {ids : List ValidatorIndex} (distinct : ids.Nodup)
    {before after : EpochParticipation preset fork} {n n' w w' : Gwei} :
    ids.foldlM (attesterStep state total earned weigh) (before, n, w) = .ok (after, n', w') ↔
      ids.foldlM (addAttesterFlags state total earned) (before, n) = .ok (after, n') ∧
        weighAll state weigh before after ids w = .ok w' := by
  induction ids generalizing before n w with
  | nil =>
    cases weigh <;>
      simp only [List.foldlM_nil, weighAll, pure, Except.pure, Except.ok.injEq, Prod.mk.injEq, ↓reduceIte, Bool.false_eq_true, and_assoc]
  | cons i ids ih =>
    obtain ⟨fresh, distinct⟩ := List.nodup_cons.mp distinct
    simp only [List.foldlM_cons, bind_ok_iff]
    constructor
    · rintro ⟨⟨p1, n1, w1⟩, one, rest⟩
      obtain ⟨flags, weights⟩ := (ih distinct).mp rest
      simp only [attesterStep, bind_ok_iff] at one
      obtain ⟨⟨p1', n1'⟩, step, w1', weighed, same⟩ := one
      cases same
      refine ⟨⟨_, step, flags⟩, ?_⟩
      cases weigh with
      | false => simp_all [weighAll, weighOne]
      | true =>
        simp only [weighAll, weighOne, ↓reduceIte, List.foldlM_cons, bind_ok_iff] at weights weighed ⊢
        refine ⟨w1, ?_, ?_⟩
        · rw [← weighed]
          exact addPaymentWeight_congr rfl (flags_fold_other flags fresh) _
        · rw [← weights]
          exact weight_fold_congr _ (fun j inside => (addAttesterFlags_other step (fun same => fresh (same ▸ inside))).symm)
            (fun _ _ => rfl) _
    · rintro ⟨⟨⟨p1, n1⟩, step, flags⟩, weights⟩
      cases weigh with
      | false =>
        refine ⟨(p1, n1, w), ?_, (ih distinct).mpr ⟨flags, ?_⟩⟩
        · simp only [attesterStep, bind_ok_iff]
          exact ⟨_, step, w, rfl, rfl⟩
        · simpa [weighAll] using weights
      | true =>
        simp only [weighAll, ↓reduceIte, List.foldlM_cons, bind_ok_iff] at weights
        obtain ⟨w1, weighed, weights⟩ := weights
        refine ⟨(p1, n1, w1), ?_, (ih distinct).mpr ⟨flags, ?_⟩⟩
        · simp only [attesterStep, bind_ok_iff]
          refine ⟨_, step, w1, ?_, rfl⟩
          simp only [weighOne, ↓reduceIte]
          rw [← weighed]
          exact addPaymentWeight_congr rfl (flags_fold_other flags fresh).symm _
        · simp only [weighAll, ↓reduceIte]
          rw [← weights]
          exact weight_fold_congr _ (fun j inside => addAttesterFlags_other step (fun same => fresh (same ▸ inside)))
            (fun _ _ => rfl) _

/-- An error of the loop in one is an error of one of the two loops. -/
theorem attesters_fold_error (weigh : Bool) {ids : List ValidatorIndex} (distinct : ids.Nodup)
    {before : EpochParticipation preset fork} {n w : Gwei} {e : TransitionError}
    (h : ids.foldlM (attesterStep state total earned weigh) (before, n, w) = .error e) :
    ∀ after n', ids.foldlM (addAttesterFlags state total earned) (before, n) = .ok (after, n') →
      ∃ e, weighAll state weigh before after ids w = .error e := by
  intro after n' flags
  cases weights : weighAll state weigh before after ids w with
  | error e => exact ⟨e, rfl⟩
  | ok w' =>
    rw [(attesters_fold weigh distinct).mpr ⟨flags, weights⟩] at h
    cases h

end LeanLh.Refines.Attestations
