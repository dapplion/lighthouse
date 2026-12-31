module

public import LeanLh.Refines.EpochQueues.Lengthened

/-!
# The passes of the queues in the spec, from early updates

The code reaches `refreshed done` of the state that the spec reaches, after the deposits and after the consolidations.
-/

@[expose] public section

namespace LeanLh.Refines

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open Cryptography.Bls

variable {preset : Preset} {fork : Base.Fork} {config : Config} {checks : SignatureChecks}

/-! ## The state after the deposits to new keys -/

/-- A validator that a deposit made. -/
structure New (x : Validator) : Prop where
  slashed : x.slashed = false
  activation : x.activationEpoch = FAR_FUTURE_EPOCH
  exit : x.exitEpoch = FAR_FUTURE_EPOCH

/-- What deposits to new keys change. -/
structure Deposited (a b : BeaconState preset fork) : Prop where
  fields : ∃ validators balances previous current scores, b = { a with
    validators, balances, previousEpochParticipation := previous, currentEpochParticipation := current, inactivityScores := scores }
  matched : BalancesMatch a → BalancesMatch b
  validators : ∃ news : List Validator, b.validators.data.toList = a.validators.data.toList ++ news ∧ ∀ x ∈ news, New x

theorem Deposited.refl (a : BeaconState preset fork) : Deposited a a :=
  ⟨⟨a.validators, a.balances, a.previousEpochParticipation, a.currentEpochParticipation, a.inactivityScores, rfl⟩, id,
    [], by simp, fun _ member => absurd member List.not_mem_nil⟩

theorem Deposited.trans {a b c : BeaconState preset fork} (one : Deposited a b) (two : Deposited b c) : Deposited a c := by
  obtain ⟨⟨_, _, _, _, _, rfl⟩, matched, news, same, new⟩ := one
  obtain ⟨⟨vs, bs, ps, cs, ss, rfl⟩, matched', news', same', new'⟩ := two
  refine ⟨⟨vs, bs, ps, cs, ss, rfl⟩, fun h => matched' (matched h), news ++ news', by rw [same', same, List.append_assoc], fun x member => ?_⟩
  rcases List.mem_append.mp member with h | h
  · exact new x h
  · exact new' x h

theorem deposited_step {a b : BeaconState preset fork} (altair : .altair ≤ fork) {deposit : PendingDeposit}
    (ok : applyPendingDeposit config checks a deposit = .ok b) : Deposited a b := by
  have matched := (applyPendingDeposit_kept ok).1
  rcases applyPendingDeposit_cases ok with rfl | ⟨_, raised⟩ | ⟨_, added⟩
  · exact .refl _
  · obtain ⟨_, _, rfl⟩ := increaseBalance_eq_ok_iff.mp raised
    exact ⟨⟨a.validators, _, a.previousEpochParticipation, a.currentEpochParticipation, a.inactivityScores, rfl⟩, matched,
      [], by simp [BeaconState.putBalance], fun _ member => absurd member List.not_mem_nil⟩
  · have pushed := addValidatorToRegistry_validators_eq_push added
    refine ⟨?_, matched, [_], by rw [pushed, Array.toList_push], fun x member => ?_⟩
    · unfold addValidatorToRegistry at added
      split at added
      · simp only [addValidatorToRegistryAltair, EthLib.Consensus.liftAccessor_ok, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at added
        obtain ⟨_, -, _, -, vs, -, bs, -, ps, -, cs, -, ss, -, rfl⟩ := added
        exact ⟨vs, bs, _, _, _, rfl⟩
      · exact absurd altair (by assumption)
    · obtain rfl := List.mem_singleton.mp member
      exact ⟨rfl, rfl, rfl⟩

theorem deposited_fold (altair : .altair ≤ fork) (deposits : List PendingDeposit) : ∀ {a b : BeaconState preset fork},
    deposits.foldlM (applyPendingDeposit config checks) a = .ok b → Deposited a b := by
  induction deposits with
  | nil => intro a b ok; cases ok; exact .refl _
  | cons d rest ih =>
    intro a b ok
    rw [List.foldlM_cons] at ok
    obtain ⟨c, first, later⟩ := bind_ok_iff.mp ok
    exact (deposited_step altair first).trans (ih later)

/-! ## `processPendingDeposits` from early updates -/

theorem Sees.credit {target : BLSPubkey → Option DepositTarget} {size : Nat} {nextEpoch : Epoch} {state : BeaconState preset fork}
    (sees : Sees target size nextEpoch state) (credits : Nat → Nat) : Sees target size nextEpoch (creditAll credits state) :=
  ⟨sees.small, sees.inside, sees.validators, by rw [creditAll_balances_size]; exact sees.balances, sees.known, sees.fresh, sees.status⟩

/-- The deposits to new keys from the early state give the early form of the state after `processPendingDeposits`. -/
theorem deposits_early {electra : .pectra ≤ fork} {churn : Gwei} {finalizedSlot : Consensus.Slot} {s w : BeaconState preset fork}
    (inputs : DepositInputs config s electra churn finalizedSlot)
    (fits : ∀ i < s.validators.data.size, (s.balances.data.getD i 0).toNat +
      (specPlan s electra churn finalizedSlot).credits i < 2 ^ 64)
    {done : Nat → Bool} (outside : ∀ i, s.validators.data.size ≤ i → done i = false)
    (run : (specPlan s electra churn finalizedSlot).created.foldlM (applyPendingDeposit config checks)
      (withQueue (fun _ => (specPlan s electra churn finalizedSlot).queueAfter (s.pendingDeposits electra)
          (depositPlan_postponed_length_le _ _ _))
        (fun _ => ((specPlan s electra churn finalizedSlot).carried
          ((s.depositBalanceToConsume electra).toNat + churn.toNat)).toUInt64)
        (refreshed done (creditAll (specPlan s electra churn finalizedSlot).credits s))) = .ok w) :
    ∃ t : BeaconState preset fork, processPendingDeposits config checks s electra = .ok t ∧ w = refreshed done t ∧
      (∃ validators balances previous current scores queue carried, t = { s with
        validators, balances, previousEpochParticipation := previous, currentEpochParticipation := current,
        inactivityScores := scores, pendingDeposits := queue, depositBalanceToConsume := carried }) ∧
      BalancesMatch t ∧ ∃ news : List Validator, t.validators.data.toList = s.validators.data.toList ++ news ∧ ∀ x ∈ news, New x := by
  have altair : .altair ≤ fork := Nat.le_trans (by decide) electra
  have matched : BalancesMatch (creditAll (specPlan s electra churn finalizedSlot).credits s) :=
    (creditAll_balances_size _ _).trans inputs.balances
  have new : ∀ d ∈ (specPlan s electra churn finalizedSlot).created, specTarget s d.pubkey = none := by
    intro d member
    unfold specPlan at member
    rw [depositPlan_created] at member
    simpa using (List.mem_filter.mp member).2
  rw [foldlM_applyPendingDeposit_withQueue _ _ altair, foldlM_applyPendingDeposit_refreshed altair outside _ _
    ((Sees.start inputs.balances inputs.registry).credit _) matched new] at run
  rw [processPendingDeposits_eq inputs fits]
  cases folded : (specPlan s electra churn finalizedSlot).created.foldlM (applyPendingDeposit config checks)
      (creditAll (specPlan s electra churn finalizedSlot).credits s) with
  | error _ => rw [folded] at run; cases run
  | ok t =>
    rw [folded] at run
    simp only [Except.map, Except.ok.injEq] at run
    obtain ⟨⟨vs, bs, ps, cs, ss, rfl⟩, kept, news, same, fresh⟩ := deposited_fold altair _ folded
    exact ⟨_, rfl, run.symm, ⟨vs, bs, ps, cs, ss, _, _, rfl⟩, kept matched, news, same, fresh⟩

/-! ## `processPendingConsolidations` from early updates -/

/-- The consolidations from the early state give the early form of the state after `processPendingConsolidations`. -/
theorem consolidations_early {electra : .pectra ≤ fork} {t w : BeaconState preset fork} {read : Nat} {done : Nat → Bool}
    (next : (getCurrentEpoch t).toNat + 1 < 2 ^ 64)
    (apart : ∀ c ∈ (t.pendingConsolidations electra).data.toList, done c.sourceIndex.toNat = false ∧ done c.targetIndex.toNat = false)
    (run : passPendingConsolidations (getCurrentEpoch t + 1) (refreshed done t) (t.pendingConsolidations electra).data.toList = .ok (w, read)) :
    ∃ (balances : Balances preset fork) (queue : .pectra ≤ fork → PendingConsolidations preset fork),
      processPendingConsolidations t electra = .ok { t with balances, pendingConsolidations := queue } ∧
      (∀ e, (queue e).data = (t.pendingConsolidations electra).data.extract read) ∧ w = refreshed done { t with balances } ∧
      balances.data.size = t.balances.data.size := by
  rw [passPendingConsolidations_refreshed _ _ _ apart] at run
  cases passed : passPendingConsolidations (getCurrentEpoch t + 1) t (t.pendingConsolidations electra).data.toList with
  | error _ => rw [passed] at run; cases run
  | ok result =>
    rw [passed] at run
    obtain ⟨after, read'⟩ := result
    simp only [Except.map, Except.ok.injEq, Prod.mk.injEq] at run
    obtain ⟨rfl, rfl⟩ := run
    -- A pass changes balances only.
    have frame := (passPendingConsolidations_of
      (fun a b : BeaconState preset fork => ∃ balances : Balances preset fork, b = { a with balances } ∧ balances.data.size = a.balances.data.size)
      (fun a => ⟨a.balances, rfl, rfl⟩)
      (by rintro a b c ⟨bs, rfl, one⟩ ⟨bs', rfl, two⟩; exact ⟨bs', rfl, two.trans one⟩) (fun _ => True)
      (by
        intro a lowered raised entry source balance _ _ _ low up
        obtain ⟨_, rfl⟩ := decreaseBalance_eq_ok_iff.mp low
        obtain ⟨_, _, rfl⟩ := increaseBalance_eq_ok_iff.mp up
        exact ⟨_, rfl, by simp [BeaconState.putBalance]⟩) (fun _ _ => trivial) passed).2
    obtain ⟨balances, rfl, size⟩ := frame
    have epoch : addChecked (getCurrentEpoch t) 1 = .ok (getCurrentEpoch t + 1) := ite_eq_left next
    refine ⟨balances, fun _ => ⟨(t.pendingConsolidations electra).data.extract read', ?_⟩, ?_, fun _ => rfl, rfl, size⟩
    · refine withinBound_forkLimit_none fun before => ?_
      have bound := (t.pendingConsolidations electra).size_le before
      simp only [Array.size_extract]
      omega
    · simp only [processPendingConsolidations, epoch, liftAccessor, liftArith, Except.mapError, bind, Except.bind, passed,
        pure, Except.pure]

end LeanLh.Refines
