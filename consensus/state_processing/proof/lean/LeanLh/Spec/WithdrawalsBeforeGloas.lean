module

public import EthLib.Consensus.Proofs.Transition.WithdrawalsPass
import all EthLib.Consensus.Proofs.Transition.WithdrawalsPass

/-!
# The withdrawals of a block succeed from Electra and before Gloas

This file is a candidate for EthLib: it states and proves facts about the spec alone.

EthLib proves that the withdrawals succeed only from Gloas, in `WithdrawalsPass`.
The lemmas for the loops and the bookkeeping steps are private there and hold at any fork, hence the `import all`.

Source: `Upstream/WithdrawalsBeforeGloas.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

/-- From Electra and before Gloas, the expected withdrawals pass on a state with the registry conditions.

Each of them names a validator of the registry. -/
theorem getExpectedWithdrawals_ok_before_gloas {preset : Preset} {fork : Fork} {state : BeaconState preset fork}
    (fits : preset.WithdrawalsFit) (electra : .pectra ≤ fork) (before : fork < .glamsterdam)
    (nonempty : 0 < state.validators.data.size) (validatorsFit : state.validators.data.size ≤ 2 ^ 40)
    (balancesMatch : BalancesMatch state) (sweepStartInside : SweepStartInside state)
    (partialsInside : PartialWithdrawalsInside state)
    (indexRoom : (state.nextWithdrawalIndex (Nat.le_trans (by decide) electra)).toNat +
      preset.MAX_WITHDRAWALS_PER_PAYLOAD.toNat < 2 ^ 64)
    (partialsFit : (state.pendingPartialWithdrawals electra).data.size < 2 ^ 64) :
    ∃ expected, getExpectedWithdrawals state (Nat.le_trans (by decide) electra) = .ok expected ∧
      ∀ withdrawal ∈ expected.withdrawals.toList, withdrawal.validatorIndex.toNat < state.validators.data.size := by
  have payloadRoom := fits.payloadRoom
  have notGloas : ¬ Fork.glamsterdam ≤ fork := Nat.not_le_of_lt before
  obtain ⟨⟨partials, index2, count2⟩, partialsOk, run2, covered2⟩ :=
    getPendingPartialWithdrawals_ok (state := state) (electra := electra) payloadRoom balancesMatch partialsInside
      (start := state.nextWithdrawalIndex (Nat.le_trans (by decide) electra)) (prior := #[])
      (by simp only [Array.size_empty]; omega) (by simp only [Array.size_empty]; omega)
      (fun index balance found => Nat.zero_le _)
  dsimp only at run2
  obtain ⟨⟨sweep, index4, count4⟩, sweepOk, run4, named4⟩ :=
    getValidatorsSweepWithdrawals_ok (capella := Nat.le_trans (by decide) electra) nonempty validatorsFit
      balancesMatch sweepStartInside (start := index2) (prior := #[] ++ partials ++ #[])
      (by have := run2.1; simp only [Array.size_append, Array.size_empty] at this ⊢; omega)
      (by have := run2.2.2; simp only [Array.size_append, Array.size_empty]; omega)
      (by simpa using covered2)
  have small2 : count2 < 2 ^ 64 := by
    have computed := partialsOk
    unfold getPendingPartialWithdrawals at computed
    simp only [bind_ok_iff, ensure_ok_iff] at computed
    obtain ⟨_, _, _, _, loopOk⟩ := computed
    have := getPendingPartialWithdrawals_loop_processed _ _ _ _ loopOk
    simp only [Array.length_toList] at this
    omega
  have small4 : count4 < 2 ^ 64 := by
    have computed := sweepOk
    unfold getValidatorsSweepWithdrawals at computed
    simp only [bind_ok_iff, ensure_ok_iff] at computed
    obtain ⟨_, _, loopOk⟩ := computed
    have processed := getValidatorsSweepWithdrawals_loop_processed _ _ _ _ _ loopOk
    dsimp only at processed
    have := preset.MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP.toNat_lt
    omega
  have lift2 := (liftCount_ok_iff (count := UInt64.ofNatLT count2 small2)).mpr ⟨small2, rfl⟩
  have lift4 := (liftCount_ok_iff (count := UInt64.ofNatLT count4 small4)).mpr ⟨small4, rfl⟩
  refine ⟨⟨#[] ++ partials ++ #[] ++ sweep, 0, UInt64.ofNatLT count2 small2, 0, UInt64.ofNatLT count4 small4⟩, ?_,
    fun withdrawal member => ?_⟩
  · unfold getExpectedWithdrawals
    simp only [notGloas, electra, ↓reduceDIte, pure, Except.pure, partialsOk, sweepOk, ok_bind, lift2, lift4]
    rfl
  · simp only [Array.toList_append, List.mem_append, List.not_mem_nil, false_or, or_false] at member
    rcases member with member | member
    · obtain ⟨k, inside, rfl⟩ := Array.getElem_of_mem (Array.mem_toList_iff.mp member)
      obtain ⟨pending, queued, _, _, _, named, _⟩ := getPendingPartialWithdrawals_pays partialsOk k inside
      rw [named]
      exact partialsInside electra pending (Array.mem_toList_iff.mp queued)
    · exact named4 withdrawal member

/-- Before Gloas, withdrawals that each name a balance apply.

They keep the sizes and the start of the sweep. -/
private theorem foldlM_applyWithdrawal_ok_before_gloas {preset : Preset} {fork : Fork} (before : fork < .glamsterdam) :
    ∀ (withdrawals : List Withdrawal) (state : BeaconState preset fork),
    (∀ withdrawal ∈ withdrawals, withdrawal.validatorIndex.toNat < state.balances.data.size) →
    ∃ after, withdrawals.foldlM applyWithdrawal state = .ok after ∧ SameSizes state after ∧
      after.nextWithdrawalValidatorIndex = state.nextWithdrawalValidatorIndex
  | [], state, _ => ⟨state, rfl, SameSizes.refl state, rfl⟩
  | withdrawal :: rest, state, named => by
    have inside := named withdrawal List.mem_cons_self
    have other : ¬(.glamsterdam ≤ fork ∧ isBuilderIndex withdrawal.validatorIndex = true) :=
      fun builder => absurd builder.1 (Nat.not_le_of_lt before)
    have step : applyWithdrawal state withdrawal = .ok (state.putBalance withdrawal.validatorIndex.toNat inside
        (Uint64.saturatingSub state.balances.data[withdrawal.validatorIndex.toNat] withdrawal.amount)) := by
      rw [applyWithdrawal, dite_eq_right other]
      exact decreaseBalance_eq_ok_iff.mpr ⟨inside, rfl⟩
    have sizes := sameSizes_applyWithdrawal step
    have starts := applyWithdrawal_starts step
    obtain ⟨after, restOk, restSizes, restSweep⟩ :=
      foldlM_applyWithdrawal_ok_before_gloas before rest _ fun later member => by
        rw [sizes.2]
        exact named later (List.mem_cons_of_mem _ member)
    refine ⟨after, ?_, sizes.trans restSizes, restSweep.trans starts.1⟩
    rw [List.foldlM_cons, step, ok_bind]
    exact restOk

/-- From Electra and before Gloas, the expected withdrawals apply on a state with the registry conditions. -/
theorem applyExpectedWithdrawals_ok_before_gloas {preset : Preset} {fork : Fork} {state : BeaconState preset fork}
    (fits : preset.WithdrawalsFit) (electra : .pectra ≤ fork) (before : fork < .glamsterdam)
    (nonempty : 0 < state.validators.data.size) (validatorsFit : state.validators.data.size ≤ 2 ^ 40)
    (balancesMatch : BalancesMatch state) (sweepStartInside : SweepStartInside state)
    (partialsInside : PartialWithdrawalsInside state)
    (indexRoom : (state.nextWithdrawalIndex (Nat.le_trans (by decide) electra)).toNat +
      preset.MAX_WITHDRAWALS_PER_PAYLOAD.toNat < 2 ^ 64)
    (partialsFit : (state.pendingPartialWithdrawals electra).data.size < 2 ^ 64) {expected : ExpectedWithdrawals}
    (expectedOk : getExpectedWithdrawals state (Nat.le_trans (by decide) electra) = .ok expected) :
    ∃ after, applyExpectedWithdrawals state (Nat.le_trans (by decide) electra) expected = .ok after := by
  have capella : Fork.shapella ≤ fork := Nat.le_trans (by decide) electra
  have notGloas : ¬ Fork.glamsterdam ≤ fork := Nat.not_le_of_lt before
  obtain ⟨other, otherOk, named⟩ := getExpectedWithdrawals_ok_before_gloas fits electra before nonempty validatorsFit
    balancesMatch sweepStartInside partialsInside indexRoom partialsFit
  obtain rfl : other = expected := Except.ok.inj (otherOk.symm.trans expectedOk)
  have size := getExpectedWithdrawals_size expectedOk
  obtain ⟨applied, appliedOk, sizes, sweep⟩ :=
    foldlM_applyWithdrawal_ok_before_gloas before other.withdrawals.toList state fun withdrawal member => by
      rw [balancesMatch]
      exact named withdrawal member
  have appliedOk : applyWithdrawals state other.withdrawals = .ok applied := by
    unfold applyWithdrawals
    rw [← Array.foldlM_toList]
    exact appliedOk
  obtain ⟨indexed, indexedOk, validators, -, sweep', -⟩ :=
    updateNextWithdrawalIndex_exists (state := applied) (withdrawals := other.withdrawals)
      fun withdrawal member => by
        obtain ⟨i, inside, rfl⟩ := Array.getElem_of_mem member
        have := getExpectedWithdrawals_index expectedOk i inside
        omega
  unfold applyExpectedWithdrawals
  rw [appliedOk, ok_bind, indexedOk, ok_bind]
  simp only [notGloas, electra, ↓reduceDIte, pure, Except.pure, ok_bind]
  have start : ((updatePendingPartialWithdrawals indexed electra
      other.processedPartialWithdrawalsCount).nextWithdrawalValidatorIndex capella).toNat < 2 ^ 40 := by
    show (indexed.nextWithdrawalValidatorIndex capella).toNat < _
    rw [sweep', sweep]
    have := sweepStartInside.lt capella nonempty
    omega
  obtain ⟨next, started⟩ := nextSweepStart_exists (withdrawals := other.withdrawals) fits start
    fun withdrawal member => by
      have := named withdrawal (Array.mem_toList_iff.mpr member)
      omega
  refine updateNextWithdrawalValidatorIndex_exists ?_ started
  show 0 < indexed.validators.data.size
  rw [validators, sizes.1]
  exact nonempty

end LeanLh.Spec
