module

public import EthLib.Consensus.Proofs.Transition.EffectiveKept
public import EthLib.Consensus.Transition.StateTransition
import EthLib.Consensus.Proofs.Transition.BalanceCappedWithdrawals
import EthLib.Consensus.Proofs.Transition.Payload
import EthLib.Consensus.Proofs.Transition.WithdrawalAmounts
import EthLib.Consensus.Proofs.Transition.Withdrawals
import Batteries.Data.UInt

/-!
# The withdrawals of a block leave 32 ETH

A queued partial withdrawal and the sweep of the excess leave a validator at least 32 ETH. Only a validator that can
withdraw in full, so whose withdrawable epoch has come, can have less after the withdrawals of a block than before.

Source: the private theorems `partials_floor`, `builders_unflagged_zero` and `withdrawals_floor` of EthLib
(`EthLib/Consensus/Proofs/Transition/EffectiveFall.lean`), with a simpler bound.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Base.Uint64

variable {fork : Fork} {config : Config} {checks : SignatureChecks} {s t : BeaconState Preset.mainnet fork}

theorem minActivation_eq : Preset.mainnet.MIN_ACTIVATION_BALANCE.toNat = 32 * 10 ^ 9 := by decide

/-- The queued partial withdrawals of a payload leave a validator at least 32 ETH, if they pay it. -/
theorem partials_leave {electra : .pectra ≤ fork} {start : WithdrawalIndex} {prior partials : Array Withdrawal}
    {next : WithdrawalIndex} {count : ℕ}
    (computed : getPendingPartialWithdrawals s electra start prior = .ok (partials, next, count))
    {v : ValidatorIndex} (clear : withdrawnFrom prior v = 0)
    {balance : Gwei} (read : s.balances.data[v.toNat]? = some balance) (paid : 0 < withdrawnFrom partials v) :
    withdrawnFrom partials v + 32 * 10 ^ 9 ≤ balance.toNat := by
  have pays := getPendingPartialWithdrawals_pays computed
  have least := minActivation_eq
  have prefixes : ∀ j ≤ partials.size, withdrawnFrom (partials.extract 0 j) v = 0 ∨
      withdrawnFrom (partials.extract 0 j) v + 32 * 10 ^ 9 ≤ balance.toNat := by
    intro j
    induction j with
    | zero => intro _; left; simp [withdrawnFrom]
    | succ j ih =>
      intro small
      have earlier := ih (by omega)
      rw [Array.extract_succ_right (by omega) (by omega), withdrawnFrom_push]
      split
      · rename_i named
        obtain ⟨pending, -, validator, left, -, index, validatorOk, leftOk, eligible, amount⟩ := pays j (by omega)
        rw [named] at index
        rw [← index] at leftOk
        obtain ⟨balance', read', sum⟩ := getBalanceAfterWithdrawals_ok leftOk
        obtain rfl := Option.some.inj (read.symm.trans read')
        simp only [withdrawnFrom_append, clear, Nat.zero_add] at sum
        simp only [isEligibleForPartialWithdrawals, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at eligible
        have amountLe : partials[j].amount.toNat ≤ left.toNat - Preset.mainnet.MIN_ACTIVATION_BALANCE.toNat := by
          rw [amount, UInt64.toNat_min, UInt64.toNat_sub_of_le _ _ (UInt64.le_of_lt eligible.2)]
          exact Nat.min_le_left _ _
        have above := UInt64.lt_iff_toNat_lt.mp eligible.2
        right
        omega
      · simpa using earlier
  rcases prefixes partials.size (Nat.le_refl _) with zero | holds
  · rw [Array.extract_eq_self_of_le (Nat.le_refl _)] at zero
    omega
  · rwa [Array.extract_eq_self_of_le (Nat.le_refl _)] at holds

/-- The two builder lists of a payload pay nothing to an index that names no builder. -/
theorem builders_pay_none {gloas : .glamsterdam ≤ fork} {start start' : WithdrawalIndex}
    {prior prior' builders swept : Array Withdrawal} {next next' : WithdrawalIndex} {c c' : ℕ}
    (buildersOk : getBuilderWithdrawals s gloas start prior = .ok (builders, next, c))
    (sweptOk : getBuildersSweepWithdrawals s gloas start' prior' = .ok (swept, next', c'))
    {v : ValidatorIndex} (unflagged : isBuilderIndex v = false) :
    withdrawnFrom builders v = 0 ∧ withdrawnFrom swept v = 0 := by
  refine ⟨withdrawnFrom_eq_zero fun w member same => ?_, withdrawnFrom_eq_zero fun w member same => ?_⟩
  · obtain ⟨pending, -, named, -, -⟩ := getBuilderWithdrawals_pays buildersOk w member
    have flag := isBuilderIndex_convertBuilderIndexToValidatorIndex pending.builderIndex
    rw [← named, same, unflagged] at flag
    exact Bool.false_ne_true flag
  · obtain ⟨k, inside, rfl⟩ := Array.getElem_of_mem (Array.mem_toList_iff.mp member)
    obtain ⟨index, -, -, named, -⟩ := getBuildersSweepWithdrawals_pays sweptOk k inside
    have flag := isBuilderIndex_convertBuilderIndexToValidatorIndex index
    rw [← named, same, unflagged] at flag
    exact Bool.false_ne_true flag

/-- The withdrawals of a payload leave a validator that cannot withdraw in full its balance or at least 32 ETH. -/
theorem processWithdrawals_leaves {capella : .shapella ≤ fork} (electra : .pectra ≤ fork)
    {payload : Until .glamsterdam fork (ExecutionPayload Preset.mainnet fork)} (within : s.RegistryWithinLimit)
    (computed : processWithdrawals s capella payload = .ok t) {v : ValidatorIndex} {val : Validator}
    (found : s.validators.data[v.toNat]? = some val) (later : getCurrentEpoch s < val.withdrawableEpoch) :
    min (actualBalanceAt ⟨fork, s⟩ v.toNat) (32 * 10 ^ 9) ≤ actualBalanceAt ⟨fork, t⟩ v.toNat := by
  by_cases skipped : ∃ gloas : .glamsterdam ≤ fork, isParentBlockFull s gloas = false
  · obtain ⟨gloas, empty⟩ := skipped
    rw [processWithdrawals_of_parentEmpty payload gloas empty, Except.ok.injEq] at computed
    subst computed
    exact Nat.min_le_left _ _
  have full : ∀ gloas : .glamsterdam ≤ fork, isParentBlockFull s gloas = true := fun gloas => by
    cases parent : isParentBlockFull s gloas
    · exact absurd ⟨gloas, parent⟩ skipped
    · rfl
  obtain ⟨expected, expectedOk⟩ : ∃ expected, getExpectedWithdrawals s capella = .ok expected := by
    by_cases gloas : .glamsterdam ≤ fork
    · obtain ⟨expected, expectedOk, -, -⟩ := processWithdrawals_recorded gloas (full gloas) computed
      exact ⟨expected, expectedOk⟩
    · obtain ⟨expected, expectedOk, -, -⟩ := processWithdrawals_expected (Nat.lt_of_not_le gloas) computed
      exact ⟨expected, expectedOk⟩
  obtain ⟨builders, partials, buildersSweep, sweep, index1, index2, index3, index4, count1, count2, count3, count4,
    split, -, buildersOk, buildersEmpty, partialsOk, -, buildersSweepOk, buildersSweepEmpty, sweepOk⟩ :=
    getExpectedWithdrawals_parts expectedOk
  have inside : v.toNat < s.validators.data.size := (Array.getElem?_eq_some_iff.mp found).1
  have limit : Preset.mainnet.VALIDATOR_REGISTRY_LIMIT.toNat ≤ 2 ^ 40 := by decide
  have unflagged : isBuilderIndex v = false := isBuilderIndex_eq_false_of_registry within limit inside
  have zeros : withdrawnFrom builders v = 0 ∧ withdrawnFrom buildersSweep v = 0 := by
    by_cases gloas : .glamsterdam ≤ fork
    · exact builders_pay_none (buildersOk gloas) (buildersSweepOk gloas) unflagged
    · obtain ⟨rfl, -⟩ := buildersEmpty (Nat.lt_of_not_le gloas)
      obtain ⟨rfl, -⟩ := buildersSweepEmpty (Nat.lt_of_not_le gloas)
      simp [withdrawnFrom]
  cases read : s.balances.data[v.toNat]? with
  | none => simp [actualBalanceAt, read]
  | some balance =>
    obtain ⟨bounded, lowered⟩ := processWithdrawals_balance_of_registry computed expectedOk full within limit inside read
    have after : actualBalanceAt ⟨fork, t⟩ v.toNat = balance.toNat - withdrawnFrom expected.withdrawals v := by
      simp only [actualBalanceAt]
      cases h : t.balances.data[v.toNat]? <;> rw [h] at lowered <;> simp_all
    have before : actualBalanceAt ⟨fork, s⟩ v.toNat = balance.toNat := by simp [actualBalanceAt, read]
    rw [after, before]
    rw [split] at bounded ⊢
    simp only [withdrawnFrom_append, zeros.1, zeros.2, Nat.zero_add, Nat.add_zero] at bounded ⊢
    by_cases swept : ∃ k, ∃ inside : k < sweep.size, sweep[k].validatorIndex = v
    · -- The sweep takes what is above the largest effective balance, which is at least 32 ETH.
      obtain ⟨k, inside, named⟩ := swept
      obtain ⟨pays, distinct⟩ := getValidatorsSweepWithdrawals_pays within sweepOk
      obtain ⟨validator, left, validatorOk, leftOk, kind⟩ := pays k inside
      have total := withdrawnFrom_split distinct inside
      rw [named] at validatorOk leftOk total
      rw [getValidator_eq_ok_iff, found, Option.some.injEq] at validatorOk
      subst validator
      obtain ⟨balance', read', sum⟩ := getBalanceAfterWithdrawals_ok leftOk
      obtain rfl := Option.some.inj (read.symm.trans read')
      simp only [withdrawnFrom_append, zeros.1, zeros.2, Nat.zero_add, Nat.add_zero] at sum
      rcases kind with ⟨whole, -⟩ | ⟨-, excess, amount⟩
      · simp only [isFullyWithdrawableValidator, Bool.and_eq_true, decide_eq_true_eq] at whole
        exact absurd whole.1.2 (UInt64.not_le.mpr later)
      · simp only [isPartiallyWithdrawableValidator, Bool.and_eq_true, beq_iff_eq, decide_eq_true_eq] at excess
        rw [amount, UInt64.toNat_sub_of_le _ _ (UInt64.le_of_lt excess.2)] at total
        have above := UInt64.lt_iff_toNat_lt.mp excess.2
        have most : 32 * 10 ^ 9 ≤ (withdrawalMaxEffectiveBalance Preset.mainnet fork val).toNat := by
          simp only [withdrawalMaxEffectiveBalance, electra, ↓reduceIte, getMaxEffectiveBalance]
          split <;> decide
        omega
    · have zero : withdrawnFrom sweep v = 0 := withdrawnFrom_eq_zero fun w member same => by
        obtain ⟨k, inside, rfl⟩ := Array.getElem_of_mem (Array.mem_toList_iff.mp member)
        exact swept ⟨k, inside, same⟩
      rw [zero] at bounded ⊢
      by_cases positive : 0 < withdrawnFrom partials v
      · have := partials_leave (partialsOk electra) zeros.1 read positive
        omega
      · omega

/-- The execution part of a block leaves a validator that cannot withdraw in full its balance or at least 32 ETH. -/
theorem processBlockExecution_leaves {engine : ExecutionEngine Preset.mainnet fork}
    {body : BeaconBlockBody Preset.mainnet fork} {bellatrix : .bellatrix ≤ fork} (electra : .pectra ≤ fork)
    (within : s.RegistryWithinLimit) (computed : processBlockExecution config checks engine s body bellatrix = .ok t)
    {v : ValidatorIndex} {val : Validator} (found : s.validators.data[v.toNat]? = some val)
    (later : getCurrentEpoch s < val.withdrawableEpoch) :
    min (actualBalanceAt ⟨fork, s⟩ v.toNat) (32 * 10 ^ 9) ≤ actualBalanceAt ⟨fork, t⟩ v.toNat := by
  obtain ⟨run, rfl⟩ := processBlockExecution_ok computed
  have capella : .shapella ≤ fork := Nat.le_trans (by decide) electra
  simpa [actualBalanceAt] using processWithdrawals_leaves electra within (run.withdrawnOk capella) found later

end LeanLh.Spec
