module

public import LeanLh.Refines.Registry.Basics
public import EthLib.Consensus.Transition.Operations
public import EthLib.Consensus.Transition.Withdrawals

/-!
# Registry: the predicates of a validator

Each small function of `Validator` returns what the function of the spec returns. `from_deposit` makes the
validator of the spec.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Registry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## Activity -/

@[lh] theorem is_active_at_eq (x : types.validator.validator.Validator) (e : types.core.slot_epoch.Epoch) :
    types.validator.validator.Validator.is_active_at x e = ok (isActiveValidator (validator x) (u64 e)) := by
  simp only [types.validator.validator.Validator.is_active_at, lh, isActiveValidator, validator]
  by_cases h : u64 x.activation_epoch ≤ u64 e
  · simp [h]; rfl
  · simp [h]

@[lh] theorem is_slashable_at_eq (x : types.validator.validator.Validator) (e : types.core.slot_epoch.Epoch) :
    types.validator.validator.Validator.is_slashable_at x e = ok (isSlashableValidator (validator x) (u64 e)) := by
  simp only [types.validator.validator.Validator.is_slashable_at, lh, isSlashableValidator, validator]
  cases x.slashed
  · by_cases h : u64 x.activation_epoch ≤ u64 e
    · simp [h]; rfl
    · simp [h]
  · rfl

/-! ## Credentials -/

/-- The first byte of the credentials. -/
theorem Registry.credentials_first (c : alloy_primitives.bits.fixed.FixedBytes 32#usize) :
    ∃ b, c.val.head? = some b ∧ (root c)[0] = byte b := by
  have size : c.val.length = 32 := by simp
  cases h : c.val with
  | nil => rw [h] at size; cases size
  | cons b bs => exact ⟨b, rfl, by simp [root, bytes, h]⟩

theorem is_compounding_withdrawal_credential_eq (setting : Setting spec config)
    (c : alloy_primitives.bits.fixed.FixedBytes 32#usize) :
    types.validator.validator.is_compounding_withdrawal_credential c spec =
      ok (isCompoundingWithdrawalCredential (root c)) := by
  obtain ⟨b, first, same⟩ := credentials_first c
  simp only [types.validator.validator.is_compounding_withdrawal_credential,
    alloy_primitives.bits.fixed.FixedBytes.as_slice, core.slice.Slice.first, Std.Array.to_slice, Slice.from_val,
    first, lh, core.option.Option.unwrap_or,
    types.validator.validator.is_compounding_withdrawal_credential.closure.Insts.CoreOpsFunctionFnOnceTupleU8Bool.call_once,
    isCompoundingWithdrawalCredential, same, ← setting.fits.compounding_withdrawal_prefix_byte]
  refine congrArg ok (Bool.eq_iff_iff.mpr ?_)
  simp [byte_eq_iff]

theorem has_compounding_withdrawal_credential_eq (setting : Setting spec config)
    (x : types.validator.validator.Validator) :
    types.validator.validator.Validator.has_compounding_withdrawal_credential x spec =
      ok (hasCompoundingWithdrawalCredential (validator x)) :=
  is_compounding_withdrawal_credential_eq setting x.withdrawal_credentials

theorem has_eth1_withdrawal_credential_eq (setting : Setting spec config) (x : types.validator.validator.Validator) :
    types.validator.validator.Validator.has_eth1_withdrawal_credential x spec =
      ok (hasEth1WithdrawalCredential (validator x)) := by
  obtain ⟨b, first, same⟩ := credentials_first x.withdrawal_credentials
  simp only [types.validator.validator.Validator.has_eth1_withdrawal_credential,
    alloy_primitives.bits.fixed.FixedBytes.as_slice, core.slice.Slice.first, Std.Array.to_slice, Slice.from_val,
    first, lh, core.option.Option.unwrap_or,
    types.validator.validator.Validator.has_eth1_withdrawal_credential.closure.Insts.CoreOpsFunctionFnOnceTupleU8Bool.call_once,
    hasEth1WithdrawalCredential, validator, same, ← setting.fits.eth1_address_withdrawal_prefix_byte]
  refine congrArg ok (Bool.eq_iff_iff.mpr ?_)
  simp [byte_eq_iff]

theorem has_execution_withdrawal_credential_eq (setting : Setting spec config)
    (x : types.validator.validator.Validator) :
    types.validator.validator.Validator.has_execution_withdrawal_credential x spec =
      ok (hasExecutionWithdrawalCredential (validator x)) := by
  simp only [types.validator.validator.Validator.has_execution_withdrawal_credential,
    has_compounding_withdrawal_credential_eq setting, has_eth1_withdrawal_credential_eq setting, lh,
    hasExecutionWithdrawalCredential]
  cases hasCompoundingWithdrawalCredential (validator x) <;> simp

/-! ## The largest effective balance -/

/-- The largest effective balance, as the code computes it. -/
theorem get_max_effective_balance_eq (setting : Setting spec config) (f : Live)
    (x : types.validator.validator.Validator) :
    types.validator.validator.Validator.get_max_effective_balance x spec f.forkName =
      ok (toU64 (withdrawalMaxEffectiveBalance Preset.mainnet f.fork (validator x))) := by
  simp only [types.validator.validator.Validator.get_max_effective_balance,
    has_compounding_withdrawal_credential_eq setting, lh, withdrawalMaxEffectiveBalance, f.electra,
    getMaxEffectiveBalance, ↓reduceIte, ← setting.fits.max_effective_balance_electra,
    ← setting.fits.min_activation_balance]
  cases hasCompoundingWithdrawalCredential (validator x) <;> rfl

theorem is_fully_withdrawable_validator_eq (setting : Setting spec config) (f : Live)
    (x : types.validator.validator.Validator) (balance : U64) (epoch : types.core.slot_epoch.Epoch) :
    types.validator.validator.Validator.is_fully_withdrawable_validator x balance epoch spec f.forkName =
      ok (isFullyWithdrawableValidator f.fork (validator x) (u64 balance) (u64 epoch)) := by
  simp only [types.validator.validator.Validator.is_fully_withdrawable_validator, lh,
    has_execution_withdrawal_credential_eq setting,
    types.validator.validator.Validator.is_fully_withdrawable_validator_electra, isFullyWithdrawableValidator,
    hasWithdrawalAddress, f.electra, ↓reduceIte]
  cases hasExecutionWithdrawalCredential (validator x) with
  | false => rfl
  | true =>
    by_cases early : u64 x.withdrawable_epoch ≤ u64 epoch
    · simp only [validator, early, gt_iff_lt, lt_iff_u64, ↓reduceIte, Bool.true_and, decide_true]
      rfl
    · simp only [validator, early, ↓reduceIte, Bool.true_and, decide_false, Bool.false_and]

theorem is_partially_withdrawable_validator_eq (setting : Setting spec config) (f : Live)
    (x : types.validator.validator.Validator) (balance : U64) :
    types.validator.validator.Validator.is_partially_withdrawable_validator x balance spec f.forkName =
      ok (isPartiallyWithdrawableValidator Preset.mainnet f.fork (validator x) (u64 balance)) := by
  simp only [types.validator.validator.Validator.is_partially_withdrawable_validator, lh,
    has_execution_withdrawal_credential_eq setting, get_max_effective_balance_eq setting,
    types.validator.validator.Validator.is_partially_withdrawable_validator_electra,
    isPartiallyWithdrawableValidator, hasWithdrawalAddress, f.electra, ↓reduceIte]
  cases hasExecutionWithdrawalCredential (validator x) with
  | false => rfl
  | true =>
    generalize withdrawalMaxEffectiveBalance Preset.mainnet f.fork (validator x) = largest
    simp only [validator, gt_iff_lt, lt_iff_u64, eq_iff_u64, u64_toU64, ↓reduceIte, Bool.true_and]
    by_cases same : u64 x.effective_balance = largest <;> simp [same]

/-! ## A new validator -/

theorem Registry.increment_ne_zero (setting : Setting spec config) : spec.effective_balance_increment.val ≠ 0 := by
  have h := congrArg UInt64.toNat setting.fits.effective_balance_increment
  rw [u64_toNat] at h
  rw [h]
  decide

theorem Registry.increment_ne_zero' : (Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT : UInt64) ≠ 0 := by decide

theorem from_deposit_ok (setting : Setting spec config) (f : Live)
    (key : bls.generic_public_key_bytes.GenericPublicKeyBytes blst.min_pk.PublicKey)
    (credentials : alloy_primitives.bits.fixed.FixedBytes 32#usize) (amount : U64) :
    ∃ x, types.validator.validator.Validator.from_deposit key credentials amount f.forkName spec = ok x ∧
      validator x = getValidatorFromDeposit Preset.mainnet f.fork (pubkey key) (root credentials) (u64 amount) := by
  obtain ⟨rest, run1, rest_val⟩ := Hashing.spec_imp_exists (U64.rem_spec amount (increment_ne_zero setting))
  have le : rest.val ≤ amount.val := by rw [rest_val]; exact Nat.mod_le _ _
  obtain ⟨whole, run2, whole_val, -⟩ := Hashing.spec_imp_exists (U64.sub_spec le)
  have same : u64 whole = u64 amount - u64 amount % Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT := by
    rw [← setting.fits.effective_balance_increment]
    refine u64_of_val ?_
    have : (u64 amount % u64 spec.effective_balance_increment).toNat = rest.val := by
      rw [UInt64.toNat_mod, u64_toNat, u64_toNat, rest_val]
    rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by rw [this]; exact le)), this, u64_toNat]
    omega
  refine ⟨_, by
    simp only [types.validator.validator.Validator.from_deposit, get_max_effective_balance_eq setting, lh, run1,
      run2]
    rfl, ?_⟩
  simp only [validator, getValidatorFromDeposit, u64_toU64, same, setting.fits.far_future_epoch]
  rfl

end LeanLh.Refines
