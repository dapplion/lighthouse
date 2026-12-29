module

public import LeanLh.Refines.Withdrawals.Defs
import all Aeneas.Std.Core.Cmp

/-!
# Withdrawals: the predicates on validators and builders

The credentials of a validator, its largest effective balance, whether it is withdrawable, and the index that
names a builder.
-/

@[expose] public section

namespace LeanLh.Refines.Withdrawals

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The fork -/

@[lh] theorem fork_name_eq (v : View f) :
    types.state.beacon_state.BeaconState.fork_name_unchecked v.state = ok f.forkName := by cases f <;> rfl

local macro "fork_compare" : tactic => `(tactic| (
  simp only [types.fork.fork_name.ForkName.electra_enabled, types.fork.fork_name.ForkName.gloas_enabled,
    core.cmp.PartialOrd.ge.trait_default, core.cmp.PartialOrd.ge.default, core.cmp.PartialOrd.ge_body,
    types.fork.fork_name.ForkName.Insts.CoreCmpPartialOrdForkName,
    types.fork.fork_name.ForkName.Insts.CoreCmpPartialOrdForkName.partial_cmp,
    types.fork.fork_name.ForkName.Insts.CoreCmpOrd.cmp, core.cmp.impls.OrdIsize.cmp, bind_ok, bind_tc_ok]
  simp [compare_gt_iff_gt, compare_eq_iff_eq, types.fork.fork_name.ForkName.read_discriminant]))

@[lh] theorem electra_ge_eq :
    core.cmp.PartialOrd.ge.trait_default types.fork.fork_name.ForkName.Insts.CoreCmpPartialOrdForkName f.forkName
      types.fork.fork_name.ForkName.Electra = ok true := by cases f <;> fork_compare

@[lh] theorem electra_enabled_eq : types.fork.fork_name.ForkName.electra_enabled f.forkName = ok true := electra_ge_eq

theorem gloas_enabled_gloas : types.fork.fork_name.ForkName.gloas_enabled Live.gloas.forkName = ok true := by
  fork_compare

theorem gloas_enabled_fulu : types.fork.fork_name.ForkName.gloas_enabled Live.fulu.forkName = ok false := by
  fork_compare

/-! ## Credentials -/

theorem byte_eq_iff (a b : U8) : byte a = byte b ↔ a = b := by
  refine ⟨fun h => ?_, congrArg byte⟩
  have same := congrArg UInt8.toBitVec h
  cases a; cases b; cases same; rfl

/-- The first byte of the credentials. -/
theorem credentials_first (v : types.validator.validator.Validator) :
    ∃ x, v.withdrawal_credentials.val.head? = some x ∧ (validator v).withdrawalCredentials[0] = byte x := by
  have size : v.withdrawal_credentials.val.length = 32 := by simp
  cases h : v.withdrawal_credentials.val with
  | nil => rw [h] at size; cases size
  | cons x xs => exact ⟨x, rfl, by simp [validator, root, bytes, h]⟩

@[lh] theorem has_compounding_eq (setting : Setting spec config) (v : types.validator.validator.Validator) :
    types.validator.validator.Validator.has_compounding_withdrawal_credential v spec =
      ok (hasCompoundingWithdrawalCredential (validator v)) := by
  obtain ⟨x, first, same⟩ := credentials_first v
  simp only [types.validator.validator.Validator.has_compounding_withdrawal_credential,
    types.validator.validator.is_compounding_withdrawal_credential, alloy_primitives.bits.fixed.FixedBytes.as_slice,
    core.slice.Slice.first, Std.Array.to_slice, Slice.from_val, first, lh, core.option.Option.unwrap_or,
    types.validator.validator.is_compounding_withdrawal_credential.closure.Insts.CoreOpsFunctionFnOnceTupleU8Bool.call_once,
    hasCompoundingWithdrawalCredential, isCompoundingWithdrawalCredential, same,
    ← setting.fits.compounding_withdrawal_prefix_byte]
  refine congrArg ok (Bool.eq_iff_iff.mpr ?_)
  simp [byte_eq_iff]

@[lh] theorem has_eth1_eq (setting : Setting spec config) (v : types.validator.validator.Validator) :
    types.validator.validator.Validator.has_eth1_withdrawal_credential v spec =
      ok (hasEth1WithdrawalCredential (validator v)) := by
  obtain ⟨x, first, same⟩ := credentials_first v
  simp only [types.validator.validator.Validator.has_eth1_withdrawal_credential,
    alloy_primitives.bits.fixed.FixedBytes.as_slice,
    core.slice.Slice.first, Std.Array.to_slice, Slice.from_val, first, lh, core.option.Option.unwrap_or,
    types.validator.validator.Validator.has_eth1_withdrawal_credential.closure.Insts.CoreOpsFunctionFnOnceTupleU8Bool.call_once,
    hasEth1WithdrawalCredential, same,
    ← setting.fits.eth1_address_withdrawal_prefix_byte]
  refine congrArg ok (Bool.eq_iff_iff.mpr ?_)
  simp [byte_eq_iff]

@[lh] theorem has_execution_eq (setting : Setting spec config) (v : types.validator.validator.Validator) :
    types.validator.validator.Validator.has_execution_withdrawal_credential v spec =
      ok (hasExecutionWithdrawalCredential (validator v)) := by
  simp only [types.validator.validator.Validator.has_execution_withdrawal_credential, has_compounding_eq setting,
    has_eth1_eq setting, lh, hasExecutionWithdrawalCredential]
  cases hasCompoundingWithdrawalCredential (validator v) <;> simp

/-- The address in the credentials. -/
def addressOf (v : types.validator.validator.Validator) : alloy_primitives.bits.address.Address :=
  Array.from (v.withdrawal_credentials.val.drop 12) (by simp)

theorem addressOf_bytes (v : types.validator.validator.Validator) :
    (bytes (addressOf v) : Vector UInt8 20) = credentialAddress (validator v).withdrawalCredentials := by
  apply Vector.ext
  intro i inside
  simp only [bytes, addressOf, credentialAddress, validator, root, Array.from_val]
  simp [Nat.add_comm]

theorem get_address_eq (setting : Setting spec config) (v : types.validator.validator.Validator) :
    types.validator.validator.Validator.get_execution_withdrawal_address v spec =
      ok (if hasExecutionWithdrawalCredential (validator v) then some (addressOf v) else none) := by
  simp only [types.validator.validator.Validator.get_execution_withdrawal_address, has_execution_eq setting, lh]
  cases hasExecutionWithdrawalCredential (validator v) with
  | false => simp [core.bool.Bool.then_false, core.option.OptionOption.flatten]
  | true =>
    have size : v.withdrawal_credentials.val.length = 32 := by simp
    have inside : (12#usize) ≤ (Std.Array.to_slice v.withdrawal_credentials).length := by
      simp [Std.Array.to_slice]
    have twenty : ((Std.Array.to_slice v.withdrawal_credentials).drop 12#usize).val.length = 20 := by
      simp [Std.Array.to_slice]
    simp only [core.bool.Bool.then_true, core.slice.Slice.get, twenty, inside, ↓reduceIte, ↓reduceDIte,
      types.validator.validator.Validator.get_execution_withdrawal_address.closure.Insts.CoreOpsFunctionFnOnceTupleOptionAddress.call_once,
      alloy_primitives.bits.fixed.FixedBytes.as_slice, core.slice.index.SliceIndexRangeFromUsizeSlice.get, lh,
      alloy_primitives.bits.address.Address.from_slice.as_FnOnce.call_once,
      alloy_primitives.bits.address.Address.from_slice, core.option.OptionOption.flatten]
    refine congrArg (fun a => ok (some a)) (Aeneas.Std.Array.ext _ _ ?_)
    simp [addressOf, Std.Array.to_slice]

/-! ## The largest effective balance -/

/-- The largest effective balance of a validator, as the code computes it. -/
def maxBalance (spec : types.core.chain_spec.ChainSpec) (v : types.validator.validator.Validator) : U64 :=
  if hasCompoundingWithdrawalCredential (validator v) then spec.max_effective_balance_electra
  else spec.min_activation_balance

theorem pectra_le (f : Live) : Fork.pectra ≤ f.fork := by cases f <;> decide

theorem u64_maxBalance (setting : Setting spec config) (v : types.validator.validator.Validator) :
    u64 (maxBalance spec v) = withdrawalMaxEffectiveBalance Preset.mainnet f.fork (validator v) := by
  simp only [maxBalance, withdrawalMaxEffectiveBalance, pectra_le, ↓reduceIte, getMaxEffectiveBalance]
  split
  · exact setting.fits.max_effective_balance_electra
  · exact setting.fits.min_activation_balance

theorem get_max_effective_balance_eq (setting : Setting spec config) (v : types.validator.validator.Validator) :
    types.validator.validator.Validator.get_max_effective_balance v spec f.forkName = ok (maxBalance spec v) := by
  simp only [types.validator.validator.Validator.get_max_effective_balance, has_compounding_eq setting, lh,
    maxBalance]
  cases hasCompoundingWithdrawalCredential (validator v) <;> rfl

/-! ## Withdrawable validators -/

theorem lt_iff_u64 (a b : U64) : a < b ↔ u64 a < u64 b := Iff.rfl
theorem le_iff_u64 (a b : U64) : a ≤ b ↔ u64 a ≤ u64 b := Iff.rfl
theorem eq_iff_u64 (a b : U64) : a = b ↔ u64 a = u64 b := (u64_eq_iff a b).symm

theorem is_fully_withdrawable_eq (setting : Setting spec config) (v : types.validator.validator.Validator)
    (balance : U64) (epoch : types.core.slot_epoch.Epoch) :
    types.validator.validator.Validator.is_fully_withdrawable_validator v balance epoch spec f.forkName =
      ok (isFullyWithdrawableValidator f.fork (validator v) (u64 balance) (u64 epoch)) := by
  simp only [types.validator.validator.Validator.is_fully_withdrawable_validator, lh, has_execution_eq setting,
    types.validator.validator.Validator.is_fully_withdrawable_validator_electra, isFullyWithdrawableValidator,
    hasWithdrawalAddress, pectra_le, ↓reduceIte]
  cases hasExecutionWithdrawalCredential (validator v) with
  | false => rfl
  | true =>
    by_cases early : u64 v.withdrawable_epoch ≤ u64 epoch
    · simp only [validator, early, gt_iff_lt, lt_iff_u64, ↓reduceIte, Bool.true_and, decide_true]
      rfl
    · simp only [validator, early, ↓reduceIte, Bool.true_and, decide_false, Bool.false_and]

theorem is_partially_withdrawable_eq (setting : Setting spec config) (v : types.validator.validator.Validator)
    (balance : U64) :
    types.validator.validator.Validator.is_partially_withdrawable_validator v balance spec f.forkName =
      ok (isPartiallyWithdrawableValidator Preset.mainnet f.fork (validator v) (u64 balance)) := by
  simp only [types.validator.validator.Validator.is_partially_withdrawable_validator, lh, has_execution_eq setting,
    get_max_effective_balance_eq setting,
    types.validator.validator.Validator.is_partially_withdrawable_validator_electra, isPartiallyWithdrawableValidator,
    hasWithdrawalAddress, pectra_le, ↓reduceIte, ← u64_maxBalance (f := f) setting]
  repeat' split
  all_goals simp_all [validator, lt_iff_u64, eq_iff_u64, -UScalar.lt_equiv, -UScalar.le_equiv,
    -gt_iff_lt, -ge_iff_le, gt_iff_lt]

theorem is_eligible_eq (setting : Setting spec config) (v : types.validator.validator.Validator) (balance : U64) :
    state_processing.per_block_processing.withdrawals.is_eligible_for_partial_withdrawals v balance spec =
      ok (isEligibleForPartialWithdrawals Preset.mainnet (validator v) (u64 balance)) := by
  simp only [state_processing.per_block_processing.withdrawals.is_eligible_for_partial_withdrawals, lh,
    isEligibleForPartialWithdrawals, ← setting.fits.min_activation_balance, ← setting.fits.far_future_epoch]
  repeat' split
  all_goals simp_all [validator, lt_iff_u64, le_iff_u64, -UScalar.lt_equiv, -UScalar.le_equiv,
    -gt_iff_lt, -ge_iff_le, gt_iff_lt, ge_iff_le]

/-! ## The index that names a builder -/

theorem flag_eq : types.core.consts.gloas.BUILDER_INDEX_FLAG = ok 1099511627776#u64 := by
  unfold types.core.consts.gloas.BUILDER_INDEX_FLAG
  rfl

theorem is_builder_index_eq (i : U64) :
    state_processing.per_block_processing.builder.is_builder_index i = ok (isBuilderIndex (u64 i)) := by
  simp only [state_processing.per_block_processing.builder.is_builder_index, flag_eq, lh]
  rfl

/-- The index that names a builder in a withdrawal. -/
def namedIndex (i : U64) : U64 := toU64 (convertBuilderIndexToValidatorIndex (u64 i))

/-- The builder that an index names. -/
def builderIndex (i : U64) : U64 := toU64 (convertValidatorIndexToBuilderIndex (u64 i))

@[lh] theorem convert_builder_index_eq (i : U64) :
    state_processing.per_block_processing.builder.convert_builder_index_to_validator_index i = ok (namedIndex i) := by
  simp only [state_processing.per_block_processing.builder.convert_builder_index_to_validator_index, flag_eq, lh]
  rfl

@[lh] theorem convert_validator_index_eq (i : U64) :
    state_processing.per_block_processing.builder.convert_validator_index_to_builder_index i = ok (builderIndex i) := by
  simp only [state_processing.per_block_processing.builder.convert_validator_index_to_builder_index, flag_eq, lh]
  rfl

end LeanLh.Refines.Withdrawals
