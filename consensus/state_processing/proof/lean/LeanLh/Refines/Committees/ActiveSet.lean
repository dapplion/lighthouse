module

public import LeanLh.Refines.Committees.Circular

/-!
# Active validators

The code walks the registry with a counter, and pushes the counter for each active validator.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs Hashing Committees
open types.state.beacon_state types.state.committee_cache

namespace Committees

variable {f : Live}

/-- A loop over a list that never stops early. `Rel before after s` holds when `s` has seen `before`. -/
theorem loop_prefix {S B T : Type} {body : S → Result (ControlFlow S B)} {all : List T}
    {Rel : List T → List T → S → Prop} {Fin : B → Prop}
    (done : ∀ s, Rel all [] s → ∃ b, body s = ok (.done b) ∧ Fin b)
    (step : ∀ before x after s, before ++ x :: after = all → Rel before (x :: after) s →
      ∃ s', body s = ok (.cont s') ∧ Rel (before ++ [x]) after s')
    (s : S) (start : Rel [] all s) : ∃ b, loop body s = ok b ∧ Fin b := by
  suffices h : ∀ after before s, before ++ after = all → Rel before after s → ∃ b, loop body s = ok b ∧ Fin b from
    h all [] s rfl start
  intro after
  induction after with
  | nil =>
    intro before s whole rel
    obtain rfl : before = all := by simpa using whole
    obtain ⟨b, run, fin⟩ := done s rel
    exact ⟨b, by rw [loop.eq_1, run, bind_ok], fin⟩
  | cons x after ih =>
    intro before s whole rel
    obtain ⟨s', run, rel'⟩ := step before x after s whole rel
    obtain ⟨b, run', fin⟩ := ih (before ++ [x]) s' (by simpa using whole) rel'
    exact ⟨b, by rw [loop.eq_1, run, bind_ok]; exact run', fin⟩

theorem is_active_at_eq (x : types.validator.validator.Validator) (epoch : types.core.slot_epoch.Epoch) :
    types.validator.validator.Validator.is_active_at x epoch = ok (isActiveValidator (validator x) (u64 epoch)) := by
  simp only [types.validator.validator.Validator.is_active_at, lh, isActiveValidator, validator]
  by_cases h : u64 x.activation_epoch ≤ u64 epoch <;> simp [h] <;> rfl

/-- A counter that is below the length of a list can take one more step. -/
theorem count_succ (count : Usize) {n : Nat} (at_ : count.val = n) (small : n + 1 ≤ Usize.max) :
    ∃ count', (count + 1#usize : Result Usize) = ok count' ∧ count'.val = n + 1 := by
  obtain ⟨count', next, value⟩ := spec_imp_exists (Usize.add_spec (x := count) (y := 1#usize)
    (by rw [at_]; exact small))
  exact ⟨count', next, by rw [value, at_]; rfl⟩

theorem enumerate_eq {I T : Type} (inst : core.iter.traits.iterator.Iterator I T) (iter : I) :
    core.iter.traits.iterator.Iterator.enumerate.trait_default inst iter = ok { iter := iter, count := 0#usize } := by
  obtain ⟨⟨iter', count⟩, run, rfl, rfl⟩ :=
    spec_imp_exists (core.iter.traits.iterator.Iterator.enumerate.trait_default.spec inst iter)
  exact run

/-- `len` of an iterator over a list. The code only gives it to `with_capacity`. -/
theorem iter_count_ok {T U : Type} (xs : List T) (n : Usize) (small : n.val + xs.length ≤ Usize.max) :
    ∃ m, Model.count (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator.next (T := T) (U := U))
      (View.iterOf f xs) n = ok m := by
  induction xs generalizing n with
  | nil => exact ⟨n, by rw [Model.count.eq_1]; simp only [lh]⟩
  | cons x xs ih =>
    simp only [List.length_cons] at small
    obtain ⟨n', next, value⟩ := count_succ n rfl (by omega)
    obtain ⟨m, run⟩ := ih n' (by omega)
    exact ⟨m, by rw [Model.count.eq_1]; simp only [lh, next, run]⟩

/-- The indices of the active validators among `xs`, the first of them at position `start`. -/
def activeFrom (xs : List Validator) (epoch : Epoch) (start : Nat) : List ValidatorIndex :=
  (xs.zipIdx start).filterMap fun (validator, index) => if isActiveValidator validator epoch then some index.toUInt64 else none

theorem activeFrom_append (xs : List Validator) (x : Validator) (epoch : Epoch) :
    activeFrom (xs ++ [x]) epoch 0 = activeFrom xs epoch 0 ++
      (if isActiveValidator x epoch then [xs.length.toUInt64] else []) := by
  simp only [activeFrom, List.zipIdx_append, List.filterMap_append, List.zipIdx_singleton, Nat.zero_add]
  split <;> simp_all

theorem active_loop_ok (epoch : types.core.slot_epoch.Epoch)
    (xs : List types.validator.validator.Validator) (small : xs.length ≤ Usize.max) :
    ∃ active, get_active_validator_indices_loop
        (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator _ _)
        { iter := View.iterOf (U := alloc.collections.btree.map.BTreeMap Usize types.validator.validator.Validator
            alloc.alloc.Global) f xs, count := 0#usize } epoch (alloc.vec.Vec.new Usize) = ok active ∧
      active.val.map index = activeFrom (xs.map validator) (u64 epoch) 0 := by
  unfold get_active_validator_indices_loop
  refine loop_prefix (all := xs)
    (Rel := fun before after s => s.1.iter = View.iterOf f after ∧ s.1.count.val = before.length ∧
      s.2.val.length ≤ before.length ∧ s.2.val.map index = activeFrom (before.map validator) (u64 epoch) 0)
    ?_ ?_ _ ⟨rfl, rfl, by simp, by simp [activeFrom]⟩
  · rintro ⟨⟨iter, count⟩, active⟩ ⟨rfl, -, -, same⟩
    refine ⟨active, ?_, same⟩
    simp only [get_active_validator_indices_loop.body, core.iter.adapters.enumerate.IteratorEnumerate.next, lh]
  · rintro before x after ⟨⟨iter, count⟩, active⟩ whole ⟨rfl, at_, short, same⟩
    simp only at at_ short same
    have room : before.length + 1 ≤ xs.length := by rw [← whole]; simp
    obtain ⟨count', next, value⟩ := count_succ count at_ (by omega)
    simp only [get_active_validator_indices_loop.body, core.iter.adapters.enumerate.IteratorEnumerate.next, lh, next,
      is_active_at_eq]
    have here : index count = before.length.toUInt64 := by simp only [index, at_]
    cases on : isActiveValidator (validator x) (u64 epoch) with
    | false =>
      exact ⟨_, rfl, rfl, by simpa using value, by simp only [List.length_append]; exact Nat.le_succ_of_le short,
        by simp [activeFrom_append, on, same]⟩
    | true =>
      obtain ⟨active', push, content⟩ := spec_imp_exists (alloc.vec.Vec.push_spec active count (by omega))
      simp only [↓reduceIte, push, lh]
      exact ⟨_, rfl, rfl, by simpa using value, by simp only [content, List.length_append, List.length_singleton]; omega,
        by simp [content, activeFrom_append, on, same, here]⟩

end Committees

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem getActiveValidatorIndices_abs (v : View f) (epoch : Epoch) :
    getActiveValidatorIndices v.abs epoch = activeFrom (v.validators.vals.map validator) epoch 0 := by
  simp only [getActiveValidatorIndices, View.abs_validators_data, activeFrom]

theorem registry_indexable (setting : Setting spec config) (v : View f) : v.abs.RegistryIndexable := by
  have small := v.validators.len_le_max
  have := usize_max setting.h64
  simp only [BeaconState.RegistryIndexable, View.abs_validators_data, List.size_toArray, List.length_map]
  omega

theorem active_checked (setting : Setting spec config) (v : View f) (epoch : Epoch) :
    getActiveValidatorIndicesChecked v.abs epoch = .ok (getActiveValidatorIndices v.abs epoch) :=
  getActiveValidatorIndicesChecked_of_size_le (registry_indexable setting v) epoch

theorem active_validator_indices_ok (v : View f) (epoch : types.core.slot_epoch.Epoch) :
    ∃ active, get_active_validator_indices
        (milhouse.any_list.AnyListRef.U1099511627776.Insts.CoreIterTraitsCollectIntoIteratorT0AnyListIter _
          (alloc.collections.btree.map.BTreeMap Usize types.validator.validator.Validator alloc.alloc.Global))
        (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsExact_sizeExactSizeIterator _ _)
        (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator _ _)
        (View.refOf1099511627776 v.validators) epoch = ok active ∧
      active.val.map index = getActiveValidatorIndices v.abs (u64 epoch) := by
  obtain ⟨active, run, same⟩ := active_loop_ok (f := f) epoch v.validators.vals v.validators.len_le_max
  obtain ⟨n, count⟩ := iter_count_ok (f := f) (U := alloc.collections.btree.map.BTreeMap Usize
    types.validator.validator.Validator alloc.alloc.Global) v.validators.vals 0#usize
    (by have := v.validators.len_le_max; simpa using this)
  refine ⟨active, ?_, by rw [same, getActiveValidatorIndices_abs]⟩
  simp only [get_active_validator_indices, lh, count, enumerate_eq]
  exact run

/-- The state has no active set for an epoch after the current one plus `1 + MAX_SEED_LOOKAHEAD`: that is an error. -/
theorem get_active_validator_indices_ok (setting : Setting spec config) (v : View f) (epoch : types.core.slot_epoch.Epoch)
    (known : epoch.val ≤ (getCurrentEpoch v.abs).toNat + 4) :
    ∃ active, BeaconState.get_active_validator_indices v.state epoch spec = ok (.Ok active) ∧
      active.val.map index = getActiveValidatorIndices v.abs (u64 epoch) := by
  obtain ⟨active, run, same⟩ := active_validator_indices_ok v epoch
  refine ⟨active, ?_, same⟩
  have low := getCurrentEpoch_lt v.abs
  have four : (Preset.mainnet.MAX_SEED_LOOKAHEAD : UInt64).toNat = 4 := rfl
  have one : addChecked (getCurrentEpoch v.abs) 1 = .ok (getCurrentEpoch v.abs + 1) :=
    ite_eq_left (by simp only [UInt64.toNat_one]; omega)
  have onev := next_toNat v.abs
  have bound : addChecked (getCurrentEpoch v.abs + 1) Preset.mainnet.MAX_SEED_LOOKAHEAD =
      .ok (getCurrentEpoch v.abs + 1 + Preset.mainnet.MAX_SEED_LOOKAHEAD) := ite_eq_left (by rw [onev, four]; omega)
  have inside : ¬ (getCurrentEpoch v.abs + 1 + Preset.mainnet.MAX_SEED_LOOKAHEAD ≤ u64 epoch) := by
    rw [UInt64.le_iff_toNat_le, UInt64.toNat_add, onev, four, Nat.mod_eq_of_lt (by omega)]
    exact Nat.not_le.mpr (by simp only [u64_toNat]; omega)
  simp only [BeaconState.get_active_validator_indices, BeaconState.compute_activation_exit_epoch,
    types.core.chain_spec.ChainSpec.compute_activation_exit_epoch, lh, one, u64_toU64, setting.fits.max_seed_lookahead,
    bound, inside, ↓reduceIte, run]

/-! ## The number of committees -/

theorem Committees.toNat_max (a b : UInt64) : (max a b).toNat = max a.toNat b.toNat := by
  rw [UInt64.max_def]; split <;> rename_i h <;> rw [UInt64.le_iff_toNat_le] at h <;> omega

theorem Committees.toNat_min (a b : UInt64) : (min a b).toNat = min a.toNat b.toNat := by
  rw [UInt64.min_def]; split <;> rename_i h <;> rw [UInt64.le_iff_toNat_le] at h <;> omega

theorem Committees.slots_usize : typenum.uint.Unsigned.to_usize.U16_U0 = ok 32#usize := rfl

theorem get_committee_count_per_slot_ok (setting : Setting spec config) (count : Usize) :
    ∃ c, types.core.eth_spec.EthSpec.get_committee_count_per_slot count spec = ok (.Ok c) ∧
      c.val = (committeeCountOf Preset.mainnet count.val.toUInt64).toNat := by
  have small : count.val < 2 ^ 64 := usize_lt setting.h64 count
  have most : spec.max_committees_per_slot.val = 64 := setting.fits.max_committees_per_slot
  have size : spec.target_committee_size.val = 128 := setting.fits.target_committee_size
  have value : (committeeCountOf Preset.mainnet count.val.toUInt64).toNat = max 1 (min 64 (count.val / 32 / 128)) := by
    have c : count.val.toUInt64.toNat = count.val := Nat.mod_eq_of_lt small
    have a : (Preset.mainnet.MAX_COMMITTEES_PER_SLOT : UInt64).toNat = 64 := rfl
    have b : (Preset.mainnet.TARGET_COMMITTEE_SIZE : UInt64).toNat = 128 := rfl
    simp only [committeeCountOf, toNat_max, toNat_min, UInt64.toNat_div, slots_per_epoch_toNat, a, b, c, UInt64.toNat_one]
  have one : (usizeOf (count.val / 32)).val = count.val / 32 := usizeOf_u64 setting.h64 (by omega)
  have two : (usizeOf (count.val / 32 / 128)).val = count.val / 32 / 128 := usizeOf_u64 setting.h64 (by omega)
  refine ⟨_, by
    simp only [types.core.eth_spec.EthSpec.get_committee_count_per_slot,
      types.core.eth_spec.EthSpec.get_committee_count_per_slot_with, slots_usize, lh, size, one,
      show (32#usize).val = 32 from rfl, OfNat.ofNat_ne_zero, ↓reduceIte, core.cmp.min, core.cmp.max]
    rfl, ?_⟩
  rw [value, core.cmp.impls.OrdUsize.max_val, core.cmp.impls.OrdUsize.min_val, most, two]
  rfl

end LeanLh.Refines
