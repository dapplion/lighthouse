module

public import LeanLh.Refines.Selection.Ptc
public import LeanLh.Refines.Selection.Lookahead

/-!
# The committees of the slots of one epoch

The step of the window and the Gloas upgrade both compute them in a loop over the slots, from one committee cache.
-/

@[expose] public section

namespace LeanLh.Refines.Selection

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Hashing
open types.state.beacon_state types.state.committee_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config} {fork : Fork}

/-! ## The effective balances -/

theorem list_yields {T U : Type} : ∀ xs : List T,
    Yields (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator T U) (View.iterOf f xs) xs
  | [] => .nil View.iterOf_next_nil
  | x :: xs => .cons (View.iterOf_next_cons x xs) (list_yields xs)

/-- The code collects the effective balances of the registry. -/
theorem collect_balances_ok {F : Type} (v : View f) (fn : core.ops.function.FnMut F types.validator.validator.Validator U64)
    (c : F) (calls : ∀ x, fn.call_mut c x = ok (x.effective_balance, c)) :
    ∃ balances : alloc.vec.Vec U64,
      core.iter.traits.iterator.Iterator.collect.default
        (core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator
          (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator types.validator.validator.Validator
            (alloc.collections.btree.map.BTreeMap Std.Usize types.validator.validator.Validator alloc.alloc.Global)) fn)
        (core.iter.traits.collect.FromIteratorVec U64) ⟨View.iterOf f v.validators.vals, c⟩ = ok balances ∧
      BalancesFor v.abs (alloc.vec.Vec.deref balances).val := by
  have small : (v.validators.vals.map (·.effective_balance)).length ≤ Usize.max := by
    rw [List.length_map]; exact v.validators.len_le_max
  refine ⟨_, ((list_yields v.validators.vals).map fn c (·.effective_balance) fun x _ => calls x).collect small, ?_⟩
  simp only [BalancesFor, alloc.vec.Vec.deref, alloc.vec.Vec.from_val, Slice.from_val, View.abs_validators_data, List.map_map]
  rfl

/-! ## One slot -/

/-- A cache of another epoch gives no committees. -/
theorem other_epoch_err {t : BeaconState Preset.mainnet fork} {epoch : Epoch} {cache : CommitteeCache}
    (h : CacheFor t epoch cache) (slot : types.core.slot_epoch.Slot)
    (other : computeEpochAtSlot Preset.mainnet (u64 slot) ≠ epoch) :
    ∃ e, CommitteeCache.get_beacon_committees_at_slot cache slot = ok (.Err e) := by
  obtain ⟨-, -, some_, -⟩ := h.shape
  obtain ⟨r', -, -, next⟩ := Committees.next_lt_u64 { start := 0#u64, «end» := cache.committees_per_slot } some_
  refine ⟨.NoCommittee slot 0#u64, ?_⟩
  have run : Model.collectOk (core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator
      (core.iter.traits.iterator.IteratorRange core.iter.range.StepU64)
      CommitteeCache.get_beacon_committees_at_slot.closure.Insts.CoreOpsFunctionFnMutTupleU64ResultBeaconCommitteeBeaconStateError)
      ⟨{ start := 0#u64, «end» := cache.committees_per_slot }, (cache, slot)⟩ [] =
      ok ([], some (.NoCommittee slot 0#u64)) := by
    have call : CommitteeCache.get_beacon_committees_at_slot.closure.Insts.CoreOpsFunctionFnMutTupleU64ResultBeaconCommitteeBeaconStateError.call_mut
        (cache, slot) 0#u64 = ok (.Err (.NoCommittee slot 0#u64), (cache, slot)) :=
      Committees.bind_eq (h.get_beacon_committee_none slot _ (.inl other))
        (by simp only [core.option.Option.ok_or, bind_ok]; rfl)
    have step := map_give (inst := core.iter.traits.iterator.IteratorRange core.iter.range.StepU64) (x := 0#u64)
      CommitteeCache.get_beacon_committees_at_slot.closure.Insts.CoreOpsFunctionFnMutTupleU64ResultBeaconCommitteeBeaconStateError
      (cache, slot) next call
    rw [Model.collectOk.eq_1]
    exact Committees.bind_eq step rfl
  obtain ⟨none_, made, -⟩ := Committees.list_collect_ok ([] : List types.attestation.beacon_committee.BeaconCommittee) (by simp)
  simp only [CommitteeCache.get_beacon_committees_at_slot, h.key, core.option.Option.is_none, Option.isNone_some,
    Bool.false_eq_true, ↓reduceIte, CommitteeCache.impl.committees_per_slot, bind_ok,
    core.iter.traits.iterator.Iterator.map, core.iter.traits.iterator.Iterator.collect.default,
    core.result.Result.Insts.CoreIterTraitsCollectFromIteratorResult.from_iter,
    core.iter.traits.collect.IntoIterator.Blanket.into_iter, run, made, uncurry_apply_pair]

/-- The committee of a slot of an epoch, as the spec computes it for the window. -/
def rowAt (t : BeaconState Preset.mainnet fork) (epoch : Epoch) (offset : Nat) :
    Except AccessorError (PayloadTimelinessCommittee Preset.mainnet) :=
  ptcWindowSlot Preset.mainnet epoch offset >>= computePtc t

/-- The first slot of an epoch as the code computes it: it saturates. -/
def startSlot (epoch : Epoch) : U64 :=
  match computeStartSlotAtEpoch Preset.mainnet epoch with
  | .ok s => toU64 s
  | .error _ => toU64 (0 - 1)

theorem start_slot_run (e : types.core.slot_epoch.Epoch) :
    types.core.slot_epoch.Epoch.start_slot e 32#u64 = ok (startSlot (u64 e)) := start_slot_eq e

theorem slot_in_epoch (epoch : Epoch) (offset : Nat) (inside : offset < 32) :
    ptcWindowSlot Preset.mainnet epoch offset =
      if epoch.toNat * 32 < 2 ^ 64 then .ok (epoch * 32 + offset.toUInt64) else .error (.arith .overflow) := by
  have size : Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 := slots_per_epoch_toNat
  have first : offset / 32 = 0 := Nat.div_eq_of_lt inside
  have rest : offset % 32 = offset := Nat.mod_eq_of_lt inside
  have plain : addChecked epoch (Nat.toUInt64 0) = .ok epoch := by
    rw [addChecked, ite_eq_left (by have := epoch.toNat_lt; simpa using this)]
    exact congrArg _ (UInt64.add_zero epoch)
  have small : offset.toUInt64.toNat = offset := UInt64.toNat_ofNat_of_lt' (by show offset < 2 ^ 64; omega)
  unfold ptcWindowSlot
  simp only [size, first, rest, plain, computeStartSlotAtEpoch, mulChecked, liftArith, Bind.bind, Except.bind]
  by_cases fits : epoch.toNat * 32 < 2 ^ 64
  · have start : (epoch * Preset.mainnet.SLOTS_PER_EPOCH).toNat = epoch.toNat * 32 := by
      rw [UInt64.toNat_mul, size, Nat.mod_eq_of_lt fits]
    simp only [fits, ↓reduceIte]
    rw [addChecked, ite_eq_left (by rw [start, small]; omega)]
    rfl
  · simp only [fits, ↓reduceIte]
    rfl

/-- The code and the spec compute the same committee for a slot of an epoch, or both refuse it. -/
theorem row_corr (setting : Setting spec config) (v : View f) (epoch : Epoch) (cache : CommitteeCache) (balances : Slice U64)
    (holds : CacheFor v.abs epoch cache) (same : BalancesFor v.abs balances.val) (offset : U64) (inside : offset.val < 32) :
    (∃ slot p q, checked (addChecked (u64 (startSlot epoch)) (u64 offset)) = .Ok slot ∧
        BeaconState.compute_ptc_with_cache v.state slot cache balances spec = ok (.Ok p) ∧
        rowAt v.abs epoch offset.val = .ok q ∧ ptcOf p = q) ∨
      ((∃ err, rowAt v.abs epoch offset.val = .error err) ∧
        ((∃ e, checked (addChecked (u64 (startSlot epoch)) (u64 offset)) = .Err e) ∨
          ∃ slot e, checked (addChecked (u64 (startSlot epoch)) (u64 offset)) = .Ok slot ∧
            BeaconState.compute_ptc_with_cache v.state slot cache balances spec = ok (.Err e))) := by
  unfold rowAt
  rw [slot_in_epoch epoch _ inside]
  by_cases fits : epoch.toNat * 32 < 2 ^ 64
  · -- The first slot of the epoch fits, so each slot of the epoch does.
    have small : (Nat.toUInt64 offset.val) = u64 offset := UInt64.toNat_inj.mp (by
      rw [u64_toNat]; exact UInt64.toNat_ofNat_of_lt' (by show offset.val < 2 ^ 64; omega))
    have first : (epoch * 32).toNat = epoch.toNat * 32 := by
      rw [UInt64.toNat_mul]; exact Nat.mod_eq_of_lt fits
    have start : startSlot epoch = toU64 (epoch * 32) := by
      have : computeStartSlotAtEpoch Preset.mainnet epoch = .ok (epoch * 32) := ite_eq_left fits
      simp only [startSlot, this]
    have sum : addChecked (epoch * 32) (u64 offset) = .ok (epoch * 32 + u64 offset) :=
      ite_eq_left (by rw [first, u64_toNat]; omega)
    have total : (epoch * 32 + u64 offset).toNat = epoch.toNat * 32 + offset.val := by
      rw [UInt64.toNat_add, first, u64_toNat]; omega
    have here : computeEpochAtSlot Preset.mainnet (epoch * 32 + u64 offset) = epoch := UInt64.toNat_inj.mp (by
      rw [computeEpochAtSlot, UInt64.toNat_div, slots_per_epoch_toNat, total]; omega)
    have read := compute_ptc_with_cache_corr setting v (toU64 (epoch * 32 + u64 offset)) cache balances
      (by rw [u64_toU64, here]; exact holds) same
    rw [u64_toU64] at read
    simp only [fits, ↓reduceIte, small, start, u64_toU64, sum, checked, Bind.bind, Except.bind]
    rcases read with ⟨_, q, run, value, p, rfl, eq⟩ | ⟨_, err, run, value, e, rfl⟩
    · exact .inl ⟨_, p, q, rfl, run, value, eq⟩
    · exact .inr ⟨⟨err, value⟩, .inr ⟨_, e, rfl, run⟩⟩
  · -- The code saturates to the last slot of all, which is in another epoch.
    simp only [fits, ↓reduceIte, Bind.bind, Except.bind]
    refine .inr ⟨⟨_, rfl⟩, ?_⟩
    have start : u64 (startSlot epoch) = 0 - 1 := by
      have : computeStartSlotAtEpoch Preset.mainnet epoch = .error .overflow := ite_eq_right fits
      simp only [startSlot, this, u64_toU64]
    have last : UInt64.toNat (0 - 1) = 2 ^ 64 - 1 := by decide
    rw [start]
    by_cases zero : offset.val = 0
    · have sum : addChecked (0 - 1) (u64 offset) = .ok (0 - 1 + u64 offset) :=
        ite_eq_left (by rw [last, u64_toNat, zero]; decide)
      have total : (0 - 1 + u64 offset).toNat = 2 ^ 64 - 1 := by
        rw [UInt64.toNat_add, last, u64_toNat, zero]; rfl
      obtain ⟨e, run⟩ := other_epoch_err holds (toU64 (0 - 1 + u64 offset)) (by
        intro same
        have := congrArg UInt64.toNat same
        rw [u64_toU64, computeEpochAtSlot, UInt64.toNat_div, slots_per_epoch_toNat, total] at this
        omega)
      refine .inr ⟨_, e, by rw [sum]; rfl, ?_⟩
      unfold BeaconState.compute_ptc_with_cache
      simp only [run, lh]
    · refine .inl ⟨.Overflow, ?_⟩
      have sum : addChecked (0 - 1) (u64 offset) = .error .overflow :=
        ite_eq_right (by rw [last, u64_toNat]; omega)
      rw [sum]; rfl

end LeanLh.Refines.Selection
