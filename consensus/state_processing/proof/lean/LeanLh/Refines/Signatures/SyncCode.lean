module

public import LeanLh.Refines.Signatures.IndexedAttestation
public import LeanLh.Refines.Signatures.Sets
public import LeanLh.Refines.Signatures.SyncKeys
public import LeanLh.Refines.Operations.Iterators
import all Aeneas.Std.Alloc.Vec.IntoIter

/-!
# The keys that the code collects for a sync aggregate
-/

@[expose] public section

namespace LeanLh.Refines.Signatures

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Withdrawals LeanLh.Refines.Operations

open state_processing.per_block_processing state_processing.per_block_processing.signature_sets

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The committee of the state -/

theorem sync_committee_period_eq (fits : SpecFits spec config) (epoch : types.core.slot_epoch.Epoch) :
    types.core.slot_epoch.Epoch.sync_committee_period epoch spec =
      ok (.Ok (toU64 (u64 epoch / Preset.mainnet.EPOCHS_PER_SYNC_COMMITTEE_PERIOD))) := by
  have nonzero : ¬ (Preset.mainnet.EPOCHS_PER_SYNC_COMMITTEE_PERIOD : UInt64) = 0 := by decide
  simp only [types.core.slot_epoch.Epoch.sync_committee_period, lh, epoch_epoch_safe_div_eq, fits.epochs_per_sync_committee_period,
    divChecked, nonzero, ↓reduceIte, checked]

/-- The committee of the epoch of the state is the current one. -/
theorem get_built_sync_committee_ok (fits : SpecFits spec config) (v : View f) :
    types.state.beacon_state.BeaconState.get_built_sync_committee v.state (toU64 (computeEpochAtSlot Preset.mainnet (u64 v.slot))) spec =
      ok (.Ok v.current_sync_committee) := by
  have now : u64 v.currentEpoch = getCurrentEpoch v.abs := u64_currentEpoch v
  have low := getCurrentEpoch_lt v.abs
  have period : (Preset.mainnet.EPOCHS_PER_SYNC_COMMITTEE_PERIOD : UInt64).toNat = 256 := rfl
  have small : addChecked (getCurrentEpoch v.abs / Preset.mainnet.EPOCHS_PER_SYNC_COMMITTEE_PERIOD) 1 =
      .ok (getCurrentEpoch v.abs / Preset.mainnet.EPOCHS_PER_SYNC_COMMITTEE_PERIOD + 1) :=
    addChecked_of_lt (by
      have unit : (1 : UInt64).toNat = 1 := rfl
      rw [UInt64.toNat_div, period, unit]; omega)
  have same : computeEpochAtSlot Preset.mainnet (u64 v.slot) = getCurrentEpoch v.abs := by
    rw [getCurrentEpoch, View.abs_slot]
  simp only [types.state.beacon_state.BeaconState.get_built_sync_committee, sync_committee_period_eq fits, lh, same, now, u64_toU64,
    safe_add_eq, small, checked, ↓reduceIte, View.current_sync_committee_state]

/-! ## The iterators -/

theorem zip_yields {A B S T : Type} (one : core.iter.traits.iterator.Iterator A S) (two : core.iter.traits.iterator.Iterator B T)
    (xs : List S) (ys : List T) (a : A) (b : B) (h : Yields one xs a) (h' : Yields two ys b) :
    Yields (core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair one two) (xs.zip ys) ⟨a, b⟩ := by
  induction xs generalizing ys a b with
  | nil =>
    obtain ⟨a', next⟩ := h
    refine ⟨⟨a', b⟩, ?_⟩
    simp only [core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair.next, next, bind_ok]
    rfl
  | cons x xs ih =>
    obtain ⟨a', next, rest⟩ := h
    cases ys with
    | nil =>
      obtain ⟨b', next'⟩ := h'
      refine ⟨⟨a', b'⟩, ?_⟩
      simp only [core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair.next, next, next', bind_ok]
      rfl
    | cons y ys =>
      obtain ⟨b', next', rest'⟩ := h'
      refine ⟨⟨a', b'⟩, ?_, ih ys a' b' rest rest'⟩
      simp only [core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair.next, next, next', bind_ok]
      rfl

theorem bits_yields {T : Type} (bits : List Bool) :
    Yields (ssz.bitfield.BitIter.Insts.CoreIterTraitsIteratorIteratorBool T) bits ⟨bits⟩ := by
  induction bits with
  | nil => exact ⟨_, rfl⟩
  | cons b bits ih => exact ⟨⟨bits⟩, rfl, ih⟩

theorem list_yields {T : Type} (xs : List T) : Yields (Model.listIterator T).iteratorInst xs xs := by
  induction xs with
  | nil => exact ⟨_, rfl⟩
  | cons x xs ih => exact ⟨xs, rfl, ih⟩

theorem collectSome_yields {I T : Type} (inst : core.iter.traits.iterator.Iterator I (Option T)) (xs : List T) (it : I)
    (h : Yields inst (xs.map some) it) (acc : List T) :
    Model.collectSome inst it acc = ok (acc.reverse ++ xs, false) := by
  induction xs generalizing it acc with
  | nil =>
    obtain ⟨it', next⟩ := h
    rw [Model.collectSome, next]
    simp [lh]
  | cons x xs ih =>
    obtain ⟨it', next, rest⟩ := h
    rw [Model.collectSome, next, bind_ok]
    exact (ih it' rest (x :: acc)).trans (by simp)

theorem iterToList_yields {I T : Type} (inst : core.iter.traits.iterator.Iterator I T) (xs : List T) (it : I)
    (h : Yields inst xs it) (acc : List T) :
    alloc.vec.FromIteratorVec.iterToList inst it acc = ok (acc.reverse ++ xs) := by
  induction xs generalizing it acc with
  | nil =>
    obtain ⟨it', next⟩ := h
    rw [alloc.vec.FromIteratorVec.iterToList.eq_1, next]
    simp [lh]
  | cons x xs ih =>
    obtain ⟨it', next, rest⟩ := h
    rw [alloc.vec.FromIteratorVec.iterToList.eq_1, next, bind_ok]
    exact (ih it' rest (x :: acc)).trans (by simp)

/-- `collect::<Option<Vec<_>>>()` of values that are all there. -/
theorem collect_option_ok {I T : Type} (inst : core.iter.traits.iterator.Iterator I (Option T)) (xs : List T) (it : I)
    (h : Yields inst (xs.map some) it) (small : xs.length ≤ Usize.max) :
    ∃ v : alloc.vec.Vec T, core.iter.traits.iterator.Iterator.collect.default inst
      (core.option.Option.Insts.CoreIterTraitsCollectFromIteratorOption (core.iter.traits.collect.FromIteratorVec T)) it = ok (some v) ∧
      v.val = xs := by
  have inner : alloc.vec.FromIteratorVec.from_iter (Model.listIterator T) xs = ok (.from xs small) := by
    unfold alloc.vec.FromIteratorVec.from_iter
    rw [show (Model.listIterator T).into_iter xs = ok xs from rfl, bind_ok]
    simp only [iterToList_yields _ xs _ (list_yields xs), bind_ok, List.reverse_nil, List.nil_append, small, ↓reduceDIte]
  refine ⟨.from xs small, ?_, by simp⟩
  simp only [core.iter.traits.iterator.Iterator.collect.default, core.option.Option.Insts.CoreIterTraitsCollectFromIteratorOption.from_iter,
    core.iter.traits.collect.IntoIterator.Blanket.into_iter, bind_ok, collectSome_yields inst xs it h, List.reverse_nil, List.nil_append]
  show (alloc.vec.FromIteratorVec.from_iter (Model.listIterator T) xs >>= fun v => ok (if false = true then none else some v)) = _
  rw [inner]
  simp only [bind_tc_ok, Bool.false_eq_true, ↓reduceIte]

/-! ## The keys -/

/-- The members of the committee that signed. -/
def signed (committee : types.sync_committee.sync_committee.SyncCommittee) (bits : List Bool) :
    List (bls.generic_public_key_bytes.GenericPublicKeyBytes PublicKey) :=
  ((committee.pubkeys.vec.val.zip bits).filter (·.2)).map (·.1)

theorem sync_key_eq (c) (k : bls.generic_public_key_bytes.GenericPublicKeyBytes PublicKey) :
    altair.sync_committee.process_sync_aggregate.closure.Insts.CoreOpsFunctionFnTupleGenericPublicKeyBytesPublicKeyOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey.call c k =
      ok (decoded k) := by
  cases read : decoded k with
  | some key =>
    obtain ⟨rfl, -⟩ := decoded_some read
    simp only [altair.sync_committee.process_sync_aggregate.closure.Insts.CoreOpsFunctionFnTupleGenericPublicKeyBytesPublicKeyOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey.call,
      decompress_some read, lh, core.result.Result.ok, core.option.Option.map, alloc.borrow.Cow.Owned.as_FnOnce.call_once, alloc.borrow.Cow.Owned.constructor]
  | none =>
    obtain ⟨e, run⟩ := decompress_none read blst.min_pk.PublicKey.Insts.BlsGeneric_public_keyTPublicKey
    simp only [altair.sync_committee.process_sync_aggregate.closure.Insts.CoreOpsFunctionFnTupleGenericPublicKeyBytesPublicKeyOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey.call,
      run, lh, core.result.Result.ok, core.option.Option.map]

/-- The iterator of the code over the keys of the members that signed. -/
theorem signed_yields (committee : types.sync_committee.sync_committee.SyncCommittee) (bits : List Bool)
    (each : ∀ k ∈ committee.pubkeys.vec.val, decoded k = some (.Owned ⟨k.bytes⟩)) (c) :
    Yields (core.iter.adapters.filter_map.FilterMap.Insts.CoreIterTraitsIteratorIterator
        (core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair
          (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator (bls.generic_public_key_bytes.GenericPublicKeyBytes PublicKey))
          (ssz.bitfield.BitIter.Insts.CoreIterTraitsIteratorIteratorBool ssz.bitfield.Fixed.U512))
        (sync_aggregate_signature_set.closure.Insts.CoreOpsFunctionFnMutTuplePairGenericPublicKeyBytesPublicKeyBoolOptionOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
          altair.sync_committee.process_sync_aggregate.closure.Insts.CoreOpsFunctionFnTupleGenericPublicKeyBytesPublicKeyOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey))
      (((signed committee bits).map fun k => (.Owned ⟨k.bytes⟩ : CowKey)).map some)
      ⟨⟨⟨committee.pubkeys.vec.deref, 0⟩, ⟨bits⟩⟩, c⟩ := by
  have pairs := zip_yields _ (ssz.bitfield.BitIter.Insts.CoreIterTraitsIteratorIteratorBool ssz.bitfield.Fixed.U512) _ _ _ _
    (slice_yields committee.pubkeys.vec.deref) (bits_yields bits)
  have run := filter_map_yields _
    (sync_aggregate_signature_set.closure.Insts.CoreOpsFunctionFnMutTuplePairGenericPublicKeyBytesPublicKeyBoolOptionOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
      altair.sync_committee.process_sync_aggregate.closure.Insts.CoreOpsFunctionFnTupleGenericPublicKeyBytesPublicKeyOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey)
    c (fun x => if x.2 then some (decoded x.1) else none) (fun ⟨k, bit⟩ => by
      simp only [sync_aggregate_signature_set.closure.Insts.CoreOpsFunctionFnMutTuplePairGenericPublicKeyBytesPublicKeyBoolOptionOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey.call_mut,
        sync_aggregate_signature_set.closure.Insts.CoreOpsFunctionFnMutTuplePairGenericPublicKeyBytesPublicKeyBoolOptionOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey,
        altair.sync_committee.process_sync_aggregate.closure.Insts.CoreOpsFunctionFnTupleGenericPublicKeyBytesPublicKeyOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey,
        sync_key_eq, lh]
      cases bit <;> rfl) _ _ pairs
  have same : (committee.pubkeys.vec.deref.val.zip bits).filterMap (fun x => if x.2 then some (decoded x.1) else none) =
      ((signed committee bits).map fun k => (.Owned ⟨k.bytes⟩ : CowKey)).map some := by
    rw [deref_val, signed, List.map_map, List.map_map]
    have inside : ∀ x ∈ committee.pubkeys.vec.val.zip bits, decoded x.1 = some (.Owned ⟨x.1.bytes⟩) :=
      fun x member => each _ (List.of_mem_zip member).1
    revert inside
    generalize committee.pubkeys.vec.val.zip bits = xs
    intro inside
    induction xs with
    | nil => rfl
    | cons x xs ih =>
      have rest := ih fun y member => inside y (List.mem_cons_of_mem _ member)
      have here := inside x List.mem_cons_self
      obtain ⟨k, bit⟩ := x
      cases bit with
      | true => simpa [here] using rest
      | false => simpa using rest
  rw [same] at run
  exact run

end LeanLh.Refines.Signatures
