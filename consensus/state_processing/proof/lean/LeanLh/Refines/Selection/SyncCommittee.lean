module

public import LeanLh.Refines.Selection.SyncIndices
public import LeanLh.Refines.Signatures.Checks

/-!
# The next sync committee

The public keys of the members, and their aggregate. The code decodes each key before it adds them. The spec does the
same inside the aggregation, so both reject a key that is not valid.
-/

@[expose] public section

namespace LeanLh.Refines.Selection

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open EthLib.Cryptography.Bls (G1 BLSPubkey BlsError)
open LeanLh.StateAbs lean_entry LeanLh.Refines.Hashing
open types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem slice_yields {T : Type} (s : Slice T) :
    Yields (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator T) ⟨s, 0⟩ s.val := by
  have go : ∀ (rest : List T) (i : Nat), s.val.drop i = rest →
      Yields (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator T) ⟨s, i⟩ rest := by
    intro rest
    induction rest with
    | nil => intro i h; exact .nil (Committees.slice_next_none s i (List.drop_eq_nil_iff.mp h))
    | cons x rest ih =>
      intro i h
      have at_ : s.val[i]? = some x := by
        have := congrArg List.head? h
        rwa [List.head?_drop, List.head?_cons] at this
      refine .cons (Committees.slice_next_some s i at_) (ih (i + 1) ?_)
      rw [← List.drop_drop, h, List.drop_one, List.tail_cons]
  exact go _ 0 List.drop_zero

/-! ## The aggregate -/

theorem foldlM_badKey {keys : List BLSPubkey} {key : BLSPubkey} (mem : key ∈ keys) {e : BlsError}
    (bad : G1.keyValidatePoint key.bytes = .error e) : ∀ (n : Nat) (sum : G1),
    ∃ err, (keys.zipIdx n).foldlM Cryptography.Bls.Signatures.addPubkeyPoint sum = .error err := by
  induction keys with
  | nil => cases mem
  | cons k keys ih =>
    intro n sum
    rw [List.zipIdx_cons, List.foldlM_cons]
    cases first : Cryptography.Bls.Signatures.addPubkeyPoint sum (k, n) with
    | error err => exact ⟨err, rfl⟩
    | ok sum' =>
      rcases List.mem_cons.mp mem with rfl | later
      · rw [Cryptography.Bls.Signatures.addPubkeyPoint_invalidPubkey bad] at first; cases first
      · exact ih later (n + 1) sum'

/-- The aggregation of the spec rejects a key that is not valid. -/
theorem aggregate_badKey {keys : List BLSPubkey} {key : BLSPubkey} (mem : key ∈ keys) {e : BlsError}
    (bad : G1.keyValidatePoint key.bytes = .error e) :
    ∃ err, Cryptography.Bls.Signatures.ethAggregatePubkeys keys.toArray = .error err := by
  obtain ⟨err, run⟩ := foldlM_badKey mem bad 0 G1.zero
  have filled : keys.toArray.isEmpty = false := by
    cases keys with
    | nil => cases mem
    | cons k keys => rfl
  refine ⟨err, ?_⟩
  unfold Cryptography.Bls.Signatures.ethAggregatePubkeys Cryptography.Bls.Signatures.aggregatePubkeyPoint
  rw [filled, _root_.Array.zipIdx_toArray]
  simp only [Bool.false_eq_true, ↓reduceIte, List.foldlM_toArray, run]
  rfl

abbrev KeyBytes := bls.generic_public_key_bytes.GenericPublicKeyBytes blst.min_pk.PublicKey
abbrev Key := bls.generic_public_key.GenericPublicKey blst.min_pk.PublicKey

/-- What the spec does with one key. -/
def readSpec (k : KeyBytes) : Except BlsError BLSPubkey :=
  match G1.keyValidatePoint (bytes k.bytes) with
  | .ok _ => .ok (pubkey k)
  | .error e => .error e

theorem readSpec_all (keys : List KeyBytes) :
    keys.mapM readSpec = .ok (keys.map pubkey) ∨
    ((∃ e, keys.mapM readSpec = .error e) ∧ ∃ key ∈ keys.map pubkey, ∃ e, G1.keyValidatePoint key.bytes = .error e) := by
  induction keys with
  | nil => exact .inl rfl
  | cons k keys ih =>
    rw [List.mapM_cons]
    cases valid : G1.keyValidatePoint (bytes k.bytes) with
    | error e =>
      have one : readSpec k = .error e := by rw [readSpec, valid]
      rw [one]
      exact .inr ⟨⟨e, rfl⟩, pubkey k, List.mem_cons_self, e, valid⟩
    | ok point =>
      have one : readSpec k = .ok (pubkey k) := by rw [readSpec, valid]
      rw [one]
      rcases ih with all | ⟨⟨e, bad⟩, key, mem, e', invalid⟩
      · rw [all]; exact .inl rfl
      · rw [bad]; exact .inr ⟨⟨e, rfl⟩, key, List.mem_cons_of_mem _ mem, e', invalid⟩

open BeaconState.get_next_sync_committee in
/-- The code decodes the keys one by one. It returns them all, or one of them is not valid. -/
theorem decode_keys (keys : alloc.vec.Vec KeyBytes) :
    (∃ l : alloc.vec.Vec Key, core.iter.traits.iterator.Iterator.collect.default
        (core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator
          (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator KeyBytes)
          closure_1.Insts.CoreOpsFunctionFnMutTupleGenericPublicKeyBytesPublicKeyResultGenericPublicKeyPublicKeyError)
        (core.result.Result.Insts.CoreIterTraitsCollectFromIteratorResult bls.Error
          (core.iter.traits.collect.FromIteratorVec Key)) ⟨⟨alloc.vec.Vec.deref keys, 0⟩, ()⟩ = ok (.Ok l) ∧
      l.val.map (fun k => (⟨bytes k.bytes⟩ : BLSPubkey)) = keys.val.map pubkey) ∨
    (∃ e, core.iter.traits.iterator.Iterator.collect.default
        (core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator
          (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator KeyBytes)
          closure_1.Insts.CoreOpsFunctionFnMutTupleGenericPublicKeyBytesPublicKeyResultGenericPublicKeyPublicKeyError)
        (core.result.Result.Insts.CoreIterTraitsCollectFromIteratorResult bls.Error
          (core.iter.traits.collect.FromIteratorVec Key)) ⟨⟨alloc.vec.Vec.deref keys, 0⟩, ()⟩ = ok (.Err e) ∧
      ∃ key ∈ keys.val.map pubkey, ∃ e', G1.keyValidatePoint key.bytes = .error e') := by
  have derefVal : (alloc.vec.Vec.deref keys).val = keys.val := by simp [alloc.vec.Vec.deref]
  have run := collect_results_corr (slice_yields (alloc.vec.Vec.deref keys)) (alloc.vec.Vec.deref keys).property
    closure_1.Insts.CoreOpsFunctionFnMutTupleGenericPublicKeyBytesPublicKeyResultGenericPublicKeyPublicKeyError ()
    readSpec (fun k key => (⟨bytes k.bytes⟩ : BLSPubkey) = key) (fun k _ => by
      simp only [closure_1.Insts.CoreOpsFunctionFnMutTupleGenericPublicKeyBytesPublicKeyResultGenericPublicKeyPublicKeyError.call_mut,
        bls.generic_public_key_bytes.GenericPublicKeyBytes.decompress, bind_ok, readSpec]
      cases decoded : Model.readKey k.bytes with
      | Ok k' =>
        obtain ⟨rfl, point, valid⟩ := Signatures.readKey_ok decoded
        rw [valid]
        exact .inl ⟨_, _, rfl, rfl, _, rfl, rfl⟩
      | Err e =>
        obtain ⟨e', bad⟩ := Signatures.readKey_err decoded
        rw [bad]
        exact .inr ⟨_, _, rfl, rfl, _, rfl⟩)
  rw [derefVal] at run
  rcases readSpec_all keys.val with all | ⟨⟨e, bad⟩, invalid⟩
  · obtain ⟨_, go, l, rfl, same⟩ := run.of_spec_ok all
    refine .inl ⟨l, go, ?_⟩
    exact List.forall₂_eq_eq_eq ▸ (List.forall₂_map_left_iff.mpr same)
  · obtain ⟨_, go, e, rfl⟩ := run.of_spec_error bad
    exact .inr ⟨e, go, invalid⟩

end LeanLh.Refines.Selection

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Hashing Selection
open types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

open BeaconState.get_next_sync_committee in
/-- The next sync committee. No condition on the keys: a key that is not valid is rejected on both sides. -/
theorem get_next_sync_committee_corr (setting : Setting spec config) (v : View f)
    (few : (getActiveValidatorIndices v.abs (getCurrentEpoch v.abs + 1)).length ≤ 2 ^ 24) :
    ReadCorr (BeaconState.get_next_sync_committee v.state spec) (getNextSyncCommittee v.abs)
      (fun c s => syncCommittee c = s) := by
  have h64 := setting.h64
  rcases get_next_sync_committee_indices_corr setting v few with
    ⟨_, s, run, value, l, rfl, same⟩ | ⟨_, err, run, value, e, rfl⟩
  · have derefVal : (alloc.vec.Vec.deref l).val = l.val := by simp [alloc.vec.Vec.deref]
    -- The keys of the members.
    have keysCorr := collect_results_corr (slice_yields (alloc.vec.Vec.deref l)) (alloc.vec.Vec.deref l).property
      closure.Insts.CoreOpsFunctionFnMutTupleUsizeResultGenericPublicKeyBytesPublicKeyBeaconStateError v.state
      (fun j => (do return (← getValidator v.abs (index j)).pubkey : Except AccessorError _)) (fun k key => pubkey k = key)
      (fun j _ => by
        simp only [closure.Insts.CoreOpsFunctionFnMutTupleUsizeResultGenericPublicKeyBytesPublicKeyBeaconStateError.call_mut,
          closure.closure.Insts.CoreOpsFunctionFnOnceTupleValidatorGenericPublicKeyBytesPublicKey.call_once, lh,
          getValidator, index_toNat h64, View.abs_validators_data]
        rw [List.getElem?_toArray, List.getElem?_map]
        cases v.validators.vals[j.val]? with
        | none => simp only [lh]; exact .inr ⟨_, _, rfl, rfl, _, rfl⟩
        | some x => simp only [lh]; exact .inl ⟨_, _, rfl, rfl, _, rfl, rfl⟩)
    let keyOf : ValidatorIndex → Except AccessorError Cryptography.Bls.BLSPubkey := fun i =>
      do return (← getValidator v.abs i).pubkey
    have keysSpec : (s.mapM keyOf).map Vector.toList = l.val.mapM fun j => keyOf (index j) := by
      rw [vector_mapM_toList, ← same, List.mapM_map]; rfl
    rw [derefVal] at keysCorr
    have specForm : getNextSyncCommittee v.abs = s.mapM keyOf >>= fun keys =>
        aggregatePubkeys keys.toArray >>= fun sum => .ok (⟨keys, sum⟩ : SyncCommittee Preset.mainnet) := by
      unfold getNextSyncCommittee; rw [value]; rfl
    rw [specForm]
    unfold BeaconState.get_next_sync_committee
    simp only [run, lh]
    cases drawn : s.mapM keyOf with
    | error err =>
      rw [drawn] at keysSpec
      obtain ⟨_, go, e, rfl⟩ := keysCorr.of_spec_error keysSpec.symm
      refine .inr ⟨.Err e, err, ?_, rfl, e, rfl⟩
      simp only [core.slice.Slice.iter, core.iter.traits.iterator.Iterator.map, bind_ok, go, lh]
    | ok keys =>
      rw [drawn] at keysSpec
      obtain ⟨_, go, held, rfl, all⟩ := keysCorr.of_spec_ok keysSpec.symm
      have keysVal : held.val.map pubkey = keys.toList := List.forall₂_eq_eq_eq ▸ (List.forall₂_map_left_iff.mpr all)
      have keysArray : (held.val.map pubkey).toArray = keys.toArray := by rw [keysVal]; rfl
      have count : held.val.length = 512 := by
        have := congrArg List.length keysVal
        rw [List.length_map, Vector.length_toList] at this
        exact this
      simp only [core.slice.Slice.iter, core.iter.traits.iterator.Iterator.map, bind_ok, go, lh]
      rcases decode_keys held with ⟨decoded, decode, plain⟩ | ⟨e, decode, key, mem, e', bad⟩
      · have decodedVal : (alloc.vec.Vec.deref decoded).val = decoded.val := by simp [alloc.vec.Vec.deref]
        simp only [decode, lh, bls.generic_aggregate_public_key.GenericAggregatePublicKey.aggregate, decodedVal, plain,
          keysArray, aggregatePubkeys]
        cases sum : Cryptography.Bls.Signatures.ethAggregatePubkeys keys.toArray with
        | error err =>
          simp only [lh, BeaconStateError.From_bls_Error.BeaconStateError.From_bls_Error.from]
          exact .inr ⟨_, _, rfl, rfl, _, rfl⟩
        | ok key =>
          simp only [lh, ssz_types.fixed_vector.FixedVector.new.U512, count, ↓reduceDIte,
            bls.generic_aggregate_public_key.GenericAggregatePublicKey.to_public_key,
            bls.generic_public_key.GenericPublicKey.compress]
          refine .inl ⟨_, _, rfl, rfl, _, rfl, ?_⟩
          have members : fixedVec pubkey ⟨held, count⟩ = keys := Vector.toArray_inj.mp keysArray
          have total : pubkey (Pub := blst.min_pk.PublicKey) ⟨toBytes key.bytes rfl⟩ = key :=
            congrArg Cryptography.Bls.BLSPubkey.mk (Signatures.bytes_toBytes key.bytes rfl)
          exact congr (congrArg SyncCommittee.mk members) total
      · obtain ⟨err, failed⟩ := aggregate_badKey mem bad
        rw [keysArray] at failed
        simp only [decode, lh, aggregatePubkeys, failed,
          BeaconStateError.From_bls_Error.BeaconStateError.From_bls_Error.from]
        exact .inr ⟨_, _, rfl, rfl, _, rfl⟩
  · unfold BeaconState.get_next_sync_committee getNextSyncCommittee
    simp only [run, value, lh]
    exact .inr ⟨_, err, rfl, rfl, e, rfl⟩

/-- The step of the sync committees, at the start of a period. It writes the two committees only. -/
theorem process_sync_committee_updates_corr (setting : Setting spec config) (v : View f)
    (few : (getActiveValidatorIndices v.abs (getCurrentEpoch v.abs + 1)).length ≤ 2 ^ 24) (altair : .altair ≤ f.fork) :
    StepCorr
      (state_processing.per_epoch_processing.altair.sync_committee_updates.process_sync_committee_updates v.state spec)
      (processSyncCommitteeUpdates v.abs altair)
      (fun _ w => ∃ current next,
        w = { v with current_sync_committee := current, next_sync_committee := next }) := by
  have low := getCurrentEpoch_lt v.abs
  have sum : addChecked (getCurrentEpoch v.abs) 1 = .ok (getCurrentEpoch v.abs + 1) :=
    ite_eq_left (by show _ + 1 < 2 ^ 64; omega)
  have period : remChecked (getCurrentEpoch v.abs + 1) Preset.mainnet.EPOCHS_PER_SYNC_COMMITTEE_PERIOD =
      .ok ((getCurrentEpoch v.abs + 1) % Preset.mainnet.EPOCHS_PER_SYNC_COMMITTEE_PERIOD) := ite_eq_right (by decide)
  unfold state_processing.per_epoch_processing.altair.sync_committee_updates.process_sync_committee_updates
    processSyncCommitteeUpdates
  simp only [lh, sum, liftArith, liftAccessor, Except.mapError, setting.fits.epochs_per_sync_committee_period, u64_toU64,
    period]
  by_cases start : (getCurrentEpoch v.abs + 1) % Preset.mainnet.EPOCHS_PER_SYNC_COMMITTEE_PERIOD = 0
  · -- The state after the next committee has become the current one.
    let w : View f := { v with current_sync_committee := v.next_sync_committee }
    have wAbs : w.abs = { v.abs with currentSyncCommittee := fun _ => v.abs.nextSyncCommittee altair } := by
      rw [View.abs_with_current_sync_committee, View.abs_next_sync_committee]
    have drawn := get_next_sync_committee_corr setting w (by rw [wAbs]; exact few)
    simp only [start, decide_true, ↓reduceIte, alloc.rcs.arc.Arc.Insts.CoreCloneClone.clone, alloc.rcs.arc.Arc.new,
      okOr, bind_ok, ← wAbs]
    rcases drawn with ⟨_, c, run, value, l, rfl, rfl⟩ | ⟨_, err, run, value, e, rfl⟩
    · rw [value]
      simp only [show View.state { v with current_sync_committee := v.next_sync_committee } = w.state from rfl, run, lh]
      refine .inl ⟨_, _, rfl, rfl, (), { w with next_sync_committee := ⟨l⟩ }, rfl, ?_, _, _, rfl⟩
      rw [View.abs_with_next_sync_committee, wAbs]
    · rw [value]
      simp only [show View.state { v with current_sync_committee := v.next_sync_committee } = w.state from rfl, run, lh]
      exact .err
  · simp only [start, decide_false, Bool.false_eq_true, ↓reduceIte]
    exact .ok ⟨_, _, rfl⟩

/-- The committee of the period of an epoch: the current one, the next one, or an error. -/
theorem get_built_sync_committee_eq (setting : Setting spec config) (v : View f) (epoch : types.core.slot_epoch.Epoch) :
    BeaconState.get_built_sync_committee v.state epoch spec =
      ok (if epoch.val / 256 = v.currentEpoch.val / 256 then .Ok v.current_sync_committee
        else if epoch.val / 256 = v.currentEpoch.val / 256 + 1 then .Ok v.next_sync_committee
        else .Err (.SyncCommitteeNotKnown v.currentEpoch epoch)) := by
  have divide : ∀ e : UInt64, divChecked e Preset.mainnet.EPOCHS_PER_SYNC_COMMITTEE_PERIOD =
      .ok (e / Preset.mainnet.EPOCHS_PER_SYNC_COMMITTEE_PERIOD) := fun e => ite_eq_right (by decide)
  unfold BeaconState.get_built_sync_committee
  have value : ∀ e : UInt64, (toU64 (e / Preset.mainnet.EPOCHS_PER_SYNC_COMMITTEE_PERIOD)).val = e.toNat / 256 := by
    intro e
    rw [toU64_val, UInt64.toNat_div]; rfl
  have room : (getCurrentEpoch v.abs / Preset.mainnet.EPOCHS_PER_SYNC_COMMITTEE_PERIOD).toNat =
      (getCurrentEpoch v.abs).toNat / 256 := value _
  have low := getCurrentEpoch_lt v.abs
  have next : addChecked (getCurrentEpoch v.abs / Preset.mainnet.EPOCHS_PER_SYNC_COMMITTEE_PERIOD) 1 =
      .ok (getCurrentEpoch v.abs / Preset.mainnet.EPOCHS_PER_SYNC_COMMITTEE_PERIOD + 1) :=
    ite_eq_left (by rw [room]; show _ + 1 < 2 ^ 64; omega)
  have here : v.currentEpoch.val = (getCurrentEpoch v.abs).toNat := toU64_val _
  have after : (toU64 (getCurrentEpoch v.abs / Preset.mainnet.EPOCHS_PER_SYNC_COMMITTEE_PERIOD + 1)).val =
      (getCurrentEpoch v.abs).toNat / 256 + 1 := by
    rw [toU64_val, UInt64.toNat_add, room]; show (_ + 1) % 2 ^ 64 = _; omega
  have same : ∀ a b : U64, a = b ↔ a.val = b.val := fun a b => ⟨congrArg _, UScalar.eq_of_val_eq⟩
  simp only [types.core.slot_epoch.Epoch.sync_committee_period, lh, setting.fits.epochs_per_sync_committee_period, divide,
    u64_toU64, next, same, value, after, u64_toNat, here]
  split
  · rfl
  · split <;> rfl

end LeanLh.Refines
