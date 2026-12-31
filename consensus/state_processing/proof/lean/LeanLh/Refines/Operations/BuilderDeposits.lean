module

public import LeanLh.Refines.Operations.BuilderExits
public import LeanLh.Refines.Signatures.Deposit
public import LeanLh.Refines.Registry.Validator

/-!
# Builder deposit requests

A deposit with the key of a builder adds to its balance. A deposit with a new key and a valid signature registers a
builder, at the first place whose builder has left with a balance of 0, or at the end.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Withdrawals Operations

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Operations

theorem is_builder_withdrawal_credential_eq (setting : Setting spec config)
    (c : alloy_primitives.bits.fixed.FixedBytes 32#usize) :
    types.validator.validator.is_builder_withdrawal_credential c spec =
      ok (isBuilderWithdrawalCredential (root c)) := by
  obtain ⟨b, first, same⟩ := LeanLh.Refines.Registry.credentials_first c
  simp only [types.validator.validator.is_builder_withdrawal_credential,
    alloy_primitives.bits.fixed.FixedBytes.as_slice, core.slice.Slice.first, Std.Array.to_slice, Slice.from_val,
    first, lh, core.option.Option.unwrap_or,
    types.validator.validator.is_builder_withdrawal_credential.closure.Insts.CoreOpsFunctionFnOnceTupleU8Bool.call_once,
    isBuilderWithdrawalCredential, same, ← setting.fits.builder_withdrawal_prefix_byte]
  refine congrArg ok (Bool.eq_iff_iff.mpr ?_)
  simp [Registry.byte_eq_iff]

/-- The address in the credentials of a builder. -/
def builderAddress (c : alloy_primitives.bits.fixed.FixedBytes 32#usize) : alloy_primitives.bits.address.Address :=
  Array.from (c.val.drop 12) (by simp)

theorem builderAddress_bytes (c : alloy_primitives.bits.fixed.FixedBytes 32#usize) :
    (bytes (builderAddress c) : Vector UInt8 20) = credentialAddress (root c) := by
  apply Vector.ext
  intro i inside
  simp only [bytes, builderAddress, credentialAddress, root, Array.from_val]
  simp [Nat.add_comm]

/-- The builder that a deposit registers. -/
def newBuilder (spec : types.core.chain_spec.ChainSpec)
    (key : bls.generic_public_key_bytes.GenericPublicKeyBytes blst.min_pk.PublicKey) (version : U8)
    (c : alloy_primitives.bits.fixed.FixedBytes 32#usize) (amount : U64) (epoch : types.core.slot_epoch.Epoch) :
    types.builder.builder.Builder where
  pubkey := key
  version := version
  execution_address := builderAddress c
  balance := amount
  deposit_epoch := epoch
  withdrawable_epoch := spec.far_future_epoch

theorem from_deposit_eq (key : bls.generic_public_key_bytes.GenericPublicKeyBytes blst.min_pk.PublicKey) (version : U8)
    (c : alloy_primitives.bits.fixed.FixedBytes 32#usize) (amount : U64) (epoch : types.core.slot_epoch.Epoch) :
    types.builder.builder.Builder.from_deposit key version c amount epoch spec =
      ok (.Ok (newBuilder spec key version c amount epoch)) := by
  have inside : (12#usize) ≤ (Std.Array.to_slice c).length := by simp [Std.Array.to_slice]
  have twenty : ((Std.Array.to_slice c).drop 12#usize).val.length = 20 := by simp [Std.Array.to_slice]
  have same : Array.from (n := 20#usize) ((Std.Array.to_slice c).drop 12#usize).val twenty = builderAddress c := by
    apply Aeneas.Std.Array.ext
    simp [builderAddress, Std.Array.to_slice]
  simp only [types.builder.builder.Builder.from_deposit, core.slice.Slice.get, inside, twenty, ↓reduceIte, ↓reduceDIte,
    alloy_primitives.bits.fixed.FixedBytes.as_slice, core.slice.index.SliceIndexRangeFromUsizeSlice.get, lh,
    types.builder.builder.Builder.from_deposit.closure.Insts.CoreOpsFunctionFnOnceTupleSliceU8OptionAddress.call_once,
    alloy_primitives.bits.address.Address.Insts.CoreConvertTryFromSliceU8TryFromSliceError.try_from,
    core.result.Result.ok, core.option.Option.ok_or, core.option.Option.and_then, same, newBuilder]

theorem free_place_done (epoch : types.core.slot_epoch.Epoch) (n : Usize) :
    types.state.beacon_state.BeaconState.get_index_for_new_builder_loop.body epoch ⟨⟨[]⟩, n⟩ = ok (done none) := by
  simp only [types.state.beacon_state.BeaconState.get_index_for_new_builder_loop.body,
    core.iter.adapters.enumerate.IteratorEnumerate.next, Model.Iter.next,
    milhouse.progressive_list.ProgressiveListIter.Insts.CoreIterTraitsIteratorIterator.next, lh]

theorem free_place_step (epoch : types.core.slot_epoch.Epoch) (b : types.builder.builder.Builder) (xs) (n n' : Usize)
    (sum : n + 1#usize = ok n') :
    types.state.beacon_state.BeaconState.get_index_for_new_builder_loop.body epoch ⟨⟨b :: xs⟩, n⟩ =
      ok (if isReusableBuilder (u64 epoch) (builder b) then done (some (.Ok (UScalar.cast .U64 n)))
        else cont ⟨⟨xs⟩, n'⟩) := by
  have zero : b.balance = 0#u64 ↔ u64 b.balance = 0 := (u64_eq_iff _ _).symm
  simp only [types.state.beacon_state.BeaconState.get_index_for_new_builder_loop.body,
    core.iter.adapters.enumerate.IteratorEnumerate.next, Model.Iter.next,
    milhouse.progressive_list.ProgressiveListIter.Insts.CoreIterTraitsIteratorIterator.next, lh, sum, zero,
    isReusableBuilder, builder]
  by_cases gone : u64 b.withdrawable_epoch ≤ u64 epoch
  · by_cases empty : u64 b.balance = 0
    · simp [gone, empty]
    · simp [gone, empty]
  · simp [gone]

/-- The scan for a place that a new builder may take. -/
theorem free_place_loop (h64 : System.Platform.numBits = 64) (epoch : types.core.slot_epoch.Epoch)
    (xs : List types.builder.builder.Builder) (n : Usize) (small : n.val + xs.length < 2 ^ 64) :
    ∃ r : Option Usize, types.state.beacon_state.BeaconState.get_index_for_new_builder_loop ⟨⟨xs⟩, n⟩ epoch =
        ok (r.map fun i => .Ok (UScalar.cast .U64 i)) ∧
      r.map (·.val) = (xs.findIdx? fun b => isReusableBuilder (u64 epoch) (builder b)).map (n.val + ·) := by
  rw [types.state.beacon_state.BeaconState.get_index_for_new_builder_loop]
  induction xs generalizing n with
  | nil => exact ⟨none, by rw [loop.eq_1, free_place_done, bind_ok]; rfl, rfl⟩
  | cons b xs ih =>
    rw [List.length_cons] at small
    obtain ⟨n', sum, value⟩ := Hashing.usize_add_ok h64 n 1#usize (by simp; omega)
    have value : n'.val = n.val + 1 := by simpa using value
    rw [List.findIdx?_cons, loop.eq_1, free_place_step epoch b xs n n' sum, bind_ok]
    cases reusable : isReusableBuilder (u64 epoch) (builder b) with
    | true => exact ⟨some n, rfl, rfl⟩
    | false =>
      obtain ⟨r, go, eq⟩ := ih n' (by omega)
      refine ⟨r, go, ?_⟩
      rw [eq, value]
      cases xs.findIdx? _ with
      | none => rfl
      | some i => simp; omega

/-- `get_index_for_new_builder` gives the place of the spec. -/
theorem get_index_for_new_builder_ok (setting : Setting spec config) (v : View .gloas) (gloas) :
    ∃ i : U64, types.state.beacon_state.BeaconState.get_index_for_new_builder v.state = ok (.Ok i) ∧
      i.val = getIndexForNewBuilder v.abs gloas := by
  have small : v.extra.builders.vals.length < 2 ^ 64 := by
    have most := v.extra.builders.len_le_max
    have max := Hashing.usize_max setting.h64
    omega
  obtain ⟨r, go, eq⟩ := free_place_loop setting.h64 v.currentEpoch v.extra.builders.vals 0#usize
    (by simpa using small)
  have place : getIndexForNewBuilder v.abs gloas = (r.map (·.val)).getD v.extra.builders.vals.length := by
    rw [eq, getIndexForNewBuilder, builders_data, List.findIdx?_toArray, List.findIdx?_map, u64_currentEpoch]
    simp only [List.size_toArray, List.length_map]
    congr 1
    simp [Function.comp_def]
  rw [place]
  simp only [types.state.beacon_state.BeaconState.get_index_for_new_builder, lh,
    milhouse.progressive_list.ProgressiveList.iter, core.iter.traits.iterator.Iterator.enumerate.trait_default,
    core.iter.traits.iterator.Iterator.enumerate.default, go]
  cases r with
  | none =>
    simp only [Option.map_none, lh, milhouse.progressive_list.ProgressiveList.len]
    exact ⟨_, rfl, by rw [Hashing.cast_u64_val setting.h64, len_val]; rfl⟩
  | some i =>
    simp only [Option.map_some, lh]
    exact ⟨_, rfl, Hashing.cast_u64_val setting.h64 i⟩

/-- `add_builder_to_registry` puts the new builder at the place of the spec. -/
theorem add_builder_to_registry_corr (setting : Setting spec config) (v : View .gloas) (gloas)
    (room : v.extra.builders.vals.length < 2 ^ 63)
    (key : bls.generic_public_key_bytes.GenericPublicKeyBytes blst.min_pk.PublicKey) (version : U8)
    (c : alloy_primitives.bits.fixed.FixedBytes 32#usize) (amount : U64) (slot : types.core.slot_epoch.Slot) :
    StepCorr (types.state.beacon_state.BeaconState.add_builder_to_registry v.state key version c amount slot spec)
      (addBuilderToRegistry v.abs gloas (pubkey key) (byte version) (credentialAddress (root c)) (u64 amount) (u64 slot))
      (fun _ w => ∃ builders, w = { v with extra := { v.extra with builders := builders } } ∧
        builders.vals.length ≤ v.extra.builders.vals.length + 1) := by
  obtain ⟨i, place, value⟩ := get_index_for_new_builder_ok setting v gloas
  have fits : ofNatChecked (getIndexForNewBuilder v.abs gloas) = .ok (u64 i) :=
    ofNatChecked_ok_iff.mpr ⟨by rw [← value]; have := i.hBounds; simpa using this, value⟩
  have new : (⟨pubkey key, byte version, credentialAddress (root c), u64 amount,
      computeEpochAtSlot Preset.mainnet (u64 slot), FAR_FUTURE_EPOCH⟩ : Builder) =
        builder (newBuilder spec key version c amount (toU64 (computeEpochAtSlot Preset.mainnet (u64 slot)))) := by
    simp only [builder, newBuilder, builderAddress_bytes, u64_toU64, setting.fits.far_future_epoch]
  simp only [types.state.beacon_state.BeaconState.add_builder_to_registry, place, from_deposit_eq, lh,
    addBuilderToRegistry, fits, new, milhouse.progressive_list.ProgressiveList.len]
  have most : getIndexForNewBuilder v.abs gloas ≤ v.extra.builders.vals.length := by
    rw [getIndexForNewBuilder]
    cases found : (v.abs.builders gloas).data.findIdx? (isReusableBuilder (getCurrentEpoch v.abs)) with
    | none => simp [builders_data]
    | some j =>
      have := (Array.findIdx?_eq_some_iff_findIdx_eq.mp found).1
      simpa [builders_data] using Nat.le_of_lt this
  have last : (UScalar.cast .U64 (Model.BoundedList.len v.extra.builders)).val = v.extra.builders.vals.length := by
    rw [Hashing.cast_u64_val setting.h64, len_val]
  have same_size : (v.abs.builders gloas).data.size = v.extra.builders.vals.length := by simp [builders_data]
  by_cases full : i.val = v.extra.builders.vals.length
  · have at_end : i = UScalar.cast .U64 (Model.BoundedList.len v.extra.builders) := UScalar.eq_of_val_eq (by rw [last, full])
    have big := usize_max_big setting.h64
    obtain ⟨ys, run, eq⟩ := push_ok (xs := v.extra.builders)
      (x := newBuilder spec key version c amount (toU64 (computeEpochAtSlot Preset.mainnet (u64 slot))))
      (by omega) (by omega)
    rw [ite_eq_left at_end, dite_eq_right (by rw [same_size, ← value]; omega)]
    have pushed : (ys.vals.map builder).toArray = (v.abs.builders gloas).data.push
        (builder (newBuilder spec key version c amount (toU64 (computeEpochAtSlot Preset.mainnet (u64 slot))))) := by
      rw [builders_data, eq]; simp
    simp only [milhouse.progressive_list.ProgressiveList.push, run, lh, okOr_ok]
    exact .inl ⟨_, _, rfl, rfl, _, { v with extra := { v.extra with builders := ys } }, rfl,
      (View.abs_with_builders v ys).trans
        (congrArg (fun data => ({ v.abs with builders := fun _ => ⟨data⟩ } : BeaconState _ _)) pushed),
      ys, rfl, by simp [eq]⟩
  · have before : getIndexForNewBuilder v.abs gloas < v.extra.builders.vals.length := by omega
    have not_end : ¬ i = UScalar.cast .U64 (Model.BoundedList.len v.extra.builders) := fun h => full (by rw [h, last])
    have there : v.extra.builders.vals[i.val]? = some v.extra.builders.vals[i.val] :=
      List.getElem?_eq_getElem (by omega)
    rw [ite_eq_right not_end, dite_eq_left (by rw [same_size]; exact before)]
    simp only [milhouse.progressive_list.ProgressiveList.get_mut, cast_usize_val setting.h64, there, lh,
      setVals_writeBack_some]
    have inside : getIndexForNewBuilder v.abs gloas < (v.abs.builders gloas).data.size := by rw [same_size]; exact before
    exact .inl ⟨_, _, rfl, rfl, _, _, rfl,
      (by rw [putBuilder_abs v gloas _ inside, value]), _, rfl, by simp⟩

theorem builder_deposit_request_step (setting : Setting spec config) (v : View .gloas)
    (gloas : .glamsterdam ≤ Live.gloas.fork) (room : v.extra.builders.vals.length < 2 ^ 63)
    (request : types.builder.builder_deposit_request.BuilderDepositRequest) :
    StepCorr
      (state_processing.per_block_processing.process_operations.process_builder_deposit_request v.state request spec)
      (processBuilderDepositRequest config .bls v.abs gloas (builderDepositRequest request))
      (fun _ w => ∃ builders, w = { v with extra := { v.extra with builders := builders } } ∧
        builders.vals.length ≤ v.extra.builders.vals.length + 1) := by
  have run : ∀ b, state_processing.per_block_processing.process_operations.process_builder_deposit_request.closure.Insts.CoreOpsFunctionFnMutTupleBuilderBool.call_mut
      request b = ok (decide (b.pubkey.bytes.val = request.pubkey.bytes.val), request) := by
    intro b
    simp only [state_processing.per_block_processing.process_operations.process_builder_deposit_request.closure.Insts.CoreOpsFunctionFnMutTupleBuilderBool.call_mut,
      bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreCmpPartialEqGenericPublicKeyBytes.eq, lh]
  simp only [state_processing.per_block_processing.process_operations.process_builder_deposit_request, lh,
    is_builder_withdrawal_credential_eq setting, milhouse.progressive_list.ProgressiveList.iter,
    processBuilderDepositRequest]
  rw [show (builderDepositRequest request).withdrawalCredentials = root request.withdrawal_credentials from rfl]
  cases prefixed : isBuilderWithdrawalCredential (root request.withdrawal_credentials) with
  | false => exact .ok ⟨_, rfl, Nat.le_succ _⟩
  | true =>
    simp only [↓reduceIte, Bool.true_eq_false, lh]
    rcases find_builder setting v gloas request.pubkey
        state_processing.per_block_processing.process_operations.process_builder_deposit_request.closure.Insts.CoreOpsFunctionFnMutTupleBuilderBool
        request run with ⟨it, go, found⟩ | ⟨i, it, b, h, go, entry, same, found⟩
    · have found' : findBuilderByPubkey v.abs gloas (builderDepositRequest request).pubkey = none := found
      obtain ⟨valid, signed, signed'⟩ := Signatures.is_valid_builder_deposit_signature_ok setting request
      simp only [go, found', signed, signed', lh]
      cases valid with
      | false => exact .ok ⟨_, rfl, Nat.le_succ _⟩
      | true =>
        simp only [↓reduceIte]
        have added := add_builder_to_registry_corr setting v gloas room request.pubkey
          types.core.consts.gloas.PAYLOAD_BUILDER_VERSION request.withdrawal_credentials request.amount v.slot
        rw [show byte types.core.consts.gloas.PAYLOAD_BUILDER_VERSION = PAYLOAD_BUILDER_VERSION by
          simp [types.core.consts.gloas.PAYLOAD_BUILDER_VERSION]; rfl, ← View.abs_slot] at added
        rcases added with ⟨_, _, add, add', _, w, rfl, rfl, keep⟩ | ⟨⟨_, s⟩, _, add, add', e, rfl⟩
        · simp only [add, lh]
          exact .inl ⟨_, _, rfl, add', _, w, rfl, rfl, keep⟩
        · simp only [add, lh]
          exact .inr ⟨_, _, rfl, add', _, rfl⟩
    · have found' : findBuilderByPubkey v.abs gloas (builderDepositRequest request).pubkey = some ⟨i.val, h⟩ := found
      have there : (v.abs.builders gloas).data[(⟨i.val, h⟩ : Fin _)] = builder b := same
      simp only [go, found', lh, place_u64 setting i, there, milhouse.progressive_list.ProgressiveList.get_mut, entry]
      have inside : i.val < v.extra.builders.vals.length := (List.getElem?_eq_some_iff.mp entry).1
      have zero : b.balance = 0#u64 ↔ u64 b.balance = 0 := (u64_eq_iff _ _).symm
      have ask : (builder b).balance = u64 b.balance ∧ (builder b).withdrawableEpoch = u64 b.withdrawable_epoch ∧
        (builderDepositRequest request).amount = u64 request.amount := ⟨rfl, rfl, rfl⟩
      have put : ∀ b' : types.builder.builder.Builder, StepCorr (f := .gloas)
          (ok (.Ok (), View.state { v with extra := { v.extra with builders := setAt v.extra.builders i.val b' } }) :
            Result (core.result.Result Unit state_processing.per_block_processing.errors.BlockProcessingError × _))
          (.ok (v.abs.putBuilder gloas i.val h (builder b')) : Except TransitionError _)
          (fun _ w => ∃ builders, w = { v with extra := { v.extra with builders := builders } } ∧
            builders.vals.length ≤ v.extra.builders.vals.length + 1) := fun b' =>
        .inl ⟨_, _, rfl, rfl, _, _, rfl, (putBuilder_abs v gloas i.val h b').symm, _, rfl, by simp⟩
      simp only [ask, zero, setting.fits.far_future_epoch, setting.fits.min_builder_withdrawability_delay]
      by_cases renew : u64 b.withdrawable_epoch ≠ FAR_FUTURE_EPOCH ∧ u64 b.balance = 0
      · rw [ite_eq_left renew.1, ite_eq_left renew.2, ite_eq_left renew]
        cases later : addChecked (getCurrentEpoch v.abs) config.MIN_BUILDER_WITHDRAWABILITY_DELAY with
        | error e =>
          obtain ⟨e', failed⟩ := checked_error e
          simp only [failed, lh]
          exact .err
        | ok epoch =>
          cases more : addChecked (u64 b.balance) (u64 request.amount) with
          | error e =>
            obtain ⟨e', failed⟩ := checked_error e
            simp only [failed, lh]
            exact .err
          | ok total =>
            simp only [lh, okOr_ok, setVals_writeBack_some]
            have written := put { b with withdrawable_epoch := toU64 epoch, balance := toU64 total }
            simp only [builder, u64_toU64] at written
            exact written
      · rw [ite_eq_right renew]
        have both : ∀ {α : Type} (x y : α), (¬ (u64 b.withdrawable_epoch ≠ FAR_FUTURE_EPOCH ∧ u64 b.balance = 0)) →
            (if u64 b.withdrawable_epoch ≠ FAR_FUTURE_EPOCH then if u64 b.balance = 0 then x else y else y) = y := by
          intro α x y no
          by_cases gone : u64 b.withdrawable_epoch ≠ FAR_FUTURE_EPOCH
          · rw [ite_eq_left gone, ite_eq_right fun empty => no ⟨gone, empty⟩]
          · rw [ite_eq_right gone]
        rw [both _ _ renew]
        cases more : addChecked (u64 b.balance) (u64 request.amount) with
        | error e =>
          obtain ⟨e', failed⟩ := checked_error e
          simp only [failed, lh]
          exact .err
        | ok total =>
          simp only [lh, okOr_ok, setVals_writeBack_some]
          have written := put { b with balance := toU64 total }
          simp only [builder, u64_toU64] at written
          exact written

end Operations

theorem process_builder_deposit_requests_corr (setting : Setting spec config) (v : View .gloas)
    (ready : RequestsReady v) (gloas : .glamsterdam ≤ Live.gloas.fork)
    (requests : Slice types.builder.builder_deposit_request.BuilderDepositRequest)
    (room : v.extra.builders.vals.length + requests.val.length < 2 ^ 63) :
    StepCorr
      (state_processing.per_block_processing.process_operations.process_builder_deposit_requests v.state requests spec)
      ((requests.val.map builderDepositRequest).toArray.foldlM (processBuilderDepositRequest config .bls · gloas ·) v.abs)
      (fun _ w => RequestsKeep v w ∧ ∃ builders, w = { v with extra := { v.extra with builders := builders } }) := by
  have run : state_processing.per_block_processing.process_operations.process_builder_deposit_requests v.state requests spec =
      loop (fun (it, s) =>
        state_processing.per_block_processing.process_operations.process_builder_deposit_requests_loop.body spec it s)
        (⟨requests, 0⟩, v.state) := by
    simp only [state_processing.per_block_processing.process_operations.process_builder_deposit_requests,
      state_processing.per_block_processing.process_operations.process_builder_deposit_requests_loop, into_iter_eq, lh]
  rw [run]
  refine (slice_steps_corr (f := .gloas) builderDepositRequest
    (body := state_processing.per_block_processing.process_operations.process_builder_deposit_requests_loop.body spec)
    (fun s request =>
      state_processing.per_block_processing.process_operations.process_builder_deposit_request s request spec)
    (Inv := fun xs w => (∃ builders, w = { v with extra := { v.extra with builders := builders } }) ∧
      w.extra.builders.vals.length + xs.length < 2 ^ 63)
    ?_ ?_ ?_ requests v ⟨⟨_, rfl⟩, room⟩).mono ?_ (fun _ h => h)
  · intro it s empty
    simp only [state_processing.per_block_processing.process_operations.process_builder_deposit_requests_loop.body,
      slice_next_nil empty, lh]
  · intro it it' s x next
    simp only [state_processing.per_block_processing.process_operations.process_builder_deposit_requests_loop.body,
      next, lh]
    refine congrArg _ (funext fun ⟨r, s'⟩ => ?_)
    cases r <;> simp only [lh]
  · rintro x xs _ ⟨⟨builders, rfl⟩, fits⟩
    rw [List.length_cons] at fits
    exact (builder_deposit_request_step setting _ gloas (by omega) x).mono (by
      rintro _ _ ⟨u, w, rfl, rfl, builders', rfl, grown⟩
      exact ⟨u, _, rfl, rfl, ⟨builders', rfl⟩, by dsimp only at grown fits ⊢; omega⟩) (fun _ h => h)
  · rintro _ _ ⟨x, w, rfl, rfl, ⟨builders, rfl⟩, -⟩
    exact ⟨x, _, rfl, rfl, .with_builders ready _, builders, rfl⟩

end LeanLh.Refines
