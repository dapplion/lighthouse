module

public import LeanLh.Refines.Operations.Builders
import all Aeneas.Std.Core.Cmp

/-!
# Builder exit requests

A request of the execution address of an active builder that owes nothing starts its exit. A request that fails one
of these conditions changes nothing.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Withdrawals Operations

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Operations

/-- A write of one builder. -/
theorem putBuilder_abs (v : View .gloas) (gloas) (i : Nat) (h : i < (v.abs.builders gloas).data.size)
    (b : types.builder.builder.Builder) :
    v.abs.putBuilder gloas i h (builder b) =
      View.abs { v with extra := { v.extra with builders := setAt v.extra.builders i b } } := by
  have same : (v.abs.builders gloas).data.set i (builder b) h =
      ((setAt v.extra.builders i b).vals.map builder).toArray := by
    apply Array.toList_inj.mp
    simp [builders_data]
  exact Eq.trans (congrArg (fun data => ({ v.abs with builders := fun _ => ⟨data⟩ } : BeaconState _ _)) same)
    (View.abs_with_builders v (setAt v.extra.builders i b)).symm

theorem setBuilder_abs (v : View .gloas) (gloas) (i : U64) (h : i.val < v.extra.builders.vals.length)
    (b : types.builder.builder.Builder) :
    v.abs.setBuilder gloas (u64 i) (builder b) =
      .ok (View.abs { v with extra := { v.extra with builders := setAt v.extra.builders i.val b } }) := by
  have inside : (u64 i).toNat < (v.abs.builders gloas).data.size := by simpa [builders_data] using h
  rw [BeaconState.setBuilder, dite_eq_left inside]
  exact congrArg Except.ok (putBuilder_abs v gloas i.val inside b)

theorem address_ne_eq (a b : alloy_primitives.bits.address.Address) :
    core.cmp.PartialEq.ne.trait_default alloy_primitives.bits.address.Address.Insts.CoreCmpPartialEqAddress a b =
      ok (decide (bytes (k := 20) a ≠ bytes b)) := by
  have same : a.val = b.val ↔ bytes (k := 20) a (by simp) = bytes b (by simp) :=
    ⟨fun h => by rw [Std.Array.ext _ _ h], fun h => by rw [Registry.bytes_injective h]⟩
  simp only [core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default,
    alloy_primitives.bits.address.Address.Insts.CoreCmpPartialEqAddress,
    alloy_primitives.bits.address.Address.Insts.CoreCmpPartialEqAddress.eq, lh, same, decide_not]

end Operations

/-- `initiate_builder_exit` returns early for a builder that has started to exit, and the spec writes the epoch again.
The only caller asks for an active builder first, so its withdrawable epoch is `FAR_FUTURE_EPOCH`. -/
theorem initiate_builder_exit_corr (setting : Setting spec config) (v : View .gloas) (gloas) (i : U64)
    (staying : ∀ b, v.extra.builders.vals[i.val]? = some b → u64 b.withdrawable_epoch = FAR_FUTURE_EPOCH) :
    StepCorr (state_processing.per_block_processing.process_operations.initiate_builder_exit v.state i spec)
      (initiateBuilderExit config v.abs gloas (u64 i))
      (fun _ w => ∃ builders, w = { v with extra := { v.extra with builders := builders } }) := by
  obtain ⟨-, found⟩ := get_builder_ok setting v gloas i
  simp only [state_processing.per_block_processing.process_operations.initiate_builder_exit, initiateBuilderExit, found,
    lh, milhouse.progressive_list.ProgressiveList.get_mut, cast_usize_val setting.h64]
  cases entry : v.extra.builders.vals[i.val]? with
  | none => simp only [lh]; exact .err
  | some b =>
    have far := staying b entry
    simp only [lh, far, setting.fits.far_future_epoch, setting.fits.min_builder_withdrawability_delay]
    rw [ite_eq_right (by simp)]
    have inside : i.val < v.extra.builders.vals.length := (List.getElem?_eq_some_iff.mp entry).1
    cases sum : addChecked (getCurrentEpoch v.abs) config.MIN_BUILDER_WITHDRAWABILITY_DELAY with
    | error e =>
      obtain ⟨e', failed⟩ := checked_error e
      simp only [failed, lh]
      exact .err
    | ok epoch =>
      simp only [lh, okOr_ok, setVals_writeBack_some]
      have written := setBuilder_abs v gloas i inside { b with withdrawable_epoch := toU64 epoch }
      rw [show builder { b with withdrawable_epoch := toU64 epoch } = { builder b with withdrawableEpoch := epoch } by
        simp [builder]] at written
      rw [written]
      exact .ok ⟨_, rfl⟩

theorem process_builder_exit_request_corr (setting : Setting spec config) (v : View .gloas)
    (gloas : .glamsterdam ≤ Live.gloas.fork) (request : types.builder.builder_exit_request.BuilderExitRequest) :
    StepCorr
      (state_processing.per_block_processing.process_operations.process_builder_exit_request v.state request spec)
      (processBuilderExitRequest config v.abs gloas (builderExitRequest request))
      (fun _ w => ∃ builders, w = { v with extra := { v.extra with builders := builders } }) := by
  have run : ∀ b, state_processing.per_block_processing.process_operations.process_builder_exit_request.closure.Insts.CoreOpsFunctionFnMutTupleBuilderBool.call_mut
      request b = ok (decide (b.pubkey.bytes.val = request.pubkey.bytes.val), request) := by
    intro b
    simp only [state_processing.per_block_processing.process_operations.process_builder_exit_request.closure.Insts.CoreOpsFunctionFnMutTupleBuilderBool.call_mut,
      bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreCmpPartialEqGenericPublicKeyBytes.eq, lh]
  simp only [state_processing.per_block_processing.process_operations.process_builder_exit_request, lh,
    milhouse.progressive_list.ProgressiveList.iter, processBuilderExitRequest]
  rcases find_builder setting v gloas request.pubkey
      state_processing.per_block_processing.process_operations.process_builder_exit_request.closure.Insts.CoreOpsFunctionFnMutTupleBuilderBool
      request run with ⟨it, go, found⟩ | ⟨i, it, b, h, go, entry, same, found⟩
  · have found' : findBuilderByPubkey v.abs gloas (builderExitRequest request).pubkey = none := found
    simp only [go, found', lh]
    exact .ok ⟨_, rfl⟩
  · have found' : findBuilderByPubkey v.abs gloas (builderExitRequest request).pubkey = some ⟨i.val, h⟩ := found
    simp only [go, found', lh,
      state_processing.per_block_processing.process_operations.process_builder_exit_request.closure_1.Insts.CoreOpsFunctionFnOnceTupleUsizeU64.call_once]
    have value : (UScalar.cast .U64 i).val = i.val := Hashing.cast_u64_val setting.h64 i
    rw [place_u64 setting i]
    generalize UScalar.cast .U64 i = j at value
    rw [← value] at entry
    obtain ⟨get, -⟩ := get_builder_ok setting v gloas j
    rw [entry] at get
    rcases is_active_builder_corr setting v gloas j with ⟨_, _, active, active', x, rfl, rfl⟩ | ⟨_, _, active, active', e, rfl⟩
    · cases x with
      | false => simp only [active, active', lh, Bool.false_eq_true, ↓reduceIte]; exact .ok ⟨_, rfl⟩
      | true =>
        simp only [active, active', get, address_ne_eq, lh, ↓reduceIte]
        have there : (v.abs.builders gloas).data[(⟨i.val, h⟩ : Fin _)].executionAddress = bytes b.execution_address :=
          congrArg Builder.executionAddress same
        rw [there, show (builderExitRequest request).sourceAddress = bytes request.source_address from rfl]
        by_cases address : bytes (k := 20) b.execution_address (by simp) = bytes request.source_address (by simp)
        · rw [ite_eq_right (not_not.mpr address), ite_eq_left address]
          rcases get_pending_balance_to_withdraw_for_builder_corr setting v gloas j with
            ⟨_, owed, owes, owes', x, rfl, rfl⟩ | ⟨_, _, owes, owes', e, rfl⟩
          · simp only [owes, owes', lh]
            by_cases zero : u64 x = 0
            · have zero' : x = 0#u64 := by rw [← u64_eq_iff, zero]; rfl
              rw [ite_eq_right (by simp [zero']), ite_eq_left zero]
              rcases initiate_builder_exit_corr setting v gloas j (fun b' entry' => by
                  rw [entry] at entry'; cases entry'; exact active_builder_staying setting v gloas j entry active') with
                ⟨_, _, exit, exit', _, w, rfl, rfl, builders, rfl⟩ | ⟨⟨_, s⟩, _, exit, exit', e, rfl⟩
              · simp only [exit, exit', lh]
                exact .ok ⟨_, rfl⟩
              · simp only [exit, exit', lh]
                exact .err
            · have positive : x ≠ 0#u64 := fun h => zero (by rw [h]; rfl)
              rw [ite_eq_left (by simp [positive]), ite_eq_right zero]
              exact .ok ⟨_, rfl⟩
          · simp only [owes, owes', lh]
            exact .err
        · rw [ite_eq_left address, ite_eq_right address]
          exact .ok ⟨_, rfl⟩
    · simp only [active, active', lh]
      exact .err

theorem process_builder_exit_requests_corr (setting : Setting spec config) (v : View .gloas)
    (ready : RequestsReady v) (gloas : .glamsterdam ≤ Live.gloas.fork)
    (requests : Slice types.builder.builder_exit_request.BuilderExitRequest) :
    StepCorr
      (state_processing.per_block_processing.process_operations.process_builder_exit_requests v.state requests spec)
      ((requests.val.map builderExitRequest).toArray.foldlM (processBuilderExitRequest config · gloas ·) v.abs)
      (fun _ w => RequestsKeep v w ∧ ∃ builders, w = { v with extra := { v.extra with builders := builders } }) := by
  have run : state_processing.per_block_processing.process_operations.process_builder_exit_requests v.state requests spec =
      loop (fun (it, s) =>
        state_processing.per_block_processing.process_operations.process_builder_exit_requests_loop.body spec it s)
        (⟨requests, 0⟩, v.state) := by
    simp only [state_processing.per_block_processing.process_operations.process_builder_exit_requests,
      state_processing.per_block_processing.process_operations.process_builder_exit_requests_loop, into_iter_eq, lh]
  rw [run]
  refine (slice_steps_corr (f := .gloas) builderExitRequest
    (body := state_processing.per_block_processing.process_operations.process_builder_exit_requests_loop.body spec)
    (fun s request =>
      state_processing.per_block_processing.process_operations.process_builder_exit_request s request spec)
    (Inv := fun _ w => ∃ builders, w = { v with extra := { v.extra with builders := builders } })
    ?_ ?_ ?_ requests v ⟨_, rfl⟩).mono ?_ (fun _ h => h)
  · intro it s empty
    simp only [state_processing.per_block_processing.process_operations.process_builder_exit_requests_loop.body,
      slice_next_nil empty, lh]
  · intro it it' s x next
    simp only [state_processing.per_block_processing.process_operations.process_builder_exit_requests_loop.body,
      next, lh]
    refine congrArg _ (funext fun ⟨r, s'⟩ => ?_)
    cases r <;> simp only [lh]
  · rintro x xs _ ⟨builders, rfl⟩
    exact (process_builder_exit_request_corr setting _ gloas x).mono (by
      rintro _ _ ⟨u, w, rfl, rfl, builders', rfl⟩; exact ⟨u, _, rfl, rfl, builders', rfl⟩) (fun _ h => h)
  · rintro _ _ ⟨x, w, rfl, rfl, builders, rfl⟩
    exact ⟨x, _, rfl, rfl, .with_builders ready _, builders, rfl⟩

end LeanLh.Refines
