module

public import LeanLh.Refines.Operations.Switches
public import LeanLh.Refines.Operations.WithdrawalRequests
public import LeanLh.Refines.Registry.Compounding

/-!
# Consolidation requests
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry Operations

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Operations

/-- What one consolidation request can change. -/
def ConsolidationKeep (v w : View f) : Prop :=
  (∃ validators balances left epoch deposits consolidations, w = { v with
    validators := validators, balances := balances, consolidation_balance_to_consume := left,
    earliest_consolidation_epoch := epoch, pending_deposits := deposits, pending_consolidations := consolidations }) ∧
  RegistryReady w

theorem ConsolidationKeep.refl {v : View f} (ready : RegistryReady v) : ConsolidationKeep v v :=
  ⟨⟨_, _, _, _, _, _, rfl⟩, ready⟩

theorem consolidation_request_core (setting : Setting spec config)
    (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0) (v : View f) (ready : RequestsReady v)
    (electra : .pectra ≤ f.fork) (request : types.consolidation.consolidation_request.ConsolidationRequest)
    (room : f = .gloas → v.pending_deposits.vals.length < 2 ^ 63) :
    StepCorr (state_processing.per_block_processing.process_operations.process_consolidation_request v.state request spec)
      (processConsolidationRequest config v.abs electra (consolidationRequest request))
      (fun _ w => ConsolidationKeep v w) := by
  have h64 := setting.h64
  have still : StepCorr (ok (core.result.Result.Ok (), v.state) :
        Result (core.result.Result Unit state_processing.per_block_processing.errors.BlockProcessingError × _))
      (.ok v.abs : Except TransitionError _) (fun _ w => ConsolidationKeep v w) := .ok (.refl ready.registry)
  obtain ⟨now, is_now, value⟩ : ∃ now, v.currentEpoch = now ∧ getCurrentEpoch v.abs = u64 now :=
    ⟨_, rfl, (u64_currentEpoch v).symm⟩
  simp only [state_processing.per_block_processing.process_operations.process_consolidation_request,
    is_valid_switch_ok setting v ready, switches, processConsolidationRequest,
    show (consolidationRequest request).sourcePubkey = pubkey request.source_pubkey from rfl,
    show (consolidationRequest request).targetPubkey = pubkey request.target_pubkey from rfl]
  cases same : (pubkey request.source_pubkey == pubkey request.target_pubkey) with
  | true =>
    have equal : request.source_pubkey.bytes.val = request.target_pubkey.bytes.val :=
      of_decide_eq_true ((key_eq _ _).trans same)
    simp only [Bool.true_and, lh, ↓reduceIte]
    rcases find_validator ready request.source_pubkey with ⟨get, found⟩ | ⟨i, x, h, get, entry, at_, found⟩
    · simp only [found, lh, bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreCmpPartialEqGenericPublicKeyBytes.eq,
        equal, Bool.false_eq_true, ↓reduceIte]
      exact still
    · have there : v.abs.validators.data[(⟨i.val, h⟩ : Fin _)] = validator x := at_
      simp only [found, get, lh]
      rw [place_index h64]
      simp only [lh]
      rw [there]
      cases valid : isValidSwitchToCompoundingRequest v.abs (consolidationRequest request) (validator x) with
      | false =>
        simp only [lh, bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreCmpPartialEqGenericPublicKeyBytes.eq,
          equal, Bool.false_eq_true, ↓reduceIte]
        exact still
      | true =>
        simp only [lh, ↓reduceIte]
        rcases switch_to_compounding_validator_corr setting v ready.registry i room with
          ⟨_, _, run, run', _, w, rfl, rfl, ⟨_, _, _, rfl⟩, ready'⟩ | ⟨⟨_, s⟩, _, run, run', e, rfl⟩
        · simp only [run, run', lh]
          exact .ok ⟨⟨_, _, _, _, _, _, rfl⟩, ready'⟩
        · simp only [run, run', lh]
          exact .err
  | false =>
    have other : ¬ request.source_pubkey.bytes.val = request.target_pubkey.bytes.val :=
      of_decide_eq_false ((key_eq _ _).trans same)
    simp only [current_epoch_eq, is_now, value]
    simp only [Bool.false_and, lh, Bool.false_eq_true, ↓reduceIte,
      bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreCmpPartialEqGenericPublicKeyBytes.eq, other, decide_false,
      typenum.uint.Unsigned.to_usize.U131072_U0]
    have limit : v.pending_consolidations.len = (2 * 131072 + 0)#usize ↔ v.pending_consolidations.vals.length = 262144 := by
      refine ⟨fun h => ?_, fun h => usize_ext ((len_val _).trans h)⟩
      rw [← len_val, h]
      rfl
    have full : ((v.abs.pendingConsolidations electra).data.size == Preset.mainnet.PENDING_CONSOLIDATIONS_LIMIT.toNat) =
        decide (v.pending_consolidations.vals.length = 262144) := by
      rw [View.abs_pending_consolidations_data, show Preset.mainnet.PENDING_CONSOLIDATIONS_LIMIT.toNat = 262144 from rfl]
      simp [Bool.beq_eq_decide_eq]
    rw [full]
    by_cases at_limit : v.pending_consolidations.vals.length = 262144
    · rw [ite_eq_left (limit.mpr at_limit), ite_eq_left (by simpa using at_limit)]
      exact still
    rw [ite_eq_right (fun h => at_limit (limit.mp h)), ite_eq_right (by simpa using at_limit)]
    rcases get_consolidation_churn_limit_corr setting v ready.registry.caches ready.registry.total with
      ⟨_, _, churn, churn', c, rfl, rfl⟩ | ⟨_, _, churn, churn', e, rfl⟩
    swap
    · simp only [churn, churn', lh]
      exact .err
    simp only [churn, churn', lh]
    by_cases low : u64 c ≤ Preset.mainnet.MIN_ACTIVATION_BALANCE
    · have low' : c ≤ spec.min_activation_balance := by
        rw [← setting.fits.min_activation_balance] at low
        exact low
      rw [ite_eq_left low', ite_eq_left low]
      exact still
    have low' : ¬ c ≤ spec.min_activation_balance := by
      rw [← setting.fits.min_activation_balance] at low
      exact low
    rw [ite_eq_right low', ite_eq_right low]
    rcases find_validator ready request.source_pubkey with ⟨get, found⟩ | ⟨i, x, h, get, entry, at_, found⟩
    · simp only [get, found, lh]
      exact still
    rcases find_validator ready request.target_pubkey with ⟨get2, found2⟩ | ⟨j, y, h2, get2, entry2, at2, found2⟩
    · simp only [get, found, get2, found2, lh]
      exact still
    have there : v.abs.validators.data[(⟨i.val, h⟩ : Fin _)] = validator x := at_
    have there2 : v.abs.validators.data[(⟨j.val, h2⟩ : Fin _)] = validator y := at2
    simp only [get, found, get2, found2, lh, entry, entry2]
    rw [place_index h64, place_index h64]
    simp only [lh]
    rw [there, there2]
    simp only [Withdrawals.get_address_eq setting, has_compounding_withdrawal_credential_eq setting, lh,
      setting.fits.far_future_epoch, setting.fits.shard_committee_period,
      show (consolidationRequest request).sourceAddress = bytes request.source_address from rfl,
      show ∀ x, (validator x).exitEpoch = u64 x.exit_epoch from fun _ => rfl,
      show ∀ x, (validator x).activationEpoch = u64 x.activation_epoch from fun _ => rfl]
    cases named : hasExecutionWithdrawalCredential (validator x) with
    | false =>
      simp only [Bool.false_and, lh, Bool.false_eq_true, ↓reduceIte]
      exact still
    | true =>
      simp only [Bool.true_and, lh, ↓reduceIte, address_ne_eq, Withdrawals.addressOf_bytes, beq_iff_eq]
      by_cases sender : credentialAddress (validator x).withdrawalCredentials = bytes (k := 20) request.source_address
      swap
      · simp only [sender, ne_eq, not_false_eq_true, ↓reduceIte]
        exact still
      simp only [sender, ne_eq, not_true_eq_false, ↓reduceIte]
      cases compounding : hasCompoundingWithdrawalCredential (validator y) with
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte]
        exact still
      | true =>
        simp only [↓reduceIte]
        cases active : isActiveValidator (validator x) (u64 now) with
        | false =>
          simp only [Bool.false_and, Bool.false_eq_true, ↓reduceIte]
          exact still
        | true =>
          cases active2 : isActiveValidator (validator y) (u64 now) with
          | false =>
            simp only [Bool.true_and, Bool.false_eq_true, ↓reduceIte]
            exact still
          | true =>
            simp only [Bool.true_and, ↓reduceIte, Bool.and_eq_true, beq_iff_eq]
            by_cases far : u64 x.exit_epoch = FAR_FUTURE_EPOCH
            swap
            · simp only [far, not_false_eq_true, ↓reduceIte, false_and]
              exact still
            by_cases far2 : u64 y.exit_epoch = FAR_FUTURE_EPOCH
            swap
            · simp only [far, far2, not_false_eq_true, not_true_eq_false, ↓reduceIte, and_false]
              exact still
            simp only [far, far2, not_true_eq_false, ↓reduceIte, and_self]
            cases served : addChecked (u64 x.activation_epoch) config.SHARD_COMMITTEE_PERIOD with
            | error e =>
              obtain ⟨e', failed⟩ := checked_error e
              simp only [failed, lh]
              exact .err
            | ok sum =>
              obtain ⟨eligible, rfl⟩ : ∃ e : U64, u64 e = sum := ⟨toU64 sum, u64_toU64 sum⟩
              have served' : checked (.ok (u64 eligible)) = .Ok eligible := congrArg _ (toU64_u64 eligible)
              simp only [served', lh]
              by_cases early : u64 now < u64 eligible
              · rw [ite_eq_left early, ite_eq_left early]
                exact still
              rw [ite_eq_right early, ite_eq_right early]
              rcases get_pending_balance_to_withdraw_corr setting v i with
                ⟨_, _, owed, owed', p, rfl, rfl⟩ | ⟨_, _, owed, owed', e, rfl⟩
              swap
              · simp only [owed, owed', lh]
                exact .err
              simp only [owed, owed', lh]
              by_cases waits : 0 < u64 p
              · rw [ite_eq_left (show p > 0#u64 from waits), ite_eq_left waits]
                exact still
              rw [ite_eq_right (show ¬ p > 0#u64 from waits), ite_eq_right waits]
              simp only [queueConsolidation, show (validator x).effectiveBalance = u64 x.effective_balance from rfl]
              rcases (compute_consolidation_epoch_and_update_churn_corr setting v ready.registry x.effective_balance).keep_spec with
                ⟨_, _, run, run', ⟨epoch, left, rfl, rfl, ready'⟩, computed⟩ | ⟨⟨_, s⟩, _, run, run', e, rfl⟩
              swap
              · simp only [run, run', lh]
                exact .err
              simp only [run, run', lh, entry, setting.fits.min_validator_withdrawability_delay]
              have later := consolidation_epoch_le computed
              cases after : addChecked (u64 epoch) config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY with
              | error e =>
                obtain ⟨e', failed⟩ := checked_error e
                simp only [failed, lh]
                exact .err
              | ok sum =>
                obtain ⟨withdrawable, rfl⟩ : ∃ e : U64, u64 e = sum := ⟨toU64 sum, u64_toU64 sum⟩
                have after' : checked (.ok (u64 withdrawable)) = .Ok withdrawable := congrArg _ (toU64_u64 withdrawable)
                have inside : i.val < v.validators.vals.length := (List.getElem?_eq_some_iff.mp entry).1
                have write := Registry.setValidator_abs h64 ({ v with
                  consolidation_balance_to_consume := left, earliest_consolidation_epoch := epoch } : View f)
                  i (Registry.leaving x epoch withdrawable) inside
                have ready2 := leaving_ready (v := { v with
                  consolidation_balance_to_consume := left, earliest_consolidation_epoch := epoch }) entry far ready'
                  epoch withdrawable (by simpa only [getCurrentEpoch, View.abs_slot] using later) (Registry.not_far delay after)
                have fit := queuesFit_congr (v := v) (w := { v with
                  consolidation_balance_to_consume := left, earliest_consolidation_epoch := epoch,
                  validators := setAt v.validators i.val (Registry.leaving x epoch withdrawable) }) rfl rfl (ready.queues electra)
                have new := push_consolidation h64 _ electra fit ⟨UScalar.cast .U64 i, UScalar.cast .U64 j⟩
                rw [show pendingConsolidation ⟨UScalar.cast .U64 i, UScalar.cast .U64 j⟩ = ⟨index i, index j⟩ by
                  simp only [pendingConsolidation, cast_index h64]] at new
                simp only [validator, View.setValidator] at write ⊢
                simp only [after', write, lh]
                rcases new with ⟨ys, push, push'⟩ | ⟨e, err, push, push'⟩
                · simp only [push, push', lh, okOr_ok, View.ofMut262144_mutOf]
                  rw [← View.abs_with_pending_consolidations { v with
                    consolidation_balance_to_consume := left, earliest_consolidation_epoch := epoch,
                    validators := setAt v.validators i.val (Registry.leaving x epoch withdrawable) } ys]
                  exact .ok ⟨⟨_, _, _, _, _, _, rfl⟩, ready2.with_pending_consolidations ys⟩
                · simp only [push, push', lh,
                    BlockProcessingError.From_milhouse_error_Error.BlockProcessingError.From_milhouse_error_Error.from]
                  exact .err

end Operations

open Operations

/-- One consolidation request. It adds at most one pending deposit. -/
theorem process_consolidation_request_corr (setting : Setting spec config)
    (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0) (v : View f) (ready : RequestsReady v)
    (electra : .pectra ≤ f.fork) (request : types.consolidation.consolidation_request.ConsolidationRequest)
    (room : f = .gloas → v.pending_deposits.vals.length < 2 ^ 63) :
    StepCorr (state_processing.per_block_processing.process_operations.process_consolidation_request v.state request spec)
      (processConsolidationRequest config v.abs electra (consolidationRequest request))
      (fun _ w => RequestsKeep v w ∧ w.pending_deposits.vals.length ≤ v.pending_deposits.vals.length + 1) := by
  refine (consolidation_request_core setting delay v ready electra request room).keep_spec.mono ?_ fun _ h => h
  rintro _ _ ⟨⟨_, w, rfl, rfl, ⟨validators, balances, left, epoch, deposits, consolidations, rfl⟩, registry⟩, accepted⟩
  have size := consolidation_deposits accepted
  simp only [View.abs_pending_deposits_data, List.size_toArray, List.length_map] at size
  exact ⟨_, _, rfl, rfl, .of_spec ready ⟨_, _, _, _, _, _, _, _, _, _, rfl⟩ registry (.consolidationRequest accepted)
    fun electra => queuesFit_consolidationRequest accepted (ready.queues electra), size⟩

/-- A switch to compounding credentials can add one pending deposit. -/
theorem process_consolidation_requests_corr (setting : Setting spec config)
    (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0) (v : View f) (ready : RequestsReady v)
    (electra : .pectra ≤ f.fork) (requests : Slice types.consolidation.consolidation_request.ConsolidationRequest)
    (room : f = .gloas → v.pending_deposits.vals.length + requests.val.length < 2 ^ 63) :
    StepCorr
      (state_processing.per_block_processing.process_operations.process_consolidation_requests v.state requests spec)
      ((requests.val.map consolidationRequest).toArray.foldlM (processConsolidationRequest config · electra ·) v.abs)
      (fun _ w => RequestsKeep v w) := by
  have run : state_processing.per_block_processing.process_operations.process_consolidation_requests v.state requests spec =
      loop (fun (it, s) =>
        state_processing.per_block_processing.process_operations.process_consolidation_requests_loop.body spec it s)
        (⟨requests, 0⟩, v.state) := by
    simp only [state_processing.per_block_processing.process_operations.process_consolidation_requests,
      state_processing.per_block_processing.process_operations.process_consolidation_requests_loop, into_iter_eq, lh]
  rw [run]
  refine (slice_steps_corr consolidationRequest
    (body := state_processing.per_block_processing.process_operations.process_consolidation_requests_loop.body spec)
    (fun s x => state_processing.per_block_processing.process_operations.process_consolidation_request s x spec)
    (fun xs w => RequestsKeep v w ∧ (f = .gloas → w.pending_deposits.vals.length + xs.length < 2 ^ 63))
    ?_ ?_ ?_ requests v ⟨.refl ready, room⟩).mono ?_ fun _ h => h
  · intro it s empty
    simp only [state_processing.per_block_processing.process_operations.process_consolidation_requests_loop.body,
      slice_next_nil empty, lh]
  · intro it it' s x next
    simp only [state_processing.per_block_processing.process_operations.process_consolidation_requests_loop.body, next, lh]
    refine congrArg _ (funext fun ⟨r, s'⟩ => ?_)
    cases r <;> simp only [lh]
  · rintro x xs w ⟨keep, small⟩
    simp only [List.length_cons] at small
    refine (process_consolidation_request_corr setting delay w keep.ready electra x fun gloas => ?_).mono ?_ fun _ h => h
    · have := small gloas
      omega
    · rintro _ _ ⟨_, u, rfl, rfl, keep', more⟩
      exact ⟨_, u, rfl, rfl, keep.trans keep', fun gloas => by have := small gloas; omega⟩
  · rintro _ _ ⟨x, w, rfl, rfl, keep, -⟩
    exact ⟨x, w, rfl, rfl, keep⟩

end LeanLh.Refines
