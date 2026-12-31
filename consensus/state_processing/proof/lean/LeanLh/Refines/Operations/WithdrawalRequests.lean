module

public import LeanLh.Refines.Operations.Keys
public import LeanLh.Refines.Operations.Addresses
public import LeanLh.Refines.Operations.Iterators
public import LeanLh.Refines.Registry.Compounding
public import LeanLh.Refines.Withdrawals.Predicates

/-!
# Withdrawal requests

A request of the address of an active validator starts its exit, or queues a partial withdrawal.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry Operations

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Operations

/-- Two branches that both go on with the same rest are one test. -/
theorem skip_ite {α : Type} (A B : Prop) [Decidable A] [Decidable B] (more stop : α) :
    (if A then if B then more else stop else more) = if A ∧ ¬ B then stop else more := by
  by_cases a : A <;> by_cases b : B <;> simp [a, b]

/-- The address of a request is the one in the credentials of the validator. -/
theorem from_address_eq (x : types.validator.validator.Validator) (source : alloy_primitives.bits.address.Address)
    (named : hasExecutionWithdrawalCredential (validator x) = true) :
    decide ((Withdrawals.addressOf x).val = source.val) =
      (credentialAddress (validator x).withdrawalCredentials == (bytes source : Vector UInt8 20)) := by
  rw [Bool.eq_iff_iff, decide_eq_true_eq, beq_iff_eq, ← Withdrawals.addressOf_bytes]
  exact ⟨fun h => by rw [Std.Array.ext _ _ h], fun h => by rw [Registry.bytes_injective h]⟩

theorem cast_index (h64 : System.Platform.numBits = 64) (i : Usize) : u64 (UScalar.cast .U64 i) = index i :=
  UInt64.toNat_inj.mp (by rw [index_toNat h64]; exact Hashing.cast_u64_val h64 i)

/-- The code takes the two parts of the kept balance away one by one. -/
theorem excess_eq {least p kept balance : UInt64} (sum : addChecked least p = .ok kept) (more : kept < balance) :
    ∃ a, subChecked balance least = .ok a ∧ subChecked a p = .ok (balance - kept) := by
  have sum := (addChecked_ok_iff.mp sum)
  have more : kept.toNat < balance.toNat := more
  have first : (balance - least).toNat = balance.toNat - least.toNat := UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by omega))
  have all : (balance - kept).toNat = balance.toNat - kept.toNat := UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by omega))
  exact ⟨balance - least, subChecked_ok_iff.mpr ⟨by omega, first⟩, subChecked_ok_iff.mpr ⟨by omega, by omega⟩⟩

/-- A new entry of the queue of partial withdrawals. The limit holds in the state, so Lighthouse has room for it. -/
theorem push_partial (h64 : System.Platform.numBits = 64) (v : View f) (electra : .pectra ≤ f.fork)
    (fit : QueuesFit v.abs electra) (p : types.withdrawal.pending_partial_withdrawal.PendingPartialWithdrawal) :
    (∃ ys, v.pending_partial_withdrawals.push p = (.Ok (), ys) ∧
      appendWithinLimit (v.abs.pendingPartialWithdrawals electra) (pendingPartialWithdrawal p) =
        .ok (View.vals pendingPartialWithdrawal ys)) ∨
    (∃ e err, v.pending_partial_withdrawals.push p = (.Err e, v.pending_partial_withdrawals) ∧
      appendWithinLimit (v.abs.pendingPartialWithdrawals electra) (pendingPartialWithdrawal p) = .error err) := by
  have small : v.pending_partial_withdrawals.vals.length ≤ 2 ^ 27 := by
    have := fit.1
    rw [View.abs_pending_partial_withdrawals] at this
    simpa using this
  rw [View.abs_pending_partial_withdrawals]
  rcases push_append h64 (by decide) pendingPartialWithdrawal v.pending_partial_withdrawals p (fun _ => by omega) with
    ⟨ys, run, -, spec⟩ | ⟨e, run, spec⟩
  · exact .inl ⟨ys, run, spec⟩
  · exact .inr ⟨e, _, run, spec⟩

/-- What one withdrawal request can change. -/
def WithdrawalKeep (v w : View f) : Prop :=
  (∃ validators exit_cache left epoch partials,
    w = { v with
      validators, exit_cache, exit_balance_to_consume := left, earliest_exit_epoch := epoch,
      pending_partial_withdrawals := partials }) ∧ RegistryReady w

theorem WithdrawalKeep.refl {v : View f} (ready : RegistryReady v) : WithdrawalKeep v v := ⟨⟨_, _, _, _, _, rfl⟩, ready⟩

theorem withdrawal_request_core (setting : Setting spec config)
    (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0) (v : View f) (ready : RequestsReady v)
    (electra : .pectra ≤ f.fork) (it it' : core.slice.iter.Iter types.withdrawal.withdrawal_request.WithdrawalRequest)
    (request : types.withdrawal.withdrawal_request.WithdrawalRequest)
    (next : core.slice.iter.IteratorSliceIter.next it = ok (some request, it')) :
    RoundCorr it'
      (state_processing.per_block_processing.process_operations.process_withdrawal_requests_loop.body spec it v.state)
      (processWithdrawalRequest config v.abs electra (withdrawalRequest request)) (WithdrawalKeep v) := by
  have h64 := setting.h64
  have full : request.amount = spec.full_exit_request_amount ↔ u64 request.amount = FULL_EXIT_REQUEST_AMOUNT := by
    rw [← setting.fits.full_exit_request_amount, u64_eq_iff]
  have limit : v.pending_partial_withdrawals.len = 134217728#usize ↔ v.pending_partial_withdrawals.vals.length = 134217728 := by
    rw [← len_val]; exact ⟨fun h => by rw [h]; rfl, fun h => usize_ext h⟩
  obtain ⟨now, is_now, value⟩ : ∃ now, v.currentEpoch = now ∧ getCurrentEpoch v.abs = u64 now :=
    ⟨_, rfl, (u64_currentEpoch v).symm⟩
  simp only [state_processing.per_block_processing.process_operations.process_withdrawal_requests_loop.body, next,
    current_epoch_eq, is_now, processWithdrawalRequest, canRequestWithdrawal, value]
  simp only [lh, skip_ite]
  by_cases skip : v.pending_partial_withdrawals.vals.length = 134217728 ∧ ¬ u64 request.amount = FULL_EXIT_REQUEST_AMOUNT
  · rw [ite_eq_left ⟨limit.mpr skip.1, fun h => skip.2 (full.mp h)⟩, ite_eq_left]
    · exact .ok (WithdrawalKeep.refl ready.registry)
    · have small : (v.abs.pendingPartialWithdrawals electra).data.size = v.pending_partial_withdrawals.vals.length := by
        simp [View.abs_pending_partial_withdrawals]
      rw [small, show Preset.mainnet.PENDING_PARTIAL_WITHDRAWALS_LIMIT.toNat = 134217728 from rfl, skip.1]
      simp [withdrawalRequest, skip.2]
  · rw [ite_eq_right fun h => skip ⟨limit.mp h.1, fun h' => h.2 (full.mpr h')⟩, ite_eq_right]
    · rcases find_validator ready request.validator_pubkey with ⟨get, found⟩ | ⟨i, x, h, get, entry, at_, found⟩
      · have found' : findValidatorByPubkey v.abs (withdrawalRequest request).validatorPubkey = none := found
        simp only [get, found', lh]
        exact .ok (WithdrawalKeep.refl ready.registry)
      · have found' : findValidatorByPubkey v.abs (withdrawalRequest request).validatorPubkey = some ⟨i.val, h⟩ := found
        have there : v.abs.validators.data[(⟨i.val, h⟩ : Fin _)] = validator x := at_
        simp only [get, found', lh, entry]
        rw [place_index h64]
        simp only [lh]
        rw [there]
        cases named : hasExecutionWithdrawalCredential (validator x) with
        | false =>
          simp only [has_execution_withdrawal_credential_eq setting, Withdrawals.get_address_eq setting, named, lh,
            Bool.false_and, Bool.false_eq_true, ↓reduceIte]
          exact .ok (WithdrawalKeep.refl ready.registry)
        | true =>
          simp only [has_execution_withdrawal_credential_eq setting, Withdrawals.get_address_eq setting, named, lh,
            Bool.true_and, ↓reduceIte, core.option.Option.unwrap_or,
            state_processing.per_block_processing.process_operations.process_withdrawal_requests.closure.Insts.CoreOpsFunctionFnOnceTupleAddressBool.call_once,
            alloy_primitives.bits.address.Address.Insts.CoreCmpPartialEqAddress.eq, from_address_eq x request.source_address named]
          rw [show (withdrawalRequest request).sourceAddress = bytes request.source_address from rfl]
          cases credentialAddress (validator x).withdrawalCredentials == bytes request.source_address with
          | false =>
            simp only [lh, Bool.false_eq_true, ↓reduceIte]
            exact .ok (WithdrawalKeep.refl ready.registry)
          | true =>
            simp only [↓reduceIte, setting.fits.far_future_epoch, setting.fits.shard_committee_period]
            by_cases active : isActiveValidator (validator x) (u64 now) = true ∧ ¬ u64 x.exit_epoch ≠ FAR_FUTURE_EPOCH
            · rw [ite_eq_left active, ite_eq_right (c := (_ : Bool) = true) (by
                rw [active.1]; simpa [validator] using active.2)]
              rw [show (validator x).activationEpoch = u64 x.activation_epoch from rfl]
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
                · rw [ite_eq_left early, ite_eq_right (by simpa using early)]
                  exact .ok (WithdrawalKeep.refl ready.registry)
                · rw [ite_eq_right early, ite_eq_left (by simpa using early)]
                  rcases get_pending_balance_to_withdraw_corr setting v i with
                    ⟨_, _, owed, owed', p, rfl, rfl⟩ | ⟨_, _, owed, owed', e, rfl⟩
                  · simp only [owed, owed', lh]
                    rw [show (withdrawalRequest request).amount = u64 request.amount from rfl]
                    by_cases all : u64 request.amount = FULL_EXIT_REQUEST_AMOUNT
                    · rw [ite_eq_left (full.mpr all), ite_eq_left (beq_iff_eq.mpr all)]
                      by_cases none_waits : u64 p = 0
                      · rw [ite_eq_left (by rw [← u64_eq_iff, none_waits]; rfl), ite_eq_left none_waits]
                        rcases initiate_validator_exit_corr setting delay v ready.registry i with
                          ⟨_, _, exit, exit', _, w, rfl, rfl, ⟨_, _, _, _, rfl⟩, ready'⟩ | ⟨⟨_, s⟩, _, exit, exit', e, rfl⟩
                        · simp only [exit, exit', lh]
                          exact .ok ⟨⟨_, _, _, _, _, rfl⟩, ready'⟩
                        · simp only [exit, exit', lh]
                          exact .err
                      · rw [ite_eq_right (by rw [← u64_eq_iff]; exact none_waits), ite_eq_right none_waits]
                        exact .ok (WithdrawalKeep.refl ready.registry)
                    · rw [ite_eq_right fun h => all (full.mp h), ite_eq_right fun h => all (beq_iff_eq.mp h)]
                      simp only [requestPartialWithdrawal, getBalance_abs h64, Withdrawals.get_balance_eq,
                        lh, setting.fits.min_activation_balance]
                      cases held : v.balances.vals[i.val]? with
                      | none =>
                        simp only [lh]
                        exact .err
                      | some balance =>
                        cases sum : addChecked Preset.mainnet.MIN_ACTIVATION_BALANCE (u64 p) with
                        | error e =>
                          obtain ⟨e', failed⟩ := checked_error e
                          simp only [failed, lh]
                          exact .err
                        | ok total =>
                          obtain ⟨kept, rfl⟩ : ∃ k : U64, u64 k = total := ⟨toU64 total, u64_toU64 total⟩
                          have sum' : checked (.ok (u64 kept)) = .Ok kept := congrArg _ (toU64_u64 kept)
                          simp only [sum', has_compounding_withdrawal_credential_eq setting, lh]
                          rw [show (validator x).effectiveBalance = u64 x.effective_balance from rfl]
                          by_cases takes : hasCompoundingWithdrawalCredential (validator x) = true ∧
                              Preset.mainnet.MIN_ACTIVATION_BALANCE ≤ u64 x.effective_balance ∧ u64 kept < u64 balance
                          · obtain ⟨a, one, two⟩ := excess_eq sum takes.2.2
                            have least : x.effective_balance ≥ spec.min_activation_balance := by
                              have := takes.2.1
                              rw [← setting.fits.min_activation_balance] at this
                              exact this
                            have above : balance > kept := takes.2.2
                            rw [ite_eq_left takes.1, ite_eq_left least, ite_eq_left above, ite_eq_left (by simp [takes])]
                            simp only [one, two, lh, u64_toU64, setting.fits.min_validator_withdrawability_delay]
                            have churn := compute_exit_epoch_and_update_churn_corr setting v ready.registry
                              (toU64 (min (u64 balance - u64 kept) (u64 request.amount)))
                            rw [u64_toU64] at churn
                            rcases churn with ⟨_, _, run, run', epoch, left, rfl, rfl, ready'⟩ | ⟨⟨_, s⟩, _, run, run', e, rfl⟩
                            · simp only [run, run', lh]
                              cases later : addChecked (u64 epoch) config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY with
                              | error e =>
                                obtain ⟨e', failed⟩ := checked_error e
                                simp only [failed, lh]
                                exact .err
                              | ok after =>
                                simp only [lh]
                                have fit := (queuesFit_congr (v := v) (w := { v with
                                  exit_balance_to_consume := left, earliest_exit_epoch := epoch }) rfl rfl
                                  (ready.queues electra))
                                have new := push_partial h64 { v with
                                  exit_balance_to_consume := left, earliest_exit_epoch := epoch } electra fit
                                  ⟨UScalar.cast .U64 i, toU64 (min (u64 balance - u64 kept) (u64 request.amount)), toU64 after⟩
                                rw [show pendingPartialWithdrawal ⟨UScalar.cast .U64 i,
                                    toU64 (min (u64 balance - u64 kept) (u64 request.amount)), toU64 after⟩ =
                                  ⟨index i, min (u64 balance - u64 kept) (u64 request.amount), after⟩ by
                                    simp only [pendingPartialWithdrawal, u64_toU64, cast_index h64]] at new
                                rcases new with ⟨ys, push, push'⟩ | ⟨e, err, push, push'⟩
                                · simp only [push, push', lh, okOr_ok, View.ofMut134217728_mutOf]
                                  rw [← View.abs_with_pending_partial_withdrawals { v with
                                    exit_balance_to_consume := left, earliest_exit_epoch := epoch } ys]
                                  exact .ok ⟨⟨_, _, _, _, _, rfl⟩, ready'.with_pending_partial_withdrawals ys⟩
                                · simp only [push, push', lh, BlockProcessingError.From_milhouse_error_Error,
                                    BlockProcessingError.From_milhouse_error_Error.BlockProcessingError.From_milhouse_error_Error.from]
                                  exact .err
                            · simp only [run, run', lh]
                              exact .err
                          · have no : (hasCompoundingWithdrawalCredential (validator x) &&
                                decide (Preset.mainnet.MIN_ACTIVATION_BALANCE ≤ u64 x.effective_balance) &&
                                decide (u64 kept < u64 balance)) = false := by
                              refine Bool.eq_false_iff.mpr fun yes => takes ?_
                              simpa only [Bool.and_eq_true, decide_eq_true_eq, and_assoc] using yes
                            simp only [no, Bool.false_eq_true, ↓reduceIte]
                            split
                            · rename_i compounding
                              split
                              · rename_i least
                                split
                                · rename_i above
                                  refine absurd ⟨compounding, ?_, above⟩ takes
                                  rw [← setting.fits.min_activation_balance]
                                  exact least
                                · exact .ok (WithdrawalKeep.refl ready.registry)
                              · exact .ok (WithdrawalKeep.refl ready.registry)
                            · exact .ok (WithdrawalKeep.refl ready.registry)
                  · simp only [owed, owed', lh]
                    exact .err
            · rw [ite_eq_right active, ite_eq_left (c := (_ : Bool) = true) (by
                simpa [validator, Decidable.or_iff_not_imp_left] using not_and.mp active)]
              simp only [lh, Bool.false_eq_true, ↓reduceIte]
              exact .ok (WithdrawalKeep.refl ready.registry)
    · have small : (v.abs.pendingPartialWithdrawals electra).data.size = v.pending_partial_withdrawals.vals.length := by
        simp [View.abs_pending_partial_withdrawals]
      rw [small, show Preset.mainnet.PENDING_PARTIAL_WITHDRAWALS_LIMIT.toNat = 134217728 from rfl]
      simpa [withdrawalRequest] using fun h => not_and.mp skip h

/-- One round of the loop, with everything that the requests keep. -/
theorem withdrawal_request_round (setting : Setting spec config)
    (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0) (v : View f) (ready : RequestsReady v)
    (electra : .pectra ≤ f.fork) (it it' : core.slice.iter.Iter types.withdrawal.withdrawal_request.WithdrawalRequest)
    (request : types.withdrawal.withdrawal_request.WithdrawalRequest)
    (next : core.slice.iter.IteratorSliceIter.next it = ok (some request, it')) :
    RoundCorr it' (state_processing.per_block_processing.process_operations.process_withdrawal_requests_loop.body spec it v.state)
      (processWithdrawalRequest config v.abs electra (withdrawalRequest request))
      (fun w => RequestsKeep v w ∧ w.pending_deposits = v.pending_deposits) := by
  refine (withdrawal_request_core setting delay v ready electra it it' request next).with_spec ?_
  rintro w accepted ⟨⟨validators, exits, left, epoch, partials, rfl⟩, registry⟩
  exact ⟨.of_spec ready ⟨_, _, _, _, _, _, _, _, _, _, rfl⟩ registry (.withdrawalRequest accepted)
    fun electra => queuesFit_withdrawalRequest accepted (ready.queues electra), rfl⟩

end Operations

open Operations

theorem process_withdrawal_requests_corr (setting : Setting spec config)
    (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0) (v : View f) (ready : RequestsReady v)
    (electra : .pectra ≤ f.fork) (requests : Slice types.withdrawal.withdrawal_request.WithdrawalRequest) :
    StepCorr (state_processing.per_block_processing.process_operations.process_withdrawal_requests v.state requests spec)
      ((requests.val.map withdrawalRequest).toArray.foldlM (processWithdrawalRequest config · electra ·) v.abs)
      (fun _ w => RequestsKeep v w ∧ w.pending_deposits = v.pending_deposits) := by
  have run : state_processing.per_block_processing.process_operations.process_withdrawal_requests v.state requests spec =
      loop (fun (it, s) =>
        state_processing.per_block_processing.process_operations.process_withdrawal_requests_loop.body spec it s)
        (⟨requests, 0⟩, v.state) := by
    simp only [state_processing.per_block_processing.process_operations.process_withdrawal_requests,
      state_processing.per_block_processing.process_operations.process_withdrawal_requests_loop, into_iter_eq, lh]
  rw [run]
  refine slice_rounds_corr withdrawalRequest
    (fun _ w => RequestsKeep v w ∧ w.pending_deposits = v.pending_deposits) ?_ ?_ requests v ⟨.refl ready, rfl⟩
  · intro it s empty
    simp only [state_processing.per_block_processing.process_operations.process_withdrawal_requests_loop.body,
      slice_next_nil empty, lh]
  · rintro it it' x xs w next ⟨keep, same⟩
    refine (withdrawal_request_round setting delay w keep.ready electra it it' x next).mono ?_ (fun _ h => h)
    rintro _ _ ⟨u, rfl, rfl, keep', same'⟩
    exact ⟨u, rfl, rfl, keep.trans keep', same'.trans same⟩

end LeanLh.Refines
