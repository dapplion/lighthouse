module

public import LeanLh.Refines.Operations.Basics
public import LeanLh.Refines.Operations.Keep

/-!
# Deposit requests

Each request adds one pending deposit at the current slot. From Fulu no start index is recorded.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Operations

/-- From Fulu a deposit request does not write the start index. -/
theorem recordDepositRequestsStart_live (t : BeaconState Preset.mainnet f.fork) (i : UInt64) :
    recordDepositRequestsStart t i = t := by
  have after : ¬ (Fork.pectra ≤ f.fork ∧ f.fork < Fork.fusaka) := by cases f <;> decide
  rw [recordDepositRequestsStart, dite_eq_right after]

@[lh] theorem signature_clone_eq (s) :
    bls.generic_signature_bytes.GenericSignatureBytes.Insts.CoreCloneClone.clone
      blst.min_pk.PublicKey.Insts.CoreCloneClone blst.min_pk.Signature.Insts.CoreCloneClone s = ok s := rfl

/-- A push on the pending deposits is `addPendingDeposit`. -/
theorem push_pending_deposit (setting : Setting spec config) (v : View f) (electra : .pectra ≤ f.fork)
    (d : types.deposit.pending_deposit.PendingDeposit) (room : f = .gloas → v.pending_deposits.vals.length < 2 ^ 63) :
    (∃ ys, v.pending_deposits.push d = (.Ok (), ys) ∧ ys.vals = v.pending_deposits.vals ++ [d] ∧
      addPendingDeposit v.abs electra (pendingDeposit d) = .ok (View.abs { v with pending_deposits := ys })) ∨
    (∃ e err, v.pending_deposits.push d = (.Err e, v.pending_deposits) ∧
      addPendingDeposit v.abs electra (pendingDeposit d) = .error err) := by
  have unfolded : addPendingDeposit v.abs electra (pendingDeposit d) =
      (appendWithinLimit (View.vals pendingDeposit v.pending_deposits) (pendingDeposit d)).bind fun pending =>
        .ok { v.abs with pendingDeposits := fun _ => pending } := by
    rw [addPendingDeposit, View.abs_pending_deposits]; rfl
  rcases push_append setting.h64 (by decide) pendingDeposit v.pending_deposits d room with
    ⟨ys, run, eq, spec⟩ | ⟨e, run, spec⟩
  · exact .inl ⟨ys, run, eq, by
      rw [unfolded, spec]; exact congrArg Except.ok (View.abs_with_pending_deposits v ys).symm⟩
  · exact .inr ⟨e, _, run, by rw [unfolded, spec]; rfl⟩

theorem deposit_request_step (setting : Setting spec config) (v : View f) (electra : .pectra ≤ f.fork)
    (it : core.slice.iter.Iter types.deposit.deposit_request.DepositRequest)
    (request : types.deposit.deposit_request.DepositRequest) (xs) (items : rest it = request :: xs)
    (room : f = .gloas → v.pending_deposits.vals.length < 2 ^ 63) :
    Corr (state_processing.per_block_processing.process_operations.process_deposit_requests_loop.body spec it v.state)
      (processDepositRequest v.abs electra (depositRequest request))
      (fun c t => ∃ it' w, c = .cont (it', View.state w) ∧ rest it' = xs ∧ w.abs = t ∧
        ∃ deposits, w = { v with pending_deposits := deposits } ∧
          deposits.vals.length = v.pending_deposits.vals.length + 1)
      (fun c => ∃ e s, c = .done (.Err e, s)) := by
  obtain ⟨it', next, items'⟩ := slice_next_cons items
  have spec_eq : processDepositRequest v.abs electra (depositRequest request) =
      liftAccessor (addPendingDeposit v.abs electra (pendingDeposit
        { pubkey := request.pubkey, withdrawal_credentials := request.withdrawal_credentials,
          amount := request.amount, signature := request.signature, slot := v.slot })) := by
    rw [processDepositRequest, recordDepositRequestsStart_live, View.abs_slot]; rfl
  rw [spec_eq]
  simp only [state_processing.per_block_processing.process_operations.process_deposit_requests_loop.body, next, lh,
    ↓reduceIte]
  rcases push_pending_deposit setting v electra
      { pubkey := request.pubkey, withdrawal_credentials := request.withdrawal_credentials,
        amount := request.amount, signature := request.signature, slot := v.slot } room with
    ⟨ys, run, eq, spec⟩ | ⟨e, err, run, spec⟩
  · simp only [run, spec, lh, okOr_ok, View.ofMut134217728_mutOf]
    exact .inl ⟨_, _, rfl, rfl, it', { v with pending_deposits := ys }, rfl, items', rfl, ys, rfl, by simp [eq]⟩
  · simp only [run, spec, lh, BlockProcessingError.From_milhouse_error_Error,
      BlockProcessingError.From_milhouse_error_Error.BlockProcessingError.From_milhouse_error_Error.from]
    exact .inr ⟨_, _, rfl, rfl, _, _, rfl⟩

end Operations

open Operations

/-- From Gloas the pending deposits have no limit in the spec, and Lighthouse stops at `usize::MAX`. -/
theorem process_deposit_requests_corr (setting : Setting spec config) (v : View f) (ready : RequestsReady v)
    (electra : .pectra ≤ f.fork) (requests : Slice types.deposit.deposit_request.DepositRequest)
    (room : f = .gloas → v.pending_deposits.vals.length + requests.val.length < 2 ^ 63) :
    StepCorr (state_processing.per_block_processing.process_operations.process_deposit_requests v.state requests spec)
      ((requests.val.map depositRequest).toArray.foldlM (processDepositRequest · electra ·) v.abs)
      (fun _ w => RequestsKeep v w ∧
        ∃ deposits, w = { v with pending_deposits := deposits } ∧
          deposits.vals.length = v.pending_deposits.vals.length + requests.val.length) := by
  have run : state_processing.per_block_processing.process_operations.process_deposit_requests v.state requests spec =
      loop (fun (it, s) =>
        state_processing.per_block_processing.process_operations.process_deposit_requests_loop.body spec it s)
        (⟨requests, 0⟩, v.state) := by
    simp only [state_processing.per_block_processing.process_operations.process_deposit_requests,
      state_processing.per_block_processing.process_operations.process_deposit_requests_loop, into_iter_eq, lh]
  rw [run]
  refine (slice_fold_corr (f := f) depositRequest
    (body := state_processing.per_block_processing.process_operations.process_deposit_requests_loop.body spec)
    (Inv := fun xs w => ∃ deposits, w = { v with pending_deposits := deposits } ∧
      deposits.vals.length + xs.length = v.pending_deposits.vals.length + requests.val.length)
    ?_ ?_ requests v ⟨_, rfl, rfl⟩).mono ?_ (fun _ h => h)
  · intro it s empty
    simp only [state_processing.per_block_processing.process_operations.process_deposit_requests_loop.body,
      slice_next_nil empty, lh]
  · rintro it x xs _ items ⟨deposits, rfl, count⟩
    simp only [List.length_cons] at count
    refine (deposit_request_step setting _ electra it x xs items fun gloas => ?_).mono ?_ (fun _ h => h)
    · have := room gloas
      show deposits.vals.length < _
      omega
    · rintro _ _ ⟨it', w, rfl, items', rfl, deposits', rfl, count'⟩
      exact ⟨it', _, rfl, items', rfl, deposits', rfl, by simp only at count'; omega⟩
  · rintro _ _ ⟨x, w, rfl, rfl, deposits, rfl, count⟩
    exact ⟨x, _, rfl, rfl, .with_pending_deposits ready _, deposits, rfl, by simpa using count⟩

end LeanLh.Refines
