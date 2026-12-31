module

public import LeanLh.Refines.Operations.Credentials

/-!
# Changes of BLS credentials
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry Operations

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Operations

/-- The checks of a change. If they pass, the spec only writes the credentials. Else both reject. -/
theorem verify_bls_change_ok (setting : Setting spec config) (v : View f)
    (signed : types.execution.signed_bls_to_execution_change.SignedBlsToExecutionChange) :
    Gate (state_processing.per_block_processing.verify_bls_to_execution_change.verify_bls_to_execution_change v.state signed .True spec)
      (processBlsToExecutionChange config .bls v.abs (signedBlsChange signed))
      (liftAccessor (getValidator v.abs (u64 signed.message.validator_index)) >>= fun x =>
        liftAccessor (v.abs.setValidator (u64 signed.message.validator_index)
          { x with withdrawalCredentials := eth1WithdrawalCredentials (bytes signed.message.to_execution_address) })) := by
  have h64 := setting.h64
  have place := index_cast_usize h64 signed.message.validator_index
  have read := getValidator_abs h64 v (UScalar.cast .Usize signed.message.validator_index)
  rw [place] at read
  simp only [state_processing.per_block_processing.verify_bls_to_execution_change.verify_bls_to_execution_change,
    core.option.Option.ok_or_else, processBlsToExecutionChange,
    show (signedBlsChange signed).message = blsChange signed.message from rfl,
    show (blsChange signed.message).validatorIndex = u64 signed.message.validator_index from rfl]
  simp only [lh, read]
  cases found : v.validators.vals[(UScalar.cast .Usize signed.message.validator_index : Usize).val]? with
  | none =>
    simp only [lh, state_processing.per_block_processing.verify_bls_to_execution_change.verify_bls_to_execution_change.closure.Insts.CoreOpsFunctionFnOnceTupleBlockOperationErrorBlsExecutionChangeInvalid.call_once,
      state_processing.per_block_processing.verify_bls_to_execution_change.error, state_processing.per_block_processing.errors.BlockOperationError.invalid]
    exact .fail
  | some x =>
    obtain ⟨b, first, same⟩ := Withdrawals.credentials_first x
    simp only [lh, state_processing.per_block_processing.errors.BlockOperationError.invalid,
      alloy_primitives.bits.fixed.FixedBytes.as_slice, core.slice.Slice.first, Std.Array.to_slice, Slice.from_val, first,
      core.option.Option.unwrap_or,
      state_processing.per_block_processing.verify_bls_to_execution_change.verify_bls_to_execution_change.closure_1.Insts.CoreOpsFunctionFnOnceTupleU8Bool.call_once,
      same, ← setting.fits.bls_withdrawal_prefix_byte, Withdrawals.byte_eq_iff]
    by_cases kind : b = spec.bls_withdrawal_prefix_byte
    swap
    · rw [ite_eq_right kind, ensure_no kind]
      exact .fail
    rw [ite_eq_left kind, ensure_yes kind]
    obtain ⟨t, tail, t_eq⟩ := from_one (Slice.from x.withdrawal_credentials.val (by scalar_tac)) (by simp)
    obtain ⟨d, hashed, d_eq⟩ := key_hash_ok signed.message.from_bls_pubkey
    obtain ⟨t', tail', t'_eq⟩ := from_one d.deref (by rw [d_eq]; simp)
    have same_key : t.val = t'.val ↔ ∀ i : Fin 31, (validator x).withdrawalCredentials[i.val + 1] =
        (Cryptography.Hash.Sha256.hash32 ⟨(blsChange signed.message).fromBlsPubkey.bytes.toArray⟩)[i.val + 1] := by
      rw [t_eq, t'_eq, d_eq, Slice.from_val, tails_eq, Hashing.root_toRoot]
      rfl
    simp only [bls.generic_public_key_bytes.GenericPublicKeyBytes.as_serialized, lh, hashed, tail, tail', slices_eq,
      decide_eq_true_eq]
    by_cases key : t.val = t'.val
    swap
    · rw [ite_eq_right key, ensure_no fun h => key (same_key.mpr h)]
      exact .fail
    rw [ite_eq_left key, ensure_yes (same_key.mp key)]
    obtain ⟨domain, r, of_genesis, signs, set⟩ := Signatures.bls_execution_change_signature_set_corr setting v signed
    simp only [of_genesis, signs, lh, state_processing.per_block_processing.VerifySignatures.is_true,
      state_processing.per_block_processing.VerifySignatures.Insts.CoreCmpPartialEqVerifySignatures.eq]
    rcases set.cases with ⟨set, built, good, yes⟩ | ⟨set, built, bad, no⟩ | ⟨e, built, no⟩
    · simp only [built, good, lh, ↓reduceIte]
      rw [ensure_yes yes]
      exact .pass
    · simp only [built, bad, lh, ↓reduceIte, Bool.false_eq_true]
      rw [ensure_no (by simp [no])]
      exact .fail
    · simp only [built, lh, ↓reduceIte,
        BlockOperationError.From_state_processing_per_block_processing_signature_sets_Error.BlockOperationError.From_state_processing_per_block_processing_signature_sets_Error.from]
      rw [ensure_no (by simp [no])]
      exact .fail

theorem bls_change_error (i : Usize)
    (e : state_processing.per_block_processing.errors.BlockOperationError state_processing.per_block_processing.errors.BlsExecutionChangeInvalid) :
    ∃ e', state_processing.per_block_processing.process_operations.process_bls_to_execution_changes.closure.Insts.CoreOpsFunctionFnOnceTupleBlockOperationErrorBlsExecutionChangeInvalidBlockProcessingError.call_once i e = ok e' := by
  cases e <;> exact ⟨_, rfl⟩

/-- What the changes of a block change. -/
def ChangeKeep (v w : View f) : Prop :=
  (∃ validators, w = { v with validators := validators }) ∧ RegistryReady w

/-- No cache reads the credentials. -/
theorem credentials_ready {v : View f} (ready : RegistryReady v) {i : Nat} {x y : types.validator.validator.Validator}
    (found : v.validators.vals[i]? = some x) (exit : y.exit_epoch = x.exit_epoch) (slashed : y.slashed = x.slashed)
    (pubkey : y.pubkey = x.pubkey) (balance : y.effective_balance = x.effective_balance)
    (activation : y.activation_epoch = x.activation_epoch) : RegistryReady (v.setValidator i y) := by
  refine Registry.ready_of_written ready v.exit_cache
    (Registry.written_of_view found rfl rfl rfl pubkey balance activation fun epoch _ => ?_) slashed ?_
  · unfold isActiveValidator
    rw [show (validator y).activationEpoch = (validator x).activationEpoch from congrArg u64 activation,
      show (validator y).exitEpoch = (validator x).exitEpoch from congrArg u64 exit]
  · refine (Registry.exitsOk_iff _ _).mpr fun built => ?_
    have before := (Registry.exitsOk_iff v v.exit_cache).mp ready.caches.exits built
    exact Nat.le_trans before (Nat.le_of_eq (Registry.exits_congr (Registry.map_set_same _ found exit)).symm)

theorem bls_change_round (setting : Setting spec config) (v : View f) (ready : RegistryReady v)
    (it it' : core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter types.execution.signed_bls_to_execution_change.SignedBlsToExecutionChange))
    (i : Usize) (signed : types.execution.signed_bls_to_execution_change.SignedBlsToExecutionChange)
    (next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator
      types.execution.signed_bls_to_execution_change.SignedBlsToExecutionChange) it = ok (some (i, signed), it')) :
    RoundCorr it' (state_processing.per_block_processing.process_operations.process_bls_to_execution_changes_loop.body .True spec it v.state)
      (processBlsToExecutionChange config .bls v.abs (signedBlsChange signed)) (ChangeKeep v) := by
  have h64 := setting.h64
  have place := index_cast_usize h64 signed.message.validator_index
  have gate := verify_bls_change_ok setting v signed
  have read := getValidator_abs h64 v (UScalar.cast .Usize signed.message.validator_index)
  rw [place] at read
  simp only [state_processing.per_block_processing.process_operations.process_bls_to_execution_changes_loop.body, next]
  simp only [lh]
  rcases gate with ⟨run, go⟩ | ⟨e, err, run, stop⟩
  swap
  · obtain ⟨e', mapped⟩ := bls_change_error i e
    simp only [run, stop, mapped, lh]
    exact .err
  simp only [run, go, lh, read]
  cases found : v.validators.vals[(UScalar.cast .Usize signed.message.validator_index : Usize).val]? with
  | none =>
    simp only [lh]
    exact .err
  | some x =>
    have inside := (List.getElem?_eq_some_iff.mp found).1
    obtain ⟨c, change, changed⟩ := change_credentials_ok setting x signed.message.to_execution_address
    simp only [change, lh]
    generalize written : ({ x with withdrawal_credentials := c } : types.validator.validator.Validator) = y
    have write := Registry.setValidator_abs h64 v _ y inside
    have same : validator y = { validator x with
        withdrawalCredentials := eth1WithdrawalCredentials (bytes signed.message.to_execution_address) } := by
      rw [← written, ← changed]
      rfl
    rw [place] at write
    rw [← same, write]
    simp only [lh]
    exact .ok ⟨⟨_, rfl⟩, credentials_ready ready found (by rw [← written]) (by rw [← written]) (by rw [← written])
      (by rw [← written]) (by rw [← written])⟩

end Operations

open Operations

theorem process_bls_to_execution_changes_corr (setting : Setting spec config) (v : View f) (ready : RegistryReady v)
    (changes : Slice types.execution.signed_bls_to_execution_change.SignedBlsToExecutionChange) :
    StepCorr (state_processing.per_block_processing.process_operations.process_bls_to_execution_changes v.state changes .True spec)
      ((changes.val.map signedBlsChange).toArray.foldlM (processBlsToExecutionChange config .bls) v.abs)
      (fun _ w => (∃ validators, w = { v with validators := validators }) ∧ RegistryReady w) := by
  have run : state_processing.per_block_processing.process_operations.process_bls_to_execution_changes v.state changes .True spec =
      loop (fun (it, s) =>
        state_processing.per_block_processing.process_operations.process_bls_to_execution_changes_loop.body .True spec it s)
        (⟨⟨changes, 0⟩, 0#usize⟩, v.state) := by
    simp only [state_processing.per_block_processing.process_operations.process_bls_to_execution_changes,
      state_processing.per_block_processing.process_operations.process_bls_to_execution_changes_loop, core.slice.Slice.iter,
      core.iter.traits.iterator.Iterator.enumerate.trait_default, core.iter.traits.iterator.Iterator.enumerate.default, lh]
  rw [run]
  refine (enumerated_rounds_corr signedBlsChange (fun _ w => ChangeKeep v w) ?_ ?_ changes v ⟨⟨_, rfl⟩, ready⟩)
  · intro it s stop
    simp only [state_processing.per_block_processing.process_operations.process_bls_to_execution_changes_loop.body, stop, lh]
  · intro it it' i x xs w next keep
    refine (bls_change_round setting w keep.2 it it' i x next).mono ?_ fun _ h => h
    rintro _ _ ⟨u, rfl, rfl, ⟨_, rfl⟩, ready'⟩
    obtain ⟨⟨_, rfl⟩, -⟩ := keep
    exact ⟨_, rfl, rfl, ⟨_, rfl⟩, ready'⟩

end LeanLh.Refines
