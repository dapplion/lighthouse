module

public import LeanLh.Refines.Slots.Block
public import LeanLh.Refines.Bulk.SignedParent

/-!
# The block without checks: running two versions of the code in parallel

For each function with a `VerifySignatures`, the runs with `.False` and with `.True` are equal on a state where the
signatures are good. Both runs do the same steps until the check, so the proofs here walk the two in parallel.

- `skipped`: at the check, the run with `.False` skips code that returns `Ok(())`.
- `loop_same`: two loops are equal if their bodies are equal in each state that the loop reaches.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls
open LeanLh.StateAbs LeanLh.Spec lean_entry LeanLh.Refines.Signatures
open state_processing.per_block_processing

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem verify_false : VerifySignatures.is_true .False = ok false := by
  simp [VerifySignatures.is_true, VerifySignatures.Insts.CoreCmpPartialEqVerifySignatures.eq, VerifySignatures.read_discriminant]

theorem body_abs (block : BlockOf f) : block.abs.message.body = block.message.body.abs := by cases f <;> rfl

/-- The check of the signatures, as each function of the code has it. -/
theorem skipped {α : Type} {check pass : Result α} (good : check = pass) :
    (Aeneas.Std.bind (VerifySignatures.is_true .False) fun b => if b = true then check else pass) =
      Aeneas.Std.bind (VerifySignatures.is_true .True) fun b => if b = true then check else pass := by
  rw [good, verify_false, verify_true, bind_ok, bind_ok, ite_self, ite_self]

theorem ite_same {α : Type} {c : Prop} [Decidable c] {x x' y y' : α} (yes : c → x = x') (no : ¬ c → y = y') :
    (if c then x else y) = if c then x' else y' := by
  split
  · exact yes ‹_›
  · exact no ‹_›

/-- Two loops, along a list. `Rel left s` holds of a state `s` with the items `left` still to visit. -/
theorem loop_same {S B : Type} {T : Type} {body body' : S → Result (ControlFlow S B)} {Rel : List T → S → Prop}
    (done : ∀ s, Rel [] s → ∃ b, body s = ok (.done b) ∧ body' s = ok (.done b))
    (step : ∀ x xs s, Rel (x :: xs) s → body s = body' s ∧
      ((∃ s', body' s = ok (.cont s') ∧ Rel xs s') ∨ ∃ b, body' s = ok (.done b)))
    (xs : List T) (s : S) (start : Rel xs s) : loop body s = loop body' s := by
  induction xs generalizing s with
  | nil =>
    obtain ⟨b, one, two⟩ := done s start
    rw [loop.eq_1, loop.eq_1 body', one, two, bind_ok, bind_ok]
  | cons x xs ih =>
    obtain ⟨same, ⟨s', run, next⟩ | ⟨b, run⟩⟩ := step x xs s start
    · rw [loop.eq_1, loop.eq_1 body', same, run, bind_ok, bind_ok]
      exact ih s' next
    · rw [loop.eq_1, loop.eq_1 body', same, run, bind_ok, bind_ok]

/-! ## The sets of the code for a good signature -/

/-- A good signature of the spec gives a set that verifies. -/
theorem set_valid {E : Type} {run : Result (core.result.Result SignatureSet E)} {b : Bool} (h : SetCorr run b) (good : b = true) :
    ∃ set, run = ok (.Ok set) ∧ valid set = true := by
  rcases h with ⟨set, built, same⟩ | ⟨_, _, bad⟩
  · exact ⟨set, built, same.trans good⟩
  · rw [good] at bad; cases bad

/-- The keys of `SignedBy`, as `lookKeys` reads them. -/
theorem lookKeys_of_mapM {v : View f} {indices : List U64} {keys : List BLSPubkey}
    (found : (indices.map u64).mapM (fun i => (·.pubkey) <$> getValidator v.abs i) = .ok keys) :
    lookKeys v indices = .ok keys.toArray := by
  rw [lookKeys, List.mapM_toArray]
  have each : ∀ (is : List ValidatorIndex) (keys : List BLSPubkey),
      is.mapM (fun i => (·.pubkey) <$> getValidator v.abs i) = .ok keys →
        is.mapM (fun index => do return (← liftAccessor (getValidator v.abs index)).pubkey) = .ok keys := by
    intro is
    induction is with
    | nil => intro keys h; obtain rfl : [] = keys := Except.ok.inj h; rfl
    | cons i is ih =>
      intro keys h
      rw [List.mapM_cons] at h ⊢
      cases read : getValidator v.abs i with
      | error e => rw [read] at h; cases h
      | ok x =>
        rw [read] at h
        cases rest : is.mapM (fun i => (·.pubkey) <$> getValidator v.abs i) with
        | error e => rw [rest] at h; cases h
        | ok ks =>
          rw [rest] at h
          rw [ih ks rest]
          obtain rfl : x.pubkey :: ks = keys := Except.ok.inj h
          rfl
  rw [each _ _ found]
  rfl

/-- Good signers give the keys of the set. -/
theorem keys_of_signed (setting : Setting spec config) {v : View f} {indices : List U64} {keys : List BLSPubkey} {r : ByteArray}
    {signature : BLSSignature}
    (found : (indices.map u64).mapM (fun i => (·.pubkey) <$> getValidator v.abs i) = .ok keys)
    (good : SignatureChecks.bls.fastAggregateVerify keys.toArray r signature = true) :
    ∃ ks, indices.mapM (keyAt v) = some ks ∧ keys = (ks.map Model.cowKey).map specKey := by
  have looks := lookKeys_of_mapM found
  rcases lookKeys_corr setting.h64 v indices with ⟨ks, all, same⟩ | ⟨-, ⟨e, bad⟩ | ⟨ks, key, e, same, member, bad⟩⟩
  · rw [looks] at same
    exact ⟨ks, all, congrArg Array.toList (Except.ok.inj same)⟩
  · rw [looks] at bad; cases bad
  · rw [looks] at same
    obtain rfl : keys = ks := congrArg Array.toList (Except.ok.inj same)
    rw [fastAggregateVerify_invalidKey member bad] at good
    cases good

/-- The set of an indexed attestation with good signers. -/
theorem indexed_set_valid (setting : Setting spec config) (v : View f) (a : IndexedOf f)
    (signed : SignedBy config v.abs DOMAIN_BEACON_ATTESTER (some a.abs.data.target.epoch) a.abs.attestingIndices.data.toList
      a.abs.data a.abs.signature) :
    ∃ set, signature_sets.indexed_attestation_signature_set
        is_valid_indexed_attestation.is_valid_indexed_attestation.closure_1.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
        v.state v.state (indexedSignature a) a.ref spec = ok (.Ok set) ∧ valid set = true := by
  obtain ⟨keys, domain, r, found, domained, signs, good⟩ := signed
  obtain ⟨domain', r', domained', signs', sets⟩ := indexed_attestation_signature_set_corr setting.fits v a
  obtain rfl := Except.ok.inj (domained.symm.trans domained')
  obtain rfl := Except.ok.inj (signs.symm.trans signs')
  rw [indexed_abs_indices] at found
  obtain ⟨ks, all, rfl⟩ := keys_of_signed setting found good
  rcases sets with ⟨ks', all', run⟩ | ⟨missing, -⟩
  · obtain rfl := Option.some.inj (all.symm.trans all')
    exact ⟨_, run, by rw [valid_multiple, message, Hashing.root_toRoot, ← indexed_abs_signature]; exact good⟩
  · rw [missing] at all; cases all

/-- `is_valid_indexed_attestation` with good signers: the check of the signature changes nothing. -/
theorem is_valid_indexed_attestation_skipped (setting : Setting spec config) (v : View f) (a : IndexedOf f)
    (signed : SignedBy config v.abs DOMAIN_BEACON_ATTESTER (some a.abs.data.target.epoch) a.abs.attestingIndices.data.toList
      a.abs.data a.abs.signature) :
    is_valid_indexed_attestation.is_valid_indexed_attestation v.state a.ref .False spec =
      is_valid_indexed_attestation.is_valid_indexed_attestation v.state a.ref .True spec := by
  obtain ⟨set, built, good⟩ := indexed_set_valid setting v a signed
  unfold is_valid_indexed_attestation.is_valid_indexed_attestation
  simp only [Operations.bind_eq]
  refine Operations.bind_same fun _ => Operations.bind_same fun _ => ite_same (fun _ => rfl) fun _ => Operations.bind_same fun _ =>
    ite_same (fun _ => Operations.bind_same fun _ => Operations.bind_same fun cf => ?_) fun _ => rfl
  cases cf with
  | Break residual => rfl
  | Continue _ =>
    refine skipped ?_
    have signature : types.attestation.indexed_attestation.IndexedAttestationRef.signature a.ref = ok (indexedSignature a) := by
      cases f <;> rfl
    simp only [signature, built, good, lh, ↓reduceIte]

end LeanLh.Refines.Bulk
