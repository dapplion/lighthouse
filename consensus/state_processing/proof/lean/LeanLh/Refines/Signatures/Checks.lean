module

public import LeanLh.Refines.Signatures.Bls
public import LeanLh.Refines.Signatures.ForkAt
public import EthLib.Consensus.Mutators
public import EthLib.Consensus.Builders

/-!
# The results of the signature checks

Lighthouse builds a `SignatureSet` and then verifies it. Where a key does not decode, it returns an error in
place of a set. The check of the spec is then false. `SetCorr run b` says this for a function that builds a set.
`CheckCorr run y` is for a function that also verifies the set and returns `Result<(), E>`.
-/

@[expose] public section

namespace LeanLh.Refines.Signatures

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus EthLib.Cryptography.Bls
open LeanLh.StateAbs lean_entry

abbrev PublicKey := blst.min_pk.PublicKey
abbrev AggregatePublicKey := bls.impls.blst.BlstAggregatePublicKey
abbrev PointSignature := blst.min_pk.Signature
abbrev AggregateSignature := bls.impls.blst.BlstAggregateSignature

/-- The set of the code: a signature, the keys and the message. -/
abbrev SignatureSet :=
  bls.generic_signature_set.GenericSignatureSet PublicKey AggregatePublicKey PointSignature AggregateSignature

abbrev CowKey := alloc.borrow.Cow (bls.generic_public_key.GenericPublicKey PublicKey)
  (bls.generic_public_key.GenericPublicKey PublicKey)

/-! ## Sets -/

/-- What `SignatureSet::verify` returns. -/
def valid (set : SignatureSet) : Bool := Model.fastAggregateVerify set.signing_keys set.message set.signature

@[lh] theorem set_verify_eq (a b c d e g h i) (set : SignatureSet) :
    bls.generic_signature_set.GenericSignatureSet.verify a b c d e g h i set = ok (valid set) := rfl

@[lh] theorem signature_verify_eq (a b c) (s : bls.generic_signature.GenericSignature PublicKey PointSignature)
    (k : bls.generic_public_key.GenericPublicKey PublicKey) (m : B256) :
    bls.generic_signature.GenericSignature.verify a b c s k m =
      ok (SignatureChecks.bls.verify (specKey k.bytes) (message m) (pointSignature s)) :=
  congrArg Result.ok (model_verify_eq _ _ _)

/-- A set with one key verifies as `verify` does. -/
theorem valid_single (s : Aeneas.Std.Array U8 96#usize) (k : Aeneas.Std.Array U8 48#usize) (m : B256) :
    valid ⟨s, [k], m⟩ = SignatureChecks.bls.verify (specKey k) (message m) (bytes s) := by
  rw [valid, model_fastAggregateVerify_eq]
  exact fastAggregateVerify_single _ _ _

/-- A set with several keys verifies as `fastAggregateVerify` does. -/
theorem valid_multiple (s : Aeneas.Std.Array U8 96#usize) (ks : List (Aeneas.Std.Array U8 48#usize)) (m : B256) :
    valid ⟨s, ks, m⟩ = SignatureChecks.bls.fastAggregateVerify (ks.map specKey).toArray (message m) (bytes s) :=
  model_fastAggregateVerify_eq _ _ _

/-- The code builds a set that verifies as the spec's check `b` does, or it returns an error and `b` is false. -/
def SetCorr {E : Type} (run : Result (core.result.Result SignatureSet E)) (b : Bool) : Prop :=
  (∃ set, run = ok (.Ok set) ∧ valid set = b) ∨ (∃ e, run = ok (.Err e) ∧ b = false)

/-- The three cases of a `SetCorr`. -/
theorem SetCorr.cases {E : Type} {run : Result (core.result.Result SignatureSet E)} {b : Bool} (h : SetCorr run b) :
    (∃ set, run = ok (.Ok set) ∧ valid set = true ∧ b = true) ∨
    (∃ set, run = ok (.Ok set) ∧ valid set = false ∧ b = false) ∨
    (∃ e, run = ok (.Err e) ∧ b = false) := by
  rcases h with ⟨set, run_eq, same⟩ | h
  · cases b
    · exact .inr (.inl ⟨set, run_eq, same, rfl⟩)
    · exact .inl ⟨set, run_eq, same, rfl⟩
  · exact .inr (.inr h)

/-- The code returns `Ok(())` exactly when the check `y` of the spec returns true. Else it returns an error. -/
def CheckCorr {E ε : Type} (run : Result (core.result.Result Unit E)) (y : Except ε Bool) : Prop :=
  (run = ok (.Ok ()) ∧ y = .ok true) ∨ (∃ e, run = ok (.Err e) ∧ y ≠ .ok true)

/-! ## Keys -/

/-- A key that the code decodes keeps its bytes. -/
theorem readKey_ok {k k' : Aeneas.Std.Array U8 48#usize} (h : Model.readKey k = .Ok k') :
    k' = k ∧ ∃ point, G1.keyValidatePoint (bytes k) = .ok point := by
  unfold Model.readKey at h
  split at h
  · cases h
    exact ⟨rfl, _, ‹_›⟩
  · cases h
  · cases h

/-- A key that the code does not decode fails the key validation of the spec. -/
theorem readKey_err {k : Aeneas.Std.Array U8 48#usize} {e : bls.Error} (h : Model.readKey k = .Err e) :
    ∃ e', G1.keyValidatePoint (bytes k) = .error e' := by
  unfold Model.readKey at h
  split at h
  · cases h
  · exact ⟨_, ‹_›⟩
  · exact ⟨_, ‹_›⟩

theorem readKey_of_valid {k : Aeneas.Std.Array U8 48#usize} {point : G1} (h : G1.keyValidatePoint (bytes k) = .ok point) :
    Model.readKey k = .Ok k := by
  unfold Model.readKey
  rw [h]

/-- No signature verifies under a key that fails key validation. -/
theorem verify_invalidKey {key : BLSPubkey} {e : BlsError} (h : G1.keyValidatePoint key.bytes = .error e)
    (m : ByteArray) (s : BLSSignature) : SignatureChecks.bls.verify key m s = false := by
  show Signatures.coreVerify _ _ _ _ = false
  unfold Signatures.coreVerify
  rw [exactBytes?_bytesOfVector, exactBytes?_bytesOfVector]
  dsimp only
  rw [h]
  cases G2.uncompress s <;> simp

/-- The key that `get_pubkey_from_state` makes of the bytes of a key. -/
def decoded (k : bls.generic_public_key_bytes.GenericPublicKeyBytes PublicKey) : Option CowKey :=
  match Model.readKey k.bytes with
  | .Ok b => some (.Owned ⟨b⟩)
  | .Err _ => none

theorem decoded_some {k : bls.generic_public_key_bytes.GenericPublicKeyBytes PublicKey} {c : CowKey} (h : decoded k = some c) :
    c = .Owned ⟨k.bytes⟩ ∧ ∃ point, G1.keyValidatePoint (pubkey k).bytes = .ok point := by
  unfold decoded at h
  split at h
  · obtain ⟨rfl, found⟩ := readKey_ok ‹_›
    cases h
    exact ⟨rfl, found⟩
  · cases h

theorem decoded_none {k : bls.generic_public_key_bytes.GenericPublicKeyBytes PublicKey} (h : decoded k = none) :
    ∃ e, G1.keyValidatePoint (pubkey k).bytes = .error e := by
  unfold decoded at h
  split at h
  · cases h
  · exact readKey_err ‹_›

theorem decoded_of_valid {k : bls.generic_public_key_bytes.GenericPublicKeyBytes PublicKey} {point : G1}
    (h : G1.keyValidatePoint (pubkey k).bytes = .ok point) : decoded k = some (.Owned ⟨k.bytes⟩) := by
  unfold decoded
  rw [readKey_of_valid h]

/-- The end of each function that builds a set with one key: the key must decode. -/
theorem SetCorr.single {E : Type} {k : bls.generic_public_key_bytes.GenericPublicKeyBytes PublicKey}
    {run : Result (core.result.Result SignatureSet E)} {s : Aeneas.Std.Array U8 96#usize} {r : Root}
    (yes : decoded k = some (.Owned ⟨k.bytes⟩) → run = ok (.Ok ⟨s, [k.bytes], toRoot r⟩))
    (no : decoded k = none → ∃ e, run = ok (.Err e)) :
    SetCorr run (SignatureChecks.bls.verify (pubkey k) (bytesOfVector r) (bytes s)) := by
  cases read : decoded k with
  | none =>
    obtain ⟨e, run_eq⟩ := no read
    obtain ⟨_, bad⟩ := decoded_none read
    exact .inr ⟨e, run_eq, verify_invalidKey bad _ _⟩
  | some c =>
    obtain ⟨rfl, -⟩ := decoded_some read
    refine .inl ⟨_, yes read, ?_⟩
    rw [valid_single, message, root_toRoot]
    rfl

variable {f : Live}

/-- `get_pubkey_from_state`: the decoded key of the validator, or nothing. -/
@[lh] theorem get_pubkey_from_state_eq (v : View f) (i : Usize) :
    state_processing.per_block_processing.signature_sets.get_pubkey_from_state v.state i =
      ok (v.validators.vals[i.val]?.bind fun w => decoded w.pubkey) := by
  simp only [state_processing.per_block_processing.signature_sets.get_pubkey_from_state, lh, View.ref_get1099511627776]
  cases v.validators.vals[i.val]? with
  | none => simp only [core.option.Option.and_then, lh, Option.bind_none]
  | some w =>
    simp only [core.option.Option.and_then, decoded, Option.bind_some,
      state_processing.per_block_processing.signature_sets.get_pubkey_from_state.closure.Insts.CoreOpsFunctionFnOnceTupleValidatorOptionGenericPublicKeyPublicKey.call_once,
      bls.generic_public_key_bytes.GenericPublicKeyBytes.decompress, core.result.Result.ok, lh]
    cases Model.readKey w.pubkey.bytes <;> simp only [lh, alloc.borrow.Cow.Owned.as_FnOnce.call_once, alloc.borrow.Cow.Owned.constructor]

/-- `get_builder_pubkey_from_state`: the decoded key of the builder, or nothing. -/
@[lh] theorem get_builder_pubkey_from_state_eq (v : View .gloas) (i : U64) :
    state_processing.per_block_processing.signature_sets.get_builder_pubkey_from_state v.state i =
      ok (v.extra.builders.vals[(UScalar.cast .Usize i).val]?.bind fun b => decoded b.pubkey) := by
  simp only [state_processing.per_block_processing.signature_sets.get_builder_pubkey_from_state, lh, core.result.Result.ok]
  have get : milhouse.progressive_list.ProgressiveList.get v.extra.builders (UScalar.cast .Usize i) =
    ok v.extra.builders.vals[(UScalar.cast .Usize i).val]? := rfl
  rw [get]
  cases v.extra.builders.vals[(UScalar.cast .Usize i).val]? with
  | none => simp only [core.option.Option.and_then, lh, Option.bind_none]
  | some w =>
    simp only [core.option.Option.and_then, decoded, Option.bind_some,
      state_processing.per_block_processing.signature_sets.get_builder_pubkey_from_state.closure.Insts.CoreOpsFunctionFnOnceTupleBuilderOptionGenericPublicKeyPublicKey.call_once,
      bls.generic_public_key_bytes.GenericPublicKeyBytes.decompress, core.result.Result.ok, lh]
    cases Model.readKey w.pubkey.bytes <;> simp only [lh, alloc.borrow.Cow.Owned.as_FnOnce.call_once, alloc.borrow.Cow.Owned.constructor]

/-- The validator of the spec is a validator of the code. -/
theorem getValidator_ok_iff {v : View f} {i : ValidatorIndex} {val : Validator} :
    getValidator v.abs i = .ok val ↔ ∃ w, v.validators.vals[i.toNat]? = some w ∧ validator w = val := by
  unfold getValidator
  rw [View.abs_validators_data]
  simp only [List.getElem?_toArray, List.getElem?_map]
  cases v.validators.vals[i.toNat]? <;> simp

theorem getValidator_error_iff {v : View f} {i : ValidatorIndex} {e : AccessorError} :
    getValidator v.abs i = .error e ↔ v.validators.vals[i.toNat]? = none ∧ e = .indexOutOfRange i := by
  unfold getValidator
  rw [View.abs_validators_data]
  simp only [List.getElem?_toArray, List.getElem?_map]
  cases v.validators.vals[i.toNat]? <;> simp [eq_comm]

theorem getBuilder_ok_iff {v : View .gloas} {gloas : .glamsterdam ≤ Live.gloas.fork} {i : BuilderIndex} {val : Builder} :
    getBuilder v.abs gloas i = .ok val ↔ ∃ b, v.extra.builders.vals[i.toNat]? = some b ∧ builder b = val := by
  unfold getBuilder
  rw [View.abs_builders]
  simp only [List.getElem?_toArray, List.getElem?_map]
  cases v.extra.builders.vals[i.toNat]? <;> simp

theorem cast_index (h64 : System.Platform.numBits = 64) (i : U64) : (UScalar.cast .Usize i).val = (u64 i).toNat :=
  Hashing.cast_usize_val h64 i

end LeanLh.Refines.Signatures
