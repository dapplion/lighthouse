module

public import LeanLh.Refines.Signatures.Domains
public import EthLib.Consensus.Transition.Basic
public import EthLib.Cryptography.Proofs.Bls.SignaturesCorrect
import EthLib.Cryptography.Proofs.Bls.KeyValidate
import EthLib.Cryptography.Proofs.Bls.G2Compress
import EthLib.Cryptography.Proofs.Bls.Compress

/-!
# The checks of BLS signatures

The models of the wrappers of `crypto/bls` return what `SignatureChecks.bls` returns. Lighthouse has some
special cases: the signature of 96 zero bytes, and the empty list of keys. The spec rejects them too, so they
make no difference. A check with one key is the same as `fastAggregateVerify` with one key.
-/

@[expose] public section

namespace LeanLh.Refines.Signatures

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus EthLib.Cryptography.Bls
open LeanLh.StateAbs lean_entry

/-! ## The signature of 96 zero bytes -/

/-- 96 zero bytes. Lighthouse calls it the empty signature. -/
theorem noSignature_bytes : (bytes Model.noSignature : BLSSignature) = Vector.replicate 96 0 := by
  apply Vector.toArray_inj.mp
  simp only [bytes, Model.noSignature, Aeneas.Std.Array.repeat, Array.from_val, List.map_replicate, Vector.toArray_replicate]
  rfl

/-- The zero bytes encode no point: the compression flag is not set. -/
theorem uncompress_noSignature : G2.uncompress (bytes Model.noSignature) = .error .invalidG2Point := by
  rw [noSignature_bytes]
  apply G2.uncompress_uncompressed
  simp

/-- The spec rejects the zero bytes. -/
theorem verify_noSignature (key : BLSPubkey) (message : ByteArray) :
    Signatures.verify key message (bytes Model.noSignature) = false := by
  unfold Signatures.verify Signatures.coreVerify
  rw [exactBytes?_bytesOfVector]
  dsimp only
  rw [uncompress_noSignature]

theorem fastAggregateVerify_noSignature (keys : Array BLSPubkey) (message : ByteArray) :
    Signatures.fastAggregateVerify keys message (bytes Model.noSignature) = false := by
  unfold Signatures.fastAggregateVerify
  split
  · rfl
  · exact verify_noSignature _ _

/-! ## The models -/

/-- The key of the spec that a decoded key of the code stands for. -/
def specKey (k : Aeneas.Std.Array U8 48#usize) : BLSPubkey := ⟨bytes k⟩

/-- The message of the spec: the bytes of the root. -/
def message (m : B256) : ByteArray := bytesOfVector (root m)

/-- `GenericSignature::verify` is `verify`. -/
theorem model_verify_eq (key : Aeneas.Std.Array U8 48#usize) (m : B256) (s : Aeneas.Std.Array U8 96#usize) :
    Model.verify key m s = SignatureChecks.bls.verify (specKey key) (message m) (bytes s) := by
  unfold Model.verify
  by_cases empty : s = Model.noSignature
  · subst empty
    simp [SignatureChecks.bls, verify_noSignature]
  · simp [empty, specKey, message]

/-- `fast_aggregate_verify` is `fastAggregateVerify`. -/
theorem model_fastAggregateVerify_eq (keys : List (Aeneas.Std.Array U8 48#usize)) (m : B256)
    (s : Aeneas.Std.Array U8 96#usize) :
    Model.fastAggregateVerify keys m s =
      SignatureChecks.bls.fastAggregateVerify (keys.map specKey).toArray (message m) (bytes s) := by
  unfold Model.fastAggregateVerify
  by_cases none : keys = []
  · subst none
    simp [SignatureChecks.bls, Signatures.fastAggregateVerify, Signatures.aggregatePubkeyPoint_empty]
  by_cases empty : s = Model.noSignature
  · subst empty
    simp [SignatureChecks.bls, fastAggregateVerify_noSignature]
  · simp only [none, empty, ne_eq, not_false_eq_true, true_and, Bool.decide_eq_true]
    rfl

/-! ## One key -/

theorem aggregatePubkeyPoint_single (key : BLSPubkey) :
    Signatures.aggregatePubkeyPoint #[key] = Signatures.addPubkeyPoint G1.zero (key, 0) := by
  have indexed : (#[key] : _root_.Array BLSPubkey).zipIdx = [(key, 0)].toArray := rfl
  unfold Signatures.aggregatePubkeyPoint
  rw [indexed, List.foldlM_toArray, List.foldlM_cons]
  show (Signatures.addPubkeyPoint G1.zero (key, 0) >>= fun p => pure p) = _
  exact bind_pure _

/-- The sum of one key is the key. -/
theorem fastAggregateVerify_single (key : BLSPubkey) (m : ByteArray) (s : BLSSignature) :
    Signatures.fastAggregateVerify #[key] m s = Signatures.verify key m s := by
  unfold Signatures.fastAggregateVerify
  cases read : G1.keyValidatePoint key.bytes with
  | error e =>
    have sum : Signatures.aggregatePubkeyPoint #[key] = .error (.invalidPubkey (some 0)) := by
      rw [aggregatePubkeyPoint_single]
      simp only [Signatures.addPubkeyPoint, read]
      rfl
    rw [sum]
    unfold Signatures.verify Signatures.coreVerify
    rw [exactBytes?_bytesOfVector, exactBytes?_bytesOfVector]
    dsimp only
    rw [read]
    cases G2.uncompress s <;> simp
  | ok point =>
    obtain ⟨decoded, valid, -, -⟩ := G1.keyValidatePoint_eq_ok_iff.mp read
    have sum : Signatures.aggregatePubkeyPoint #[key] = .ok (G1.add G1.zero point) := by
      rw [aggregatePubkeyPoint_single]
      simp only [Signatures.addPubkeyPoint, read]
      rfl
    have same : G1.compress (G1.add G1.zero point) = key.bytes := by
      rw [← G1.compress_uncompress decoded]
      exact G1.compress_congr (G1.valid_add G1.valid_zero valid) valid
        (by rw [G1.toPoint_add G1.valid_zero valid, G1.toPoint_zero, zero_add])
    rw [sum]
    show Signatures.verify ⟨_⟩ m s = _
    rw [same]

end LeanLh.Refines.Signatures
