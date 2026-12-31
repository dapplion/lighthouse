module

public import LeanLh.Refines.Signatures.Keys
public import LeanLh.Refines.Signatures.Domains
public import LeanLh.Refines.Attestations.Defs

/-!
# `is_valid_indexed_attestation`
-/

@[expose] public section

namespace LeanLh.Refines.Signatures

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry

open state_processing.per_block_processing state_processing.per_block_processing.signature_sets

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The indexed attestation -/

/-- The signature of an indexed attestation. -/
def indexedSignature : {f : Live} → IndexedOf f →
    bls.generic_aggregate_signature.GenericAggregateSignature PublicKey AggregatePublicKey PointSignature AggregateSignature
  | .fulu, a => types.attestation.indexed_attestation.IndexedAttestationElectra.signature a
  | .gloas, a => types.attestation.indexed_attestation.IndexedAttestationGloas.signature a

@[lh] theorem to_vec_u64 (s : Slice U64) : alloc.slice.Slice.to_vec core.clone.CloneU64 s = ok ⟨s⟩ := by
  obtain ⟨out, run, same⟩ := Hashing.spec_imp_exists (alloc.slice.Slice.to_vec_spec core.clone.CloneU64 s (fun _ _ => rfl))
  rw [run]
  cases out
  subst same
  rfl

theorem deref_val {T : Type} (v : alloc.vec.Vec T) : v.deref.val = v.val := by
  simp [alloc.vec.Vec.deref]

section accessors
open types.attestation.indexed_attestation.IndexedAttestationRef

@[lh] theorem indexed_to_vec (a : IndexedOf f) : attesting_indices_to_vec a.ref = ok ⟨a.indices.deref⟩ := by
  cases f <;> simp only [attesting_indices_to_vec, IndexedOf.ref, IndexedOf.indices, lh,
    ssz_types.variable_list.Deref.deref.U131072, ssz_types.progressive_variable_list.Deref.deref.U131072]

@[lh] theorem indexed_iter (a : IndexedOf f) : attesting_indices_iter a.ref = ok ⟨a.indices.deref, 0⟩ := by
  cases f <;> simp only [attesting_indices_iter, IndexedOf.ref, IndexedOf.indices, lh, core.slice.Slice.iter,
    ssz_types.variable_list.Deref.deref.U131072, ssz_types.progressive_variable_list.Deref.deref.U131072]

@[lh] theorem indexed_len (a : IndexedOf f) : ∃ n, attesting_indices_len a.ref = ok n := by
  cases f <;> exact ⟨_, rfl⟩

@[lh] theorem indexed_data (a : IndexedOf f) : types.attestation.indexed_attestation.IndexedAttestationRef.data a.ref = ok a.data := by
  cases f <;> rfl

@[lh] theorem indexed_signature (a : IndexedOf f) :
    types.attestation.indexed_attestation.IndexedAttestationRef.signature a.ref = ok (indexedSignature a) := by cases f <;> rfl

end accessors

theorem indexed_abs_indices (a : IndexedOf f) : a.abs.attestingIndices.data.toList = a.indices.val.map u64 := by
  cases f <;> rfl

theorem indexed_abs_data (a : IndexedOf f) : a.abs.data = attestationData a.data := by cases f <;> rfl

theorem indexed_abs_signature (a : IndexedOf f) : a.abs.signature = bytes (indexedSignature a).bytes := by cases f <;> rfl

/-! ## The set -/

/-- `indexed_attestation_signature_set`: the set with the keys of the signers, or an error where a key is missing. -/
theorem indexed_attestation_signature_set_corr (fits : SpecFits spec config) (v : View f) (a : IndexedOf f) :
    ∃ domain r, getDomain config v.abs DOMAIN_BEACON_ATTESTER (some a.abs.data.target.epoch) = .ok domain ∧
      computeSigningRoot a.abs.data domain = .ok r ∧
      ((∃ keys, a.indices.val.mapM (keyAt v) = some keys ∧
          indexed_attestation_signature_set
            is_valid_indexed_attestation.is_valid_indexed_attestation.closure_1.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
            v.state v.state (indexedSignature a) a.ref spec =
              ok (.Ok ⟨(indexedSignature a).bytes, keys.map Model.cowKey, toRoot r⟩)) ∨
        a.indices.val.mapM (keyAt v) = none ∧ ∃ e, indexed_attestation_signature_set
            is_valid_indexed_attestation.is_valid_indexed_attestation.closure_1.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
            v.state v.state (indexedSignature a) a.ref spec = ok (.Err e)) := by
  obtain ⟨domain, same, run⟩ := get_domain_ok (config := config) (kind := .BeaconAttester) rfl fits.domain_beacon_attester v
    a.data.target.epoch
  obtain ⟨r, signs, run'⟩ := signing_root_ok
    types.attestation.attestation_data.AttestationData.Insts.TypesCoreSigning_dataSignedRoot (x := a.data)
    (SszType.AlwaysSized.sized (attestationData a.data)) domain rfl
  refine ⟨domain, r, by rw [indexed_abs_data]; exact same, by rw [indexed_abs_data]; exact signs, ?_⟩
  obtain ⟨n, len⟩ := indexed_len a
  simp only [indexed_attestation_signature_set, len, lh]
  refine keys_loop (E := signature_sets.Error) v a.indices.deref (indexedSignature a).bytes (toRoot r) ?_ ?_ ?_ a.indices.val 0
    (alloc.vec.Vec.with_capacity CowKey n) (deref_val _) rfl
  · intro i ks rest
    simp only [indexed_attestation_signature_set_loop.body, slice_end rest, lh, run, run']
  · intro i ks x xs key rest found
    unfold keyAt at found
    simp only [indexed_attestation_signature_set_loop.body, (slice_next rest).1, lh, found,
      is_valid_indexed_attestation.is_valid_indexed_attestation.closure_1.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey.call]
  · intro i ks x xs rest found
    unfold keyAt at found
    simp only [indexed_attestation_signature_set_loop.body, (slice_next rest).1, lh, found,
      is_valid_indexed_attestation.is_valid_indexed_attestation.closure_1.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey.call]
    exact ⟨_, rfl⟩

/-! ## The whole check -/

theorem verify_true : VerifySignatures.is_true .True = ok true := by
  simp only [VerifySignatures.is_true, VerifySignatures.Insts.CoreCmpPartialEqVerifySignatures.eq, VerifySignatures.read_discriminant, lh]
  rfl

theorem length_limit (n : Usize) : n ≤ Usize.ofNat (2 * 65536 + 0) ↔ n.val ≤ 131072 := Iff.rfl

/-- What the spec does after the order of the indices. -/
theorem isValidIndexedAttestation_eq (v : View f) (a : IndexedOf f) {domain : Domain} {r : Root}
    (signers : a.indices.val ≠ []) (sorted : a.indices.val.IsChain (·.val < ·.val)) (short : a.indices.val.length ≤ 131072)
    (domained : getDomain config v.abs DOMAIN_BEACON_ATTESTER (some a.abs.data.target.epoch) = .ok domain)
    (signs : computeSigningRoot a.abs.data domain = .ok r) :
    isValidIndexedAttestation config .bls v.abs a.abs =
      (lookKeys v a.indices.val).map fun keys => SignatureChecks.bls.fastAggregateVerify keys (bytesOfVector r) a.abs.signature := by
  have most : maxAttesters Preset.mainnet f.fork = 131072 := by cases f <;> decide
  have shape : ¬ (a.indices.val.map u64 = [] ∨ a.indices.val.map u64 ≠ sortedSet (a.indices.val.map u64) ∨
      (.glamsterdam ≤ f.fork ∧ maxAttesters Preset.mainnet f.fork < (a.indices.val.map u64).length)) := by
    rw [List.map_eq_nil_iff, most, List.length_map]
    rintro (none | unsorted | ⟨-, long⟩)
    · exact signers none
    · exact unsorted ((sorted_iff _).mpr sorted)
    · omega
  unfold isValidIndexedAttestation
  rw [indexed_abs_indices]
  simp only [shape, ↓reduceIte, domained, signs]
  change (lookKeys v a.indices.val >>= _) = _
  cases lookKeys v a.indices.val with
  | error e => rfl
  | ok keys =>
    simp only [lh, signs, liftSsz, Except.mapError]
    rfl

/-- Also for indices out of range: the spec gives an error, and the code too. -/
theorem is_valid_indexed_attestation_corr (setting : Setting spec config) (v : View f) (a : IndexedOf f) :
    CheckCorr (is_valid_indexed_attestation.is_valid_indexed_attestation v.state a.ref .True spec)
      (isValidIndexedAttestation config .bls v.abs a.abs) := by
  have limit : a.indices.val.length ≤ 131072 ∨ .glamsterdam ≤ f.fork := by
    cases f with
    | fulu => exact .inl (types.attestation.indexed_attestation.IndexedAttestationElectra.attesting_indices a).len_le
    | gloas => exact .inr (by decide)
  have most : maxAttesters Preset.mainnet f.fork = 131072 := by cases f <;> decide
  have falls (bad : a.indices.val = [] ∨ ¬ a.indices.val.IsChain (·.val < ·.val) ∨ 131072 < a.indices.val.length) :
      isValidIndexedAttestation config .bls v.abs a.abs = .ok false := by
    have shape : a.indices.val.map u64 = [] ∨ a.indices.val.map u64 ≠ sortedSet (a.indices.val.map u64) ∨
        (.glamsterdam ≤ f.fork ∧ maxAttesters Preset.mainnet f.fork < (a.indices.val.map u64).length) := by
      rw [List.map_eq_nil_iff, most, List.length_map]
      rcases bad with none | unsorted | long
      · exact .inl none
      · exact .inr (.inl fun same => unsorted ((sorted_iff _).mp same))
      · exact .inr (.inr ⟨limit.resolve_left (by omega), long⟩)
    unfold isValidIndexedAttestation
    rw [indexed_abs_indices]
    simp only [shape, ↓reduceIte]
    rfl
  have slice : (⟨a.indices.deref⟩ : alloc.vec.Vec U64).val = a.indices.val := deref_val _
  have back : (⟨a.indices.deref⟩ : alloc.vec.Vec U64).deref.val = a.indices.val := (deref_val _).trans slice
  have length : (alloc.vec.Vec.len (⟨a.indices.deref⟩ : alloc.vec.Vec U64)).val = a.indices.val.length := by
    simp [slice]
  have empty : alloc.vec.Vec.is_empty (⟨a.indices.deref⟩ : alloc.vec.Vec U64) = ok (decide (a.indices.val = [])) := by
    rw [alloc.vec.Vec.is_empty]
    refine congrArg Result.ok (decide_eq_decide.mpr ?_)
    rw [← List.length_eq_zero_iff, ← slice]
  have limits : (alloc.vec.Vec.len (⟨a.indices.deref⟩ : alloc.vec.Vec U64) ≤ Usize.ofNat (2 * 65536 + 0)) ↔
      a.indices.val.length ≤ 131072 := by
    rw [length_limit, length]
  by_cases none : a.indices.val = []
  · refine .inr ?_
    rw [falls (.inl none)]
    simp only [is_valid_indexed_attestation.is_valid_indexed_attestation, lh, empty, none, decide_true, ↓reduceIte,
      errors.BlockOperationError.invalid]
    exact ⟨_, rfl, by simp⟩
  by_cases long : 131072 < a.indices.val.length
  · refine .inr ?_
    rw [falls (.inr (.inr long))]
    simp only [is_valid_indexed_attestation.is_valid_indexed_attestation, lh, empty, none, limits, Nat.not_le.mpr long,
      decide_false, Bool.false_eq_true, ↓reduceIte, errors.BlockOperationError.invalid, typenum.uint.Unsigned.to_usize.U65536_U0]
    exact ⟨_, rfl, by simp⟩
  have short : a.indices.val.length ≤ 131072 := by omega
  rcases order_call_corr (⟨a.indices.deref⟩ : alloc.vec.Vec U64).deref with ⟨order, sorted⟩ | ⟨⟨e, order⟩, unsorted⟩
  · rw [back] at sorted
    obtain ⟨domain, r, domained, signs, sets⟩ := indexed_attestation_signature_set_corr setting.fits v a
    rw [isValidIndexedAttestation_eq v a none sorted short domained signs]
    simp only [is_valid_indexed_attestation.is_valid_indexed_attestation, lh, empty, none, limits, short,
      decide_false, Bool.false_eq_true, ↓reduceIte, errors.BlockOperationError.invalid, typenum.uint.Unsigned.to_usize.U65536_U0, order]
    rcases sets with ⟨keys, all, run⟩ | ⟨missing, e, run⟩
    · rcases lookKeys_corr setting.h64 v a.indices.val with ⟨keys', all', looks⟩ | ⟨missing, -⟩
      · obtain rfl : keys = keys' := Option.some.inj (all.symm.trans all')
        have same : valid ⟨(indexedSignature a).bytes, keys.map Model.cowKey, toRoot r⟩ =
            SignatureChecks.bls.fastAggregateVerify ((keys.map Model.cowKey).map specKey).toArray (bytesOfVector r) a.abs.signature := by
          rw [valid_multiple, message, root_toRoot, indexed_abs_signature]
        rw [looks]
        simp only [verify_true, lh, run, ↓reduceIte, same, Except.map]
        cases accepts : SignatureChecks.bls.fastAggregateVerify ((keys.map Model.cowKey).map specKey).toArray (bytesOfVector r) a.abs.signature with
        | true => exact .inl ⟨rfl, rfl⟩
        | false => exact .inr ⟨_, rfl, by simp⟩
      · rw [missing] at all; cases all
    · refine .inr ?_
      rcases lookKeys_corr setting.h64 v a.indices.val with ⟨keys', all', -⟩ | ⟨-, ⟨e', looks⟩ | ⟨keys, key, e', looks, member, bad⟩⟩
      · rw [missing] at all'; cases all'
      · rw [looks]
        simp only [verify_true, lh, run, ↓reduceIte, Except.map,
          BlockOperationError.From_state_processing_per_block_processing_signature_sets_Error.BlockOperationError.From_state_processing_per_block_processing_signature_sets_Error.from]
        exact ⟨_, rfl, by simp⟩
      · rw [looks]
        simp only [verify_true, lh, run, ↓reduceIte, Except.map, fastAggregateVerify_invalidKey member bad,
          BlockOperationError.From_state_processing_per_block_processing_signature_sets_Error.BlockOperationError.From_state_processing_per_block_processing_signature_sets_Error.from]
        exact ⟨_, rfl, by simp⟩
  · rw [back] at unsorted
    refine .inr ?_
    rw [falls (.inr (.inl unsorted))]
    simp only [is_valid_indexed_attestation.is_valid_indexed_attestation, lh, empty, none, limits, short,
      decide_false, Bool.false_eq_true, ↓reduceIte, errors.BlockOperationError.invalid, typenum.uint.Unsigned.to_usize.U65536_U0, order]
    exact ⟨_, rfl, by simp⟩

end LeanLh.Refines.Signatures
