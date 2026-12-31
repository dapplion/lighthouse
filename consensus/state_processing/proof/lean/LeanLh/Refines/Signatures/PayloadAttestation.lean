module

public import LeanLh.Refines.Signatures.IndexedAttestation
public import LeanLh.Refines.Signatures.ForkAt
public import LeanLh.Refines.Signatures.Sets
public import EthLib.Consensus.PayloadTimeliness

/-!
# `is_valid_indexed_payload_attestation`
-/

@[expose] public section

namespace LeanLh.Refines.Signatures

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry

open state_processing.per_block_processing state_processing.per_block_processing.signature_sets

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The set of a payload attestation with the keys of the signers, or an error where a key is missing. -/
theorem indexed_payload_attestation_signature_set_corr (fits : SpecFits spec config) (v : View f)
    (a : types.attestation.indexed_payload_attestation.IndexedPayloadAttestation)
    (version : v.abs.forkVersions.versionAt (computeEpochAtSlot Preset.mainnet (u64 a.data.slot)) =
      config.computeForkVersion (computeEpochAtSlot Preset.mainnet (u64 a.data.slot))) :
    ∃ domain r, getDomain config v.abs DOMAIN_PTC_ATTESTER (some (computeEpochAtSlot Preset.mainnet (u64 a.data.slot))) = .ok domain ∧
      computeSigningRoot (payloadAttestationData a.data) domain = .ok r ∧
      ((∃ keys, a.attesting_indices.vec.val.mapM (keyAt v) = some keys ∧
          indexed_payload_attestation_signature_set
            is_valid_indexed_payload_attestation.is_valid_indexed_payload_attestation.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
            v.state v.state a.signature a spec = ok (.Ok ⟨a.signature.bytes, keys.map Model.cowKey, toRoot r⟩)) ∨
        a.attesting_indices.vec.val.mapM (keyAt v) = none ∧ ∃ e, indexed_payload_attestation_signature_set
            is_valid_indexed_payload_attestation.is_valid_indexed_payload_attestation.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
            v.state v.state a.signature a spec = ok (.Err e)) := by
  obtain ⟨fork, domain, forked, same, run⟩ := get_domain_fork_at_epoch_ok (config := config) (kind := .PTCAttester) fits rfl
    fits.domain_ptc_attester v (epoch_of_slot_near a.data.slot) (by rw [u64_toU64]; exact version)
  obtain ⟨r, signs, run'⟩ := signing_root_ok
    types.attestation.payload_attestation_data.PayloadAttestationData.Insts.TypesCoreSigning_dataSignedRoot (x := a.data)
    (SszType.sized_of_countsBounded (by decide) (payloadAttestationData a.data)) domain rfl
  refine ⟨domain, r, by rw [u64_toU64] at same; exact same, signs, ?_⟩
  simp only [indexed_payload_attestation_signature_set, indexed_payload_attestation_signature_set_from_pubkeys, lh,
    ssz_types.variable_list.Deref.deref.U512, ssz_types.variable_list.VariableList.len.U512, core.slice.Slice.iter]
  refine keys_loop (E := signature_sets.Error) v a.attesting_indices.vec.deref a.signature.bytes (toRoot r) ?_ ?_ ?_
    a.attesting_indices.vec.val 0 (alloc.vec.Vec.with_capacity CowKey _) (deref_val _) rfl
  · intro i ks rest
    simp only [indexed_payload_attestation_signature_set_from_pubkeys_loop.body, slice_end rest, lh, forked, run, run']
  · intro i ks x xs key rest found
    unfold keyAt at found
    simp only [indexed_payload_attestation_signature_set_from_pubkeys_loop.body, (slice_next rest).1, lh, found,
      is_valid_indexed_payload_attestation.is_valid_indexed_payload_attestation.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey.call]
  · intro i ks x xs rest found
    unfold keyAt at found
    simp only [indexed_payload_attestation_signature_set_from_pubkeys_loop.body, (slice_next rest).1, lh, found,
      is_valid_indexed_payload_attestation.is_valid_indexed_payload_attestation.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey.call]
    exact ⟨_, rfl⟩

/-- The code takes the version from the schedule at the slot of the vote, and the spec from the state. The slot of
the vote is the one before the slot of the state, so `VersionsOk` gives `version`. -/
theorem is_valid_indexed_payload_attestation_corr (setting : Setting spec config) (v : View f)
    (a : types.attestation.indexed_payload_attestation.IndexedPayloadAttestation)
    (version : v.abs.forkVersions.versionAt (computeEpochAtSlot Preset.mainnet (u64 a.data.slot)) =
      config.computeForkVersion (computeEpochAtSlot Preset.mainnet (u64 a.data.slot))) :
    CheckCorr (is_valid_indexed_payload_attestation.is_valid_indexed_payload_attestation v.state a .True spec)
      (isValidIndexedPayloadAttestation config .bls v.abs (indexedPayloadAttestation a)) := by
  obtain ⟨domain, r, domained, signs, sets⟩ := indexed_payload_attestation_signature_set_corr setting.fits v a version
  have there : (indexedPayloadAttestation a).attestingIndices.data.toList = a.attesting_indices.vec.val.map u64 := rfl
  have empty : ssz_types.variable_list.VariableList.is_empty.U512 a.attesting_indices = ok (decide (a.attesting_indices.vec.val = [])) := by
    rw [ssz_types.variable_list.VariableList.is_empty.U512]
    cases a.attesting_indices.vec.val <;> rfl
  obtain ⟨b, order, sorted⟩ := is_sorted_ok a.attesting_indices.vec.deref
  rw [deref_val] at sorted
  by_cases none : a.attesting_indices.vec.val = []
  · refine .inr ?_
    have falls : isValidIndexedPayloadAttestation config .bls v.abs (indexedPayloadAttestation a) = .ok false := by
      unfold isValidIndexedPayloadAttestation
      rw [there, none]
      simp only [List.map_nil, true_or, ↓reduceIte]
      rfl
    rw [falls]
    simp only [is_valid_indexed_payload_attestation.is_valid_indexed_payload_attestation, lh, empty, none, decide_true, ↓reduceIte,
      errors.BlockOperationError.invalid]
    exact ⟨_, rfl, by simp⟩
  cases b with
  | false =>
    refine .inr ?_
    have falls : isValidIndexedPayloadAttestation config .bls v.abs (indexedPayloadAttestation a) = .ok false := by
      have unsorted : a.attesting_indices.vec.val.map u64 ≠ (a.attesting_indices.vec.val.map u64).mergeSort (· ≤ ·) := by
        intro same; simpa using sorted.mpr same
      unfold isValidIndexedPayloadAttestation
      rw [there]
      rw [ite_eq_left (.inr unsorted)]
      rfl
    rw [falls]
    simp only [is_valid_indexed_payload_attestation.is_valid_indexed_payload_attestation, lh, empty, none, decide_false,
      Bool.false_eq_true, ↓reduceIte, ssz_types.variable_list.Deref.deref.U512, order, errors.BlockOperationError.invalid]
    exact ⟨_, rfl, by simp⟩
  | true =>
    have shape : ¬ (a.attesting_indices.vec.val.map u64 = [] ∨
        a.attesting_indices.vec.val.map u64 ≠ (a.attesting_indices.vec.val.map u64).mergeSort (· ≤ ·)) := by
      rw [List.map_eq_nil_iff]
      rintro (empty | unsorted)
      · exact none empty
      · exact unsorted (sorted.mp rfl)
    have equation : isValidIndexedPayloadAttestation config .bls v.abs (indexedPayloadAttestation a) =
        (lookKeys v a.attesting_indices.vec.val).map fun keys =>
          SignatureChecks.bls.fastAggregateVerify keys (bytesOfVector r) (bytes a.signature.bytes) := by
      unfold isValidIndexedPayloadAttestation
      rw [there, ite_eq_right shape]
      change (lookKeys v a.attesting_indices.vec.val >>= _) = _
      cases lookKeys v a.attesting_indices.vec.val with
      | error e => rfl
      | ok keys =>
        have domained' : getDomain config v.abs DOMAIN_PTC_ATTESTER
          (some (computeEpochAtSlot Preset.mainnet (indexedPayloadAttestation a).data.slot)) = .ok domain := domained
        have signs' : computeSigningRoot (indexedPayloadAttestation a).data domain = .ok r := signs
        simp only [lh, domained', signs', liftSsz, Except.mapError]
        rfl
    rw [equation]
    simp only [is_valid_indexed_payload_attestation.is_valid_indexed_payload_attestation, lh, empty, none, decide_false,
      Bool.false_eq_true, ↓reduceIte, ssz_types.variable_list.Deref.deref.U512, order, errors.BlockOperationError.invalid]
    rcases sets with ⟨keys, all, run⟩ | ⟨missing, e, run⟩
    · rcases lookKeys_corr setting.h64 v a.attesting_indices.vec.val with ⟨keys', all', looks⟩ | ⟨missing, -⟩
      · obtain rfl : keys = keys' := Option.some.inj (all.symm.trans all')
        have same : valid ⟨a.signature.bytes, keys.map Model.cowKey, toRoot r⟩ =
            SignatureChecks.bls.fastAggregateVerify ((keys.map Model.cowKey).map specKey).toArray
              (bytesOfVector r) (bytes a.signature.bytes) := by
          rw [valid_multiple, message, root_toRoot]
        rw [looks]
        simp only [verify_true, lh, run, ↓reduceIte, same, Except.map]
        cases accepts : SignatureChecks.bls.fastAggregateVerify ((keys.map Model.cowKey).map specKey).toArray
            (bytesOfVector r) (bytes a.signature.bytes) with
        | true => exact .inl ⟨rfl, rfl⟩
        | false => exact .inr ⟨_, rfl, by simp⟩
      · rw [missing] at all; cases all
    · refine .inr ?_
      rcases lookKeys_corr setting.h64 v a.attesting_indices.vec.val with ⟨keys', all', -⟩ | ⟨-, ⟨e', looks⟩ | ⟨keys, key, e', looks, member, bad⟩⟩
      · rw [missing] at all'; cases all'
      · rw [looks]
        simp only [verify_true, lh, run, ↓reduceIte, Except.map,
          BlockOperationError.From_state_processing_per_block_processing_signature_sets_Error.BlockOperationError.From_state_processing_per_block_processing_signature_sets_Error.from]
        exact ⟨_, rfl, by simp⟩
      · rw [looks]
        simp only [verify_true, lh, run, ↓reduceIte, Except.map, fastAggregateVerify_invalidKey member bad,
          BlockOperationError.From_state_processing_per_block_processing_signature_sets_Error.BlockOperationError.From_state_processing_per_block_processing_signature_sets_Error.from]
        exact ⟨_, rfl, by simp⟩

end LeanLh.Refines.Signatures
