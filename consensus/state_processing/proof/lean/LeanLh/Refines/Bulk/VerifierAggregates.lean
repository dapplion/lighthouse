module

public import LeanLh.Refines.Bulk.VerifierConditions

/-!
# The bulk check: the conditions of the aggregates, and of the bid

The sets with the keys of several validators: indexed attestations, payload attestations and the sync aggregate. The bid is
here too, because it has its fork version from the schedule, as the payload attestations.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls EthLib.Serialization.Ssz EthLib.Serialization.Ssz.SszType
open LeanLh.StateAbs lean_entry LeanLh.Refines.Signatures
open state_processing.per_block_processing state_processing.per_block_processing.signature_sets

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The keys of the signers -/

/-- The keys of some validators in the state, as `SignedBy` reads them. -/
abbrev keysOf (t : BeaconState Preset.mainnet f.fork) (indices : List ValidatorIndex) : Except AccessorError (List BLSPubkey) :=
  indices.mapM fun i => (·.pubkey) <$> getValidator t i

theorem keysOf_lift (t : BeaconState Preset.mainnet f.fork) (indices : List ValidatorIndex) :
    (indices.mapM fun index => do return (← liftAccessor (getValidator t index)).pubkey : Except TransitionError (List BLSPubkey)) =
      (keysOf t indices).mapError .accessor := by
  induction indices with
  | nil => rfl
  | cons i rest ih =>
    simp only [keysOf] at ih ⊢
    rw [List.mapM_cons, List.mapM_cons, ih]
    cases getValidator t i with
    | error e => rfl
    | ok w => cases rest.mapM fun i => (·.pubkey) <$> getValidator t i <;> rfl

/-- The code finds the keys that the spec finds, or no signature is good for those keys. -/
theorem keysOf_corr (h64 : System.Platform.numBits = 64) (v : View f) (indices : List U64) :
    (∃ keys, indices.mapM (keyAt v) = some keys ∧ keysOf v.abs (indices.map u64) = .ok ((keys.map Model.cowKey).map specKey)) ∨
      indices.mapM (keyAt v) = none ∧ ∀ keys, keysOf v.abs (indices.map u64) = .ok keys →
        ∀ m s, SignatureChecks.bls.fastAggregateVerify keys.toArray m s = false := by
  have lists : lookKeys v indices = List.toArray <$> (keysOf v.abs (indices.map u64)).mapError .accessor := by
    rw [← keysOf_lift, lookKeys, List.mapM_toArray]
  have read {keys : List BLSPubkey} (look : lookKeys v indices = .ok keys.toArray) : keysOf v.abs (indices.map u64) = .ok keys := by
    rw [lists] at look
    cases found : keysOf v.abs (indices.map u64) with
    | error e => rw [found] at look; cases look
    | ok ks => rw [found] at look; exact congrArg Except.ok (congrArg Array.toList (Except.ok.inj look))
  rcases lookKeys_corr h64 v indices with ⟨keys, all, look⟩ | ⟨missing, ⟨e, look⟩ | ⟨keys, key, e, look, member, bad⟩⟩
  · exact .inl ⟨keys, all, read look⟩
  · refine .inr ⟨missing, fun keys found => ?_⟩
    rw [lists, found] at look
    cases look
  · refine .inr ⟨missing, fun keys' found m s => ?_⟩
    obtain rfl := Except.ok.inj ((read look).symm.trans found)
    exact fastAggregateVerify_invalidKey member bad m s

/-! ## Indexed attestations -/

theorem indexed_set_iff (setting : Setting spec config) (v : View f) (a : IndexedOf f) :
    SetIff (indexed_attestation_signature_set.per_block_processing Keys v.state v.state (indexedSignature a) a.ref spec)
      (SignedBy config v.abs DOMAIN_BEACON_ATTESTER (some a.abs.data.target.epoch) a.abs.attestingIndices.data.toList
        a.abs.data a.abs.signature) := by
  rw [indexed_set_copy, indexed_abs_indices, indexed_abs_signature]
  obtain ⟨domain, r, domained, signs, sets⟩ := indexed_attestation_signature_set_corr (config := config) setting.fits v a
  rcases keysOf_corr setting.h64 v a.indices.val with ⟨keys, all, found⟩ | ⟨missing, never⟩
  · rcases sets with ⟨keys', all', run⟩ | ⟨none_, -⟩
    · obtain rfl := Option.some.inj (all.symm.trans all')
      refine .inl ⟨_, run, ?_⟩
      rw [valid_multiple, message, root_toRoot]
      refine ⟨fun good => ⟨_, domain, r, found, domained, signs, good⟩, ?_⟩
      rintro ⟨keys', domain', r', found', domained', signs', good⟩
      obtain rfl := Except.ok.inj (found.symm.trans found')
      obtain rfl := Except.ok.inj (domained.symm.trans domained')
      obtain rfl := Except.ok.inj (signs.symm.trans signs')
      exact good
    · rw [all] at none_; cases none_
  · rcases sets with ⟨keys', all', -⟩ | ⟨-, e, run⟩
    · rw [missing] at all'; cases all'
    · refine .inr ⟨e, run, ?_⟩
      rintro ⟨keys, _, _, found, -, -, good⟩
      rw [never keys found] at good
      cases good

/-! ## The version of the schedule -/

/-- `get_domain` with the fork of `fork_at_epoch`, for any slot. -/
theorem scheduled_domain_ok (fits : SpecFits spec config) {kind : types.core.chain_spec.Domain} {constant : U32} {domainType : DomainType}
    (is : types.core.chain_spec.ChainSpec.get_domain_constant spec kind = ok constant)
    (le : ByteOrder.toLE 4 constant.val = domainType) (v : View f) (slot : types.core.slot_epoch.Slot) :
    ∃ fork domain,
      types.core.chain_spec.ChainSpec.fork_at_epoch spec (toU64 (computeEpochAtSlot Preset.mainnet (u64 slot))) = ok fork ∧
      scheduledDomain config v.abs domainType (u64 slot) = .ok domain ∧
      types.core.chain_spec.ChainSpec.get_domain spec (toU64 (computeEpochAtSlot Preset.mainnet (u64 slot))) kind fork
        v.genesis_validators_root = ok (toRoot domain) := by
  obtain ⟨fork, run, started, current⟩ := fork_at_epoch_ok fits (epoch_of_slot_near slot)
  obtain ⟨domain, same, run'⟩ := compute_domain_ok (config := config) is le fork.current_version v.genesis_validators_root
  rw [u64_toU64] at current
  refine ⟨fork, domain, run, ?_, ?_⟩
  · simp only [scheduledDomain, View.abs_genesis_validators_root]
    rw [← current, same]
    rfl
  · have late : ¬ u64 (toU64 (computeEpochAtSlot Preset.mainnet (u64 slot))) < u64 fork.epoch := UInt64.not_lt.mpr started
    simp only [types.core.chain_spec.ChainSpec.get_domain, lh, late, ↓reduceIte, run']

/-! ## Payload attestations -/

theorem payload_set_iff (setting : Setting spec config) (v : View f)
    (a : types.attestation.indexed_payload_attestation.IndexedPayloadAttestation) :
    SetIff (indexed_payload_attestation_signature_set.per_block_processing Keys v.state v.state a.signature a spec)
      (∃ keys domain r, keysOf v.abs (indexedPayloadAttestation a).attestingIndices.data.toList = .ok keys ∧
        scheduledDomain config v.abs DOMAIN_PTC_ATTESTER (indexedPayloadAttestation a).data.slot = .ok domain ∧
        computeSigningRoot (indexedPayloadAttestation a).data domain = .ok r ∧
        SignatureChecks.bls.fastAggregateVerify keys.toArray (bytesOfVector r) (indexedPayloadAttestation a).signature = true) := by
  obtain ⟨fork, domain, forked, domained, run⟩ := scheduled_domain_ok (config := config) (kind := .PTCAttester) setting.fits rfl
    setting.fits.domain_ptc_attester v a.data.slot
  obtain ⟨r, signs, run'⟩ := signing_root_ok
    types.attestation.payload_attestation_data.PayloadAttestationData.Insts.TypesCoreSigning_dataSignedRoot (x := a.data)
    (SszType.sized_of_countsBounded (by decide) (payloadAttestationData a.data)) domain rfl
  have sets : (∃ keys, a.attesting_indices.vec.val.mapM (keyAt v) = some keys ∧
        indexed_payload_attestation_signature_set.per_block_processing Keys v.state v.state a.signature a spec =
          ok (.Ok ⟨a.signature.bytes, keys.map Model.cowKey, toRoot r⟩)) ∨
      a.attesting_indices.vec.val.mapM (keyAt v) = none ∧ ∃ e,
        indexed_payload_attestation_signature_set.per_block_processing Keys v.state v.state a.signature a spec = ok (.Err e) := by
    rw [payload_set_copy]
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
  have indices : (indexedPayloadAttestation a).attestingIndices.data.toList = a.attesting_indices.vec.val.map u64 := rfl
  rw [indices]
  rcases keysOf_corr setting.h64 v a.attesting_indices.vec.val with ⟨keys, all, found⟩ | ⟨missing, never⟩
  · rcases sets with ⟨keys', all', code⟩ | ⟨none_, -⟩
    · obtain rfl := Option.some.inj (all.symm.trans all')
      refine .inl ⟨_, code, ?_⟩
      rw [valid_multiple, message, root_toRoot]
      refine ⟨fun good => ⟨_, domain, r, found, domained, signs, good⟩, ?_⟩
      rintro ⟨keys', domain', r', found', domained', signs', good⟩
      obtain rfl := Except.ok.inj (found.symm.trans found')
      obtain rfl := Except.ok.inj (domained.symm.trans domained')
      obtain rfl := Except.ok.inj (signs.symm.trans signs')
      exact good
    · rw [all] at none_; cases none_
  · rcases sets with ⟨keys', all', -⟩ | ⟨-, e, code⟩
    · rw [missing] at all'; cases all'
    · refine .inr ⟨e, code, ?_⟩
      rintro ⟨keys, _, _, found, -, -, good⟩
      rw [never keys found] at good
      cases good

/-! ## Sets that can be missing -/

/-- The code builds a set that is good exactly when `P` holds, or no set and `P` holds, or it returns an error and `P` is
false. -/
def OptionIff {E : Type} (run : Result (core.result.Result (Option SignatureSet) E)) (P : Prop) : Prop :=
  (run = ok (.Ok none) ∧ P) ∨ (∃ set, run = ok (.Ok (some set)) ∧ (valid set = true ↔ P)) ∨ ∃ e, run = ok (.Err e) ∧ ¬ P

theorem bid_set_iff (setting : Setting spec config) (v : View .gloas) (gloas : .glamsterdam ≤ Live.gloas.fork)
    (signed : types.execution.signed_execution_payload_bid.SignedExecutionPayloadBid) :
    OptionIff (execution_payload_bid_signature_set.include_execution_payload_bid
        (block_signature_verifier.BlockSignatureVerifier.include_execution_payload_bid.closure.Insts.CoreOpsFunctionFnTupleU64OptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
          Keys Copies Decodes) v.state v.state signed spec)
      ((signedBid signed).message.builderIndex ≠ BUILDER_INDEX_SELF_BUILD → ∃ builder domain r,
        getBuilder v.abs gloas (signedBid signed).message.builderIndex = .ok builder ∧
        scheduledDomain config v.abs DOMAIN_BEACON_BUILDER (signedBid signed).message.slot = .ok domain ∧
        computeSigningRoot (signedBid signed).message domain = .ok r ∧
        SignatureChecks.bls.verify builder.pubkey (bytesOfVector r) (signedBid signed).signature = true) := by
  rw [bid_set_copy]
  by_cases self : (signedBid signed).message.builderIndex = BUILDER_INDEX_SELF_BUILD
  · exact .inl ⟨execution_payload_bid_signature_set_self v signed self, fun other => absurd self other⟩
  obtain ⟨fork, domain, forked, domained, run⟩ := scheduled_domain_ok (config := config) (kind := .BeaconBuilder) setting.fits rfl
    setting.fits.domain_beacon_builder v signed.message.slot
  obtain ⟨r, signs, run'⟩ := signing_root_ok
    types.execution.execution_payload_bid.ExecutionPayloadBid.Insts.TypesCoreSigning_dataSignedRoot (x := signed.message)
    (bid_sized setting.h64 signed.message) domain rfl
  have code := execution_payload_bid_signature_set_eq v signed self forked run run'
  have condition (b : Prop) (same : (∃ builder, getBuilder v.abs gloas (signedBid signed).message.builderIndex = .ok builder ∧
        SignatureChecks.bls.verify builder.pubkey (bytesOfVector r) (signedBid signed).signature = true) ↔ b) :
      ((signedBid signed).message.builderIndex ≠ BUILDER_INDEX_SELF_BUILD → ∃ builder domain r,
        getBuilder v.abs gloas (signedBid signed).message.builderIndex = .ok builder ∧
        scheduledDomain config v.abs DOMAIN_BEACON_BUILDER (signedBid signed).message.slot = .ok domain ∧
        computeSigningRoot (signedBid signed).message domain = .ok r ∧
        SignatureChecks.bls.verify builder.pubkey (bytesOfVector r) (signedBid signed).signature = true) ↔ b := by
    rw [← same]
    constructor
    · intro h
      obtain ⟨builder, domain', r', found, domained', signs', good⟩ := h self
      obtain rfl := Except.ok.inj (domained.symm.trans domained')
      obtain rfl := Except.ok.inj (signs.symm.trans signs')
      exact ⟨builder, found, good⟩
    · rintro ⟨builder, found, good⟩ -
      exact ⟨builder, domain, r, found, domained, signs, good⟩
  have index : (UScalar.cast .Usize signed.message.builder_index).val = (signedBid signed).message.builderIndex.toNat :=
    cast_index setting.h64 _
  rw [index] at code
  cases at_index : v.extra.builders.vals[(signedBid signed).message.builderIndex.toNat]? with
  | none =>
    rw [at_index] at code
    refine .inr (.inr ⟨_, code, ?_⟩)
    rw [condition False ?_]
    · exact id
    · refine ⟨?_, False.elim⟩
      rintro ⟨builder, found, -⟩
      obtain ⟨w, there, -⟩ := getBuilder_ok_iff.mp found
      rw [at_index] at there
      cases there
  | some w =>
    rw [at_index, Option.bind_some] at code
    have found : getBuilder v.abs gloas (signedBid signed).message.builderIndex = .ok (builder w) :=
      getBuilder_ok_iff.mpr ⟨w, at_index, rfl⟩
    cases read : decoded w.pubkey with
    | none =>
      rw [read] at code
      obtain ⟨_, bad⟩ := decoded_none read
      refine .inr (.inr ⟨_, code, ?_⟩)
      rw [condition False ?_]
      · exact id
      · refine ⟨?_, False.elim⟩
        rintro ⟨b, found', good⟩
        obtain rfl := Except.ok.inj (found.symm.trans found')
        rw [show (builder w).pubkey = pubkey w.pubkey from rfl, verify_invalidKey bad] at good
        cases good
    | some c =>
      rw [read] at code
      obtain ⟨rfl, -⟩ := decoded_some read
      refine .inr (.inl ⟨_, code, ?_⟩)
      rw [condition _ Iff.rfl]
      show valid ⟨_, [w.pubkey.bytes], _⟩ = true ↔ _
      rw [valid_single, message, root_toRoot]
      constructor
      · exact fun good => ⟨_, found, good⟩
      · rintro ⟨b, found', good⟩
        obtain rfl := Except.ok.inj (found.symm.trans found')
        exact good

/-! ## The sync aggregate -/

theorem sync_set_iff (setting : Setting spec config) (v : View f) (aggregate : types.sync_committee.sync_aggregate.SyncAggregate)
    (slot : types.core.slot_epoch.Slot) (same : slot = v.slot) (b : B256) (size : aggregate.sync_committee_bits.bits.length = 512)
    (sums : SyncKeysOk (v.abs.currentSyncCommittee f.altair).value) :
    OptionIff (sync_aggregate_signature_set.per_block_processing (core.ops.function.Fn.Blanket Decodes) () aggregate slot b v.state spec)
      (∃ keys domain r,
        syncParticipantPubkeys (v.abs.currentSyncCommittee f.altair).value (syncAggregate aggregate).syncCommitteeBits = .ok keys ∧
        getDomain config v.abs DOMAIN_SYNC_COMMITTEE (some (computeEpochAtSlot Preset.mainnet (saturatingSub v.abs.slot 1))) = .ok domain ∧
        computeSigningRoot (root b) domain = .ok r ∧
        syncAggregateVerify .bls keys (bytesOfVector r) (syncAggregate aggregate).syncCommitteeSignature = true) := by
  subst same
  rw [sync_set_copy]
  obtain ⟨keys, domain, r, participants, domained, signs, ⟨run, good⟩ | ⟨set, run, good⟩⟩ :=
    sync_aggregate_signature_set_corr setting v f.altair aggregate b size sums
  · exact .inl ⟨run, keys, domain, r, participants, domained, signs, good⟩
  · refine .inr (.inl ⟨set, run, ?_⟩)
    rw [← good]
    refine ⟨fun good => ⟨keys, domain, r, participants, domained, signs, good⟩, ?_⟩
    rintro ⟨keys', domain', r', participants', domained', signs', good⟩
    obtain rfl := Except.ok.inj (participants.symm.trans participants')
    obtain rfl := Except.ok.inj (domained.symm.trans domained')
    obtain rfl := Except.ok.inj (signs.symm.trans signs')
    exact good

end LeanLh.Refines.Bulk
