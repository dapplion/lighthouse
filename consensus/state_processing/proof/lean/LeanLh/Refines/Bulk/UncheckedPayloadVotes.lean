module

public import LeanLh.Refines.Bulk.UncheckedSlashings

/-!
# The payload attestations without checks

`process_payload_attestations_skipped`: with good signatures, the run with `.False` is the run with `.True`.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls
open LeanLh.StateAbs LeanLh.Spec lean_entry LeanLh.Refines.Signatures LeanLh.Refines.Operations LeanLh.Refines.Attestations
open LeanLh.Refines.Withdrawals
open state_processing.per_block_processing state_processing.per_block_processing.process_operations
open state_processing.consensus_context types.attestation.payload_attestation

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The signature of an indexed payload attestation is good, with the version of the schedule. -/
def PayloadVoteGood (config : Config) (t : BeaconState Preset.mainnet Live.gloas.fork) (indexed : IndexedPayloadAttestation Preset.mainnet) :
    Prop :=
  ∃ keys domain r, indexed.attestingIndices.data.toList.mapM (fun i => (·.pubkey) <$> getValidator t i) = .ok keys ∧
    scheduledDomain config t DOMAIN_PTC_ATTESTER indexed.data.slot = .ok domain ∧
    computeSigningRoot indexed.data domain = .ok r ∧
    SignatureChecks.bls.fastAggregateVerify keys.toArray (bytesOfVector r) indexed.signature = true

/-- `is_valid_indexed_payload_attestation` with good signers: the check of the signature changes nothing. -/
theorem is_valid_indexed_payload_attestation_skipped (setting : Setting spec config) (v : View .gloas)
    (a : types.attestation.indexed_payload_attestation.IndexedPayloadAttestation)
    (version : v.abs.forkVersions.versionAt (computeEpochAtSlot Preset.mainnet (u64 a.data.slot)) =
      config.computeForkVersion (computeEpochAtSlot Preset.mainnet (u64 a.data.slot)))
    (signed : PayloadVoteGood config v.abs (indexedPayloadAttestation a)) :
    is_valid_indexed_payload_attestation.is_valid_indexed_payload_attestation v.state a .False spec =
      is_valid_indexed_payload_attestation.is_valid_indexed_payload_attestation v.state a .True spec := by
  obtain ⟨keys, domain, r, found, domained, signs, good⟩ := signed
  obtain ⟨domain', r', domained', signs', sets⟩ := indexed_payload_attestation_signature_set_corr setting.fits v a version
  have scheduled : scheduledDomain config v.abs DOMAIN_PTC_ATTESTER (indexedPayloadAttestation a).data.slot =
      getDomain config v.abs DOMAIN_PTC_ATTESTER (some (computeEpochAtSlot Preset.mainnet (u64 a.data.slot))) := by
    have slot : (indexedPayloadAttestation a).data.slot = u64 a.data.slot := rfl
    simp only [scheduledDomain, getDomain, Option.getD_some, slot, version]
  rw [scheduled] at domained
  obtain rfl := Except.ok.inj (domained.symm.trans domained')
  obtain rfl := Except.ok.inj (signs.symm.trans signs')
  have there : (indexedPayloadAttestation a).attestingIndices.data.toList = a.attesting_indices.vec.val.map u64 := rfl
  rw [there] at found
  obtain ⟨ks, all, rfl⟩ := keys_of_signed setting found good
  obtain ⟨set, built, holds⟩ : ∃ set, signature_sets.indexed_payload_attestation_signature_set
      is_valid_indexed_payload_attestation.is_valid_indexed_payload_attestation.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
      v.state v.state a.signature a spec = ok (.Ok set) ∧ valid set = true := by
    rcases sets with ⟨ks', all', run⟩ | ⟨missing, -⟩
    · obtain rfl := Option.some.inj (all.symm.trans all')
      exact ⟨_, run, by rw [valid_multiple, message, Hashing.root_toRoot]; exact good⟩
    · rw [missing] at all; cases all
  unfold is_valid_indexed_payload_attestation.is_valid_indexed_payload_attestation
  exact bind_same fun _ => ite_same (fun _ => rfl) fun _ => bind_same fun _ => bind_same fun _ =>
    ite_same (fun _ => skipped (by simp only [built, holds, lh, ↓reduceIte])) fun _ => rfl

theorem verify_payload_attestation_skipped (setting : Setting spec config) (v : View .gloas) (gloas : .glamsterdam ≤ Live.gloas.fork)
    (versions : VersionsOk config v.abs)
    {attestations : List PayloadAttestation} (sized : ∀ a ∈ attestations, a.aggregation_bits.bits.length = 512)
    (roots : RootsDiffer (attestations.map payloadAttestation)) (a : PayloadAttestation) (member : a ∈ attestations)
    (ctxt : ConsensusContext) (indexed : PayloadIndexedOk spec v ctxt attestations)
    (good : ∃ indexed, getIndexedPayloadAttestation config v.abs gloas (payloadAttestation a) = .ok indexed ∧
      PayloadVoteGood config v.abs indexed) :
    verify_payload_attestation.verify_payload_attestation v.state a ctxt .False spec =
      verify_payload_attestation.verify_payload_attestation v.state a ctxt .True spec := by
  unfold verify_payload_attestation.verify_payload_attestation
  refine bind_same fun _ => bind_same fun _ => ite_same (fun _ => ?_) fun _ => rfl
  cases sum : addChecked (u64 a.data.slot) 1 with
  | error e =>
    obtain ⟨e', failed⟩ := checked_error e
    simp only [sum, lh, failed]
  | ok next =>
    simp only [sum, lh, u64_toU64]
    refine ite_same (fun here => ?_) fun _ => rfl
    have before : (u64 a.data.slot).toNat + 1 = (u64 v.slot).toNat := by
      rw [← here]; exact (addChecked_ok_iff.mp sum).2.symm
    rcases context_payload_corr (config := config) setting v gloas sized roots a member ctxt indexed with
      ⟨i, map, eth, -, run⟩ | ⟨-, e', run⟩
    · obtain ⟨_, eth', signed⟩ := good
      obtain rfl := Except.ok.inj (eth.symm.trans eth')
      have data : u64 i.data.slot = u64 a.data.slot := by
        obtain ⟨_, _, _, same, _⟩ := getIndexedPayloadAttestation_spec eth
        exact congrArg PayloadAttestationData.slot same
      have version := version_before versions (slot := u64 a.data.slot) (by rw [before, View.abs_slot])
      simp only [run, lh, is_valid_indexed_payload_attestation_skipped setting v i (by rw [data]; exact version) signed]
    · simp only [run, lh]

theorem list_payloadVotes (body : types.block.beacon_block_body.BeaconBlockBodyGloas) (gloas : .glamsterdam ≤ Live.gloas.fork) :
    ((BodyOf.abs (f := .gloas) body).payloadAttestations gloas).data.toList = body.payload_attestations.vec.val.map payloadAttestation :=
  List.toList_toArray

theorem process_payload_attestations_skipped (setting : Setting spec config) (v : View .gloas)
    (versions : VersionsOk config v.abs) (total : TotalBuilt v)
    (previous : CommitteesBuilt v .Previous) (current : CommitteesBuilt v .Current)
    (block : BlockOf .gloas) (body : types.block.beacon_block_body.BeaconBlockBodyGloas) (its : block.message.body = body)
    (signed : BodySigned config v.abs block.abs)
    (sized : ∀ a ∈ body.payload_attestations.vec.val, a.aggregation_bits.bits.length = 512)
    (roots : RootsDiffer (body.payload_attestations.vec.val.map payloadAttestation))
    (ctxt : ConsensusContext) (context : ContextOk v ctxt)
    (indexed : PayloadIndexedOk spec v ctxt body.payload_attestations.vec.val) :
    process_payload_attestations (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator PayloadAttestation) v.state
        ⟨body.payload_attestations.vec.deref, 0⟩ .False ctxt spec =
      process_payload_attestations (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator PayloadAttestation) v.state
        ⟨body.payload_attestations.vec.deref, 0⟩ .True ctxt spec := by
  have gloas : .glamsterdam ≤ Live.gloas.fork := by decide
  have items := slice_yields body.payload_attestations.vec.deref
  have value : body.payload_attestations.vec.deref.val = body.payload_attestations.vec.val := by simp
  rw [value] at items
  unfold process_payload_attestations process_payload_attestations_loop
  simp only [build_committee_cache_built v .Current current total, build_committee_cache_built v .Previous previous total,
    core.iter.traits.iterator.Iterator.enumerate.trait_default, core.iter.traits.iterator.Iterator.enumerate.default, lh]
  refine loop_same (Rel := fun left s => (∃ n, Yields (core.iter.traits.iterator.IteratorEnumerate
      (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator PayloadAttestation)) (numbered n left) s.1) ∧
      (∀ a ∈ left, a ∈ body.payload_attestations.vec.val) ∧ s.2.1 = v.state ∧
      PayloadAfter spec v body.payload_attestations.vec.val s.2.2) ?_ ?_ _ _
    ⟨⟨0, enumerate_all_yields _ _ _ items body.payload_attestations.vec.property⟩, fun _ h => h, rfl, context, indexed⟩
  · rintro ⟨iter, _, ctxt'⟩ ⟨⟨n, iter', next⟩, _, rfl, held⟩
    have next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator
      PayloadAttestation) iter = ok (none, iter') := next
    exact ⟨_, by simp only [process_payload_attestations_loop.body, next, lh]; rfl, by simp only [process_payload_attestations_loop.body, next, lh]⟩
  · rintro a left ⟨iter, _, ctxt'⟩ ⟨⟨n, iter', next, rest⟩, within, rfl, held⟩
    have next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator
      PayloadAttestation) iter = ok (some (usizeOf n, a), iter') := next
    have member := within a List.mem_cons_self
    obtain ⟨i, keys, domain, r, value, good⟩ := signed.payloadAttestations gloas (payloadAttestation a) (by
      rw [body_abs, its, list_payloadVotes]
      exact List.mem_map_of_mem member)
    have equal := verify_payload_attestation_skipped setting v gloas versions sized roots a member ctxt' held.indexed
      ⟨i, value, keys, domain, r, good⟩
    refine ⟨by simp only [process_payload_attestations_loop.body, next, lh, process_payload_attestation, equal], ?_⟩
    simp only [process_payload_attestations_loop.body, next, lh]
    rcases process_payload_attestation_corr setting v gloas versions sized roots a member (usizeOf n) ctxt' held
      with ⟨r, t', run, eth, ⟨⟩, w', ctxt'', rfl, rfl, rfl, after⟩ | ⟨r, e, run, eth, err, stop⟩
    · simp only [run, lh]
      exact .inl ⟨_, rfl, ⟨n + 1, rest⟩, fun a inside => within a (List.mem_cons_of_mem _ inside), rfl, after⟩
    · obtain ⟨r, state', ctxt''⟩ := r
      simp only at stop
      subst stop
      simp only [run, lh]
      exact .inr ⟨_, rfl⟩

end LeanLh.Refines.Bulk
