module

public import LeanLh.Refines.Bulk.VerifierInclude
public import LeanLh.Refines.Bulk.VerifierIndexed
public import LeanLh.Refines.Attestations.Attestations

/-!
# The bulk check: the attestations and the payload attestations

`include_attestations` and `include_payload_attestations`. The two read the indexed attestations from the context, or put them
there. What the context knows stays true (`KnownContext`).
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls EthLib.Serialization.Ssz EthLib.Serialization.Ssz.SszType
open LeanLh.StateAbs lean_entry LeanLh.Refines.Signatures
open state_processing.per_block_processing state_processing.per_block_processing.signature_sets state_processing.consensus_context
open state_processing.per_block_processing.block_signature_verifier types.block.beacon_block_body

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- A part that can change the context. -/
def PartIn {E : Type} (v : View f) (spec : types.core.chain_spec.ChainSpec) (Keep : ConsensusContext → Prop)
    (sets : alloc.vec.Vec SignatureSet) (n : Nat) (P C : Prop)
    (run : Result (core.result.Result Unit E × BlockSignatureVerifier × ConsensusContext)) : Prop :=
  (∃ out ctxt', run = ok (.Ok (), verifier v spec out, ctxt') ∧ Keep ctxt' ∧ Adds sets out n P C) ∨
    ∃ e self ctxt', run = ok (.Err e, self, ctxt') ∧ ¬ (P ∧ C)

/-! ## The attestations -/

/-- The signature of an attestation, as `BodySigned` has it. -/
abbrev AttestationSigned (config : Config) (t : BeaconState Preset.mainnet f.fork) (a : Attestation Preset.mainnet f.fork) : Prop :=
  Countable t a → ∃ indexed, getIndexedAttestation t a = .ok indexed ∧
    indexed.attestingIndices.data.toList.length ≤ maxAttesters Preset.mainnet f.fork ∧ VotesSigned config t indexed

theorem attestations_read (body : BodyOf f) : (∃ n, BeaconBlockBodyRef.attestations_len body.ref = ok n) ∧ body.attestations.length ≤ 8 := by
  cases f with
  | fulu => exact ⟨⟨_, rfl⟩, (BeaconBlockBodyFulu.attestations body).len_le⟩
  | gloas => exact ⟨⟨_, rfl⟩, (BeaconBlockBodyGloas.attestations body).len_le⟩

theorem include_attestations_corr (setting : Setting spec config) (v : View f) (ready : SignReady v) (block : BlockOf f)
    (needs : SignNeeds config v.abs block) (ctxt : ConsensusContext) (known : KnownContext spec v block ctxt)
    (sets : alloc.vec.Vec SignatureSet) (few : sets.val.length ≤ 1000) :
    PartIn v spec (KnownContext spec v block) sets 8 (∀ a ∈ block.message.body.attestations, AttestationSigned config v.abs a.abs)
      (∀ a ∈ block.message.body.attestations, Countable v.abs a.abs)
      (BlockSignatureVerifier.include_attestations Keys Copies Decodes (verifier v spec sets) block.signed ctxt) := by
  have room := usize_room setting.h64
  obtain ⟨⟨n, len⟩, most⟩ := attestations_read block.message.body
  obtain ⟨iter, read, items⟩ := LeanLh.Refines.Attestations.attestations_ok block.message.body
  have signature (a : AttestationOf f) : types.attestation.attestation.AttestationRef.signature a.ref = ok (signatureOf a) := by
    cases f <;> rfl
  have result := sets_loop (body := fun s => BlockSignatureVerifier.include_attestations_loop.body Keys Copies v.state v.state spec
      s.1 s.2.1 s.2.2)
    (fun (xs : List (AttestationOf f)) (it : alloc.vec.into_iter.IntoIter _) => it.val = xs.map AttestationOf.ref)
    (fun sets ctxt => ({ sets }, ctxt)) (KnownContext spec v block) (fun sets ctxt => (.Ok (), { sets }, ctxt))
    (fun b => ∃ e pss ctxt', b = (.Err e, pss, ctxt')) (fun a => AttestationSigned config v.abs a.abs) (fun a => Countable v.abs a.abs) 1
    block.message.body.attestations
    (fun it sets _ h => by simp only [BlockSignatureVerifier.include_attestations_loop.body, Attestations.into_iter_none h, lh])
    (fun it sets ctxt a rest member h known room => by
      obtain ⟨it', next, h'⟩ := Attestations.into_iter_some h
      rcases context_indexed setting v ready needs.body.attestations needs.roots a member ctxt known.attestations with
        ⟨i, map, look, keep, same, value⟩ | ⟨e, look, many⟩
      · have known' : KnownContext spec v block { ctxt with indexed_attestations := map } :=
          ⟨⟨known.context.slot, known.context.current, known.context.previous, known.context.proposer⟩, known.root, keep,
            ⟨known.payloadAttestations.entries⟩⟩
        rcases indexed_set_iff setting v i with ⟨set, run, good⟩ | ⟨e, run, never⟩
        · rw [same] at run
          obtain ⟨out, pushed, adds⟩ := push_adds sets set good room
          refine .inl ⟨it', out, _, by simp only [BlockSignatureVerifier.include_attestations_loop.body, next, lh, look, signature, run,
            pushed], h', known', adds.imp (Nat.le_refl _) (fun signed countable => ⟨i.abs, value countable, indexed_few i, signed⟩) ?_⟩
          intro signed countable
          obtain ⟨i', found, -, signed⟩ := signed countable
          obtain rfl := Except.ok.inj ((value countable).symm.trans found)
          exact ⟨signed, trivial⟩
        · rw [same] at run
          obtain ⟨e', made⟩ := set_error e
          refine .inr ⟨(.Err e', { sets }, { ctxt with indexed_attestations := map }),
            by simp only [BlockSignatureVerifier.include_attestations_loop.body, next, lh, look, signature, run, made], ⟨_, _, _, rfl⟩, ?_⟩
          rintro ⟨signed, countable⟩
          obtain ⟨i', found, -, signed⟩ := signed countable
          obtain rfl := Except.ok.inj ((value countable).symm.trans found)
          exact never signed
      · refine .inr ⟨(.Err (.AttestationValidationError e), { sets }, ctxt),
          by simp only [BlockSignatureVerifier.include_attestations_loop.body, next, lh, look,
            Error.Insts.CoreConvertFromBlockOperationErrorAttestationInvalid.from], ⟨_, _, _, rfl⟩, ?_⟩
        rintro ⟨signed, countable⟩
        obtain ⟨i', found, short, -⟩ := signed countable
        exact absurd (many countable i' found) (Nat.not_lt.mpr short))
    block.message.body.attestations (fun _ h => h) iter sets ctxt items known (by omega)
  simp only [BlockSignatureVerifier.include_attestations, lh, read, len, verifier]
  unfold BlockSignatureVerifier.include_attestations_loop
  rcases result with ⟨out, ctxt', run, keep, adds⟩ | ⟨b, run, ⟨e, pss, ctxt', rfl⟩, never⟩
  · refine .inl ⟨out, ctxt', ?_, keep, adds.imp (by omega) id fun p c => ⟨p, c⟩⟩
    erw [run]
    simp only [lh]
    rfl
  · refine .inr ⟨e, { verifier v spec sets with sets := pss }, ctxt', ?_, never⟩
    erw [run]
    simp only [lh]
    rfl

/-! ## The payload attestations -/

/-- The signature of a payload attestation, as `BodySigned` has it. -/
abbrev PayloadSigned (config : Config) (t : BeaconState Preset.mainnet f.fork) (gloas : .glamsterdam ≤ f.fork)
    (a : PayloadAttestation Preset.mainnet) : Prop :=
  ∃ indexed keys domain r, getIndexedPayloadAttestation config t gloas a = .ok indexed ∧
    indexed.attestingIndices.data.toList.mapM (fun i => (·.pubkey) <$> getValidator t i) = .ok keys ∧
    scheduledDomain config t DOMAIN_PTC_ATTESTER indexed.data.slot = .ok domain ∧
    computeSigningRoot indexed.data domain = .ok r ∧
    SignatureChecks.bls.fastAggregateVerify keys.toArray (bytesOfVector r) indexed.signature = true

/-- The code takes the signature from the attestation, and the spec from the indexed one. The two are equal. -/
theorem payload_signature_eq {t : BeaconState Preset.mainnet f.fork} {gloas : .glamsterdam ≤ f.fork}
    {a : types.attestation.payload_attestation.PayloadAttestation}
    {i : types.attestation.indexed_payload_attestation.IndexedPayloadAttestation}
    (made : getIndexedPayloadAttestation config t gloas (payloadAttestation a) = .ok (indexedPayloadAttestation i)) :
    a.signature = i.signature := by
  obtain ⟨_, _, _, _, same⟩ := getIndexedPayloadAttestation_spec made
  have equal : ∀ {x y : bls.generic_aggregate_signature.GenericAggregateSignature PublicKey AggregatePublicKey PointSignature
      AggregateSignature}, aggregateSignature x = aggregateSignature y → x = y := by
    rintro ⟨x⟩ ⟨y⟩ h
    exact congrArg _ (Signatures.bytes_injective _ h)
  exact (equal (x := i.signature) (y := a.signature) same).symm

theorem include_payload_attestations_corr (setting : Setting spec config) (v : View f) (block : BlockOf f)
    (needs : SignNeeds config v.abs block) (ctxt : ConsensusContext) (known : KnownContext spec v block ctxt)
    (sets : alloc.vec.Vec SignatureSet) (few : sets.val.length ≤ 1000) :
    PartIn v spec (KnownContext spec v block) sets 4 (∀ gloas, ∀ a ∈ block.message.body.payloadVotes, PayloadSigned config v.abs gloas
        (payloadAttestation a)) True
      (BlockSignatureVerifier.include_payload_attestations Keys Copies Decodes (verifier v spec sets) block.signed ctxt) := by
  have room := usize_room setting.h64
  cases f with
  | fulu =>
    have read : BeaconBlockBodyRef.payload_attestations block.message.body.ref = ok (.Err .IncorrectStateVariant) := rfl
    refine .inl ⟨sets, ctxt, by simp only [BlockSignatureVerifier.include_payload_attestations, lh, read], known,
      (Adds.none (fun gloas => absurd gloas (by decide))).imp (by omega) id fun p _ => ⟨p, trivial⟩⟩
  | gloas =>
    have gloas : Fork.glamsterdam ≤ Live.gloas.fork := by decide
    have most : block.message.body.payloadVotes.length ≤ 4 :=
      (BeaconBlockBodyGloas.payload_attestations block.message.body).len_le
    have read : BeaconBlockBodyRef.payload_attestations block.message.body.ref =
      ok (.Ok (BeaconBlockBodyGloas.payload_attestations block.message.body)) := rfl
    have result := sets_loop (body := fun s => BlockSignatureVerifier.include_payload_attestations_loop.body Keys Copies v.state v.state spec
        s.1 s.2.1 s.2.2) SliceAt
      (fun sets ctxt => ({ sets }, ctxt)) (KnownContext spec v block) (fun sets ctxt => (.Ok (), { sets }, ctxt))
      (fun b => ∃ e pss ctxt', b = (.Err e, pss, ctxt')) (fun a => PayloadSigned config v.abs gloas (payloadAttestation a)) (fun _ => True) 1
      block.message.body.payloadVotes
      (fun it sets _ h => by simp only [BlockSignatureVerifier.include_payload_attestations_loop.body, h.done, lh])
      (fun it sets ctxt a rest member h known room => by
        obtain ⟨it', next, h'⟩ := h.next
        rcases Attestations.context_payload_corr setting v gloas needs.body.payloadVotes needs.payloadRoots a member ctxt
          known.payloadAttestations with ⟨i, map, value, keep, look⟩ | ⟨⟨e, value⟩, e', look⟩
        · have known' : KnownContext spec v block { ctxt with indexed_payload_attestations := map } :=
            ⟨⟨known.context.slot, known.context.current, known.context.previous, known.context.proposer⟩, known.root,
              ⟨known.attestations.entries⟩, keep⟩
          rcases payload_set_iff setting v i with ⟨set, run, good⟩ | ⟨e, run, never⟩
          · rw [← payload_signature_eq value] at run
            obtain ⟨out, pushed, adds⟩ := push_adds sets set good room
            refine .inl ⟨it', out, _, by simp only [BlockSignatureVerifier.include_payload_attestations_loop.body, next, lh, look, run,
              pushed], h', known', adds.imp (Nat.le_refl _) (fun signed => ⟨_, signed.choose, signed.choose_spec.choose,
                signed.choose_spec.choose_spec.choose, value, signed.choose_spec.choose_spec.choose_spec⟩) ?_⟩
            rintro ⟨i', keys, domain, r, found, signed⟩ -
            obtain rfl := Except.ok.inj (value.symm.trans found)
            exact ⟨⟨keys, domain, r, signed⟩, trivial⟩
          · rw [← payload_signature_eq value] at run
            obtain ⟨e', made⟩ := set_error e
            refine .inr ⟨(.Err e', { sets }, { ctxt with indexed_payload_attestations := map }),
              by simp only [BlockSignatureVerifier.include_payload_attestations_loop.body, next, lh, look, run, made], ⟨_, _, _, rfl⟩, ?_⟩
            rintro ⟨⟨i', keys, domain, r, found, signed⟩, -⟩
            obtain rfl := Except.ok.inj (value.symm.trans found)
            exact never ⟨keys, domain, r, signed⟩
        · refine .inr ⟨(.Err (.PayloadAttestationValidationError e'), { sets }, ctxt),
            by simp only [BlockSignatureVerifier.include_payload_attestations_loop.body, next, lh, look,
              Error.Insts.CoreConvertFromBlockOperationErrorPayloadAttestationInvalid.from], ⟨_, _, _, rfl⟩, ?_⟩
          rintro ⟨⟨i', _, _, _, found, -⟩, -⟩
          rw [value] at found
          cases found)
      block.message.body.payloadVotes (fun _ h => h) ⟨(BeaconBlockBodyGloas.payload_attestations block.message.body).vec.deref, 0⟩ sets ctxt
      (by
        have := SliceAt.start (BeaconBlockBodyGloas.payload_attestations block.message.body).vec.deref
        rwa [deref_val] at this) known (by omega)
    simp only [BlockSignatureVerifier.include_payload_attestations, lh, read, ssz_types.progressive_variable_list.ProgressiveVariableList.len.U4,
      ssz_types.progressive_variable_list.Deref.deref.U4, core.slice.Slice.iter, verifier]
    unfold BlockSignatureVerifier.include_payload_attestations_loop
    rcases result with ⟨out, ctxt', run, keep, adds⟩ | ⟨b, run, ⟨e, pss, ctxt', rfl⟩, never⟩
    · refine .inl ⟨out, ctxt', ?_, keep, adds.imp (by omega) (fun p _ => p) fun p _ => ⟨p gloas, fun _ _ => trivial⟩⟩
      erw [run]
      simp only [lh]
      rfl
    · refine .inr ⟨e, { verifier v spec sets with sets := pss }, ctxt', ?_, fun ⟨p, _⟩ => never ⟨p gloas, fun _ _ => trivial⟩⟩
      erw [run]
      simp only [lh]
      rfl

end LeanLh.Refines.Bulk
