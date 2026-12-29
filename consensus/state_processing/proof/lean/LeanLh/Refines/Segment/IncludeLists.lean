module

public import LeanLh.Refines.Bulk.VerifierSlot

/-!
# The bulk check with sets of other blocks before: the lists of operations

The lemmas `include_*_corr` of `Bulk/Verifier*.lean` are for a verifier with few sets, because they are about one block. These
are the same lemmas with a larger bound: at most 32 blocks are in one batch, and one block adds at most 82 sets. The proofs are
the same.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls EthLib.Serialization.Ssz EthLib.Serialization.Ssz.SszType
open LeanLh.StateAbs lean_entry LeanLh.Refines.Signatures
open state_processing.per_block_processing state_processing.per_block_processing.signature_sets state_processing.consensus_context
open state_processing.per_block_processing.block_signature_verifier types.block.beacon_block_body

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem include_exits_many (setting : Setting spec config) (v : View f) (block : BlockOf f) (sets : alloc.vec.Vec SignatureSet)
    (few : sets.val.length ≤ 2 ^ 20) :
    Part v spec sets 16 (∀ e ∈ block.message.body.exits.val, ExitSigned config v.abs (signedVoluntaryExit e)) True
      (BlockSignatureVerifier.include_exits Keys Copies Decodes (verifier v spec sets) block.signed) := by
  have room := usize_room setting.h64
  have most := exits_few block.message.body
  obtain ⟨list, n, read, len, iter⟩ := exits_read block.message.body
  have result := sets_loop (body := fun s => BlockSignatureVerifier.include_exits_loop.body Keys Copies v.state v.state spec s.1 s.2)
    SliceAt (fun sets (_ : Unit) => { sets }) (fun _ => True) (fun sets _ => (.Ok (), { sets })) (fun b => ∃ e pss, b = (.Err e, pss))
    (fun e => ExitSigned config v.abs (signedVoluntaryExit e)) (fun _ => True) 1 block.message.body.exits.val
    (fun it sets _ h => by simp only [BlockSignatureVerifier.include_exits_loop.body, h.done, lh])
    (fun it sets _ e rest _ h _ room => by
      obtain ⟨it', next, h'⟩ := h.next
      rcases exit_set_iff setting v e with ⟨set, run, good⟩ | ⟨e, run, never⟩
      · obtain ⟨out, pushed, adds⟩ := push_adds sets set good room
        exact .inl ⟨it', out, (), by simp only [BlockSignatureVerifier.include_exits_loop.body, next, lh, run, pushed], h', trivial, adds⟩
      · obtain ⟨e', made⟩ := set_error e
        exact .inr ⟨(.Err e', _), by simp only [BlockSignatureVerifier.include_exits_loop.body, next, lh, run, made]; rfl, ⟨_, _, rfl⟩, fun h => never h.1⟩)
    block.message.body.exits.val (fun _ h => h) ⟨block.message.body.exits, 0⟩ sets () (SliceAt.start _) trivial (by omega)
  simp only [BlockSignatureVerifier.include_exits, lh, read, len, iter, verifier]
  unfold BlockSignatureVerifier.include_exits_loop
  rcases result with ⟨out, _, run, -, adds⟩ | ⟨b, run, ⟨e, pss, rfl⟩, never⟩
  · refine .inl ⟨out, ?_, adds.imp (by omega) id (fun p _ => ⟨p, fun _ _ => trivial⟩)⟩
    erw [run]
    simp only [lh]
    rfl
  · refine .inr ⟨e, { verifier v spec sets with sets := pss }, ?_, fun ⟨p, _⟩ => never ⟨p, fun _ _ => trivial⟩⟩
    erw [run]
    simp only [lh]
    rfl

theorem include_changes_many (setting : Setting spec config) (v : View f) (block : BlockOf f) (sets : alloc.vec.Vec SignatureSet)
    (few : sets.val.length ≤ 2 ^ 20) :
    Part v spec sets 16 (∀ c ∈ block.message.body.changes.val, ChangeSigned config v.abs (signedBlsChange c)) True
      (BlockSignatureVerifier.include_bls_to_execution_changes Keys Copies Decodes (verifier v spec sets) block.signed) := by
  have room := usize_room setting.h64
  have most := changes_few block.message.body
  obtain ⟨list, read, iter⟩ := changes_read block.message.body
  have result := sets_loop (body := fun s => BlockSignatureVerifier.include_bls_to_execution_changes_loop.body s.1 s.2)
    SliceAt (fun sets (_ : Unit) => verifier v spec sets) (fun _ => True) (fun sets _ => (verifier v spec sets, none))
    (fun b => ∃ e self, b = (self, some (.Err e))) (fun c => ChangeSigned config v.abs (signedBlsChange c)) (fun _ => True) 1
    block.message.body.changes.val
    (fun it sets _ h => by simp only [BlockSignatureVerifier.include_bls_to_execution_changes_loop.body, h.done, lh])
    (fun it sets _ c rest _ h _ room => by
      obtain ⟨it', next, h'⟩ := h.next
      rcases change_set_iff setting v c with ⟨set, run, good⟩ | ⟨e, run, never⟩
      · obtain ⟨out, pushed, adds⟩ := push_adds sets set good room
        exact .inl ⟨it', out, (), by simp only [BlockSignatureVerifier.include_bls_to_execution_changes_loop.body, next, lh, verifier, run,
          pushed], h', trivial, adds⟩
      · obtain ⟨e', made⟩ := set_error e
        exact .inr ⟨(verifier v spec sets, some (.Err e')), by simp only [BlockSignatureVerifier.include_bls_to_execution_changes_loop.body,
          next, lh, verifier, run, made], ⟨_, _, rfl⟩, fun h => never h.1⟩)
    block.message.body.changes.val (fun _ h => h) ⟨block.message.body.changes, 0⟩ sets () (SliceAt.start _) trivial (by omega)
  simp only [BlockSignatureVerifier.include_bls_to_execution_changes, lh, read, iter]
  unfold BlockSignatureVerifier.include_bls_to_execution_changes_loop
  rcases result with ⟨out, _, run, -, adds⟩ | ⟨b, run, ⟨e, self, rfl⟩, never⟩
  · refine .inl ⟨out, ?_, adds.imp (by omega) id (fun p _ => ⟨p, fun _ _ => trivial⟩)⟩
    erw [run]
    simp only [lh]
  · refine .inr ⟨e, self, ?_, fun ⟨p, _⟩ => never ⟨p, fun _ _ => trivial⟩⟩
    erw [run]
    simp only [lh]

theorem include_proposer_slashings_many (setting : Setting spec config) (v : View f) (block : BlockOf f)
    (sets : alloc.vec.Vec SignatureSet) (few : sets.val.length ≤ 2 ^ 20) :
    Part v spec sets 32 (∀ s ∈ block.message.body.proposerSlashings.val, HeadersSigned config v.abs (proposerSlashing s)) True
      (BlockSignatureVerifier.include_proposer_slashings Keys Copies Decodes (verifier v spec sets) block.signed) := by
  have room := usize_room setting.h64
  obtain ⟨list, n, read, len, small, iter, most⟩ := headers_read block.message.body
  obtain ⟨m, twice⟩ := twice_ok setting.h64 n (by omega)
  have result := sets_loop (body := fun s => BlockSignatureVerifier.include_proposer_slashings_loop.body Keys Copies v.state v.state spec s.1 s.2)
    SliceAt (fun sets (_ : Unit) => { sets }) (fun _ => True) (fun sets _ => (.Ok (), { sets })) (fun b => ∃ e pss, b = (.Err e, pss))
    (fun s => HeadersSigned config v.abs (proposerSlashing s)) (fun _ => True) 2 block.message.body.proposerSlashings.val
    (fun it sets _ h => by simp only [BlockSignatureVerifier.include_proposer_slashings_loop.body, h.done, lh])
    (fun it sets _ s rest _ h _ room => by
      obtain ⟨it', next, h'⟩ := h.next
      rcases header_sets_iff setting v s with ⟨one, two, run, good⟩ | ⟨e, run, never⟩
      · obtain ⟨mid, out, pushed, pushed', adds⟩ := push_two sets one two good room
        exact .inl ⟨it', out, (), by simp only [BlockSignatureVerifier.include_proposer_slashings_loop.body, next, lh, run, pushed,
          pushed'], h', trivial, adds⟩
      · obtain ⟨e', made⟩ := set_error e
        exact .inr ⟨(.Err e', _), by simp only [BlockSignatureVerifier.include_proposer_slashings_loop.body, next, lh, run, made]; rfl,
          ⟨_, _, rfl⟩, fun h => never h.1⟩)
    block.message.body.proposerSlashings.val (fun _ h => h) ⟨block.message.body.proposerSlashings, 0⟩ sets () (SliceAt.start _) trivial
    (by omega)
  simp only [BlockSignatureVerifier.include_proposer_slashings, lh, read, len, twice, iter, verifier]
  unfold BlockSignatureVerifier.include_proposer_slashings_loop
  rcases result with ⟨out, _, run, -, adds⟩ | ⟨b, run, ⟨e, pss, rfl⟩, never⟩
  · refine .inl ⟨out, ?_, adds.imp (by omega) id (fun p _ => ⟨p, fun _ _ => trivial⟩)⟩
    erw [run]
    simp only [lh]
    rfl
  · refine .inr ⟨e, { verifier v spec sets with sets := pss }, ?_, fun ⟨p, _⟩ => never ⟨p, fun _ _ => trivial⟩⟩
    erw [run]
    simp only [lh]
    rfl

theorem include_attester_slashings_many (setting : Setting spec config) (v : View f) (block : BlockOf f)
    (sets : alloc.vec.Vec SignatureSet) (few : sets.val.length ≤ 2 ^ 20) :
    Part v spec sets 2 (∀ s ∈ block.message.body.attesterSlashings, VotesSigned config v.abs s.first.abs ∧
        VotesSigned config v.abs s.second.abs) True
      (BlockSignatureVerifier.include_attester_slashings Keys Copies Decodes (verifier v spec sets) block.signed) := by
  have room := usize_room setting.h64
  have most := slashings_few block.message.body
  obtain ⟨n, len, small⟩ := votes_len block.message.body
  obtain ⟨m, twice⟩ := twice_ok setting.h64 n (by omega)
  obtain ⟨iter, read, items⟩ := Attestations.attester_slashings_ok block.message.body
  have result := sets_loop (body := fun s => BlockSignatureVerifier.include_attester_slashings_loop.body Keys Copies v.state v.state spec s.1 s.2)
    (fun (xs : List (AttesterSlashingOf f)) (it : alloc.vec.into_iter.IntoIter _) => it.val = xs.map AttesterSlashingOf.ref)
    (fun sets (_ : Unit) => { sets }) (fun _ => True) (fun sets _ => (.Ok (), { sets })) (fun b => ∃ e pss, b = (.Err e, pss))
    (fun s => VotesSigned config v.abs s.first.abs ∧ VotesSigned config v.abs s.second.abs) (fun _ => True) 2
    block.message.body.attesterSlashings
    (fun it sets _ h => by simp only [BlockSignatureVerifier.include_attester_slashings_loop.body, Attestations.into_iter_none h, lh])
    (fun it sets _ s rest _ h _ room => by
      obtain ⟨it', next, h'⟩ := Attestations.into_iter_some h
      rcases slashing_sets_iff setting v s with ⟨one, two, run, good⟩ | ⟨e, run, never⟩
      · obtain ⟨mid, out, pushed, pushed', adds⟩ := push_two sets one two good room
        exact .inl ⟨it', out, (), by simp only [BlockSignatureVerifier.include_attester_slashings_loop.body, next, lh, run, pushed,
          pushed'], h', trivial, adds⟩
      · obtain ⟨e', made⟩ := set_error e
        exact .inr ⟨(.Err e', _), by simp only [BlockSignatureVerifier.include_attester_slashings_loop.body, next, lh, run, made]; rfl,
          ⟨_, _, rfl⟩, fun h => never h.1⟩)
    block.message.body.attesterSlashings (fun _ h => h) iter sets () items trivial (by omega)
  simp only [BlockSignatureVerifier.include_attester_slashings, lh, read, len, twice, verifier]
  unfold BlockSignatureVerifier.include_attester_slashings_loop
  rcases result with ⟨out, _, run, -, adds⟩ | ⟨b, run, ⟨e, pss, rfl⟩, never⟩
  · refine .inl ⟨out, ?_, adds.imp (by omega) id (fun p _ => ⟨p, fun _ _ => trivial⟩)⟩
    erw [run]
    simp only [lh]
    rfl
  · refine .inr ⟨e, { verifier v spec sets with sets := pss }, ?_, fun ⟨p, _⟩ => never ⟨p, fun _ _ => trivial⟩⟩
    erw [run]
    simp only [lh]
    rfl

theorem include_attestations_many (setting : Setting spec config) (v : View f) (ready : SignReady v) (block : BlockOf f)
    (needs : SignNeeds config v.abs block) (ctxt : ConsensusContext) (known : KnownContext spec v block ctxt)
    (sets : alloc.vec.Vec SignatureSet) (few : sets.val.length ≤ 2 ^ 20) :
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

theorem include_payload_attestations_many (setting : Setting spec config) (v : View f) (block : BlockOf f)
    (needs : SignNeeds config v.abs block) (ctxt : ConsensusContext) (known : KnownContext spec v block ctxt)
    (sets : alloc.vec.Vec SignatureSet) (few : sets.val.length ≤ 2 ^ 20) :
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
