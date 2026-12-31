module

public import LeanLh.Refines.Bulk.VerifierLoop
public import LeanLh.Refines.Bulk.VerifierAggregates
public import LeanLh.Refines.Attestations.AttesterSlashingLoop
public import LeanLh.Refines.Operations.ListLengths

/-!
# The bulk check: the lists without a context

`include_proposer_slashings`, `include_attester_slashings`, `include_exits` and `include_bls_to_execution_changes`. Each adds
sets that are all good exactly when its part of `BodySigned` holds, or returns an error, and then that part is false.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls EthLib.Serialization.Ssz EthLib.Serialization.Ssz.SszType
open LeanLh.StateAbs lean_entry LeanLh.Refines.Signatures
open state_processing.per_block_processing state_processing.per_block_processing.signature_sets
open state_processing.per_block_processing.block_signature_verifier types.block.beacon_block_body

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## A part of the check -/

/-- A part adds sets for the condition `P`, or it returns an error and `P` or `C` is false. -/
def Part {E : Type} (v : View f) (spec : types.core.chain_spec.ChainSpec) (sets : alloc.vec.Vec SignatureSet) (n : Nat) (P C : Prop)
    (run : Result (core.result.Result Unit E × BlockSignatureVerifier)) : Prop :=
  (∃ out, run = ok (.Ok (), verifier v spec out) ∧ Adds sets out n P C) ∨ ∃ e self, run = ok (.Err e, self) ∧ ¬ (P ∧ C)

theorem usize_room (h64 : System.Platform.numBits = 64) : 2 ^ 32 ≤ Usize.max := by
  have := Hashing.usize_max h64
  omega

theorem twice_ok (h64 : System.Platform.numBits = 64) (n : Usize) (few : n.val ≤ 1000) : ∃ m : Usize, n * 2#usize = ok m := by
  have := usize_room h64
  obtain ⟨m, run, -⟩ := Hashing.spec_imp_exists (Usize.mul_spec (x := n) (y := 2#usize) (by
    rw [show (2#usize : Usize).val = 2 from rfl]
    omega))
  exact ⟨m, run⟩

@[lh] theorem reserve_ok {T : Type} (sets : alloc.vec.Vec T) (n : Usize) : alloc.vec.Vec.reserve alloc.alloc.Global sets n = ok sets := rfl

/-- The error of a set, as an error of the bulk check. -/
theorem set_error (e : state_processing.per_block_processing.signature_sets.Error) :
    ∃ e', Error.From_state_processing_per_block_processing_signature_sets_Error.Error.From_state_processing_per_block_processing_signature_sets_Error.from
      e = ok e' := by
  cases e <;> exact ⟨_, rfl⟩

/-! ## The lists of the body -/

theorem exits_read (body : BodyOf f) : ∃ list n, BeaconBlockBodyRef.voluntary_exits body.ref = ok list ∧
    types.core.list_ref.ListRef.len.U16 list = ok n ∧ types.core.list_ref.ListRef.iter.U16 list = ok ⟨body.exits, 0⟩ := by
  cases f <;> refine ⟨_, Slice.len (BodyOf.exits body), rfl, ?_, ?_⟩ <;>
    simp only [types.core.list_ref.ListRef.len.U16, types.core.list_ref.ListRef.iter.U16, types.core.list_ref.ListRef.as_slice.U16,
      ssz_types.variable_list.Deref.deref.U16, ssz_types.progressive_variable_list.Deref.deref.U16, core.slice.Slice.iter, lh, BodyOf.exits]

theorem exits_few (body : BodyOf f) : body.exits.val.length ≤ 16 := by
  cases f with
  | fulu => simpa [BodyOf.exits] using (BeaconBlockBodyFulu.voluntary_exits body).len_le
  | gloas => simpa [BodyOf.exits] using (BeaconBlockBodyGloas.voluntary_exits body).len_le

theorem changes_read (body : BodyOf f) : ∃ list, BeaconBlockBodyRef.bls_to_execution_changes body.ref = ok (.Ok list) ∧
    types.core.list_ref.IntoIterator.into_iter.U16 list = ok ⟨body.changes, 0⟩ := by
  cases f <;> refine ⟨_, rfl, ?_⟩ <;>
    simp only [types.core.list_ref.IntoIterator.into_iter.U16, types.core.list_ref.ListRef.iter.U16, types.core.list_ref.ListRef.as_slice.U16,
      ssz_types.variable_list.Deref.deref.U16, ssz_types.progressive_variable_list.Deref.deref.U16, core.slice.Slice.iter, lh, BodyOf.changes]

theorem changes_few (body : BodyOf f) : body.changes.val.length ≤ 16 := by
  cases f with
  | fulu => simpa [BodyOf.changes] using (BeaconBlockBodyFulu.bls_to_execution_changes body).len_le
  | gloas => simpa [BodyOf.changes] using (BeaconBlockBodyGloas.bls_to_execution_changes body).len_le

theorem headers_read (body : BodyOf f) : ∃ list n, BeaconBlockBodyRef.proposer_slashings body.ref = ok list ∧
    types.core.list_ref.ListRef.len.U16 list = ok n ∧ n.val ≤ 16 ∧
    types.core.list_ref.ListRef.iter.U16 list = ok ⟨body.proposerSlashings, 0⟩ ∧ body.proposerSlashings.val.length ≤ 16 := by
  have few : body.proposerSlashings.val.length ≤ 16 := by
    cases f with
    | fulu => simpa [BodyOf.proposerSlashings] using (BeaconBlockBodyFulu.proposer_slashings body).len_le
    | gloas => simpa [BodyOf.proposerSlashings] using (BeaconBlockBodyGloas.proposer_slashings body).len_le
  have len : (Slice.len body.proposerSlashings).val ≤ 16 := by simpa using few
  cases f <;> refine ⟨_, Slice.len (BodyOf.proposerSlashings body), rfl, ?_, len, ?_, few⟩ <;>
    simp only [types.core.list_ref.ListRef.len.U16, types.core.list_ref.ListRef.iter.U16, types.core.list_ref.ListRef.as_slice.U16,
      ssz_types.variable_list.Deref.deref.U16, ssz_types.progressive_variable_list.Deref.deref.U16, core.slice.Slice.iter, lh, BodyOf.proposerSlashings]

theorem votes_len (body : BodyOf f) : ∃ n, BeaconBlockBodyRef.attester_slashings_len body.ref = ok n ∧ n.val ≤ 1 := by
  cases f with
  | fulu =>
    refine ⟨(BeaconBlockBodyFulu.attester_slashings body).vec.len, rfl, ?_⟩
    simpa using (BeaconBlockBodyFulu.attester_slashings body).len_le
  | gloas =>
    refine ⟨(BeaconBlockBodyGloas.attester_slashings body).vec.len, rfl, ?_⟩
    simpa using (BeaconBlockBodyGloas.attester_slashings body).len_le

theorem slashings_few (body : BodyOf f) : body.attesterSlashings.length ≤ 1 := by
  cases f with
  | fulu => exact (BeaconBlockBodyFulu.attester_slashings body).len_le
  | gloas => exact (BeaconBlockBodyGloas.attester_slashings body).len_le

/-! ## The exits -/

/-- The signature of an exit, as `BodySigned` has it. -/
abbrev ExitSigned (config : Config) (t : BeaconState Preset.mainnet f.fork) (e : SignedVoluntaryExit) : Prop :=
  ∃ validator domain r, getValidator t e.message.validatorIndex = .ok validator ∧
    voluntaryExitDomain config t e.message.epoch = .ok domain ∧ computeSigningRoot e.message domain = .ok r ∧
    SignatureChecks.bls.verify validator.pubkey (bytesOfVector r) e.signature = true

theorem include_exits_corr (setting : Setting spec config) (v : View f) (block : BlockOf f) (sets : alloc.vec.Vec SignatureSet)
    (few : sets.val.length ≤ 1000) :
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

/-! ## The changes of credentials -/

/-- The signature of a change, as `BodySigned` has it. -/
abbrev ChangeSigned (config : Config) (t : BeaconState Preset.mainnet f.fork) (c : SignedBLSToExecutionChange) : Prop :=
  ∃ domain r, computeDomain config DOMAIN_BLS_TO_EXECUTION_CHANGE (genesisValidatorsRoot := t.genesisValidatorsRoot) = .ok domain ∧
    computeSigningRoot c.message domain = .ok r ∧
    SignatureChecks.bls.verify c.message.fromBlsPubkey (bytesOfVector r) c.signature = true

theorem include_changes_corr (setting : Setting spec config) (v : View f) (block : BlockOf f) (sets : alloc.vec.Vec SignatureSet)
    (few : sets.val.length ≤ 1000) :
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

/-! ## The proposer slashings -/

/-- The signatures of a proposer slashing, as `BodySigned` has them. -/
abbrev HeadersSigned (config : Config) (t : BeaconState Preset.mainnet f.fork) (s : ProposerSlashing) : Prop :=
  ∃ proposer, getValidator t s.signedHeader1.message.proposerIndex = .ok proposer ∧
    checkHeaderSignature config .bls t proposer.pubkey s.signedHeader1 = .ok () ∧
    checkHeaderSignature config .bls t proposer.pubkey s.signedHeader2 = .ok ()

/-- Two more sets. -/
theorem push_two (sets : alloc.vec.Vec SignatureSet) (one two : SignatureSet) {P : Prop}
    (good : valid one = true ∧ valid two = true ↔ P) (room : sets.val.length + 2 ≤ Usize.max) :
    ∃ mid out, ParallelSignatureSets.push { sets } one = ok { sets := mid } ∧
      ParallelSignatureSets.push { sets := mid } two = ok { sets := out } ∧ Adds sets out 2 P True := by
  obtain ⟨mid, pushed, adds⟩ := push_adds sets one Iff.rfl (by omega)
  obtain ⟨out, pushed', adds'⟩ := push_adds mid two Iff.rfl (by have := adds.length; omega)
  exact ⟨mid, out, pushed, pushed', (adds.trans adds').imp (Nat.le_refl _) good.mp fun p _ => ⟨good.mpr p, trivial, trivial⟩⟩

theorem include_proposer_slashings_corr (setting : Setting spec config) (v : View f) (block : BlockOf f)
    (sets : alloc.vec.Vec SignatureSet) (few : sets.val.length ≤ 1000) :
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

/-! ## The attester slashings -/

/-- The signature of an indexed attestation, as `BodySigned` has it. -/
abbrev VotesSigned (config : Config) (t : BeaconState Preset.mainnet f.fork) (a : IndexedAttestation Preset.mainnet f.fork) : Prop :=
  SignedBy config t DOMAIN_BEACON_ATTESTER (some a.data.target.epoch) a.attestingIndices.data.toList a.data a.signature

theorem slashing_sets_iff (setting : Setting spec config) (v : View f) (s : AttesterSlashingOf f) :
    PairIff (attester_slashing_signature_sets Keys Copies v.state v.state s.ref spec)
      (VotesSigned config v.abs s.first.abs ∧ VotesSigned config v.abs s.second.abs) := by
  have first : types.slashing.attester_slashing.AttesterSlashingRef.attestation_1 s.ref = ok s.first.ref := by cases f <;> rfl
  have second : types.slashing.attester_slashing.AttesterSlashingRef.attestation_2 s.ref = ok s.second.ref := by cases f <;> rfl
  simp only [attester_slashing_signature_sets, lh, first, second]
  rcases indexed_set_iff setting v s.first with ⟨one, run, good⟩ | ⟨e, run, never⟩
  · rcases indexed_set_iff setting v s.second with ⟨two, run', good'⟩ | ⟨e, run', never⟩
    · exact .inl ⟨one, two, by simp only [run, run', lh], and_congr good good'⟩
    · exact .inr ⟨e, by simp only [run, run', lh], fun h => never h.2⟩
  · exact .inr ⟨e, by simp only [run, lh], fun h => never h.1⟩

theorem include_attester_slashings_corr (setting : Setting spec config) (v : View f) (block : BlockOf f)
    (sets : alloc.vec.Vec SignatureSet) (few : sets.val.length ≤ 1000) :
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

end LeanLh.Refines.Bulk
