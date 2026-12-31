module

public import LeanLh.Refines.Bulk.VerifierVotes
public import LeanLh.Refines.Bulk.VerifierSingle

/-!
# The bulk check of the signatures of a block

`verify_entire_block_corr` and `verify_body_corr`: Lighthouse collects the signature sets of the block and checks them in one
batch. The batch passes exactly when each signature is good (`BlockSigned`, `BodySigned`) and Lighthouse can find the attesters
of each attestation (`Countable`).
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls EthLib.Serialization.Ssz EthLib.Serialization.Ssz.SszType
open LeanLh.StateAbs lean_entry LeanLh.Refines.Signatures
open state_processing.per_block_processing state_processing.per_block_processing.signature_sets state_processing.consensus_context
open state_processing.per_block_processing.block_signature_verifier types.block.beacon_block_body

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The parts together -/

/-- All the attestations of the block are ones that the code can find the attesters of. -/
abbrev AllCountable (t : BeaconState Preset.mainnet f.fork) (block : BlockOf f) : Prop :=
  ∀ a ∈ block.abs.message.body.attestations.data.toList, Countable t a

/-! The lists of the block in the spec. -/

section lists

variable (block : BlockOf f)

theorem abs_headers : block.abs.message.body.proposerSlashings.data.toList = block.message.body.proposerSlashings.val.map proposerSlashing := by
  cases f <;> exact List.toList_toArray.trans (congrArg _ (deref_val _).symm)

theorem abs_slashings : block.abs.message.body.attesterSlashings.data.toList = block.message.body.attesterSlashings.map AttesterSlashingOf.abs := by
  cases f <;> exact List.toList_toArray

theorem abs_attestations : block.abs.message.body.attestations.data.toList = block.message.body.attestations.map AttestationOf.abs := by
  cases f <;> exact List.toList_toArray

theorem abs_exits : block.abs.message.body.voluntaryExits.data.toList = block.message.body.exits.val.map signedVoluntaryExit := by
  cases f <;> exact List.toList_toArray.trans (congrArg _ (deref_val _).symm)

theorem abs_changes (capella) : (block.abs.message.body.blsToExecutionChanges capella).data.toList =
    block.message.body.changes.val.map signedBlsChange := by
  cases f <;> exact List.toList_toArray.trans (congrArg _ (deref_val _).symm)

theorem abs_payload_votes (gloas) : (block.abs.message.body.payloadAttestations gloas).data.toList =
    block.message.body.payloadVotes.map payloadAttestation := by
  cases f with
  | fulu => exact absurd gloas (by decide)
  | gloas => exact List.toList_toArray

end lists

/-- The parts of the check, on the lists of the code, are `BodySigned`. -/
theorem bodySigned_iff (t : BeaconState Preset.mainnet f.fork) (block : BlockOf f) :
    BodySigned config t block.abs ↔
      RevealSigned config t block.message.body.abs.randaoReveal ∧
      (∀ s ∈ block.message.body.proposerSlashings.val, HeadersSigned config t (proposerSlashing s)) ∧
      (∀ s ∈ block.message.body.attesterSlashings, VotesSigned config t s.first.abs ∧ VotesSigned config t s.second.abs) ∧
      (∀ a ∈ block.message.body.attestations, AttestationSigned config t a.abs) ∧
      (∀ e ∈ block.message.body.exits.val, ExitSigned config t (signedVoluntaryExit e)) ∧
      SyncSigned config t block.message.abs.parentRoot (syncAggregate block.message.body.sync) ∧
      (∀ c ∈ block.message.body.changes.val, ChangeSigned config t (signedBlsChange c)) ∧
      (∀ gloas, BidSigned config t gloas (block.message.body.abs.signedExecutionPayloadBid gloas)) ∧
      ∀ gloas, ∀ a ∈ block.message.body.payloadVotes, PayloadSigned config t gloas (payloadAttestation a) := by
  have capella : .shapella ≤ f.fork := by cases f <;> decide
  have reveal : block.abs.message.body.randaoReveal = block.message.body.abs.randaoReveal := by cases f <;> rfl
  have parent : block.abs.message.parentRoot = block.message.abs.parentRoot := by cases f <;> rfl
  have sync : block.abs.message.body.syncAggregate f.altair = syncAggregate block.message.body.sync := by cases f <;> rfl
  have bid (gloas) : block.abs.message.body.signedExecutionPayloadBid gloas = block.message.body.abs.signedExecutionPayloadBid gloas := by
    cases f <;> rfl
  have pair (s : AttesterSlashingOf f) : (∀ a ∈ [s.abs.attestation1, s.abs.attestation2], VotesSigned config t a) ↔
      VotesSigned config t s.first.abs ∧ VotesSigned config t s.second.abs := by
    have one : s.abs.attestation1 = s.first.abs := by cases f <;> rfl
    have two : s.abs.attestation2 = s.second.abs := by cases f <;> rfl
    rw [one, two]
    simp only [List.forall_mem_cons, List.not_mem_nil, false_implies, implies_true, and_true]
  constructor
  · intro h
    refine ⟨reveal ▸ h.randao, ?_, ?_, ?_, ?_, ?_, ?_, fun gloas => bid gloas ▸ h.bid gloas, fun gloas => ?_⟩
    · exact fun s member => h.proposerSlashings _ (by rw [abs_headers]; exact List.mem_map_of_mem member)
    · exact fun s member => (pair s).mp (h.attesterSlashings _ (by rw [abs_slashings]; exact List.mem_map_of_mem member))
    · exact fun a member => h.attestations _ (by rw [abs_attestations]; exact List.mem_map_of_mem member)
    · exact fun e member => h.exits _ (by rw [abs_exits]; exact List.mem_map_of_mem member)
    · have := h.sync
      rwa [parent, sync] at this
    · exact fun c member => h.changes capella _ (by rw [abs_changes]; exact List.mem_map_of_mem member)
    · exact fun a member => h.payloadAttestations gloas _ (by rw [abs_payload_votes]; exact List.mem_map_of_mem member)
  · rintro ⟨randao, headers, slashings, attestations, exits, committee, changes, bids, votes⟩
    refine ⟨by rw [reveal]; exact randao, ?_, ?_, ?_, ?_, fun capella => ?_, ?_, fun gloas => ?_, fun gloas => ?_⟩
    · rw [abs_headers]
      exact List.forall_mem_map.mpr headers
    · rw [abs_slashings]
      exact List.forall_mem_map.mpr fun s member => (pair s).mpr (slashings s member)
    · rw [abs_attestations]
      exact List.forall_mem_map.mpr attestations
    · rw [abs_exits]
      exact List.forall_mem_map.mpr exits
    · rw [abs_changes]
      exact List.forall_mem_map.mpr changes
    · rw [parent, sync]
      exact committee
    · rw [bid]
      exact bids gloas
    · rw [abs_payload_votes]
      exact List.forall_mem_map.mpr (votes gloas)

theorem countable_iff (t : BeaconState Preset.mainnet f.fork) (block : BlockOf f) :
    AllCountable t block ↔ ∀ a ∈ block.message.body.attestations, Countable t a.abs := by
  rw [AllCountable, abs_attestations]
  exact List.forall_mem_map

/-- `include_all_signatures_except_proposal`. -/
theorem include_body_corr (setting : Setting spec config) (v : View f) (ready : SignReady v) (block : BlockOf f)
    (needs : SignNeeds config v.abs block) (slot : block.message.abs.slot = v.abs.slot)
    (ctxt : ConsensusContext) (known : KnownContext spec v block ctxt)
    (sets : alloc.vec.Vec SignatureSet) (few : sets.val.length ≤ 1) :
    (∃ out ctxt', BlockSignatureVerifier.include_all_signatures_except_proposal Keys Copies Decodes (verifier v spec sets) block.signed
          ctxt = ok (.Ok (), verifier v spec out, ctxt') ∧
        KnownContext spec v block ctxt' ∧ Adds sets out 81 (BodySigned config v.abs block.abs) (AllCountable v.abs block) ∧ out.val ≠ []) ∨
      ∃ e self ctxt', BlockSignatureVerifier.include_all_signatures_except_proposal Keys Copies Decodes (verifier v spec sets) block.signed
          ctxt = ok (.Err e, self, ctxt') ∧ ¬ (BodySigned config v.abs block.abs ∧ AllCountable v.abs block) := by
  rw [bodySigned_iff, countable_iff]
  unfold BlockSignatureVerifier.include_all_signatures_except_proposal
  obtain ⟨i, proposes, drawn, context⟩ := proposer_from_epoch_ok setting v ctxt known.context
  have known1 : KnownContext spec v block { ctxt with proposer_index := some i } :=
    ⟨context, known.root, ⟨known.attestations.entries⟩, ⟨known.payloadAttestations.entries⟩⟩
  have state : (verifier v spec sets).state = v.state := rfl
  have config_ : (verifier v spec sets).spec = spec := rfl
  simp only [state, config_, proposes, lh]
  rcases include_randao_corr (config := config) setting v block i slot drawn sets (by omega) with
    ⟨s1, run, adds1, some_⟩ | ⟨e, self, run, never⟩
  swap
  · exact .inr ⟨e, self, _, by simp only [run, lh]; rfl, fun ⟨h, _⟩ => never h.1⟩
  have l1 := adds1.length
  simp only [run, lh]
  rcases include_proposer_slashings_corr setting v block s1 (by omega) with ⟨s2, run, adds2⟩ | ⟨e, self, run, never⟩
  swap
  · exact .inr ⟨e, self, _, by simp only [run, lh]; rfl, fun ⟨h, _⟩ => never ⟨h.2.1, trivial⟩⟩
  have l2 := adds2.length
  simp only [run, lh]
  rcases include_attester_slashings_corr setting v block s2 (by omega) with ⟨s3, run, adds3⟩ | ⟨e, self, run, never⟩
  swap
  · exact .inr ⟨e, self, _, by simp only [run, lh]; rfl, fun ⟨h, _⟩ => never ⟨h.2.2.1, trivial⟩⟩
  have l3 := adds3.length
  simp only [run, lh]
  rcases include_attestations_corr setting v ready block needs _ known1 s3 (by omega) with
    ⟨s4, ctxt2, run, known2, adds4⟩ | ⟨e, self, ctxt2, run, never⟩
  swap
  · exact .inr ⟨e, self, _, by simp only [run, lh]; rfl, fun ⟨h, c⟩ => never ⟨h.2.2.2.1, c⟩⟩
  have l4 := adds4.length
  simp only [run, lh]
  rcases include_exits_corr setting v block s4 (by omega) with ⟨s5, run, adds5⟩ | ⟨e, self, run, never⟩
  swap
  · exact .inr ⟨e, self, _, by simp only [run, lh]; rfl, fun ⟨h, _⟩ => never ⟨h.2.2.2.2.1, trivial⟩⟩
  have l5 := adds5.length
  simp only [run, lh]
  rcases include_sync_corr setting v block needs slot s5 (by omega) with ⟨s6, run, adds6⟩ | ⟨e, self, run, never⟩
  swap
  · exact .inr ⟨e, self, _, by simp only [run, lh]; rfl, fun ⟨h, _⟩ => never ⟨h.2.2.2.2.2.1, trivial⟩⟩
  have l6 := adds6.length
  simp only [run, lh]
  rcases include_changes_corr setting v block s6 (by omega) with ⟨s7, run, adds7⟩ | ⟨e, self, run, never⟩
  swap
  · exact .inr ⟨e, self, _, by simp only [run, lh]; rfl, fun ⟨h, _⟩ => never ⟨h.2.2.2.2.2.2.1, trivial⟩⟩
  have l7 := adds7.length
  simp only [run, lh]
  rcases include_bid_corr setting v block s7 (by omega) with ⟨s8, run, adds8⟩ | ⟨e, self, run, never⟩
  swap
  · exact .inr ⟨e, self, _, by simp only [run, lh]; rfl, fun ⟨h, _⟩ => never ⟨h.2.2.2.2.2.2.2.1, trivial⟩⟩
  have l8 := adds8.length
  simp only [run, lh]
  rcases include_payload_attestations_corr setting v block needs ctxt2 known2 s8 (by omega) with
    ⟨s9, ctxt3, run, known3, adds9⟩ | ⟨e, self, ctxt3, run, never⟩
  swap
  · exact .inr ⟨e, self, _, by simp only [run, lh]; rfl, fun ⟨h, _⟩ => never ⟨h.2.2.2.2.2.2.2.2, trivial⟩⟩
  simp only [run, lh]
  have later := (((((((adds2.trans adds3).trans adds4).trans adds5).trans adds6).trans adds7).trans adds8).trans adds9)
  refine .inl ⟨s9, ctxt3, rfl, known3, (adds1.trans later).imp (by omega) (fun h => ?_) (fun h c => ?_), ?_⟩
  · obtain ⟨a, ⟨⟨⟨⟨⟨⟨b, c⟩, d⟩, e⟩, g⟩, h⟩, i⟩, j⟩ := h
    exact ⟨a, b, c, d, e, g, h, i, j⟩
  · obtain ⟨a, b, c', d, e, g, h, i, j⟩ := h
    exact ⟨⟨a, ⟨⟨⟨⟨⟨⟨b, c'⟩, d⟩, e⟩, g⟩, h⟩, i⟩, j⟩, trivial, ⟨⟨⟨⟨⟨⟨trivial, trivial⟩, c⟩, trivial⟩, trivial⟩, trivial⟩, trivial⟩, trivial⟩
  · obtain ⟨new, same, -⟩ := later
    rw [same]
    simp [some_]

/-- The batch passes when all its sets are good. -/
theorem verify_adds (v : View f) {sets out : alloc.vec.Vec SignatureSet} {n : Nat} {P C : Prop} (empty : sets.val = [])
    (adds : Adds sets out n P C) (some_ : out.val ≠ []) :
    (BlockSignatureVerifier.verify Keys Copies Decodes (verifier v spec out) = ok (.Ok ()) ∧ P) ∨
      BlockSignatureVerifier.verify Keys Copies Decodes (verifier v spec out) = ok (.Err .SignatureInvalid) ∧ ¬ (P ∧ C) := by
  obtain ⟨new, same, -, good, back⟩ := adds
  rw [empty, List.nil_append] at same
  have there : (!out.val.isEmpty) = true := by simpa using some_
  rw [verify_eq, there, Bool.true_and, same]
  cases all : new.all valid with
  | true => exact .inl ⟨by simp, good all⟩
  | false => exact .inr ⟨by simp, fun ⟨p, c⟩ => by rw [back p c] at all; cases all⟩

/-! ## The theorems -/

/-- The bulk check without the signature of the block, for a block from gossip. -/
theorem verify_body_corr (setting : Setting spec config) (v : View f) (ready : SignReady v) (block : BlockOf f)
    (needs : SignNeeds config v.abs block) (slot : block.message.abs.slot = v.abs.slot)
    (ctxt : state_processing.consensus_context.ConsensusContext) (known : KnownContext spec v block ctxt) :
    (∃ ctxt', verifyBody v block ctxt spec = ok (.Ok (), ctxt') ∧ BodySigned config v.abs block.abs ∧ KnownContext spec v block ctxt') ∨
    (∃ e ctxt', verifyBody v block ctxt spec = ok (.Err e, ctxt') ∧
      ¬ (BodySigned config v.abs block.abs ∧ ∀ a ∈ block.abs.message.body.attestations.data.toList, Countable v.abs a)) := by
  have fresh := new_eq (spec := spec) v
  unfold verifyBody
  rcases include_body_corr setting v ready block needs slot ctxt known (.new _) (by simp) with
    ⟨out, ctxt', run, known', adds, some_⟩ | ⟨e, self, ctxt', run, never⟩
  · rcases verify_adds (spec := spec) v (by simp) adds some_ with ⟨checked, good⟩ | ⟨checked, never⟩
    · exact .inl ⟨ctxt', by simp only [fresh, run, checked, lh], good, known'⟩
    · exact .inr ⟨_, ctxt', by simp only [fresh, run, checked, lh]; rfl, never⟩
  · exact .inr ⟨e, ctxt', by simp only [fresh, run, lh], never⟩

/-- The bulk check accepts the blocks with only good signatures. It rejects a block only for a bad signature, or for an
attestation that the spec rejects too, whatever its signature is. It does not panic. The context can know the root and
the proposer of the block, as in the import. -/
theorem verify_entire_block_corr (setting : Setting spec config) (v : View f) (ready : SignReady v) (block : BlockOf f)
    (needs : SignNeeds config v.abs block) (slot : block.message.abs.slot = v.abs.slot)
    (ctxt : state_processing.consensus_context.ConsensusContext) (known : KnownContext spec v block ctxt) :
    (∃ ctxt', verifyAll v block ctxt spec = ok (.Ok (), ctxt') ∧ BlockSigned config v.abs block.abs ∧ KnownContext spec v block ctxt') ∨
    (∃ e ctxt', verifyAll v block ctxt spec = ok (.Err e, ctxt') ∧
      ¬ (BlockSigned config v.abs block.abs ∧ ∀ a ∈ block.abs.message.body.attestations.data.toList, Countable v.abs a)) := by
  have fresh := new_eq (spec := spec) v
  have state : (verifier v spec (.new _)).state = v.state := rfl
  have config_ : (verifier v spec (.new _)).spec = spec := rfl
  obtain ⟨r, rooted, hashed⟩ := get_current_block_root_ok setting.h64 v block ctxt known.context known.root needs.body.attestations slot
  obtain ⟨i, proposes, drawn, context⟩ := proposer_from_epoch_ok setting v { ctxt with current_block_root := some r }
    ⟨known.context.slot, known.context.current, known.context.previous, known.context.proposer⟩
  have known' : KnownContext spec v block { ctxt with current_block_root := some r, proposer_index := some i } :=
    ⟨context, fun r' same => by cases same; exact rooted, ⟨known.attestations.entries⟩, ⟨known.payloadAttestations.entries⟩⟩
  simp only [verifyAll, BlockSignatureVerifier.verify_entire_block, fresh, BlockSignatureVerifier.include_all_signatures, lh, hashed, state,
    config_, proposes]
  rcases include_block_proposal_corr setting v block r i slot rooted needs.schedule drawn (.new _) (by simp) with
    ⟨out, run, adds⟩ | ⟨e, self, run, never⟩
  swap
  · exact .inr ⟨e, _, by simp only [run, lh]; rfl, fun ⟨signed, _⟩ => never ⟨⟨signed.proposer, signed.block⟩, trivial⟩⟩
  simp only [run, lh]
  rcases include_body_corr setting v ready block needs slot _ known' out (by simpa using adds.length) with
    ⟨out', ctxt', run, known'', adds', some_⟩ | ⟨e, self, ctxt', run, never⟩
  · rcases verify_adds (spec := spec) v (by simp) (adds.trans adds') some_ with ⟨checked, good⟩ | ⟨checked, never⟩
    · exact .inl ⟨ctxt', by simp only [run, checked, lh], ⟨good.2, good.1.1, good.1.2⟩, known''⟩
    · exact .inr ⟨_, ctxt', by simp only [run, checked, lh]; rfl,
        fun ⟨signed, all⟩ => never ⟨⟨⟨signed.proposer, signed.block⟩, signed.toBodySigned⟩, trivial, all⟩⟩
  · exact .inr ⟨e, ctxt', by simp only [run, lh], fun ⟨signed, all⟩ => never ⟨signed.toBodySigned, all⟩⟩

end LeanLh.Refines.Bulk
