module

public import LeanLh.Refines.Segment.IncludeLists

/-!
# The bulk check with sets of other blocks before: one block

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

theorem include_block_proposal_many (setting : Setting spec config) (v : View f) (block : BlockOf f) (known : B256) (i : U64)
    (slot : block.message.abs.slot = v.abs.slot) (rooted : treeRoot block.message.abs = ok known)
    (schedule : config.consensusForkAtEpoch (getCurrentEpoch v.abs) = f.fork) (drawn : getBeaconProposerIndex v.abs = .ok (u64 i))
    (sets : alloc.vec.Vec SignatureSet) (few : sets.val.length ≤ 2 ^ 20) :
    Part v spec sets 1 (getBeaconProposerIndex v.abs = .ok block.abs.message.proposerIndex ∧
        checkBlockSignature true config .bls v.abs block.abs = .ok ()) True
      (BlockSignatureVerifier.include_block_proposal Keys Copies Decodes (verifier v spec sets) block.signed (some known) (some i)) := by
  have room := usize_room setting.h64
  rcases proposal_set_iff setting v block known i slot rooted schedule drawn with ⟨set, run, good⟩ | ⟨e, run, never⟩
  · obtain ⟨out, pushed, adds⟩ := push_adds sets set good (by omega)
    exact .inl ⟨out, by simp only [BlockSignatureVerifier.include_block_proposal, verifier, lh, run, pushed], adds⟩
  · obtain ⟨e', made⟩ := set_error e
    exact .inr ⟨e', verifier v spec sets, by simp only [BlockSignatureVerifier.include_block_proposal, verifier, lh, run, made],
      fun h => never h.1⟩

/-- This part always adds a set. So the check that there is a set never fails: `out.val ≠ []`. -/
theorem include_randao_many (setting : Setting spec config) (v : View f) (block : BlockOf f) (i : U64)
    (slot : block.message.abs.slot = v.abs.slot) (drawn : getBeaconProposerIndex v.abs = .ok (u64 i))
    (sets : alloc.vec.Vec SignatureSet) (few : sets.val.length ≤ 2 ^ 20) :
    (∃ out, BlockSignatureVerifier.include_randao_reveal Keys Copies Decodes (verifier v spec sets) block.signed (some i) =
          ok (.Ok (), verifier v spec out) ∧
        Adds sets out 1 (RevealSigned config v.abs block.message.body.abs.randaoReveal) True ∧ out.val ≠ []) ∨
      ∃ e self, BlockSignatureVerifier.include_randao_reveal Keys Copies Decodes (verifier v spec sets) block.signed (some i) =
          ok (.Err e, self) ∧ ¬ RevealSigned config v.abs block.message.body.abs.randaoReveal := by
  have room := usize_room setting.h64
  rcases randao_set_iff setting v block.message i slot drawn with ⟨set, run, good⟩ | ⟨e, run, never⟩
  · obtain ⟨out, pushed, adds⟩ := push_adds sets set good (by omega)
    exact .inl ⟨out, by simp only [BlockSignatureVerifier.include_randao_reveal, verifier, lh, run, pushed], adds,
      push_some (by omega) pushed⟩
  · obtain ⟨e', made⟩ := set_error e
    exact .inr ⟨e', verifier v spec sets, by simp only [BlockSignatureVerifier.include_randao_reveal, verifier, lh, run, made], never⟩

theorem include_sync_many (setting : Setting spec config) (v : View f) (block : BlockOf f)
    (needs : SignNeeds config v.abs block) (slot : block.message.abs.slot = v.abs.slot)
    (sets : alloc.vec.Vec SignatureSet) (few : sets.val.length ≤ 2 ^ 20) :
    Part v spec sets 1 (SyncSigned config v.abs block.message.abs.parentRoot (syncAggregate block.message.body.sync)) True
      (BlockSignatureVerifier.include_sync_aggregate Keys Copies Decodes (verifier v spec sets) block.signed) := by
  have room := usize_room setting.h64
  have same : blockSlot block.message = v.slot := by
    rw [block_abs_slot, View.abs_slot] at slot
    exact u64_injective slot
  have read : BeaconBlockBodyRef.sync_aggregate block.message.body.ref = ok (.Ok block.message.body.sync) := by cases f <;> rfl
  obtain ⟨b, parent, rooted⟩ : ∃ b, types.block.beacon_block.BeaconBlockRef.parent_root block.message.ref = ok b ∧
      block.message.abs.parentRoot = root b := by cases f <;> exact ⟨_, rfl, rfl⟩
  rw [rooted]
  have code := sync_set_iff setting v block.message.body.sync (blockSlot block.message) same b needs.body.sync needs.syncKeys
  rcases code with ⟨run, good⟩ | ⟨set, run, good⟩ | ⟨e, run, never⟩
  · exact .inl ⟨sets, by simp only [BlockSignatureVerifier.include_sync_aggregate, verifier, lh, read, parent, run,
      types.block.signed_beacon_block.SignedBeaconBlock.slot, types.block.signed_beacon_block.SignedBeaconBlock.parent_root],
      (Adds.none good).imp (by omega) id fun p _ => ⟨p, trivial⟩⟩
  · obtain ⟨out, pushed, adds⟩ := push_adds sets set good (by omega)
    exact .inl ⟨out, by simp only [BlockSignatureVerifier.include_sync_aggregate, verifier, lh, read, parent, run, pushed,
      types.block.signed_beacon_block.SignedBeaconBlock.slot, types.block.signed_beacon_block.SignedBeaconBlock.parent_root], adds⟩
  · obtain ⟨e', made⟩ := set_error e
    exact .inr ⟨e', verifier v spec sets, by simp only [BlockSignatureVerifier.include_sync_aggregate, verifier, lh, read, parent, run,
      made, types.block.signed_beacon_block.SignedBeaconBlock.slot, types.block.signed_beacon_block.SignedBeaconBlock.parent_root],
      fun h => never h.1⟩

theorem include_bid_many (setting : Setting spec config) (v : View f) (block : BlockOf f)
    (sets : alloc.vec.Vec SignatureSet) (few : sets.val.length ≤ 2 ^ 20) :
    Part v spec sets 1 (∀ gloas, BidSigned config v.abs gloas (block.message.body.abs.signedExecutionPayloadBid gloas)) True
      (BlockSignatureVerifier.include_execution_payload_bid Keys Copies Decodes (verifier v spec sets) block.signed) := by
  have room := usize_room setting.h64
  cases f with
  | fulu =>
    have read : BeaconBlockBodyRef.signed_execution_payload_bid block.message.body.ref = ok (.Err .IncorrectStateVariant) := rfl
    exact .inl ⟨sets, by simp only [BlockSignatureVerifier.include_execution_payload_bid, lh, read],
      (Adds.none (fun gloas => absurd gloas (by decide))).imp (by omega) id fun p _ => ⟨p, trivial⟩⟩
  | gloas =>
    have gloas : Fork.glamsterdam ≤ Live.gloas.fork := by decide
    have read : BeaconBlockBodyRef.signed_execution_payload_bid block.message.body.ref =
      ok (.Ok (BeaconBlockBodyGloas.signed_execution_payload_bid block.message.body)) := rfl
    have same : block.message.body.abs.signedExecutionPayloadBid gloas =
      signedBid (BeaconBlockBodyGloas.signed_execution_payload_bid block.message.body) := rfl
    have one {P : (.glamsterdam ≤ Live.gloas.fork) → Prop} : (∀ g, P g) ↔ P gloas := ⟨fun h => h _, fun h _ => h⟩
    rw [one, same]
    rcases bid_set_iff setting v gloas (BeaconBlockBodyGloas.signed_execution_payload_bid block.message.body) with
      ⟨run, good⟩ | ⟨set, run, good⟩ | ⟨e, run, never⟩
    · exact .inl ⟨sets, by simp only [BlockSignatureVerifier.include_execution_payload_bid, verifier, lh, read, run],
        (Adds.none good).imp (by omega) id fun p _ => ⟨p, trivial⟩⟩
    · obtain ⟨out, pushed, adds⟩ := push_adds sets set good (by omega)
      exact .inl ⟨out, by simp only [BlockSignatureVerifier.include_execution_payload_bid, verifier, lh, read, run, pushed], adds⟩
    · obtain ⟨e', made⟩ := set_error e
      exact .inr ⟨e', verifier v spec sets, by simp only [BlockSignatureVerifier.include_execution_payload_bid, verifier, lh, read, run,
        made], fun h => never h.1⟩

/-- `include_all_signatures_except_proposal`. -/
theorem include_body_many (setting : Setting spec config) (v : View f) (ready : SignReady v) (block : BlockOf f)
    (needs : SignNeeds config v.abs block) (slot : block.message.abs.slot = v.abs.slot)
    (ctxt : ConsensusContext) (known : KnownContext spec v block ctxt)
    (sets : alloc.vec.Vec SignatureSet) (few : sets.val.length ≤ 2 ^ 19) :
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
  rcases include_randao_many (config := config) setting v block i slot drawn sets (by omega) with
    ⟨s1, run, adds1, some_⟩ | ⟨e, self, run, never⟩
  swap
  · exact .inr ⟨e, self, _, by simp only [run, lh]; rfl, fun ⟨h, _⟩ => never h.1⟩
  have l1 := adds1.length
  simp only [run, lh]
  rcases include_proposer_slashings_many setting v block s1 (by omega) with ⟨s2, run, adds2⟩ | ⟨e, self, run, never⟩
  swap
  · exact .inr ⟨e, self, _, by simp only [run, lh]; rfl, fun ⟨h, _⟩ => never ⟨h.2.1, trivial⟩⟩
  have l2 := adds2.length
  simp only [run, lh]
  rcases include_attester_slashings_many setting v block s2 (by omega) with ⟨s3, run, adds3⟩ | ⟨e, self, run, never⟩
  swap
  · exact .inr ⟨e, self, _, by simp only [run, lh]; rfl, fun ⟨h, _⟩ => never ⟨h.2.2.1, trivial⟩⟩
  have l3 := adds3.length
  simp only [run, lh]
  rcases include_attestations_many setting v ready block needs _ known1 s3 (by omega) with
    ⟨s4, ctxt2, run, known2, adds4⟩ | ⟨e, self, ctxt2, run, never⟩
  swap
  · exact .inr ⟨e, self, _, by simp only [run, lh]; rfl, fun ⟨h, c⟩ => never ⟨h.2.2.2.1, c⟩⟩
  have l4 := adds4.length
  simp only [run, lh]
  rcases include_exits_many setting v block s4 (by omega) with ⟨s5, run, adds5⟩ | ⟨e, self, run, never⟩
  swap
  · exact .inr ⟨e, self, _, by simp only [run, lh]; rfl, fun ⟨h, _⟩ => never ⟨h.2.2.2.2.1, trivial⟩⟩
  have l5 := adds5.length
  simp only [run, lh]
  rcases include_sync_many setting v block needs slot s5 (by omega) with ⟨s6, run, adds6⟩ | ⟨e, self, run, never⟩
  swap
  · exact .inr ⟨e, self, _, by simp only [run, lh]; rfl, fun ⟨h, _⟩ => never ⟨h.2.2.2.2.2.1, trivial⟩⟩
  have l6 := adds6.length
  simp only [run, lh]
  rcases include_changes_many setting v block s6 (by omega) with ⟨s7, run, adds7⟩ | ⟨e, self, run, never⟩
  swap
  · exact .inr ⟨e, self, _, by simp only [run, lh]; rfl, fun ⟨h, _⟩ => never ⟨h.2.2.2.2.2.2.1, trivial⟩⟩
  have l7 := adds7.length
  simp only [run, lh]
  rcases include_bid_many setting v block s7 (by omega) with ⟨s8, run, adds8⟩ | ⟨e, self, run, never⟩
  swap
  · exact .inr ⟨e, self, _, by simp only [run, lh]; rfl, fun ⟨h, _⟩ => never ⟨h.2.2.2.2.2.2.2.1, trivial⟩⟩
  have l8 := adds8.length
  simp only [run, lh]
  rcases include_payload_attestations_many setting v block needs ctxt2 known2 s8 (by omega) with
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

end LeanLh.Refines.Bulk
