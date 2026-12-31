module

public import LeanLh.Refines.Bulk.VerifierInclude
public import LeanLh.Refines.Selection.ProposerIndex

/-!
# The bulk check: the parts with one set at most

The proposer of the slot, `include_block_proposal`, `include_randao_reveal`, `include_sync_aggregate` and
`include_execution_payload_bid`.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls EthLib.Serialization.Ssz EthLib.Serialization.Ssz.SszType
open LeanLh.StateAbs lean_entry LeanLh.Refines.Signatures
open state_processing.per_block_processing state_processing.per_block_processing.signature_sets state_processing.consensus_context
open state_processing.per_block_processing.block_signature_verifier types.block.beacon_block_body

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The proposer -/

/-- `get_proposer_index_from_epoch_state` checks the epoch of the context, and `get_proposer_index` its slot. The rest is the
same. -/
theorem proposer_from_epoch_ok (setting : Setting spec config) (v : View f) (ctxt : ConsensusContext) (good : ContextOk v ctxt) :
    ∃ i, ConsensusContext.get_proposer_index_from_epoch_state ctxt v.state spec = ok (.Ok i, { ctxt with proposer_index := some i }) ∧
      getBeaconProposerIndex v.abs = .ok (u64 i) ∧ ContextOk v { ctxt with proposer_index := some i } := by
  obtain ⟨i, run, drawn, keep⟩ := get_proposer_index_ok setting v ctxt good
  refine ⟨i, ?_, drawn, keep⟩
  rw [← run]
  have now : getCurrentEpoch v.abs = u64 (toU64 (computeEpochAtSlot Preset.mainnet (u64 v.slot))) := by
    rw [u64_toU64, getCurrentEpoch, View.abs_slot]
  simp only [ConsensusContext.get_proposer_index_from_epoch_state, ConsensusContext.check_epoch, ConsensusContext.get_proposer_index,
    ConsensusContext.check_slot, lh, good.slot, ← now, ↓reduceIte]

/-! ## The block and the randao -/

theorem include_block_proposal_corr (setting : Setting spec config) (v : View f) (block : BlockOf f) (known : B256) (i : U64)
    (slot : block.message.abs.slot = v.abs.slot) (rooted : treeRoot block.message.abs = ok known)
    (schedule : config.consensusForkAtEpoch (getCurrentEpoch v.abs) = f.fork) (drawn : getBeaconProposerIndex v.abs = .ok (u64 i))
    (sets : alloc.vec.Vec SignatureSet) (few : sets.val.length ≤ 1000) :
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

/-- The signature of the randao reveal, as `BodySigned` has it. -/
abbrev RevealSigned (config : Config) (t : BeaconState Preset.mainnet f.fork) (reveal : BLSSignature) : Prop :=
  ∃ i, getBeaconProposerIndex t = .ok i ∧ SignedBy config t DOMAIN_RANDAO none [i] (getCurrentEpoch t) reveal

theorem push_some {sets out : alloc.vec.Vec SignatureSet} {set : SignatureSet} (room : sets.val.length + 1 ≤ Usize.max)
    (pushed : ParallelSignatureSets.push { sets } set = ok { sets := out }) : out.val ≠ [] := by
  obtain ⟨out', run, value⟩ := Hashing.spec_imp_exists (alloc.vec.Vec.push_spec sets set (by omega))
  simp only [ParallelSignatureSets.push, run, lh, Result.ok.injEq, ParallelSignatureSets.mk.injEq] at pushed
  rw [← pushed, value]
  simp

/-- This part always adds a set. So the check that there is a set never fails: `out.val ≠ []`. -/
theorem include_randao_corr (setting : Setting spec config) (v : View f) (block : BlockOf f) (i : U64)
    (slot : block.message.abs.slot = v.abs.slot) (drawn : getBeaconProposerIndex v.abs = .ok (u64 i))
    (sets : alloc.vec.Vec SignatureSet) (few : sets.val.length ≤ 1000) :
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

/-! ## The sync aggregate -/

/-- The signature of the sync aggregate, as `BodySigned` has it. -/
abbrev SyncSigned (config : Config) (t : BeaconState Preset.mainnet f.fork) (parent : Root) (aggregate : SyncAggregate Preset.mainnet) :
    Prop :=
  ∃ keys domain r,
    syncParticipantPubkeys (t.currentSyncCommittee f.altair).value aggregate.syncCommitteeBits = .ok keys ∧
    getDomain config t DOMAIN_SYNC_COMMITTEE (some (computeEpochAtSlot Preset.mainnet (saturatingSub t.slot 1))) = .ok domain ∧
    computeSigningRoot parent domain = .ok r ∧
    syncAggregateVerify .bls keys (bytesOfVector r) aggregate.syncCommitteeSignature = true

theorem include_sync_corr (setting : Setting spec config) (v : View f) (block : BlockOf f)
    (needs : SignNeeds config v.abs block) (slot : block.message.abs.slot = v.abs.slot)
    (sets : alloc.vec.Vec SignatureSet) (few : sets.val.length ≤ 1000) :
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

/-! ## The bid -/

/-- The signature of the bid, as `BodySigned` has it. -/
abbrev BidSigned (config : Config) (t : BeaconState Preset.mainnet f.fork) (gloas : .glamsterdam ≤ f.fork)
    (signed : SignedExecutionPayloadBid Preset.mainnet f.fork) : Prop :=
  signed.message.builderIndex ≠ BUILDER_INDEX_SELF_BUILD → ∃ builder domain r,
    getBuilder t gloas signed.message.builderIndex = .ok builder ∧
    scheduledDomain config t DOMAIN_BEACON_BUILDER signed.message.slot = .ok domain ∧
    computeSigningRoot signed.message domain = .ok r ∧
    SignatureChecks.bls.verify builder.pubkey (bytesOfVector r) signed.signature = true

theorem include_bid_corr (setting : Setting spec config) (v : View f) (block : BlockOf f)
    (sets : alloc.vec.Vec SignatureSet) (few : sets.val.length ≤ 1000) :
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

end LeanLh.Refines.Bulk
