module

public import LeanLh.Refines.Segment.IncludeBody
public import LeanLh.Refines.Segment.Conditions

/-!
# One batch for the signatures of many blocks

`includeBlocks_corr`: on one state `w` of the epoch, the batch has all the signatures of all the blocks. Each block is read at
its own slot: `w.at slot`. The state is at another slot, but the check does not read the slot of the state.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry LeanLh.Refines.Signatures
open state_processing.per_block_processing state_processing.per_block_processing.signature_sets state_processing.consensus_context
open state_processing.per_block_processing.block_signature_verifier

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The state at another slot, with nothing else changed. -/
abbrev _root_.LeanLh.Refines.View.atSlot (w : View f) (slot : types.core.slot_epoch.Slot) : View f := { w with slot := slot }

/-- `include_all_signatures`, with sets of other blocks before. -/
theorem include_all_many (setting : Setting spec config) (v : View f) (ready : SignReady v) (block : BlockOf f)
    (needs : SignNeeds config v.abs block) (slot : block.message.abs.slot = v.abs.slot)
    (ctxt : ConsensusContext) (known : KnownContext spec v block ctxt)
    (sets : alloc.vec.Vec SignatureSet) (few : sets.val.length ≤ 2 ^ 18) :
    (∃ out ctxt', BlockSignatureVerifier.include_all_signatures Keys Copies Decodes (verifier v spec sets) block.signed ctxt =
          ok (.Ok (), verifier v spec out, ctxt') ∧ KnownContext spec v block ctxt' ∧
        Adds sets out 82 (BlockSigned config v.abs block.abs) (AllCountable v.abs block) ∧ out.val ≠ []) ∨
      ∃ e self ctxt', BlockSignatureVerifier.include_all_signatures Keys Copies Decodes (verifier v spec sets) block.signed ctxt =
          ok (.Err e, self, ctxt') ∧ ¬ (BlockSigned config v.abs block.abs ∧ AllCountable v.abs block) := by
  have state : (verifier v spec sets).state = v.state := rfl
  have config_ : (verifier v spec sets).spec = spec := rfl
  obtain ⟨r, rooted, hashed⟩ := get_current_block_root_ok setting.h64 v block ctxt known.context known.root needs.body.attestations slot
  obtain ⟨i, proposes, drawn, context⟩ := proposer_from_epoch_ok setting v { ctxt with current_block_root := some r }
    ⟨known.context.slot, known.context.current, known.context.previous, known.context.proposer⟩
  have known' : KnownContext spec v block { ctxt with current_block_root := some r, proposer_index := some i } :=
    ⟨context, fun r' same => by cases same; exact rooted, ⟨known.attestations.entries⟩, ⟨known.payloadAttestations.entries⟩⟩
  simp only [BlockSignatureVerifier.include_all_signatures, lh, hashed, state, config_, proposes]
  rcases include_block_proposal_many setting v block r i slot rooted needs.schedule drawn sets (by omega) with
    ⟨out, run, adds⟩ | ⟨e, self, run, never⟩
  swap
  · exact .inr ⟨e, self, _, by simp only [run, lh]; rfl, fun ⟨signed, _⟩ => never ⟨⟨signed.proposer, signed.block⟩, trivial⟩⟩
  have length := adds.length
  simp only [run, lh]
  rcases include_body_many setting v ready block needs slot _ known' out (by omega) with
    ⟨out', ctxt', run, known'', adds', some_⟩ | ⟨e, self, ctxt', run, never⟩
  · exact .inl ⟨out', ctxt', by simp only [run, lh], known'', (adds.trans adds').imp (by omega)
      (fun h => ⟨h.2, h.1.1, h.1.2⟩) (fun signed all => ⟨⟨⟨signed.proposer, signed.block⟩, signed.toBodySigned⟩, trivial, all⟩), some_⟩
  · exact .inr ⟨e, self, ctxt', by simp only [run, lh], fun ⟨signed, all⟩ => never ⟨signed.toBodySigned, all⟩⟩

/-- The verifier on `w` that a verifier on another state stands for. -/
def verifierOn (w : View f) (self : BlockSignatureVerifier) : BlockSignatureVerifier :=
  { self with get_pubkey := w.state, state := w.state }

/-- The same on a state at another slot of the epoch of the block. -/
theorem include_all_early (setting : Setting spec config) (w : View f) (ready : SignReady w) (block : BlockOf f)
    {slot : types.core.slot_epoch.Slot} (epoch : computeEpochAtSlot Preset.mainnet (u64 slot) = getCurrentEpoch w.abs)
    (needs : SignNeeds config (w.atSlot slot).abs block) (reached : block.message.abs.slot = u64 slot)
    (ctxt : ConsensusContext) (known : KnownContext spec (w.atSlot slot) block ctxt)
    (sets : alloc.vec.Vec SignatureSet) (few : sets.val.length ≤ 2 ^ 18) {β : Type}
    (k : core.result.Result Unit block_signature_verifier.Error × BlockSignatureVerifier × ConsensusContext → Result β) :
    (∃ out ctxt', (BlockSignatureVerifier.include_all_signatures Keys Copies Decodes (verifier w spec sets) block.signed ctxt >>= k) =
          k (.Ok (), verifier w spec out, ctxt') ∧ KnownContext spec (w.atSlot slot) block ctxt' ∧
        Adds sets out 82 (BlockSigned config (w.atSlot slot).abs block.abs) (AllCountable (w.atSlot slot).abs block) ∧ out.val ≠ []) ∨
      ∃ e self ctxt', (BlockSignatureVerifier.include_all_signatures Keys Copies Decodes (verifier w spec sets) block.signed ctxt >>= k) =
          k (.Err e, self, ctxt') ∧
        ¬ (BlockSigned config (w.atSlot slot).abs block.abs ∧ AllCountable (w.atSlot slot).abs block) := by
  have alike := alike_all (spec := spec) (sameReads_slot w slot epoch) block ctxt sets k (fun r => k (r.1, verifierOn w r.2.1, r.2.2))
    fun _ _ _ => rfl
  rw [alike]
  have slot' : block.message.abs.slot = (w.atSlot slot).abs.slot := by rw [View.abs_slot]; exact reached
  rcases include_all_many setting (w.atSlot slot) (ready.with_slot epoch) block needs slot' ctxt known sets few with
    ⟨out, ctxt', run, known', adds, some_⟩ | ⟨e, self, ctxt', run, never⟩
  · exact .inl ⟨out, ctxt', by rw [run]; exact bind_tc_ok _ _, known', adds, some_⟩
  · exact .inr ⟨e, verifierOn w self, ctxt', by rw [run]; exact bind_tc_ok _ _, never⟩

end LeanLh.Refines.Bulk
