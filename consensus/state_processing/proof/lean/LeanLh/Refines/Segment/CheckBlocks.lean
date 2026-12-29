module

public import LeanLh.Refines.Segment.IncludeBlocks

/-!
# The batch of a run of blocks

`checkBlocks_corr`: the batch is good only when each signature of each block is good, read on the one state `w` of the epoch.
It is bad only when a signature of a block is bad there, or a count of attesters does not fit.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry LeanLh.Refines.Signatures
open state_processing.per_block_processing state_processing.per_block_processing.signature_sets state_processing.consensus_context
open state_processing.per_block_processing.block_signature_verifier

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The blocks of a run, all of one fork, with their roots. -/
abbrev LiveBlocks (f : Live) := List (B256 × BlockOf f)

/-- The state `w` at the slot of a block. -/
abbrev _root_.LeanLh.Refines.View.forBlock (w : View f) (block : BlockOf f) : View f := w.atSlot (blockSlot block.message)

/-- What the batch needs of one block, on the state `w`. -/
structure EarlyNeeds (config : Config) (w : View f) (b : B256 × BlockOf f) : Prop where
  epoch : computeEpochAtSlot Preset.mainnet b.2.abs.message.slot = getCurrentEpoch w.abs
  needs : SignNeeds config (w.forBlock b.2).abs b.2
  hashed : treeRoot b.2.message.abs = ok b.1

/-- All the signatures of a block are good on `w`, and its counts of attesters fit. -/
def SignedEarly (config : Config) (w : View f) (block : BlockOf f) : Prop :=
  BlockSigned config (w.forBlock block).abs block.abs ∧ AllCountable (w.forBlock block).abs block

theorem blockSlotOf_eq (block : BlockOf f) : blockSlotOf block.signed = ok (blockSlot block.message) := by
  simp only [blockSlotOf, signed_message_eq, block_slot_eq, lh]

theorem message_abs_slot (block : BlockOf f) : block.message.abs.slot = u64 (blockSlot block.message) := by
  cases f <;> rfl

/-- A new context with the root of the block. -/
theorem fresh_known (v : View f) (block : BlockOf f) {r : B256} (hashed : treeRoot block.message.abs = ok r)
    {ctxt : ConsensusContext} (fresh : FreshContext v ctxt) :
    KnownContext spec v block { ctxt with current_block_root := some r } where
  context := ⟨fresh.context.slot, fresh.context.current, fresh.context.previous, fresh.context.proposer⟩
  root := fun r' same => by rw [← Option.some.inj same]; exact hashed
  attestations := ⟨fun key indexed entry => by
    have := fresh.attestations
    simp_all⟩
  payloadAttestations := ⟨fun key indexed entry => by
    have := fresh.payloadAttestations
    simp_all⟩

theorem includeBlocks_corr (setting : Setting spec config) (w : View f) (ready : SignReady w) :
    ∀ (blocks : LiveBlocks f) (_ : ∀ b ∈ blocks, EarlyNeeds config w b) (sets : alloc.vec.Vec SignatureSet)
      (_ : sets.val.length + 82 * blocks.length ≤ 2 ^ 18),
      (∃ out ctxts, includeBlocks (blocks.map fun b => (b.1, b.2.signed)) (verifier w spec sets) =
            ok (.Ok ctxts, verifier w spec out) ∧
          List.Forall₂ (fun (b : B256 × BlockOf f) ctxt => KnownContext spec (w.forBlock b.2) b.2 ctxt) blocks ctxts ∧
          Adds sets out (82 * blocks.length) (∀ b ∈ blocks, BlockSigned config (w.forBlock b.2).abs b.2.abs)
            (∀ b ∈ blocks, AllCountable (w.forBlock b.2).abs b.2) ∧ (blocks ≠ [] → out.val ≠ [])) ∨
        ∃ e self, includeBlocks (blocks.map fun b => (b.1, b.2.signed)) (verifier w spec sets) = ok (.Err e, self) ∧
          ¬ ∀ b ∈ blocks, SignedEarly config w b.2 := by
  intro blocks
  induction blocks with
  | nil =>
    intro _ sets _
    exact .inl ⟨sets, [], rfl, .nil, (Adds.none trivial).imp (by simp) (fun _ _ h => nomatch h) (fun _ _ => ⟨trivial, trivial⟩),
      fun h => absurd rfl h⟩
  | cons b rest ih =>
    intro good sets few
    obtain ⟨root, block⟩ := b
    have here := good _ List.mem_cons_self
    simp only [List.length_cons] at few
    obtain ⟨fresh, made, known⟩ := context_new_ok (w.forBlock block)
    have made : ConsensusContext.new (blockSlot block.message) = ok fresh := made
    have epoch : computeEpochAtSlot Preset.mainnet (u64 (blockSlot block.message)) = getCurrentEpoch w.abs := by
      rw [← block_slot_abs]; exact here.epoch
    simp only [List.map_cons, includeBlocks, blockSlotOf_eq, made, lh]
    rcases include_all_early setting w ready block epoch here.needs (message_abs_slot block) _
        (fresh_known (spec := spec) (w.forBlock block) block here.hashed known) sets (by omega) _ with
      ⟨out, ctxt, run, known', adds, some_⟩ | ⟨e, self, ctxt, run, never⟩
    swap
    · refine .inr ⟨e, self, run, fun all => never (all _ List.mem_cons_self)⟩
    have length := adds.length
    rcases ih (fun b member => good b (List.mem_cons_of_mem _ member)) out (by omega) with
      ⟨out', ctxts, run', all, adds', -⟩ | ⟨e, self, run', never⟩
    · refine .inl ⟨out', ctxt :: ctxts, run.trans (by simp only [run', lh]), .cons known' all,
        (adds.trans adds').imp (by simp only [List.length_cons]; omega) (fun ⟨one, more⟩ b member => ?_)
          (fun signed count => ⟨⟨signed _ List.mem_cons_self, fun b member => signed b (List.mem_cons_of_mem _ member)⟩,
            ⟨count _ List.mem_cons_self, fun b member => count b (List.mem_cons_of_mem _ member)⟩⟩), fun _ => ?_⟩
      · rcases List.mem_cons.mp member with rfl | member
        · exact one
        · exact more b member
      · obtain ⟨new, same, -⟩ := adds'
        rw [same]
        exact List.append_ne_nil_of_left_ne_nil some_ _
    · exact .inr ⟨e, self, run.trans (by simp only [run', lh]), fun signed => never fun b member =>
        signed b (List.mem_cons_of_mem _ member)⟩

/-- **The batch of a run.** If it is good, all the signatures of all the blocks are good on `w`, and each context knows what the
block needs. If it is bad, a block has a bad signature there, or a count that does not fit. -/
theorem checkBlocks_corr (setting : Setting spec config) (w : View f) (ready : SignReady w) (blocks : LiveBlocks f)
    (some_ : blocks ≠ []) (few : blocks.length ≤ 32) (good : ∀ b ∈ blocks, EarlyNeeds config w b) :
    (∃ ctxts, checkBlocks w.state (blocks.map fun b => (b.1, b.2.signed)) spec = ok (.Ok ctxts) ∧
        List.Forall₂ (fun (b : B256 × BlockOf f) ctxt => KnownContext spec (w.forBlock b.2) b.2 ctxt) blocks ctxts ∧
        ∀ b ∈ blocks, BlockSigned config (w.forBlock b.2).abs b.2.abs) ∨
      ∃ e, checkBlocks w.state (blocks.map fun b => (b.1, b.2.signed)) spec = ok (.Err e) ∧
        ¬ ∀ b ∈ blocks, SignedEarly config w b.2 := by
  have new := new_eq (spec := spec) w
  have empty : (alloc.vec.Vec.new SignatureSet).val = [] := rfl
  have new' : BlockSignatureVerifier.new StateKeys StateKeysCopy StateKeysDecode w.state w.state () spec =
      ok (verifier w spec (.new _)) := new
  simp only [checkBlocks, new', lh]
  rcases includeBlocks_corr setting w ready blocks good (.new _) (by rw [empty]; simp only [List.length_nil]; omega) with
    ⟨out, ctxts, run, known, adds, there⟩ | ⟨e, self, run, never⟩
  swap
  · exact .inr ⟨e, by simp only [run, lh], never⟩
  simp only [run, lh]
  rcases verify_adds w empty adds (there some_) with ⟨verified, signed⟩ | ⟨failed, never⟩
  · have verified : BlockSignatureVerifier.verify StateKeys StateKeysCopy StateKeysDecode (verifier w spec out) = ok (.Ok ()) :=
      verified
    exact .inl ⟨ctxts, by simp only [verified, lh], known, signed⟩
  · have failed : BlockSignatureVerifier.verify StateKeys StateKeysCopy StateKeysDecode (verifier w spec out) =
      ok (.Err .SignatureInvalid) := failed
    exact .inr ⟨.SignatureInvalid, by simp only [failed, lh], fun all => never ⟨fun b m => (all b m).1, fun b m => (all b m).2⟩⟩

end LeanLh.Refines.Bulk
