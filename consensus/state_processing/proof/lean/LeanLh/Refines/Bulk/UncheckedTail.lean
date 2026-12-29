module

public import LeanLh.Refines.Bulk.UncheckedExecution

/-!
# The end of a block without checks

`codeTail_unchecked_corr`: the RANDAO reveal, the eth1 data, the operations and the sync aggregate, on a state where all the
signatures of the block are good.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- What the context knows of the attestations of the block, on the state `v`. -/
structure KnownVotes (spec : types.core.chain_spec.ChainSpec) (v : View f) (block : BlockOf f)
    (ctxt : state_processing.consensus_context.ConsensusContext) : Prop where
  attestations : IndexedOk v ctxt block.message.body.attestations
  payloadAttestations : PayloadIndexedOk spec v ctxt block.message.body.payloadVotes

/-- A step keeps it when it keeps the committees of the attestations and of the payload attestations. -/
theorem KnownVotes.step (setting : Setting spec config) {v w : View f} {block : BlockOf f}
    {ctxt ctxt' : state_processing.consensus_context.ConsensusContext} (h : KnownVotes spec v block ctxt)
    (sized : ∀ a ∈ block.message.body.payloadVotes, a.aggregation_bits.bits.length = 512) (slot : w.slot = v.slot)
    (committees : KeepsCommittees v w)
    (same : ∀ gloas a, getIndexedPayloadAttestation config w.abs gloas a = getIndexedPayloadAttestation config v.abs gloas a)
    (map : ctxt'.indexed_attestations = ctxt.indexed_attestations)
    (payloadMap : ctxt'.indexed_payload_attestations = ctxt.indexed_payload_attestations) : KnownVotes spec w block ctxt' := by
  refine ⟨h.attestations.keeps committees slot map, ?_⟩
  cases f with
  | gloas => exact h.payloadAttestations.same setting rfl sized same payloadMap
  | fulu =>
    refine ⟨fun key i entry => ?_⟩
    obtain ⟨a, member, -⟩ := h.payloadAttestations.entries key i (payloadMap ▸ entry)
    cases member

/-- The end of a block with `.False`, on a state where the signatures are good. -/
theorem codeTail_unchecked_corr (setting : Setting spec config) (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0)
    (v : View f) (p : U64) (h : Midway config v p) (block : BlockOf f) (shaped : BodyShaped block.message.body)
    (good : BodySigned config v.abs block.abs) (parentRead : ParentRead v.abs block.abs.message)
    (roots : RootsDiffer (block.message.body.attestations.map AttestationOf.abs))
    (payloadRoots : RootsDiffer (block.message.body.payloadVotes.map payloadAttestation))
    (parent_slot : Option types.core.slot_epoch.Slot) (parentSlot : Slot)
    (parent : f = .gloas → parent_slot.map u64 = some parentSlot)
    (ctxt : state_processing.consensus_context.ConsensusContext) (context : ContextOk v ctxt)
    (known : KnownVotes spec v block ctxt) :
    BlockStepCorr (BlockCode.codeTail v.state block.message.ref block.message.body.ref p parent_slot .False .False ctxt spec)
      (do
        let t ← processRandao config .bls v.abs block.message.body.abs
        let t ← processEth1Data f.beforeHeze t block.message.body.abs
        let t ← processOperations config .bls t block.message.body.abs parentSlot
        processSyncAggregate config .bls t f.altair (block.message.body.abs.syncAggregate f.altair))
      (fun _ w _ => BlockKeep w) := by
  unfold BlockCode.codeTail
  rcases process_randao_skipped_corr setting v h.ready.caches block good ctxt context with
    ⟨_, t, run, value, x, w, ctxt1, rfl, rfl, ⟨mixes, changed⟩, caches, rfl, context1⟩ |
      ⟨⟨r, s, c⟩, err, run, value, e, failed⟩
  swap
  · subst failed
    simp only [run, lh]
    exact .inr ⟨_, err, rfl, by rw [value]; rfl, e, rfl⟩
  have h1 : Midway config w p := h.votes_step caches ⟨mixes, _, _, changed⟩
  have same1 : SameSigners config v.abs w.abs := sameSigners_processRandao value
  have known1 := known.step setting shaped.payloadVotes (by rw [changed]) (.of_eq (by rw [changed])) same1.payloadIndexed rfl rfl
  obtain ⟨data, read, voted⟩ := process_eth1_data_corr setting w caches block.message.body f.beforeHeze
  rcases voted with ⟨_, t, run2, value2, x2, w2, rfl, rfl, ⟨new, votes, changed2⟩, caches2⟩ | ⟨⟨r, s⟩, err, run2, value2, e, failed⟩
  swap
  · subst failed
    simp only [run, read, run2, Registry.fork_name_eq, Registry.heze_enabled_eq, Bool.false_eq_true, ↓reduceIte, lh]
    exact .inr ⟨_, err, rfl, by rw [value]; simp only [Bind.bind, Except.bind, value2], _, rfl⟩
  have h2 : Midway config w2 p := h1.votes_step caches2 ⟨_, new, votes, changed2⟩
  have same2 : SameSigners config w.abs w2.abs := sameSigners_processEth1Data value2
  have known2 := known1.step setting shaped.payloadVotes (by rw [changed2]) (.of_eq (by rw [changed2])) same2.payloadIndexed rfl rfl
  have good2 := (good.congr same1).congr same2
  have parentRead2 := (parentRead.congr same1).congr same2
  have context2 : ContextOk w2 ctxt1 := by
    subst changed2
    exact ⟨context1.slot, by have := context1.current; cases f <;> exact this,
      by have := context1.previous; cases f <;> exact this, by have := context1.proposer; cases f <;> exact this⟩
  have fit : OperationsFit config w2 block.message.body := {
    delay, shaped, roots, payloadRoots
    deposits := h2.state.deposits
    sums := getPendingBalanceToWithdraw_total h2.state.pending
    queues := h2.state.queues
    versions := h2.state.versions }
  rcases process_operations_unchecked_corr setting w2 h2.ready h2.votes block good2 fit parent_slot parentSlot parent ctxt1 context2
      known2.attestations known2.payloadAttestations with
    ⟨_, t, run3, value3, x3, w3, ctxt3, rfl, rfl, keep, grows, ready3, -⟩ | ⟨⟨r, s, c⟩, err, run3, value3, e, failed⟩
  swap
  · subst failed
    simp only [run, read, run2, run3, Registry.fork_name_eq, Registry.heze_enabled_eq, Bool.false_eq_true,
      ↓reduceIte, lh]
    exact .inr ⟨_, err, rfl, by rw [value]; simp only [Bind.bind, Except.bind, value2, value3], e, rfl⟩
  have same3 : SameSigners config w2.abs w3.abs := sameSigners_processOperations value3
  simp only [run, read, run2, run3, Registry.fork_name_eq, Registry.heze_enabled_eq, Bool.false_eq_true,
      ↓reduceIte, lh]
  rw [value]
  simp only [Bind.bind, Except.bind, value2, value3]
  have kept := keep.midway
  have keys : Signatures.SyncKeysOk (w3.abs.currentSyncCommittee f.altair).value := by
    rw [abs_committee kept.committee]; exact h2.state.syncKeys
  rw [codeSync_skipped setting w3 block (good2.congr same3) (parentRead2.congr same3) shaped.sync keys p ctxt3]
  exact codeSync_corr setting w3 ready3
    ⟨by rw [kept.justification]; exact h2.bits.justification, kept.availability h2.bits.availability⟩ block.message.body
    shaped.sync keys p
    (by rw [← h2.proposes]
        exact getBeaconProposerIndex_congr_fulu (by cases f <;> decide)
          (by rw [View.abs_slot, View.abs_slot, kept.slot]) (abs_lookahead kept.lookahead))
    (Nat.lt_of_lt_of_le h2.known grows) ctxt3

end LeanLh.Refines.Bulk
