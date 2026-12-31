module

public import LeanLh.Refines.Bulk.VerifierVotes
public import LeanLh.Refines.Bulk.VerifierSingle

/-!
# The bulk check: what it reads of the state

`SameReads s t`: the two states of Lighthouse give the same answer to each question of the bulk check. Then each signature set
is the same on `s` and on `t`. A state at another slot of the same epoch gives the same answers: the code reads the slot of the
state only for its epoch.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Signatures
open state_processing.per_block_processing state_processing.per_block_processing.signature_sets state_processing.consensus_context
open state_processing.per_block_processing.block_signature_verifier types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config} {s t : BeaconState}

/-- The same answers on the two states. -/
structure SameReads (s t : BeaconState) : Prop where
  epoch : BeaconState.current_epoch t = BeaconState.current_epoch s
  fork : BeaconState.fork t = BeaconState.fork s
  forkName : BeaconState.fork_name_unchecked t = BeaconState.fork_name_unchecked s
  genesis : BeaconState.genesis_validators_root t = BeaconState.genesis_validators_root s
  validators : BeaconState.validators t = BeaconState.validators s
  builders : BeaconState.builders t = BeaconState.builders s
  proposer : ∀ slot spec, BeaconState.get_beacon_proposer_index t slot spec = BeaconState.get_beacon_proposer_index s slot spec
  committees : ∀ slot, BeaconState.get_beacon_committees_at_slot t slot = BeaconState.get_beacon_committees_at_slot s slot
  committee : ∀ slot i, BeaconState.get_beacon_committee t slot i = BeaconState.get_beacon_committee s slot i
  syncCommittee : ∀ epoch spec, BeaconState.get_built_sync_committee t epoch spec = BeaconState.get_built_sync_committee s epoch spec
  ptc : ∀ slot spec, BeaconState.get_ptc t slot spec = BeaconState.get_ptc s slot spec

/-- The slot of the state does not matter in an epoch. -/
theorem sameReads_slot (v : View f) (slot : U64) (epoch : computeEpochAtSlot Preset.mainnet (u64 slot) = getCurrentEpoch v.abs) :
    SameReads v.state ({ v with slot := slot } : View f).state := by
  have now : BeaconState.current_epoch ({ v with slot := slot } : View f).state = BeaconState.current_epoch v.state := by
    rw [current_epoch_eq, current_epoch_eq]
    simp only [View.currentEpoch]
    rw [← epoch, getCurrentEpoch, View.abs_slot]
  have caches : BeaconState.committee_caches ({ v with slot := slot } : View f).state = BeaconState.committee_caches v.state := by
    cases f <;> rfl
  have lookahead : ∃ list, BeaconState.proposer_lookahead v.state = ok (.Ok list) ∧
      BeaconState.proposer_lookahead ({ v with slot := slot } : View f).state = ok (.Ok list) := by cases f <;> exact ⟨_, rfl, rfl⟩
  obtain ⟨list, before, after⟩ := lookahead
  have members : BeaconState.current_sync_committee ({ v with slot := slot } : View f).state = BeaconState.current_sync_committee v.state := by
    cases f <;> rfl
  have members' : BeaconState.next_sync_committee ({ v with slot := slot } : View f).state = BeaconState.next_sync_committee v.state := by
    cases f <;> rfl
  have window : BeaconState.ptc_window ({ v with slot := slot } : View f).state = BeaconState.ptc_window v.state := by
    cases f <;> rfl
  refine ⟨now, by cases f <;> rfl, by cases f <;> rfl, by cases f <;> rfl, by cases f <;> rfl, by cases f <;> rfl, fun s spec => ?_,
    fun s => ?_, fun s i => ?_, fun e spec => ?_, fun s spec => ?_⟩
  · unfold BeaconState.get_beacon_proposer_index
    simp only [now, before, after, bind_ok, bind_tc_ok]
  · simp only [BeaconState.get_beacon_committees_at_slot, BeaconState.committee_cache_at_slot, BeaconState.committee_cache,
      BeaconState.committee_cache_at_index, now, caches]
  · simp only [BeaconState.get_beacon_committee, BeaconState.committee_cache, BeaconState.committee_cache_at_index, now, caches]
  · unfold BeaconState.get_built_sync_committee
    simp only [now, members, members']
  · unfold BeaconState.get_ptc
    simp only [now, window]

namespace SameReads

/-! ## The sets -/

theorem key (h : SameReads s t) (i : Usize) :
    state_processing.per_block_processing.per_block_processing.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey.call t i =
      state_processing.per_block_processing.per_block_processing.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey.call s i := by
  simp only [state_processing.per_block_processing.per_block_processing.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey.call,
    get_pubkey_from_state, h.validators]

theorem exit (h : SameReads s t) (e : types.exit.signed_voluntary_exit.SignedVoluntaryExit) :
    exit_signature_set.per_block_processing Keys t t e spec = exit_signature_set.per_block_processing Keys s s e spec := by
  unfold exit_signature_set.per_block_processing
  simp only [h.key, h.forkName, h.genesis, h.fork]

theorem change (h : SameReads s t) (c : types.execution.signed_bls_to_execution_change.SignedBlsToExecutionChange) :
    bls_execution_change_signature_set t c spec = bls_execution_change_signature_set s c spec := by
  unfold bls_execution_change_signature_set
  simp only [h.genesis]

theorem headers (h : SameReads s t) (p : types.slashing.proposer_slashing.ProposerSlashing) :
    proposer_slashing_signature_set.per_block_processing Keys t t p spec =
      proposer_slashing_signature_set.per_block_processing Keys s s p spec := by
  unfold proposer_slashing_signature_set.per_block_processing block_header_signature_set
  simp only [h.key, h.genesis, h.fork]

theorem randao (h : SameReads s t) (block : types.block.beacon_block.BeaconBlockRef) (i : Option U64) :
    randao_signature_set.per_block_processing Keys t t block i spec = randao_signature_set.per_block_processing Keys s s block i spec := by
  unfold randao_signature_set.per_block_processing
  simp only [h.key, h.genesis, h.fork, h.proposer]

theorem proposal (h : SameReads s t) (block : types.block.signed_beacon_block.SignedBeaconBlock) (r : Option B256) (i : Option U64) :
    block_proposal_signature_set.per_block_processing Keys t t block r i spec =
      block_proposal_signature_set.per_block_processing Keys s s block r i spec := by
  unfold block_proposal_signature_set.per_block_processing block_proposal_signature_set_from_parts.per_block_processing
  simp only [h.key, h.genesis, h.fork, h.proposer]

theorem votes (h : SameReads s t)
    (signature : bls.generic_aggregate_signature.GenericAggregateSignature PublicKey AggregatePublicKey PointSignature AggregateSignature)
    (a : types.attestation.indexed_attestation.IndexedAttestationRef) :
    indexed_attestation_signature_set.per_block_processing Keys t t signature a spec =
      indexed_attestation_signature_set.per_block_processing Keys s s signature a spec := by
  unfold indexed_attestation_signature_set.per_block_processing indexed_attestation_signature_set.per_block_processing_loop
    indexed_attestation_signature_set.per_block_processing_loop.body
  simp only [h.key, h.genesis, h.fork]

theorem slashing (h : SameReads s t) (a : types.slashing.attester_slashing.AttesterSlashingRef) :
    attester_slashing_signature_sets Keys Copies t t a spec = attester_slashing_signature_sets Keys Copies s s a spec := by
  unfold attester_slashing_signature_sets
  simp only [builtin_clone, bind_ok, bind_tc_ok, h.votes]

theorem payload (h : SameReads s t)
    (signature : bls.generic_aggregate_signature.GenericAggregateSignature PublicKey AggregatePublicKey PointSignature AggregateSignature)
    (a : types.attestation.indexed_payload_attestation.IndexedPayloadAttestation) :
    indexed_payload_attestation_signature_set.per_block_processing Keys t t signature a spec =
      indexed_payload_attestation_signature_set.per_block_processing Keys s s signature a spec := by
  unfold indexed_payload_attestation_signature_set.per_block_processing
    indexed_payload_attestation_signature_set_from_pubkeys.per_block_processing
    indexed_payload_attestation_signature_set_from_pubkeys.per_block_processing_loop
    indexed_payload_attestation_signature_set_from_pubkeys.per_block_processing_loop.body
  simp only [h.key, h.genesis]

theorem bid (h : SameReads s t) (signed : types.execution.signed_execution_payload_bid.SignedExecutionPayloadBid) :
    execution_payload_bid_signature_set.include_execution_payload_bid
        (block_signature_verifier.BlockSignatureVerifier.include_execution_payload_bid.closure.Insts.CoreOpsFunctionFnTupleU64OptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
          Keys Copies Decodes) t t signed spec =
      execution_payload_bid_signature_set.include_execution_payload_bid
        (block_signature_verifier.BlockSignatureVerifier.include_execution_payload_bid.closure.Insts.CoreOpsFunctionFnTupleU64OptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
          Keys Copies Decodes) s s signed spec := by
  unfold execution_payload_bid_signature_set.include_execution_payload_bid
  simp only [h.genesis,
    block_signature_verifier.BlockSignatureVerifier.include_execution_payload_bid.closure.Insts.CoreOpsFunctionFnTupleU64OptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey.call,
    get_builder_pubkey_from_state, h.builders]

theorem sync (h : SameReads s t) (aggregate : types.sync_committee.sync_aggregate.SyncAggregate) (slot : types.core.slot_epoch.Slot)
    (b : B256) :
    sync_aggregate_signature_set.per_block_processing (core.ops.function.Fn.Blanket Decodes) () aggregate slot b t spec =
      sync_aggregate_signature_set.per_block_processing (core.ops.function.Fn.Blanket Decodes) () aggregate slot b s spec := by
  unfold sync_aggregate_signature_set.per_block_processing
  simp only [h.syncCommittee, h.genesis, h.fork]

/-! ## The context -/

theorem proposer_index (h : SameReads s t) (ctxt : ConsensusContext) :
    ConsensusContext.get_proposer_index_from_epoch_state ctxt t spec = ConsensusContext.get_proposer_index_from_epoch_state ctxt s spec := by
  unfold ConsensusContext.get_proposer_index_from_epoch_state ConsensusContext.get_proposer_index_no_checks
  simp only [h.epoch, h.proposer]

open state_processing.common.get_attesting_indices in
theorem attestation (h : SameReads s t) (ctxt : ConsensusContext) (a : types.attestation.attestation.AttestationRef) :
    ConsensusContext.get_indexed_attestation ctxt t a = ConsensusContext.get_indexed_attestation ctxt s a := by
  unfold ConsensusContext.get_indexed_attestation attesting_indices_electra.get_indexed_attestation_from_state
    attesting_indices_gloas.get_indexed_attestation_from_state
  simp only [h.committees, h.committee]

open state_processing.common.get_payload_attesting_indices in
theorem payload_attestation (h : SameReads s t) (ctxt : ConsensusContext) (a : types.attestation.payload_attestation.PayloadAttestation) :
    ConsensusContext.get_indexed_payload_attestation ctxt t a spec = ConsensusContext.get_indexed_payload_attestation ctxt s a spec := by
  unfold ConsensusContext.get_indexed_payload_attestation get_indexed_payload_attestation get_payload_attesting_indices
  simp only [h.ptc]

end SameReads

end LeanLh.Refines.Bulk
