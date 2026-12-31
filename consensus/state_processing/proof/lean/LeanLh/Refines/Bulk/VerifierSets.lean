module

public import LeanLh.Refines.Bulk.VerifierLoop

/-!
# The bulk check: one set

The translation has a copy of each function of `signature_sets.rs` for the closures of the bulk check. The first part shows
that each copy is the function that the check of one signature calls. The second part gives, for each kind of signature, the
set and the condition of `BodySigned` or `BlockSigned` that it stands for (`SetIff`).
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz EthLib.Serialization.Ssz.SszType
open LeanLh.StateAbs lean_entry LeanLh.Refines.Signatures
open state_processing.per_block_processing state_processing.per_block_processing.signature_sets

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The copies -/

theorem header_sets_copy (v : View f) (slashing : types.slashing.proposer_slashing.ProposerSlashing) :
    proposer_slashing_signature_set.per_block_processing Keys v.state v.state slashing spec =
      proposer_slashing_signature_set
        verify_proposer_slashing.verify_proposer_slashing.closure_1.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
        v.state v.state slashing spec := by
  unfold proposer_slashing_signature_set.per_block_processing proposer_slashing_signature_set
  rfl

theorem exit_set_copy (v : View f) (signed : types.exit.signed_voluntary_exit.SignedVoluntaryExit) :
    exit_signature_set.per_block_processing Keys v.state v.state signed spec =
      exit_signature_set
        verify_exit.verify_exit.closure_1.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
        v.state v.state signed spec := by
  unfold exit_signature_set.per_block_processing exit_signature_set
  rfl

theorem randao_set_copy (v : View f) (block : types.block.beacon_block.BeaconBlockRef) (i : Option U64) :
    randao_signature_set.per_block_processing Keys v.state v.state block i spec =
      randao_signature_set
        process_randao.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
        v.state v.state block i spec := by
  unfold randao_signature_set.per_block_processing randao_signature_set
  rfl

theorem proposal_set_copy (v : View f) (block : types.block.signed_beacon_block.SignedBeaconBlock) (r : Option B256) (i : Option U64) :
    block_proposal_signature_set.per_block_processing Keys v.state v.state block r i spec =
      block_proposal_signature_set
        verify_block_signature.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
        v.state v.state block r i spec := by
  unfold block_proposal_signature_set.per_block_processing block_proposal_signature_set
    block_proposal_signature_set_from_parts.per_block_processing block_proposal_signature_set_from_parts
  rfl

theorem indexed_set_copy (v : View f)
    (signature : bls.generic_aggregate_signature.GenericAggregateSignature PublicKey AggregatePublicKey PointSignature AggregateSignature)
    (a : types.attestation.indexed_attestation.IndexedAttestationRef) :
    indexed_attestation_signature_set.per_block_processing Keys v.state v.state signature a spec =
      indexed_attestation_signature_set
        is_valid_indexed_attestation.is_valid_indexed_attestation.closure_1.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
        v.state v.state signature a spec := by
  unfold indexed_attestation_signature_set.per_block_processing indexed_attestation_signature_set
    indexed_attestation_signature_set.per_block_processing_loop indexed_attestation_signature_set_loop
    indexed_attestation_signature_set.per_block_processing_loop.body indexed_attestation_signature_set_loop.body
  rfl

theorem payload_set_copy (v : View f)
    (signature : bls.generic_aggregate_signature.GenericAggregateSignature PublicKey AggregatePublicKey PointSignature AggregateSignature)
    (a : types.attestation.indexed_payload_attestation.IndexedPayloadAttestation) :
    indexed_payload_attestation_signature_set.per_block_processing Keys v.state v.state signature a spec =
      indexed_payload_attestation_signature_set
        is_valid_indexed_payload_attestation.is_valid_indexed_payload_attestation.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
        v.state v.state signature a spec := by
  unfold indexed_payload_attestation_signature_set.per_block_processing indexed_payload_attestation_signature_set
    indexed_payload_attestation_signature_set_from_pubkeys.per_block_processing indexed_payload_attestation_signature_set_from_pubkeys
    indexed_payload_attestation_signature_set_from_pubkeys.per_block_processing_loop indexed_payload_attestation_signature_set_from_pubkeys_loop
    indexed_payload_attestation_signature_set_from_pubkeys.per_block_processing_loop.body indexed_payload_attestation_signature_set_from_pubkeys_loop.body
  rfl

theorem bid_set_copy (v : View .gloas) (signed : types.execution.signed_execution_payload_bid.SignedExecutionPayloadBid) :
    execution_payload_bid_signature_set.include_execution_payload_bid
        (block_signature_verifier.BlockSignatureVerifier.include_execution_payload_bid.closure.Insts.CoreOpsFunctionFnTupleU64OptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
          Keys Copies Decodes) v.state v.state signed spec =
      execution_payload_bid_signature_set
        process_execution_payload_bid.closure.Insts.CoreOpsFunctionFnTupleU64OptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
        v.state v.state signed spec := by
  unfold execution_payload_bid_signature_set.include_execution_payload_bid execution_payload_bid_signature_set
  rfl

theorem sync_set_copy (v : View f) (aggregate : types.sync_committee.sync_aggregate.SyncAggregate)
    (slot : types.core.slot_epoch.Slot) (b : B256) :
    sync_aggregate_signature_set.per_block_processing (core.ops.function.Fn.Blanket Decodes) () aggregate slot b v.state spec =
      sync_aggregate_signature_set
        altair.sync_committee.process_sync_aggregate.closure.Insts.CoreOpsFunctionFnTupleGenericPublicKeyBytesPublicKeyOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
        () aggregate slot b v.state spec := by
  unfold sync_aggregate_signature_set.per_block_processing sync_aggregate_signature_set
  rfl

end LeanLh.Refines.Bulk
