module

public import LeanLh.Refines.Slots.Root
public import LeanLh.Refines.Attestations.Defs
public import EthLib.Consensus.Proofs.Containers.Block
public import EthLib.Consensus.Proofs.Containers.Attestation
public import EthLib.Consensus.Proofs.Containers.Requests

/-!
# The root of a block

A decoded block always has a root in the spec: each of its lists has less than `2^64` elements.
-/

@[expose] public section

namespace LeanLh.Refines.Signatures

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry

instance : NeZero Preset.mainnet.MAX_COMMITTEES_PER_SLOT.toNat := ⟨by decide⟩

/-- A list is sized when its length fits and each element is sized. -/
theorem sized_progressive {α β : Type} [SszType β] [LawfulSszType β] {limit : Nat} (g : α → β) (xs : List α)
    (count : xs.length < 2 ^ 256) (each : ∀ x ∈ xs, SszType.Sized (g x)) :
    SszType.Sized (progressive g xs : ForkList .glamsterdam .glamsterdam β limit none) := by
  unfold SszType.Sized SszType.desc SszType.toValue instSszTypeForkList
  simp +decide only []
  refine .progressiveList (by simpa [progressive] using count) fun value mem => ?_
  obtain ⟨y, inside, rfl⟩ := List.mem_map.1 mem
  obtain ⟨x, member, rfl⟩ := List.mem_map.1 (by simpa [progressive] using inside)
  exact each x member

theorem sized_progressiveVec {α β : Type} [SszType β] [LawfulSszType β] {limit N : Nat} (g : α → β) (xs : Model.BoundedVec N α)
    (count : xs.vec.val.length < 2 ^ 256) (each : ∀ x ∈ xs.vec.val, SszType.Sized (g x)) :
    SszType.Sized (progressiveVec g xs : ForkList .glamsterdam .glamsterdam β limit (some N)) := by
  unfold SszType.Sized SszType.desc SszType.toValue instSszTypeForkList
  simp +decide only []
  refine .progressiveList (by simpa [progressiveVec] using count) fun value mem => ?_
  obtain ⟨y, inside, rfl⟩ := List.mem_map.1 mem
  obtain ⟨x, member, rfl⟩ := List.mem_map.1 (by simpa [progressiveVec] using inside)
  exact each x member

theorem sized_limitedVec {α β : Type} [SszType β] [LawfulSszType β] {N : Nat} (g : α → β) (xs : Model.BoundedVec N α)
    (count : xs.vec.val.length < 2 ^ 256) (each : ∀ x ∈ xs.vec.val, SszType.Sized (g x)) : SszType.Sized (limitedVec g xs) := by
  unfold SszType.Sized SszType.desc SszType.toValue instSszTypeLimitedProgressiveList
  refine .progressiveList (by simpa [limitedVec] using count) fun value mem => ?_
  obtain ⟨y, inside, rfl⟩ := List.mem_map.1 mem
  obtain ⟨x, member, rfl⟩ := List.mem_map.1 (by simpa [limitedVec] using inside)
  exact each x member

theorem sized_bitlist {limit : Nat} {later : Option Nat} (b : ForkBitlist .glamsterdam .glamsterdam limit later)
    (count : b.bits.size < 2 ^ 256) :
    SszType.Sized b := by
  unfold SszType.Sized SszType.desc SszType.toValue instSszTypeForkBitlist
  simp +decide only []
  exact .progressiveBitList count

/-- The goals of a container: one for each field. -/
local macro "each_field" : tactic => `(tactic| (
  intro pair mem
  simp +decide [SszFields.descs, SszFields.toValues] at mem
  casesm* _ ∨ _
  all_goals subst mem))

theorem sized_attestationGloas (a : types.attestation.attestation.AttestationGloas)
    (count : a.aggregation_bits.bits.length < 2 ^ 256) : SszType.Sized (attestationGloas a) := by
  unfold SszType.Sized SszType.desc SszType.toValue Attestation.instSszType SszType.forkContainer
  refine .progressiveContainer ?_
  each_field
  all_goals first
    | exact SszType.sized_of_countsBounded (by decide) _
    | exact sized_bitlist (attestationGloas a).aggregationBits (by simp [attestationGloas, bitlist]; omega)

theorem sized_indexedGloas (h64 : System.Platform.numBits = 64) (a : types.attestation.indexed_attestation.IndexedAttestationGloas) :
    SszType.Sized (indexedAttestationGloas a) := by
  have max := usize_max_lt h64
  have count := a.attesting_indices.vec.property
  unfold SszType.Sized SszType.desc SszType.toValue instSszTypeIndexedAttestation SszType.forkContainer
  refine .progressiveContainer ?_
  each_field
  all_goals first
    | exact SszType.sized_of_countsBounded (by decide) _
    | exact sized_progressiveVec _ _ (by omega) fun _ _ => SszType.AlwaysSized.sized _

theorem sized_attesterSlashingGloas (h64 : System.Platform.numBits = 64) (s : types.slashing.attester_slashing.AttesterSlashingGloas) :
    SszType.Sized (attesterSlashingGloas s) := by
  unfold SszType.Sized SszType.desc SszType.toValue instSszTypeAttesterSlashing SszType.container
  refine .container ?_
  each_field
  · exact sized_indexedGloas h64 _
  · exact sized_indexedGloas h64 _

theorem sized_requestsGloas (h64 : System.Platform.numBits = 64) (r : types.execution.execution_requests.ExecutionRequestsGloas) :
    SszType.Sized (requestsGloas r) := by
  have max := usize_max_lt h64
  have := r.deposits.vec.property
  have := r.withdrawals.vec.property
  have := r.consolidations.vec.property
  have := r.builder_deposits.vec.property
  have := r.builder_exits.vec.property
  unfold SszType.Sized SszType.desc SszType.toValue ExecutionRequests.instSszType SszType.forkContainer
  refine .progressiveContainer ?_
  each_field
  all_goals first
    | exact sized_progressive _ _ (by omega) fun _ _ => SszType.sized_of_countsBounded (by decide) _
    | exact sized_progressiveVec _ _ (by omega) fun _ _ => SszType.sized_of_countsBounded (by decide) _
    | exact sized_limitedVec _ _ (by omega) fun _ _ => SszType.sized_of_countsBounded (by decide) _

theorem sized_signedBid (h64 : System.Platform.numBits = 64) (b : types.execution.signed_execution_payload_bid.SignedExecutionPayloadBid) :
    SszType.Sized (signedBid b) := by
  have max := usize_max_lt h64
  have := b.message.blob_kzg_commitments.vec.property
  unfold SszType.Sized SszType.desc SszType.toValue instSszTypeSignedExecutionPayloadBid SszType.container
  refine .container ?_
  each_field
  · exact sized_bid _ (by
      show ((b.message.blob_kzg_commitments.vec.val.map _).toArray).size < _
      rw [List.size_toArray, List.length_map]; omega)
  · exact SszType.sized_of_countsBounded (by decide) _

theorem sized_bodyGloas (h64 : System.Platform.numBits = 64) (b : types.block.beacon_block_body.BeaconBlockBodyGloas)
    (bits : ∀ a ∈ b.attestations.vec.val, a.aggregation_bits.bits.length ≤ Usize.max) : SszType.Sized (bodyGloas b) := by
  have max := usize_max_lt h64
  have := b.proposer_slashings.vec.property
  have := b.attester_slashings.vec.property
  have := b.attestations.vec.property
  have := b.deposits.vec.property
  have := b.voluntary_exits.vec.property
  have := b.bls_to_execution_changes.vec.property
  have := b.payload_attestations.vec.property
  unfold SszType.Sized SszType.desc SszType.toValue BeaconBlockBody.instSszType SszType.forkContainer
  refine .progressiveContainer ?_
  each_field
  all_goals first
    | exact SszType.sized_of_countsBounded (by decide) _
    | exact sized_progressiveVec _ _ (by omega) fun _ _ => SszType.sized_of_countsBounded (by decide) _
    | exact sized_limitedVec _ _ (by omega) fun _ _ => SszType.sized_of_countsBounded (by decide) _
    | exact sized_progressiveVec _ _ (by omega) fun _ _ => sized_attesterSlashingGloas h64 _
    | exact sized_progressiveVec _ _ (by omega) fun a member => sized_attestationGloas a (by have := bits a member; omega)
    | exact sized_signedBid h64 _
    | exact sized_requestsGloas h64 _

/-- A decoded block has a root. -/
theorem sized_message (h64 : System.Platform.numBits = 64) {f : Live} (m : MessageOf f)
    (sized : ∀ a ∈ m.body.attestations, a.Sized) : SszType.Sized m.abs := by
  cases f with
  | fulu =>
    show SszType.Sized (messageFulu m)
    exact BeaconBlock.sized_of_body (BeaconBlockBody.sized_of_lt (by decide) _)
  | gloas => exact BeaconBlock.sized_of_body (sized_bodyGloas h64 _ fun a member => Nat.le_trans (sized a member).bits (by scalar_tac))

end LeanLh.Refines.Signatures
