module

public import LeanLh.Refines.Committees.Mixes

/-!
# The seeds of one slot

The payload timeliness committee of a slot, and the proposer before Fulu, use the hash of the seed of the epoch and the
slot.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open lean_entry LeanLh.StateAbs Hashing Committees
open types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Committees

/-- The hash of a seed of an epoch and a slot. -/
def slotSeed (seed : Bytes32) (slot : Slot) : Bytes32 :=
  Cryptography.Hash.Sha256.hash32 ⟨seed.toArray ++ (ByteOrder.toLE 8 slot.toNat).toArray⟩

/-- The code hashes the 32 bytes of the seed and the 8 bytes of the slot. -/
theorem slot_seed_ok (seed : B256) (slot : types.core.slot_epoch.Slot) :
    ∃ preimage eight all rest hashed,
      alloc.slice.Slice.to_vec core.clone.CloneU8 (Array.to_slice seed) = ok preimage ∧
      int_to_bytes.int_to_bytes8 slot = ok eight ∧
      alloc.vec.Vec.append alloc.alloc.Global preimage eight = ok (all, rest) ∧
      ethereum_hashing.hash (alloc.vec.Vec.deref all) = ok hashed ∧
      ∃ length : (alloc.vec.Vec.deref hashed).val.length = 32,
        sliceBytes (alloc.vec.Vec.deref hashed) length = slotSeed (root seed) (u64 slot) := by
  obtain ⟨preimage, copied, same⟩ := spec_imp_exists
    (alloc.slice.Slice.to_vec_spec core.clone.CloneU8 (Array.to_slice seed) (fun _ _ => rfl))
  obtain ⟨eight, run, bytes8⟩ := int_to_bytes8_ok slot
  have len8 : eight.val.length = 8 := by simpa using congrArg List.length bytes8
  have value : preimage.val = seed.val := (congrArg (·.val) same).symm.trans (to_slice_val seed)
  have small : (preimage.val ++ eight.val).length ≤ Usize.max := by
    rw [List.length_append, value, len8]
    have : seed.val.length = 32 := by simp
    scalar_tac
  obtain ⟨hashed, hashes, hashedv⟩ := hash_ok (alloc.vec.Vec.deref (alloc.vec.Vec.from (preimage.val ++ eight.val) small))
  have length : (alloc.vec.Vec.deref hashed).val.length = 32 := by rw [vec_deref_val, hashedv]; simp
  refine ⟨preimage, eight, _, _, hashed, copied, run, dite_eq_left small, hashes, length, ?_⟩
  rw [sliceBytes_root _ length _ ((vec_deref_val hashed).trans hashedv), root_toRoot, vec_deref_val, Model.sha256, slotSeed]
  rw [show (alloc.vec.Vec.from (preimage.val ++ eight.val) small).val = seed.val ++ eight.val by simp [value],
    List.map_append, toArray_append, bytes8]
  rfl

end Committees

/-- The seed of the payload timeliness committee of a slot. -/
theorem get_ptc_attester_seed_corr (setting : Setting spec config) (v : View f) (slot : types.core.slot_epoch.Slot) :
    ReadCorr (BeaconState.get_ptc_attester_seed v.state slot spec)
      ((getSeed v.abs (computeEpochAtSlot Preset.mainnet (u64 slot)) DOMAIN_PTC_ATTESTER).map (slotSeed · (u64 slot)))
      (fun seed seed' => ∃ length : (alloc.vec.Vec.deref seed).val.length = 32,
        sliceBytes (alloc.vec.Vec.deref seed) length = seed') := by
  have epochSeed := get_seed_corr setting v (toU64 (computeEpochAtSlot Preset.mainnet (u64 slot))) .PTCAttester
    DOMAIN_PTC_ATTESTER spec.domain_ptc_attester rfl setting.fits.domain_ptc_attester
  rw [u64_toU64] at epochSeed
  simp only [BeaconState.get_ptc_attester_seed, lh]
  rcases epochSeed with ⟨_, seed, run, spec_, r, rfl, rfl⟩ | ⟨_, e, run, spec_, e', rfl⟩
  · obtain ⟨preimage, eight, all, rest, hashed, copied, encoded, joined, hashes, same⟩ := slot_seed_ok r slot
    simp only [run, spec_, lh, copied, encoded, joined, hashes, alloy_primitives.bits.fixed.FixedBytes.as_slice, Except.map]
    exact .both ⟨_, rfl, same⟩
  · simp only [run, spec_, lh, Except.map]
    exact .stop ⟨_, rfl⟩

/-- The seed of the proposer of a slot, before Fulu. -/
theorem get_beacon_proposer_seed_corr (setting : Setting spec config) (v : View f) (slot : types.core.slot_epoch.Slot) :
    ReadCorr (BeaconState.get_beacon_proposer_seed v.state slot spec)
      ((getSeed v.abs (computeEpochAtSlot Preset.mainnet (u64 slot)) DOMAIN_BEACON_PROPOSER).map (slotSeed · (u64 slot)))
      (fun seed seed' => ∃ length : (alloc.vec.Vec.deref seed).val.length = 32,
        sliceBytes (alloc.vec.Vec.deref seed) length = seed') := by
  have epochSeed := get_seed_corr setting v (toU64 (computeEpochAtSlot Preset.mainnet (u64 slot))) .BeaconProposer
    DOMAIN_BEACON_PROPOSER spec.domain_beacon_proposer rfl setting.fits.domain_beacon_proposer
  rw [u64_toU64] at epochSeed
  simp only [BeaconState.get_beacon_proposer_seed, lh]
  rcases epochSeed with ⟨_, seed, run, spec_, r, rfl, rfl⟩ | ⟨_, e, run, spec_, e', rfl⟩
  · obtain ⟨preimage, eight, all, rest, hashed, copied, encoded, joined, hashes, same⟩ := slot_seed_ok r slot
    simp only [run, spec_, lh, copied, encoded, joined, hashes, alloy_primitives.bits.fixed.FixedBytes.as_slice, Except.map]
    exact .both ⟨_, rfl, same⟩
  · simp only [run, spec_, lh, Except.map]
    exact .stop ⟨_, rfl⟩

end LeanLh.Refines
