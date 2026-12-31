module

public import LeanLh.Refines.Committees.Circular

/-!
# RANDAO mixes and seeds
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs Hashing Committees
open types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

@[lh] theorem epochs_per_historical_vector_eq : typenum.uint.Unsigned.to_u64.U32768_U0 = ok 65536#u64 := rfl

theorem mixes_length : (Preset.mainnet.EPOCHS_PER_HISTORICAL_VECTOR : UInt64).toNat = 65536 := rfl

/-- The mix that the spec reads for an epoch. -/
theorem getRandaoMix_abs (v : View f) (epoch : Epoch) {mix : B256}
    (entry : v.randao_mixes.vals[epoch.toNat % 65536]? = some mix) : getRandaoMix v.abs epoch = .ok (root mix) := by
  refine readCircular_eq (by decide) _ _ ?_
  rw [View.abs_randao_mixes]
  show (vec root v.randao_mixes).toList[epoch.toNat % 65536]? = _
  rw [vec_toList, List.getElem?_map, entry]; rfl

theorem get_randao_mix_index_ok (setting : Setting spec config) (v : View f) (epoch : types.core.slot_epoch.Epoch)
    (next : AllowNextEpoch)
    (known : epoch.val ≤ (getCurrentEpoch v.abs).toNat + (match next with | .True => 1 | .False => 0))
    (kept : (getCurrentEpoch v.abs).toNat < epoch.val + 65536) :
    ∃ i, BeaconState.get_randao_mix_index v.state epoch next = ok (.Ok i) ∧ i.val = epoch.val % 65536 := by
  have low := getCurrentEpoch_lt v.abs
  have small : epoch.val + 65536 < 2 ^ 64 := by cases next <;> simp only at known <;> omega
  have sum : addChecked (u64 epoch) (u64 65536#u64) = .ok (u64 epoch + u64 65536#u64) := by
    simp only [addChecked, u64_toNat]; exact ite_eq_left small
  have sumv : (u64 epoch + u64 65536#u64).toNat = epoch.val + 65536 := by
    rw [UInt64.toNat_add]; exact Nat.mod_eq_of_lt small
  have after : getCurrentEpoch v.abs < u64 epoch + u64 65536#u64 := by
    rw [UInt64.lt_iff_toNat_lt, sumv]; exact kept
  refine ⟨usizeOf (epoch.val % 65536), ?_, usizeOf_u64 setting.h64 (by omega)⟩
  have upper : ∃ bound, AllowNextEpoch.upper_bound_of next v.currentEpoch = ok (.Ok bound) ∧ u64 epoch ≤ u64 bound := by
    cases next with
    | False => exact ⟨_, rfl, known⟩
    | True =>
      have one : addChecked (getCurrentEpoch v.abs) 1 = .ok (getCurrentEpoch v.abs + 1) := by
        simp only [addChecked]; exact ite_eq_left (by simp only [UInt64.toNat_one]; omega)
      refine ⟨_, by simp only [AllowNextEpoch.upper_bound_of, lh, one]; rfl, ?_⟩
      rw [u64_toU64, UInt64.le_iff_toNat_le, next_toNat]; exact known
  obtain ⟨bound, bounded, under⟩ := upper
  simp only [BeaconState.get_randao_mix_index, lh, sum, bounded, u64_toU64, after, under, decide_true, ↓reduceIte,
    types.core.slot_epoch.Epoch.as_usize, cast_usize_val setting.h64,
    show (65536#u64).val = 65536 from rfl, OfNat.ofNat_ne_zero]

theorem get_randao_mix_ok (setting : Setting spec config) (v : View f) (epoch : types.core.slot_epoch.Epoch)
    (known : epoch.val ≤ (getCurrentEpoch v.abs).toNat) (kept : (getCurrentEpoch v.abs).toNat < epoch.val + 65536) :
    ∃ mix, BeaconState.get_randao_mix v.state epoch = ok (.Ok mix) ∧ getRandaoMix v.abs (u64 epoch) = .ok (root mix) := by
  obtain ⟨i, run, value⟩ := get_randao_mix_index_ok setting v epoch .False known kept
  obtain ⟨mix, entry⟩ := fixed_entry v.randao_mixes (i := epoch.val % 65536) (Nat.mod_lt _ (by decide))
  refine ⟨mix, ?_, getRandaoMix_abs v _ entry⟩
  simp only [BeaconState.get_randao_mix, run, lh, milhouse.vector.Vector.get.U65536, value, entry]

/-! ## Seeds -/

theorem mix_offset_ok : ∃ offset, BeaconState.get_seed.MIX_OFFSET = ok offset ∧ offset.val = 12 := by
  obtain ⟨offset, run, value⟩ := spec_imp_exists (Usize.add_spec (x := BeaconState.get_seed.NUM_DOMAIN_BYTES)
    (y := BeaconState.get_seed.NUM_EPOCH_BYTES) (by simp [global_simps]; scalar_tac))
  exact ⟨offset, by unfold BeaconState.get_seed.MIX_OFFSET; exact run, by rw [value]; simp [global_simps]⟩

theorem num_domain_bytes : BeaconState.get_seed.NUM_DOMAIN_BYTES.val = 4 := by simp [global_simps]

/-- The three writes that fill the 44 bytes that the seed hashes. -/
theorem seed_input_ok (offset : Usize) (value : offset.val = 12) (domain epoch mix : Slice U8)
    (four : domain.val.length = 4) (eight : epoch.val.length = 8) (rest : mix.val.length = 32) :
    ∃ (s1 : Slice U8) (b1 : Slice U8 → Aeneas.Std.Array U8 44#usize) (s2 : Slice U8)
      (b2 : Slice U8 → Aeneas.Std.Array U8 44#usize) (s3 : Slice U8) (b3 : Slice U8 → Aeneas.Std.Array U8 44#usize),
      core.array.Array.index_mut (core.ops.index.IndexMutSlice (core.slice.index.SliceIndexRangeUsizeSlice U8))
        (Array.repeat 44#usize 0#u8) { start := 0#usize, «end» := BeaconState.get_seed.NUM_DOMAIN_BYTES } = ok (s1, b1) ∧
      core.slice.Slice.copy_from_slice core.marker.CopyU8 s1 domain = ok domain ∧
      core.array.Array.index_mut (core.ops.index.IndexMutSlice (core.slice.index.SliceIndexRangeUsizeSlice U8))
        (b1 domain) { start := BeaconState.get_seed.NUM_DOMAIN_BYTES, «end» := offset } = ok (s2, b2) ∧
      core.slice.Slice.copy_from_slice core.marker.CopyU8 s2 epoch = ok epoch ∧
      core.array.Array.index_mut (core.ops.index.IndexMutSlice (core.slice.index.SliceIndexRangeFromUsizeSlice U8))
        (b2 epoch) { start := offset } = ok (s3, b3) ∧
      core.slice.Slice.copy_from_slice core.marker.CopyU8 s3 mix = ok mix ∧
      (b3 mix).val = domain.val ++ epoch.val ++ mix.val := by
  have n := num_domain_bytes
  obtain ⟨⟨s1, b1⟩, r1, -, l1, w1⟩ := spec_imp_exists
    (Array.index_mut_SliceIndexRangeUsizeSlice.step (Array.repeat 44#usize 0#u8)
      { start := 0#usize, «end» := BeaconState.get_seed.NUM_DOMAIN_BYTES } (by simp) (by rw [UScalar.le_equiv, n]; decide))
  obtain ⟨⟨s2, b2⟩, r2, -, l2, w2⟩ := spec_imp_exists
    (Array.index_mut_SliceIndexRangeUsizeSlice.step (b1 domain)
      { start := BeaconState.get_seed.NUM_DOMAIN_BYTES, «end» := offset } (by rw [UScalar.le_equiv, n, value]; decide)
      (by rw [UScalar.le_equiv, value]; decide))
  obtain ⟨⟨s3, b3⟩, r3, -, l3, w3⟩ := spec_imp_exists
    (Array.index_mut_SliceIndexRangeFromUsizeSlice (b2 epoch) { start := offset } (by rw [UScalar.le_equiv, value]; decide))
  refine ⟨s1, b1, s2, b2, s3, b3, r1, copy_from_slice_ok _ _ _ (by rw [four]; simpa [n] using l1), r2,
    copy_from_slice_ok _ _ _ (by rw [eight]; simpa [n, value] using l2), r3,
    copy_from_slice_ok _ _ _ (by rw [rest]; simpa [value] using l3), ?_⟩
  have v1 : (b1 domain).val = domain.val ++ List.replicate 40 0#u8 := by
    rw [w1, setSlice!_eq _ _ _ (by simp [four])]; simp [four]
  have v2 : (b2 epoch).val = domain.val ++ epoch.val ++ List.replicate 32 0#u8 := by
    rw [w2, v1, n, setSlice!_eq _ _ _ (by simp [four, eight])]
    simp [four, eight, List.take_append, List.drop_append, List.drop_eq_nil_of_le]
  rw [w3, v2, value, setSlice!_eq _ _ _ (by simp [four, eight, rest])]
  simp [four, eight, rest, List.take_append, List.drop_append, List.drop_eq_nil_of_le]

/-- The end of `get_seed`: the hash of the domain, the epoch and the mix. -/
theorem seed_hash (domain : Aeneas.Std.Array U8 4#usize) (epoch : alloc.vec.Vec U8) (mix : B256) (d : DomainType) (e : U64)
    (named : domain.val.map byte = d.toList) (eight : epoch.val.map byte = (ByteOrder.toLE 8 e.val).toList)
    (input : List U8) (filled : input = domain.val ++ epoch.val ++ mix.val) :
    root (toRoot (Model.sha256 input)) = Cryptography.Hash.Sha256.hash32
      ⟨d.toArray ++ (ByteOrder.toLE 8 (u64 e).toNat).toArray ++ (root mix).toArray⟩ := by
  rw [root_toRoot, filled, Model.sha256, List.map_append, List.map_append, toArray_append, toArray_append, named, eight]
  rfl

theorem get_seed_corr (setting : Setting spec config) (v : View f) (epoch : types.core.slot_epoch.Epoch)
    (domain : types.core.chain_spec.Domain) (domainType : DomainType) (constant : U32)
    (value : types.core.chain_spec.ChainSpec.get_domain_constant spec domain = ok constant)
    (named : ByteOrder.toLE 4 constant.val = domainType) :
    ReadCorr (BeaconState.get_seed v.state epoch domain spec) (getSeed v.abs (u64 epoch) domainType)
      (fun seed seed' => root seed = seed') := by
  have length : u64 65536#u64 = Preset.mainnet.EPOCHS_PER_HISTORICAL_VECTOR := rfl
  simp only [BeaconState.get_seed, getSeed, lh, setting.fits.min_seed_lookahead, length, u64_one]
  cases addChecked (u64 epoch) Preset.mainnet.EPOCHS_PER_HISTORICAL_VECTOR with
  | error e => obtain ⟨e', failed⟩ := checked_error e; simp only [failed, lh]; exact .stop ⟨_, rfl⟩
  | ok sum =>
  simp only [lh, u64_toU64]
  cases subChecked sum Preset.mainnet.MIN_SEED_LOOKAHEAD with
  | error e => obtain ⟨e', failed⟩ := checked_error e; simp only [failed, lh]; exact .stop ⟨_, rfl⟩
  | ok lower =>
  simp only [lh, u64_toU64]
  cases subChecked lower 1 with
  | error e => obtain ⟨e', failed⟩ := checked_error e; simp only [failed, lh]; exact .stop ⟨_, rfl⟩
  | ok shifted =>
  obtain ⟨mix, entry⟩ := fixed_entry v.randao_mixes (i := shifted.toNat % 65536) (Nat.mod_lt _ (by decide))
  have place : (usizeOf (shifted.toNat % 65536)).val = shifted.toNat % 65536 :=
    usizeOf_u64 setting.h64 (by have := Nat.mod_lt shifted.toNat (show 65536 > 0 by decide); omega)
  obtain ⟨four, run4, bytes4⟩ := int_to_bytes4_ok constant
  obtain ⟨eight, run8, bytes8⟩ := int_to_bytes8_ok epoch
  obtain ⟨offset, atOffset, offsetv⟩ := mix_offset_ok
  obtain ⟨s1, b1, s2, b2, s3, b3, r1, c1, r2, c2, r3, c3, filled⟩ := seed_input_ok offset offsetv
    (Array.to_slice four) (alloc.vec.Vec.deref eight) (Array.to_slice mix) (by simp)
    (by have := congrArg List.length bytes8; rw [vec_deref_val]; simpa using this) (by simp)
  simp only [lh, getRandaoMix_abs v shifted entry, types.core.slot_epoch.Epoch.as_usize, cast_usize_val setting.h64,
    toU64_val, milhouse.vector.Vector.len.U65536, milhouse.vector.Vector.get.U65536,
    show (65536#usize).val = 65536 from rfl, OfNat.ofNat_ne_zero, ↓reduceIte, place, entry, value, run4, run8, atOffset,
    r1, c1, r2, c2, r3, c3, alloy_primitives.bits.fixed.FixedBytes.as_slice, ethereum_hashing.hash]
  rw [from_slice_ok (toRoot (Model.sha256 (b3 (Array.to_slice mix)).val)) _ (by simp)]
  simp only [lh]
  refine .both ⟨_, rfl, seed_hash four eight mix domainType epoch (by rw [bytes4, named]) bytes8 _ ?_⟩
  simpa using filled

end LeanLh.Refines
