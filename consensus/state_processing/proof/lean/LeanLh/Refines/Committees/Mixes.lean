module

public import LeanLh.Refines.Committees.AllCaches
public import LeanLh.Refines.Committees.Seeds

/-!
# Writing a RANDAO mix

A block writes the mix of the current epoch, and the epoch transition the mix of the next one. The seed of an epoch
comes from the mix of two epochs before. So these writes keep each shuffle that a cache can hold.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open lean_entry LeanLh.StateAbs Hashing Committees
open types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The view with another mix for an epoch. -/
def View.withMix (v : View f) (epoch : Nat) (mix : B256) : View f :=
  { v with randao_mixes := ⟨v.randao_mixes.vals.set (epoch % 65536) mix, by simp [v.randao_mixes.len_eq]⟩ }

/-- The spec writes the same mix. -/
theorem withMix_abs (v : View f) (epoch : Epoch) (mix : B256) :
    writeCircularRooted v.abs.randaoMixes epoch (root mix) = .ok (v.withMix epoch.toNat mix).abs.randaoMixes ∧
      (v.withMix epoch.toNat mix).abs = { v.abs with randaoMixes := (v.withMix epoch.toNat mix).abs.randaoMixes } := by
  have nonzero : ¬ (Preset.mainnet.EPOCHS_PER_HISTORICAL_VECTOR = 0) := by decide
  refine ⟨?_, by cases f <;> rfl⟩
  rw [View.withMix, View.abs_randao_mixes, View.abs_randao_mixes]
  simp only [writeCircularRooted, nonzero, ↓reduceDIte]
  refine congrArg Except.ok (RootedVector.ext ?_)
  simp only [rooted, RootedVector.elements_set, RootedVector.elements_ofVector]
  apply Vector.toArray_inj.mp
  simp [vec, UInt64.toNat_mod, mixes_length]

/-- A read of another place of the buffer gives the old mix. -/
theorem Committees.getRandaoMix_withMix (v : View f) (written : Nat) (mix : B256) (epoch : Epoch)
    (apart : epoch.toNat % 65536 ≠ written % 65536) :
    getRandaoMix (v.withMix written mix).abs epoch = getRandaoMix v.abs epoch := by
  have low : epoch.toNat % 65536 < 65536 := Nat.mod_lt _ (by decide)
  obtain ⟨old, entry⟩ := fixed_entry v.randao_mixes (i := epoch.toNat % 65536) low
  rw [getRandaoMix_abs v epoch entry, getRandaoMix_abs (v.withMix written mix) epoch (mix := old)]
  show (v.randao_mixes.vals.set (written % 65536) mix)[epoch.toNat % 65536]? = some old
  rw [List.getElem?_set_ne (Ne.symm apart)]
  exact entry

/-- The seed of a recent epoch does not read the mix of the current or the next epoch. -/
theorem getSeed_withMix (v : View f) (written : Nat) (mix : B256) (domain : DomainType)
    (now : (getCurrentEpoch v.abs).toNat ≤ written) (near : written ≤ (getCurrentEpoch v.abs).toNat + 1)
    {epoch : Epoch} (recent : RecentEpoch v.abs epoch) :
    getSeed (v.withMix written mix).abs epoch domain = getSeed v.abs epoch domain := by
  have low := getCurrentEpoch_lt v.abs
  have previous := getPreviousEpoch_toNat v.abs
  obtain ⟨early, late⟩ := recent
  have length : (Preset.mainnet.EPOCHS_PER_HISTORICAL_VECTOR : UInt64).toNat = 65536 := mixes_length
  have lookahead : (Preset.mainnet.MIN_SEED_LOOKAHEAD : UInt64).toNat = 1 := rfl
  have sum := addChecked_of_lt (a := epoch) (b := Preset.mainnet.EPOCHS_PER_HISTORICAL_VECTOR) (by omega)
  have sumv : (epoch + Preset.mainnet.EPOCHS_PER_HISTORICAL_VECTOR).toNat = epoch.toNat + 65536 := by
    rw [toNat_add_of_lt (by omega), length]
  have same (shifted : Epoch) (place : shifted.toNat = epoch.toNat + 65534) :
      getRandaoMix (v.withMix written mix).abs shifted = getRandaoMix v.abs shifted :=
    getRandaoMix_withMix v written mix shifted (by omega)
  simp only [getSeed, sum]
  cases one : subChecked (epoch + Preset.mainnet.EPOCHS_PER_HISTORICAL_VECTOR) Preset.mainnet.MIN_SEED_LOOKAHEAD with
  | error e => simp only [Bind.bind, Except.bind, one, liftArith, Except.mapError]
  | ok lower =>
    cases two : subChecked lower 1 with
    | error e => simp only [Bind.bind, Except.bind, one, two, liftArith, Except.mapError]
    | ok shifted =>
      obtain ⟨-, lowerv⟩ := subChecked_ok_iff.mp one
      obtain ⟨-, shiftedv⟩ := subChecked_ok_iff.mp two
      have unit : (1 : UInt64).toNat = 1 := rfl
      simp only [Bind.bind, Except.bind, one, two, liftArith, Except.mapError, same shifted (by omega)]

/-- Writing the mix of the current or the next epoch keeps the caches. -/
theorem CachesOk.with_mix {v : View f} (h : CachesOk v) (written : Nat) (mix : B256)
    (now : (getCurrentEpoch v.abs).toNat ≤ written) (near : written ≤ (getCurrentEpoch v.abs).toNat + 1) :
    CachesOk (v.withMix written mix) := by
  have current : getCurrentEpoch (v.withMix written mix).abs = getCurrentEpoch v.abs := by cases f <;> rfl
  have previous : getPreviousEpoch (v.withMix written mix).abs = getPreviousEpoch v.abs := by cases f <;> rfl
  have checked epoch : getActiveValidatorIndicesChecked (v.withMix written mix).abs epoch =
      getActiveValidatorIndicesChecked v.abs epoch := by cases f <;> rfl
  have count epoch : getCommitteeCountPerSlot (v.withMix written mix).abs epoch = getCommitteeCountPerSlot v.abs epoch := by
    cases f <;> rfl
  have committees : ∀ cache ∈ (v.withMix written mix).committee_caches.val, CommitteesOk (v.withMix written mix).abs cache.value :=
    fun cache member => (h.committees cache member).of_same (by rw [current]) fun epoch early late =>
      ⟨by simp only [attesterShuffle, checked,
          getSeed_withMix v written mix _ now near ⟨by rw [previous] at early; exact early, late⟩], count epoch⟩
  cases f <;> exact ⟨h.total, committees, h.progressive, h.pubkeys, h.exits, h.slashed, h.epoch⟩

/-! ## The code -/

/-- `set_randao_mix` writes the mix of an epoch that is not after the next one. -/
theorem set_randao_mix_ok (setting : Setting spec config) (v : View f) (epoch : types.core.slot_epoch.Epoch) (mix : B256)
    (known : epoch.val ≤ (getCurrentEpoch v.abs).toNat + 1) (kept : (getCurrentEpoch v.abs).toNat < epoch.val + 65536) :
    BeaconState.set_randao_mix v.state epoch mix = ok (.Ok (), (v.withMix epoch.val mix).state) := by
  obtain ⟨i, run, value⟩ := get_randao_mix_index_ok setting v epoch .True known kept
  obtain ⟨old, entry⟩ := fixed_entry v.randao_mixes (i := epoch.val % 65536) (Nat.mod_lt _ (by decide))
  simp only [BeaconState.set_randao_mix, run, lh, milhouse.vector.Vector.get_mut.U65536, value, entry, Model.writeBack,
    core.option.Option.ok_or.ok_or_at_mut]
  rfl

theorem Committees.byte_xor (a b : U8) : byte (a ^^^ b) = byte a ^^^ byte b := by
  apply UInt8.toBitVec_inj.mp
  simp [byte]

/-- The bitwise xor of two roots. -/
theorem Committees.root_xor (a b : B256) :
    ∃ c, alloy_primitives.bits.fixed.FixedBytes.Insts.CoreOpsBitBitXorFixedBytesFixedBytes.bitxor a b = ok c ∧
      root c = Vector.zipWith (· ^^^ ·) (root a) (root b) := by
  refine ⟨_, rfl, ?_⟩
  apply Vector.ext
  intro i low
  simp [root, bytes, byte_xor]

theorem Committees.mixes_usize :
    ∃ n, typenum.uint.Unsigned.to_usize.U32768_U0 = ok n ∧ n.val = 65536 :=
  ⟨_, rfl, UScalar.ofNatCore_val_eq _⟩

/-- A signature is encoded as its bytes. -/
theorem Committees.encode_signature_ok (signature : bls.generic_signature.GenericSignature blst.min_pk.PublicKey blst.min_pk.Signature) :
    ∃ v, ssz.ssz_encode signature = ok v ∧ v.val = signature.bytes.val :=
  ⟨_, dite_eq_left rfl, by simp⟩

theorem Committees.hash_ok (s : Slice U8) :
    ∃ v, ethereum_hashing.hash s = ok v ∧ v.val = (toRoot (Model.sha256 s.val)).val :=
  ⟨_, rfl, by simp⟩

/-- `update_randao_mix` mixes the hash of the reveal into the mix of an epoch. -/
theorem update_randao_mix_ok (setting : Setting spec config) (v : View f) (epoch : types.core.slot_epoch.Epoch)
    (signature : bls.generic_signature.GenericSignature blst.min_pk.PublicKey blst.min_pk.Signature)
    (known : epoch.val ≤ (getCurrentEpoch v.abs).toNat) (kept : (getCurrentEpoch v.abs).toNat < epoch.val + 65536) :
    ∃ old mix, BeaconState.update_randao_mix v.state epoch signature = ok (.Ok (), (v.withMix epoch.val mix).state) ∧
      getRandaoMix v.abs (u64 epoch) = .ok old ∧
      root mix = Vector.zipWith (· ^^^ ·) old (Cryptography.Hash.Sha256.hash32 (bytesOfVector (pointSignature signature))) := by
  obtain ⟨old, read, same⟩ := get_randao_mix_ok setting v epoch known kept
  obtain ⟨before, entry⟩ := fixed_entry v.randao_mixes (i := epoch.val % 65536) (Nat.mod_lt _ (by decide))
  obtain ⟨mix, mixed, value⟩ := root_xor old (toRoot (Model.sha256 signature.bytes.val))
  obtain ⟨size, sized, sizev⟩ := mixes_usize
  obtain ⟨encoded, encodes, encodedv⟩ := encode_signature_ok signature
  obtain ⟨hashed, hashes, hashedv⟩ := hash_ok (alloc.vec.Vec.deref encoded)
  rw [vec_deref_val, encodedv] at hashedv
  have place : (usizeOf (epoch.val % 65536)).val = epoch.val % 65536 := usizeOf_u64 setting.h64 (by omega)
  refine ⟨root old, mix, ?_, same, by rw [value, root_toRoot]; rfl⟩
  simp only [BeaconState.update_randao_mix, lh, types.core.slot_epoch.Epoch.as_usize, cast_usize_val setting.h64, sized, sizev,
    OfNat.ofNat_ne_zero, ↓reduceIte, read, encodes, hashes, from_slice_ok _ _ ((vec_deref_val hashed).trans hashedv), mixed,
    milhouse.vector.Vector.get_mut.U65536, place, entry, Model.writeBack, core.option.Option.ok_or.ok_or_at_mut]
  rfl

end LeanLh.Refines
