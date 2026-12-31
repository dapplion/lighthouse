module

public import LeanLh.Refines.Signatures.SyncCode
public import LeanLh.Refines.Signatures.SyncSum

/-!
# `sync_aggregate_signature_set`
-/

@[expose] public section

namespace LeanLh.Refines.Signatures

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry LeanLh.Refines.Withdrawals

open state_processing.per_block_processing state_processing.per_block_processing.signature_sets

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem bitsOf_toList {T : Type} (b : ssz.bitfield.Bitfield T) {k : Nat} (size : b.bits.length = k) :
    (bitsOf b k).toList = b.bits := by
  subst size
  apply List.ext_getElem (by simp)
  intro i h h'
  simp [bitsOf, h']

/-- The members that signed are the same in both. -/
theorem signers_eq (committee : types.sync_committee.sync_committee.SyncCommittee)
    (aggregate : types.sync_committee.sync_aggregate.SyncAggregate) (size : aggregate.sync_committee_bits.bits.length = 512) :
    signers (syncCommittee committee) (syncAggregate aggregate).syncCommitteeBits =
      (signed committee aggregate.sync_committee_bits.bits).map pubkey := by
  have bits : (syncAggregate aggregate).syncCommitteeBits.bits.toList = aggregate.sync_committee_bits.bits :=
    bitsOf_toList _ size
  have keys : (syncCommittee committee).pubkeys.toList = committee.pubkeys.vec.val.map pubkey := by
    simp [syncCommittee, fixedVec, Vector.toList]
  rw [signers, bits, keys, signed, List.zip_map_left, List.filter_map, List.map_map, List.map_map]
  rfl

theorem byte_injective {x y : U8} (same : byte x = byte y) : x = y := by
  have := congrArg toU8 same
  exact this

theorem bytes_injective {n : Usize} {k : Nat} (h : n.val = k) {a b : Aeneas.Std.Array U8 n} (same : bytes a h = bytes b h) : a = b := by
  apply Aeneas.Std.Array.ext
  have lists : a.val.map byte = b.val.map byte := by
    have := congrArg (fun v : Vector UInt8 k => v.toArray.toList) same
    simpa [bytes] using this
  exact List.map_injective_iff.mpr (fun _ _ => byte_injective) lists

/-- The signature at infinity. -/
theorem infinity_iff (s : Aeneas.Std.Array U8 96#usize) :
    s = Model.infinitySignature ↔ bytes s = Cryptography.Bls.Signatures.G2_POINT_AT_INFINITY := by
  have same : bytes Model.infinitySignature = Cryptography.Bls.Signatures.G2_POINT_AT_INFINITY := by
    decide
  rw [← same]
  exact ⟨fun h => by rw [h], bytes_injective _⟩

/-- `sync_aggregate_signature_set`, as `process_sync_aggregate` calls it, for the block root `b` of the slot before.
No set means that nobody signs and that the signature is the infinity one: both sides accept. -/
theorem sync_aggregate_signature_set_corr (setting : Setting spec config) (v : View f) (since : .altair ≤ f.fork)
    (aggregate : types.sync_committee.sync_aggregate.SyncAggregate) (b : B256)
    (size : aggregate.sync_committee_bits.bits.length = 512)
    (sums : SyncKeysOk (v.abs.currentSyncCommittee since).value) :
    ∃ keys domain r,
      syncParticipantPubkeys (v.abs.currentSyncCommittee since).value (syncAggregate aggregate).syncCommitteeBits =
        .ok keys ∧
      getDomain config v.abs DOMAIN_SYNC_COMMITTEE
        (some (computeEpochAtSlot Preset.mainnet (saturatingSub v.abs.slot 1))) = .ok domain ∧
      computeSigningRoot (root b) domain = .ok r ∧
      ((sync_aggregate_signature_set
            altair.sync_committee.process_sync_aggregate.closure.Insts.CoreOpsFunctionFnTupleGenericPublicKeyBytesPublicKeyOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
            () aggregate v.slot b v.state spec = ok (.Ok none) ∧
          syncAggregateVerify .bls keys (bytesOfVector r) (syncAggregate aggregate).syncCommitteeSignature = true) ∨
        ∃ set, sync_aggregate_signature_set
            altair.sync_committee.process_sync_aggregate.closure.Insts.CoreOpsFunctionFnTupleGenericPublicKeyBytesPublicKeyOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
            () aggregate v.slot b v.state spec = ok (.Ok (some set)) ∧
          syncAggregateVerify .bls keys (bytesOfVector r) (syncAggregate aggregate).syncCommitteeSignature = valid set) := by
  have committee : (v.abs.currentSyncCommittee since).value = syncCommittee v.current_sync_committee.value := by
    rw [View.abs_current_sync_committee]
    rfl
  rw [committee] at sums ⊢
  obtain ⟨keys, all, empty, sum⟩ := syncParticipantPubkeys_ok sums (syncAggregate aggregate).syncCommitteeBits
  rw [signers_eq _ _ size] at empty sum
  obtain ⟨domain, domained, run⟩ := get_domain_ok (config := config) (kind := .SyncCommittee) rfl setting.fits.domain_sync_committee v
    (toU64 (computeEpochAtSlot Preset.mainnet (saturatingSub v.abs.slot 1)))
  obtain ⟨r, hashed⟩ := SszType.hashTreeRoot_total (SszType.sized_of_countsBounded (by decide) (SigningData.mk (root b) domain))
  have signs : computeSigningRoot (root b) domain = .ok r := by
    simp only [computeSigningRoot, SszType.hashTreeRoot_bytes32, Bind.bind, Except.bind, hashed]
  have run' : types.core.signing_data.SigningData.Insts.Tree_hashTreeHash.tree_hash_root
      { object_root := b, domain := toRoot domain } = ok (toRoot r) := by
    show treeRoot (SigningData.mk (root b) (root (toRoot domain))) = _
    rw [root_toRoot, treeRoot_ok hashed]
  rw [u64_toU64] at domained
  refine ⟨keys, domain, r, all, domained, signs, ?_⟩
  have each : ∀ k ∈ v.current_sync_committee.value.pubkeys.vec.val, decoded k = some (.Owned ⟨k.bytes⟩) := by
    intro k member
    cases read : decoded k with
    | some key => rw [(decoded_some read).1]
    | none =>
      obtain ⟨e, bad⟩ := decoded_none read
      obtain ⟨point, good⟩ := sums.sum.1 (pubkey k) (by
        simp only [syncCommittee, fixedVec, Vector.toList]
        exact List.mem_map.mpr ⟨k, member, rfl⟩)
      rw [good] at bad
      cases bad
  have few : (signed v.current_sync_committee.value aggregate.sync_committee_bits.bits).length ≤ Usize.max := by
    have := v.current_sync_committee.value.pubkeys.vec.property
    rw [signed, List.length_map]
    refine (List.length_filter_le _ _).trans ?_
    rw [List.length_zip]
    omega
  obtain ⟨ks, collected, value⟩ := collect_option_ok _ _ _
    (signed_yields v.current_sync_committee.value aggregate.sync_committee_bits.bits each ()) (by rw [List.length_map]; exact few)
  have slot : core.num.U64.saturating_sub v.slot 1#u64 = toU64 (saturatingSub v.abs.slot 1) := by
    rw [← toU64_u64 (core.num.U64.saturating_sub v.slot 1#u64), u64_saturating_sub, View.abs_slot]
    rfl
  let set : SignatureSet := ⟨aggregate.sync_committee_signature.bytes, ks.val.map Model.cowKey, toRoot r⟩
  have verified : valid set = SignatureChecks.bls.fastAggregateVerify
      ((signed v.current_sync_committee.value aggregate.sync_committee_bits.bits).map pubkey).toArray (bytesOfVector r)
      (syncAggregate aggregate).syncCommitteeSignature := by
    rw [valid_multiple, message, root_toRoot, value, List.map_map, List.map_map]
    rfl
  have nobody : aggregate.sync_committee_bits.bits.all (!·) = true ↔
      signed v.current_sync_committee.value aggregate.sync_committee_bits.bits = [] := by
    have lengths : v.current_sync_committee.value.pubkeys.vec.val.length = aggregate.sync_committee_bits.bits.length := by
      rw [size, v.current_sync_committee.value.pubkeys.len_eq]
    rw [signed, List.map_eq_nil_iff, List.filter_eq_nil_iff, List.all_eq_true]
    have second : (v.current_sync_committee.value.pubkeys.vec.val.zip aggregate.sync_committee_bits.bits).map (·.2) =
        aggregate.sync_committee_bits.bits := List.map_snd_zip (by omega)
    constructor
    · intro off x member
      simpa using off x.2 (List.of_mem_zip member).2
    · intro off bit member
      rw [← second] at member
      obtain ⟨x, inside, rfl⟩ := List.mem_map.mp member
      simpa using off x inside
  have built := get_built_sync_committee_ok (config := config) setting.fits v
  rw [View.abs_slot] at slot run
  have code (present : aggregate.sync_committee_bits.bits.all (!·) = false ∨
      aggregate.sync_committee_bits.bits.all (!·) = true ∧ ¬ aggregate.sync_committee_signature.bytes = Model.infinitySignature) :
      sync_aggregate_signature_set
        altair.sync_committee.process_sync_aggregate.closure.Insts.CoreOpsFunctionFnTupleGenericPublicKeyBytesPublicKeyOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
        () aggregate v.slot b v.state spec = ok (.Ok (some set)) := by
    have iters : core.iter.traits.collect.IntoIterator.Blanket.into_iter
        (ssz.bitfield.BitIter.Insts.CoreIterTraitsIteratorIteratorBool ssz.bitfield.Fixed.U512)
        ⟨aggregate.sync_committee_bits.bits⟩ = ok ⟨aggregate.sync_committee_bits.bits⟩ := rfl
    rcases present with some | ⟨some, other⟩
    · simp only [sync_aggregate_signature_set, ssz.bitfield.Bitfield.is_zero, some, lh, Bool.false_eq_true, ↓reduceIte, built,
        alloc.rcs.arc.Arc.Insts.CoreOpsDerefDeref.deref, ssz_types.fixed_vector.Deref.deref.U512, core.slice.Slice.iter,
        ssz.bitfield.Bitfield.iter, core.iter.traits.iterator.Iterator.zip.trait_default,
        core.iter.traits.iterator.Iterator.zip.default, iters, core.iter.traits.iterator.Iterator.filter_map]
      rw [collected]
      simp only [lh, run, run']
      rfl
    · simp only [sync_aggregate_signature_set, ssz.bitfield.Bitfield.is_zero, some, lh, Bool.false_eq_true, ↓reduceIte, built,
        bls.generic_aggregate_signature.GenericAggregateSignature.is_infinity, other, decide_false,
        alloc.rcs.arc.Arc.Insts.CoreOpsDerefDeref.deref, ssz_types.fixed_vector.Deref.deref.U512, core.slice.Slice.iter,
        ssz.bitfield.Bitfield.iter, core.iter.traits.iterator.Iterator.zip.trait_default,
        core.iter.traits.iterator.Iterator.zip.default, iters, core.iter.traits.iterator.Iterator.filter_map]
      rw [collected]
      simp only [lh, run, run']
      rfl
  have unfolded : syncAggregateVerify .bls keys (bytesOfVector r) (syncAggregate aggregate).syncCommitteeSignature =
      ((keys.isEmpty && decide (aggregate.sync_committee_signature.bytes = Model.infinitySignature)) || valid set) := by
    have same : decide (aggregate.sync_committee_signature.bytes = Model.infinitySignature) =
        decide ((syncAggregate aggregate).syncCommitteeSignature = Cryptography.Bls.Signatures.G2_POINT_AT_INFINITY) :=
      decide_eq_decide.mpr (infinity_iff _)
    rw [verified, ← sum, same]
    rfl
  rw [unfolded]
  by_cases none : aggregate.sync_committee_bits.bits.all (!·) = true ∧
      aggregate.sync_committee_signature.bytes = Model.infinitySignature
  · refine .inl ⟨?_, ?_⟩
    · simp only [sync_aggregate_signature_set, ssz.bitfield.Bitfield.is_zero, none.1, lh, ↓reduceIte,
        bls.generic_aggregate_signature.GenericAggregateSignature.is_infinity, none.2]
    · obtain rfl := empty.mpr (by rw [nobody.mp none.1]; rfl)
      simp [none.2]
  · refine .inr ⟨set, code ?_, ?_⟩
    · cases zero : aggregate.sync_committee_bits.bits.all (!·) with
      | false => exact .inl rfl
      | true => exact .inr ⟨rfl, fun infinite => none ⟨zero, infinite⟩⟩
    · have : (keys.isEmpty && decide (aggregate.sync_committee_signature.bytes = Model.infinitySignature)) = false := by
        by_cases infinite : aggregate.sync_committee_signature.bytes = Model.infinitySignature
        · have some : keys ≠ #[] := fun h => none ⟨nobody.mpr (List.map_eq_nil_iff.mp (empty.mp h)), infinite⟩
          simp [some]
        · simp [infinite]
      rw [this, Bool.false_or]

end LeanLh.Refines.Signatures
