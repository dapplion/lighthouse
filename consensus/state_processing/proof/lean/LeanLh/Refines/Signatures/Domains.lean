module

public import LeanLh.Refines.Epochs
public import LeanLh.Refines.Hashing
public import EthLib.Consensus.Proofs.Signing
public import EthLib.Consensus.Proofs.Containers.Misc
public import EthLib.Consensus.Accessors

/-!
# Domains and signing roots

`compute_domain`, `get_domain` and `signing_root` return what the functions of the spec return. Every one of
them succeeds.
-/

@[expose] public section

namespace LeanLh.Refines.Signatures

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry

/-! ## Roots there and back -/

@[simp] theorem byte_toU8 (x : UInt8) : byte (toU8 x) = x := rfl

@[simp] theorem toU8_byte (x : U8) : toU8 (byte x) = x := rfl

@[simp] theorem bytes_toBytes {k : Nat} {n : Usize} (v : Vector UInt8 k) (h : n.val = k) :
    bytes (toBytes v h) h = v := by
  apply Vector.toArray_inj.mp
  simp only [bytes, toBytes, Array.from_val, List.map_map]
  have same : (byte ∘ toU8) = id := rfl
  rw [same, List.map_id]
  exact Vector.toArray_toList

@[simp] theorem root_toRoot (r : Root) : root (toRoot r) = r := bytes_toBytes r rfl

@[simp] theorem toRoot_root (a : B256) : toRoot (root a) = a := by
  apply Aeneas.Std.Array.ext
  simp only [toRoot, toBytes, root, bytes, Array.from_val]
  show List.map toU8 (List.map byte a.val) = a.val
  rw [List.map_map]
  exact List.map_id _

theorem treeRoot_ok {α : Type} [SszType α] {a : α} {r : Root} (h : SszType.hashTreeRoot a = .ok r) :
    treeRoot a = ok (toRoot r) := by
  simp only [treeRoot, h]

/-! ## `compute_domain` -/

/-- The first 4 bytes are the constant, the other 28 are the root of the fork data. -/
theorem compute_domain_ok {config : Config} {spec : types.core.chain_spec.ChainSpec} {kind : types.core.chain_spec.Domain}
    {constant : U32} {domainType : DomainType}
    (is : types.core.chain_spec.ChainSpec.get_domain_constant spec kind = ok constant)
    (le : ByteOrder.toLE 4 constant.val = domainType) (version : Aeneas.Std.Array U8 4#usize) (genesis : B256) :
    ∃ domain, computeDomain config domainType (bytes version) (root genesis) = .ok domain ∧
      types.core.chain_spec.ChainSpec.compute_domain spec kind version genesis = ok (toRoot domain) := by
  obtain ⟨data, rooted⟩ := computeForkDataRoot_total (bytes version) (root genesis)
  refine ⟨_, computeDomain_eq rooted, ?_⟩
  have fork_root : types.core.chain_spec.ChainSpec.compute_fork_data_root version genesis = ok (toRoot data) :=
    treeRoot_ok rooted
  have width : (toRoot data).val.length = 32 := by simp
  obtain ⟨a, bytes4, le_bytes⟩ := Hashing.int_to_bytes4_ok constant
  have four : a.val.length = 4 := by simp
  obtain ⟨⟨s, back⟩, first, -, len, set⟩ := Hashing.spec_imp_exists
    (Array.index_mut_SliceIndexRangeUsizeSlice.step (Array.repeat 32#usize 0#u8)
      { start := 0#usize, «end» := 4#usize } (by simp) (by simp))
  obtain ⟨⟨s', back'⟩, second, -, len', set'⟩ := Hashing.spec_imp_exists
    (Array.index_mut_SliceIndexRangeFromUsizeSlice (back (Array.to_slice a)) { start := 4#usize } (by simp))
  have copy : core.slice.Slice.copy_from_slice core.marker.CopyU8 s (Array.to_slice a) = ok (Array.to_slice a) :=
    Hashing.copy_from_slice_ok _ _ _ (by rw [Hashing.to_slice_val, four]; exact len)
  obtain ⟨p, prefix_eq, prefix_val⟩ : ∃ p, core.slice.Slice.get (core.slice.index.SliceIndexRangeToUsizeSlice U8)
      (Array.to_slice (toRoot data)) { «end» := 28#usize } = ok (some p) ∧ p.val = (toRoot data).val.take 28 :=
    ⟨_, by simp only [core.slice.Slice.get, core.slice.index.SliceIndexRangeToUsizeSlice.get]
           rw [if_pos (by simp)], by simp [List.slice]⟩
  have copy' : core.slice.Slice.copy_from_slice core.marker.CopyU8 s' p = ok p :=
    Hashing.copy_from_slice_ok _ _ _ (by rw [prefix_val, List.length_take, width]; exact len')
  simp only [types.core.chain_spec.ChainSpec.compute_domain, is, bytes4, first, copy, second, fork_root, prefix_eq,
    core.option.Option.expect, ofOption, copy', lh,
    alloy_primitives.bits.fixed.FixedBytes.as_slice, alloy_primitives.bits.fixed.FixedBytes.Insts.CoreConvertFromArrayU8N.from]
  refine congrArg Result.ok ?_
  apply Aeneas.Std.Array.ext
  have head : (back (Array.to_slice a)).val = a.val ++ List.replicate 28 0#u8 := by
    rw [set, Hashing.setSlice!_eq _ _ _ (by simp [four])]
    simp [four, Aeneas.Std.Array.repeat]
  have whole : (back' p).val = a.val ++ (toRoot data).val.take 28 := by
    rw [set', head, prefix_val, Hashing.setSlice!_eq _ _ _ (by simp [four])]
    simp [four]
  rw [whole]
  have bytes_a : a.val = (ByteOrder.toLE 4 constant.val).toList.map toU8 := by
    rw [← le_bytes, List.map_map]
    exact (List.map_id _).symm
  rw [bytes_a, le]
  simp only [toRoot, toBytes, Array.from_val]
  apply List.ext_getElem (by simp)
  intro i h h'
  have small : i < 32 := by simpa using h'
  by_cases low : i < 4
  · simp [List.getElem_append, low]
  · simp [List.getElem_append, low]

/-! ## `get_domain` -/

/-- The version of the fork that is active at the epoch. -/
@[lh] theorem get_fork_version_eq (fork : types.fork.fork.Fork) (epoch : types.core.slot_epoch.Epoch) :
    types.fork.fork.Fork.get_fork_version fork epoch =
      ok (if u64 epoch < u64 fork.epoch then fork.previous_version else fork.current_version) := by
  simp only [types.fork.fork.Fork.get_fork_version, lh]
  split <;> rfl

theorem versionAt_forkVersions (fork : types.fork.fork.Fork) (epoch : types.core.slot_epoch.Epoch) :
    (forkVersions fork).versionAt (u64 epoch) =
      bytes (if u64 epoch < u64 fork.epoch then fork.previous_version else fork.current_version) := by
  simp only [ForkVersions.versionAt, forkVersions]
  by_cases before : u64 epoch < u64 fork.epoch
  · simp only [before, ↓reduceIte]
  · simp only [before, ↓reduceIte]

/-- `get_domain` with the fork and the genesis root of the state. -/
theorem get_domain_ok {config : Config} {spec : types.core.chain_spec.ChainSpec} {kind : types.core.chain_spec.Domain}
    {constant : U32} {domainType : DomainType} {f : Live}
    (is : types.core.chain_spec.ChainSpec.get_domain_constant spec kind = ok constant)
    (le : ByteOrder.toLE 4 constant.val = domainType) (v : View f) (epoch : types.core.slot_epoch.Epoch) :
    ∃ domain, getDomain config v.abs domainType (some (u64 epoch)) = .ok domain ∧
      types.core.chain_spec.ChainSpec.get_domain spec epoch kind v.fork v.genesis_validators_root =
        ok (toRoot domain) := by
  obtain ⟨domain, same, run⟩ := compute_domain_ok (config := config) is le
    (if u64 epoch < u64 v.fork.epoch then v.fork.previous_version else v.fork.current_version) v.genesis_validators_root
  refine ⟨domain, ?_, ?_⟩
  · simp only [getDomain, Option.getD_some, View.abs_fork, View.abs_genesis_validators_root, versionAt_forkVersions, same]
    rfl
  · simp only [types.core.chain_spec.ChainSpec.get_domain, lh, run]

/-! ## `signing_root` -/

/-- The signing root of an object that the code maps to an object of the spec. -/
theorem signing_root_ok {T : Type} (inst : types.core.signing_data.SignedRoot T) {x : T} {α : Type} [SszType α]
    [LawfulSszType α] {a : α} (sized : SszType.Sized a) (domain : Domain)
    (maps : inst.tree_hashTreeHashInst.tree_hash_root x = treeRoot a) :
    ∃ r, computeSigningRoot a domain = .ok r ∧
      types.core.signing_data.SignedRoot.signing_root inst x (toRoot domain) = ok (toRoot r) := by
  obtain ⟨object, rooted⟩ := SszType.hashTreeRoot_total sized
  obtain ⟨r, signed⟩ := computeSigningRoot_total a sized domain
  refine ⟨r, signed, ?_⟩
  simp only [computeSigningRoot, rooted, Bind.bind, Except.bind] at signed
  simp only [types.core.signing_data.SignedRoot.signing_root, maps, treeRoot_ok rooted, lh]
  show treeRoot (SigningData.mk (root (toRoot object)) (root (toRoot domain))) = _
  rw [root_toRoot, root_toRoot, treeRoot_ok signed]

end LeanLh.Refines.Signatures
