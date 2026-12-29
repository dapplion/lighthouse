module

public import LeanLh.Refines.Attestations.Indexed
public import EthLib.Consensus.Proofs.Containers.Misc
public import EthLib.Consensus.Proofs.Containers.Attestation
public import EthLib.Consensus.Proofs.Containers.Builder

/-!
# Attestations: the indexed attestations that the context keeps

The context keeps an indexed attestation by the root of the attestation. `IndexedOk` says that each entry is what the code
computes for an attestation of the block with this root. A hit then gives the right value when no two attestations of the
block have the same root (`RootsDiffer`).
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open lean_entry LeanLh.StateAbs LeanLh.Spec Attestations
open state_processing.consensus_context state_processing.common.get_attesting_indices

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Attestations

/-! ## The roots -/

instance : NeZero Preset.mainnet.MAX_COMMITTEES_PER_SLOT.toNat := ⟨by decide⟩

instance : NeZero Preset.mainnet.PTC_SIZE.toNat := ⟨by decide⟩

theorem attestation_sized {a : AttestationOf f} (sized : a.Sized) : SszType.Sized a.abs := by
  have small : a.abs.aggregationBits.bits.size < 2 ^ 256 := by
    rw [AttestationOf.bits_eq sized, List.size_toArray]
    have := sized.bits'
    have : Usize.max < 2 ^ System.Platform.numBits := by scalar_tac
    have : 2 ^ System.Platform.numBits ≤ 2 ^ 256 := by
      rcases System.Platform.numBits_eq with h | h <;> rw [h] <;> decide
    omega
  cases f with
  | fulu => exact SszType.sized_of_countsBounded rfl _
  | gloas =>
    refine .progressiveContainer fun pair member => ?_
    simp [SszFields.descs, SszFields.toValues, SszType.desc, SszType.toValue] at member
    rcases member with rfl | rfl | rfl | member
    · exact .progressiveBitList small
    · exact AttestationData.commitmentSized a.abs.data
    · exact .byteVector _ _
    · have electra : Fork.pectra ≤ Live.gloas.fork := by decide
      simp only [electra, ↓reduceIte, ↓reduceDIte, List.zip_cons_cons, List.zip_nil_right, List.mem_singleton] at member
      rw [member]
      exact .bitVector _ _

/-- An attestation has a root. -/
theorem attestation_root_ok {a : AttestationOf f} (sized : a.Sized) : ∃ r, SszType.hashTreeRoot a.abs = .ok r :=
  SszType.hashTreeRoot_total (attestation_sized sized)

theorem hashTreeRoot_of_treeRoot {α : Type} [SszType α] {a b : α} {key : B256} (one : treeRoot a = ok key)
    (two : treeRoot b = ok key) : SszType.hashTreeRoot a = SszType.hashTreeRoot b := by
  unfold treeRoot at one two
  cases ha : SszType.hashTreeRoot a with
  | error e => rw [ha] at one; simp at one
  | ok r =>
    cases hb : SszType.hashTreeRoot b with
    | error e => rw [hb] at two; simp at two
    | ok r' =>
      rw [ha] at one
      rw [hb] at two
      have same : toRoot r = toRoot r' := by
        simp only [Result.ok.injEq] at one two
        exact one.trans two.symm
      rw [← Hashing.root_toRoot r, ← Hashing.root_toRoot r', same]

/-! ## The map -/

/-- The search for a key finds the first entry with it, or no entry has it. -/
theorem split_at_eq {V : Type} (key : B256) (entries before : List (B256 × V)) :
    (∃ first value rest, Model.splitAt ((alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCmpEq 32#usize).partialEqInst.eq key)
        before entries = ok (some (before.reverse ++ first, key, value, rest)) ∧ entries = first ++ (key, value) :: rest) ∨
      Model.splitAt ((alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCmpEq 32#usize).partialEqInst.eq key) before entries = ok none := by
  induction entries generalizing before with
  | nil => exact .inr rfl
  | cons entry entries ih =>
    obtain ⟨k, v⟩ := entry
    by_cases same : key = k
    · subst same
      exact .inl ⟨[], v, entries, by simp [Model.splitAt, lh], rfl⟩
    · have other : root key ≠ root k := mt (root_eq_iff _ _).mp same
      rcases ih ((k, v) :: before) with ⟨first, value, rest, run, split⟩ | run
      · exact .inl ⟨(k, v) :: first, value, rest, by simp [Model.splitAt, lh, other, run], by rw [split]; rfl⟩
      · exact .inr (by simp [Model.splitAt, lh, other, run])

/-- `entry` on the map, with the map after each way to go on. -/
theorem entry_eq {V : Type} (m : std.collections.hash.map.HashMap B256 V std.hash.random.RandomState alloc.alloc.Global) (key : B256) :
    ∃ (e : std.collections.hash.map.Entry B256 V alloc.alloc.Global)
      (back : std.collections.hash.map.Entry B256 V alloc.alloc.Global →
        std.collections.hash.map.HashMap B256 V std.hash.random.RandomState alloc.alloc.Global),
      std.collections.hash.map.HashMap.entry (alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCmpEq 32#usize)
        (alloy_primitives.bits.fixed.FixedBytes.Insts.CoreHashHash 32#usize)
        std.hash.random.RandomState.Insts.CoreHashBuildHasherDefaultHasher m key = ok (e, back) ∧
      ((∃ occupied, e = .Occupied occupied ∧ (key, occupied.value) ∈ m.entries ∧ back e = m) ∨
        ∃ vacant, e = .Vacant vacant ∧ back e = m ∧
          ∀ value, back (.Vacant { vacant with entries := vacant.entries ++ [(vacant.key, value)] }) = ⟨m.entries ++ [(key, value)]⟩) := by
  rcases split_at_eq key m.entries [] with ⟨first, value, rest, run, split⟩ | run
  · refine ⟨_, _, by simp only [std.collections.hash.map.HashMap.entry, run, bind_ok]; rfl, .inl ⟨⟨first, key, value, rest⟩, rfl, ?_, ?_⟩⟩
    · rw [split]; simp
    · obtain ⟨entries⟩ := m
      simp only at split
      rw [split]
  · exact ⟨_, _, by simp only [std.collections.hash.map.HashMap.entry, run, bind_ok]; rfl, .inr ⟨⟨m.entries, key⟩, rfl, rfl, fun _ => rfl⟩⟩

/-! ## The call -/

open types.attestation.indexed_attestation in
theorem to_ref_ok (i : IndexedOf f) : IndexedAttestation.to_ref i.owned = ok i.ref := by cases f <;> rfl

/-- The map holds an entry for the root, or the call computes the indexed attestation and adds it. -/
theorem get_indexed_attestation_eq (ctxt : ConsensusContext) (state : types.state.beacon_state.BeaconState)
    (a : AttestationOf f) {key : B256} (rooted : treeRoot a.abs = ok key) :
    (∃ stored, (key, stored) ∈ ctxt.indexed_attestations.entries ∧ ∀ i : IndexedOf f, stored = i.owned →
        ConsensusContext.get_indexed_attestation ctxt state a.ref = ok (.Ok i.ref, ctxt)) ∨
      ((∀ i : IndexedOf f, a.indexed state = ok (.Ok i.owned) →
          ConsensusContext.get_indexed_attestation ctxt state a.ref =
            ok (.Ok i.ref, { ctxt with indexed_attestations := ⟨ctxt.indexed_attestations.entries ++ [(key, i.owned)]⟩ })) ∧
        ∀ e, a.indexed state = ok (.Err e) →
          ConsensusContext.get_indexed_attestation ctxt state a.ref = ok (.Err e, ctxt)) := by
  have hashed : types.attestation.attestation.TreeHash.tree_hash_root a.ref = ok key := by rw [← rooted]; cases f <;> rfl
  obtain ⟨e, back, run, ⟨occupied, rfl, entry, same⟩ | ⟨vacant, rfl, same, added⟩⟩ := entry_eq ctxt.indexed_attestations key
  · refine .inl ⟨occupied.value, entry, fun i stored => ?_⟩
    have value := to_ref_ok i
    rw [← stored] at value
    cases f <;>
    · simp only [AttestationOf.ref] at hashed
      simp only [ConsensusContext.get_indexed_attestation, AttestationOf.ref, hashed, run, lh, value,
        std.collections.hash.map.OccupiedEntry.into_mut, core.result.Result.map.map_at_mut,
        ConsensusContext.get_indexed_attestation.closure.Insts.CoreOpsFunctionFnOnce.call_once, same]
  · refine .inr ⟨fun i made => ?_, fun e made => ?_⟩
    · have value := to_ref_ok i
      cases f <;>
      · simp only [AttestationOf.ref] at hashed
        simp only [AttestationOf.indexed] at made
        simp only [ConsensusContext.get_indexed_attestation, AttestationOf.ref, hashed, run, lh, value, made,
          std.collections.hash.map.VacantEntry.insert, core.result.Result.map.map_at_mut,
          ConsensusContext.get_indexed_attestation.closure.Insts.CoreOpsFunctionFnOnce.call_once, added]
    · cases f <;>
      · simp only [AttestationOf.ref] at hashed
        simp only [AttestationOf.indexed] at made
        simp only [ConsensusContext.get_indexed_attestation, AttestationOf.ref, hashed, run, lh, made, same]

end Attestations

/-- What the context gives for an attestation that passes `checkAttestationCommittees`. -/
structure IndexedAs (v : View f) (a : AttestationOf f) (i : IndexedOf f) : Prop where
  checked : CommitteesChecked v.abs a.abs (AttestationOf.electra f)
  data : attestationData i.data = attestationData a.data
  attesting : getAttestingIndices v.abs a.abs = .ok (i.indices.val.map u64)
  value : getIndexedAttestation v.abs a.abs = .ok i.abs

/-- `ConsensusContext::get_indexed_attestation`. The call gives the indexed attestation of the spec, from the map or
from the state, and the map keeps its invariant. An error does not change the context. -/
theorem get_indexed_attestation_corr (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (votes : VotesReady config v) {attestations : List (AttestationOf f)} (all : ∀ a ∈ attestations, a.Sized)
    (roots : RootsDiffer (attestations.map AttestationOf.abs)) (a : AttestationOf f) (member : a ∈ attestations)
    (target : (attestationData a.data).target.epoch = computeEpochAtSlot Preset.mainnet (u64 a.data.slot))
    (near : computeEpochAtSlot Preset.mainnet (u64 a.data.slot) = getPreviousEpoch v.abs ∨
      computeEpochAtSlot Preset.mainnet (u64 a.data.slot) = getCurrentEpoch v.abs)
    (ctxt : ConsensusContext) (indexed : IndexedOk v ctxt attestations) :
    (∃ i map, IndexedAs v a i ∧ IndexedOk v { ctxt with indexed_attestations := map } attestations ∧
        ConsensusContext.get_indexed_attestation ctxt v.state a.ref =
          ok (.Ok i.ref, { ctxt with indexed_attestations := map })) ∨
      (Refused v a ∧
        ∃ e, ConsensusContext.get_indexed_attestation ctxt v.state a.ref = ok (.Err e, ctxt)) := by
  obtain ⟨r, rooted⟩ := attestation_root_ok (all a member)
  have key : treeRoot a.abs = ok (toRoot r) := by simp only [treeRoot, rooted]
  rcases get_indexed_attestation_eq ctxt v.state a key with ⟨stored, entry, hit⟩ | ⟨made, failed⟩
  · obtain ⟨b, inside, same, computed⟩ := indexed.entries _ _ entry
    have equal : a.abs = b.abs := roots _ (List.mem_map_of_mem member) _ (List.mem_map_of_mem inside)
      (hashTreeRoot_of_treeRoot key same)
    have data : attestationData a.data = attestationData b.data := by
      rw [← AttestationOf.data_eq, ← AttestationOf.data_eq, equal]
    have slot : u64 a.data.slot = u64 b.data.slot := congrArg AttestationData.slot data
    rcases indexed_from_state_corr setting v caches votes b (all b inside) (by rw [← data, ← slot]; exact target)
      (by rw [← slot]; exact near) with ⟨checked, i, run, same, attesting, value⟩ | ⟨_, e, run⟩
    · have owned : stored = i.owned := by
        rw [computed] at run
        simpa using run
      exact .inl ⟨i, ctxt.indexed_attestations, ⟨equal ▸ checked, by rw [same, data], equal ▸ attesting, equal ▸ value⟩,
        indexed, hit i owned⟩
    · rw [computed] at run
      simp at run
  · rcases indexed_from_state_corr setting v caches votes a (all a member) target near with
      ⟨checked, i, run, same, attesting, value⟩ | ⟨unchecked, e, run⟩
    · refine .inl ⟨i, _, ⟨checked, by rw [same], attesting, value⟩, ⟨fun k j entry => ?_⟩, made i run⟩
      rcases List.mem_append.mp entry with old | new
      · exact indexed.entries k j old
      · obtain ⟨rfl, rfl⟩ := Prod.mk.injEq .. ▸ List.mem_singleton.mp new
        exact ⟨a, member, key, run⟩
    · exact .inr ⟨unchecked, e, failed e run⟩

/-- The computed value depends on the slot and on the committee caches only. -/
theorem AttestationOf.indexed_congr {v w : View f} (slot : w.slot = v.slot) (committees : w.committee_caches = v.committee_caches)
    (a : AttestationOf f) : a.indexed w.state = a.indexed v.state := by
  have read : ∀ s, types.state.beacon_state.BeaconState.get_beacon_committees_at_slot w.state s =
      types.state.beacon_state.BeaconState.get_beacon_committees_at_slot v.state s := by
    intro s
    have slots : types.state.beacon_state.BeaconState.slot w.state = types.state.beacon_state.BeaconState.slot v.state := by
      cases f <;> exact congrArg ok slot
    have caches : types.state.beacon_state.BeaconState.committee_caches w.state =
        types.state.beacon_state.BeaconState.committee_caches v.state := by cases f <;> exact congrArg ok committees
    simp only [types.state.beacon_state.BeaconState.get_beacon_committees_at_slot,
        types.state.beacon_state.BeaconState.committee_cache_at_slot, types.state.beacon_state.BeaconState.committee_cache,
        types.state.beacon_state.BeaconState.committee_cache_at_index, types.state.beacon_state.BeaconState.current_epoch,
        slots, caches]
  cases f <;>
    simp only [AttestationOf.indexed, attesting_indices_electra.get_indexed_attestation_from_state,
      attesting_indices_gloas.get_indexed_attestation_from_state, read]

theorem IndexedOk.congr {v w : View f} {ctxt ctxt' : ConsensusContext} {attestations : List (AttestationOf f)}
    (h : IndexedOk v ctxt attestations) (slot : w.slot = v.slot) (committees : w.committee_caches = v.committee_caches)
    (map : ctxt'.indexed_attestations = ctxt.indexed_attestations) : IndexedOk w ctxt' attestations :=
  ⟨fun key i entry => by
    obtain ⟨a, member, rooted, run⟩ := h.entries key i (map ▸ entry)
    exact ⟨a, member, rooted, by rw [AttestationOf.indexed_congr slot committees, run]⟩⟩

end LeanLh.Refines
