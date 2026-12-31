module

public import LeanLh.Refines.Selection.FlatMap
public import LeanLh.Refines.Selection.SyncCommittee
public import LeanLh.Refines.Committees.SlotCommittees
public import LeanLh.Spec.Ptc
public import EthLib.Consensus.Proofs.Transition.Totality.PtcWindow

/-!
# The payload timeliness committee of a slot

The code reads the members from a cache of the committees of the epoch, and the balances from a list.
-/

@[expose] public section

namespace LeanLh.Refines.Selection

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Hashing
open types.state.beacon_state types.state.committee_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config} {fork : Fork}

/-! ## The seed -/

/-- The seed of a slot: the hash of the seed of its epoch and the slot. -/
theorem get_ptc_attester_seed_corr (setting : Setting spec config) (v : View f) (slot : types.core.slot_epoch.Slot) :
    ReadCorr (BeaconState.get_ptc_attester_seed v.state slot spec)
      (getSeed v.abs (computeEpochAtSlot Preset.mainnet (u64 slot)) DOMAIN_PTC_ATTESTER)
      (fun r seed => r = rootVec (seedHash seed slot.val)) := by
  have seedCorr := get_seed_corr setting v (toU64 (computeEpochAtSlot Preset.mainnet (u64 slot))) .PTCAttester
    DOMAIN_PTC_ATTESTER spec.domain_ptc_attester rfl setting.fits.domain_ptc_attester
  rw [u64_toU64] at seedCorr
  unfold BeaconState.get_ptc_attester_seed
  rcases seedCorr with ⟨_, _, run, value, seed, rfl, rfl⟩ | ⟨_, err, run, value, e, rfl⟩
  · have hseed : (Array.to_slice seed).val.length = 32 := by simp
    have seedVal : sliceBytes (Array.to_slice seed) hseed = root seed := sliceBytes_root _ hseed seed (by simp)
    simp only [run, value, lh, alloy_primitives.bits.fixed.FixedBytes.as_slice, to_vec_eq,
      types.core.slot_epoch.Slot.as_u64, int_to_bytes8_eq, append_eq _ hseed, hash_eq _ hseed, seedVal]
    exact .inl ⟨_, _, rfl, rfl, _, rfl, rfl⟩
  · simp only [run, value, lh]
    exact .inr ⟨_, err, rfl, rfl, e, rfl⟩

/-! ## The members -/

theorem flatMap_places {α β : Type} (l : List α) (g : α → List β) :
    (List.range' 0 l.length).flatMap (fun i => (l[i]?.map g).getD []) = l.flatMap g := by
  rw [← List.range_eq_range', List.flatMap_def, List.flatMap_def]
  refine congrArg List.flatten (List.ext_getElem (by simp) fun i low high => ?_)
  have inside : i < l.length := by simpa using high
  simp [List.getElem?_eq_getElem inside]

/-- The validators of the committees of a slot, in order, from the cache. -/
theorem slot_members_ok {t : BeaconState Preset.mainnet fork} {epoch : Epoch} {cache : CommitteeCache}
    (setting : Setting spec config) (h : CacheFor t epoch cache) (slot : types.core.slot_epoch.Slot)
    (here : computeEpochAtSlot Preset.mainnet (u64 slot) = epoch)
    (committees : alloc.vec.Vec types.attestation.beacon_committee.BeaconCommittee)
    (count : committees.val.length = (getCommitteeCountPerSlot t epoch).toNat)
    (each : ∀ (i : Nat) committee, committees.val[i]? = some committee →
      committee.slot = slot ∧ committee.index.val = i ∧
      getBeaconCommittee t (u64 slot) (u64 committee.index) = .ok (committee.committee.val.map index).toArray)
    (active : Array ValidatorIndex) (shuffled : Array UInt64) (shuffle : attesterShuffle t epoch = .ok (active, shuffled)) :
    slotCommitteeMembersOf Preset.mainnet (u64 slot) (getCommitteeCountPerSlot t epoch) active shuffled =
      .ok ((committees.val.flatMap (·.committee.val)).map index).toArray := by
  let part : Nat → List UInt64 := fun i => ((committees.val[i]?.map (·.committee.val)).getD []).map index
  have whole : (List.range' 0 committees.val.length).flatMap part = (committees.val.flatMap (·.committee.val)).map index := by
    rw [List.map_flatMap, ← flatMap_places committees.val]
    refine List.flatMap_congr fun i _ => ?_
    simp only [part]
    cases committees.val[i]? <;> rfl
  unfold slotCommitteeMembersOf
  rw [List.range_eq_range', ← count]
  refine (LeanLh.Spec.members_fold committees.val.length _ part (fun acc ci inside => ?_) committees.val.length 0 #[]
    (Nat.sub_zero _)).trans (by rw [whole]; simp)
  · obtain ⟨committee, found⟩ : ∃ c, committees.val[ci]? = some c := ⟨_, List.getElem?_eq_getElem inside⟩
    obtain ⟨-, place, value⟩ := each ci committee found
    have low : ci < 2 ^ 64 := by have := (getCommitteeCountPerSlot t epoch).toNat_lt; omega
    have same : u64 committee.index = ci.toUInt64 := UInt64.toNat_inj.mp (by
      rw [u64_toNat, place]; exact (UInt64.toNat_ofNat_of_lt' low).symm)
    subst here
    rw [same, getBeaconCommittee_of_shuffle shuffle] at value
    have cut : beaconCommitteeOf Preset.mainnet (u64 slot) ci.toUInt64
      (getCommitteeCountPerSlot t (computeEpochAtSlot Preset.mainnet (u64 slot))) active shuffled =
      .ok (committee.committee.val.map index).toArray := value
    rw [cut]
    simp only [part, found, Option.map_some, Option.getD_some]
    rfl

/-- The code collects the members of the committees, in order. -/
theorem collect_members_ok (committees : alloc.vec.Vec types.attestation.beacon_committee.BeaconCommittee)
    (small : (committees.val.flatMap (·.committee.val)).length ≤ Usize.max) :
    core.iter.traits.iterator.Iterator.collect.default
      (core.iter.adapters.flatten.FlatMap.Insts.CoreIterTraitsIteratorIterator
        (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator types.attestation.beacon_committee.BeaconCommittee)
        (core.iter.traits.collect.IntoIterator.Blanket
          (core.iter.adapters.copied.Copied.Insts.CoreIterTraitsIteratorIterator
            (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator Usize) core.marker.CopyUsize))
        BeaconState.compute_ptc_with_cache.closure.Insts.CoreOpsFunctionFnMutTupleBeaconCommitteeCopiedIterUsize)
      (core.iter.traits.collect.FromIteratorVec Usize) ⟨⟨alloc.vec.Vec.deref committees, 0⟩, (), none⟩ =
      ok (.from (committees.val.flatMap (·.committee.val)) small) := by
  have whole : (alloc.vec.Vec.deref committees).val = committees.val := by simp [alloc.vec.Vec.deref]
  have outer := slice_yields (alloc.vec.Vec.deref committees)
  rw [whole] at outer
  exact (outer.flatMap () (·.committee.val) (fun committee _ =>
    ⟨⟨committee.committee, 0⟩, ⟨committee.committee, 0⟩, by
        simp only [BeaconState.compute_ptc_with_cache.closure.Insts.CoreOpsFunctionFnMutTupleBeaconCommitteeCopiedIterUsize.call_mut,
          core.slice.Slice.iter, core.iter.traits.iterator.Iterator.copied, bind_ok], rfl, (slice_yields _).copied _⟩) none trivial).collect small

theorem _root_.LeanLh.Refines.BalancesFor.length {t : BeaconState Preset.mainnet fork} {balances : List U64}
    (same : BalancesFor t balances) : balances.length = t.validators.data.size := by
  have count := congrArg List.length same
  rwa [List.length_map, List.length_map] at count

/-- The code reads a balance from the list. -/
theorem read_balance_ok (h64 : System.Platform.numBits = 64) {t : BeaconState Preset.mainnet fork} (balances : Slice U64)
    (same : BalancesFor t balances.val) (j : Usize) (known : j.val < t.validators.data.size) :
    ∃ b, BeaconState.compute_ptc_with_cache.closure_1.Insts.CoreOpsFunctionFnTupleUsizeResultU64BeaconStateError.call
        balances j = ok (.Ok b) ∧ u64 b = LeanLh.Spec.balanceAt t.validators.data (index j) := by
  have count := same.length
  have inside : j.val < balances.val.length := by omega
  have entry := congrArg (·[j.val]?) same
  simp only [List.getElem?_map, List.getElem?_eq_getElem inside, Option.map_some, Array.getElem?_toList,
    Array.getElem?_eq_getElem known, Option.some.injEq] at entry
  refine ⟨balances.val[j.val], ?_, ?_⟩
  · simp only [BeaconState.compute_ptc_with_cache.closure_1.Insts.CoreOpsFunctionFnTupleUsizeResultU64BeaconStateError.call,
      get_usize_eq, List.getElem?_eq_getElem inside, core.option.OptionShared0T.copied, lh]
  · rw [entry, LeanLh.Spec.balanceAt, index_toNat h64, Array.getElem?_eq_getElem known]; rfl

end LeanLh.Refines.Selection

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Hashing Selection
open types.state.beacon_state types.state.committee_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The committee of a slot, from a cache of the committees of its epoch and the effective balances. -/
theorem compute_ptc_with_cache_corr (setting : Setting spec config) (v : View f) (slot : types.core.slot_epoch.Slot)
    (cache : CommitteeCache) (balances : Slice U64)
    (holds : CacheFor v.abs (computeEpochAtSlot Preset.mainnet (u64 slot)) cache)
    (same : BalancesFor v.abs balances.val) :
    ReadCorr (BeaconState.compute_ptc_with_cache v.state slot cache balances spec)
      (computePtc v.abs (u64 slot)) (fun p q => ptcOf p = q) := by
  have h64 := setting.h64
  obtain ⟨committees, run, count, each⟩ := holds.get_beacon_committees_at_slot_ok setting slot rfl
  obtain ⟨-, -, -, -, active, shuffled, shuffle, -⟩ := holds.shape
  have members := slot_members_ok setting holds slot rfl committees count each active shuffled shuffle
  -- Each member is a validator of the registry.
  have known : ∀ j ∈ committees.val.flatMap (·.committee.val), j.val < v.abs.validators.data.size := by
    intro j mem
    obtain ⟨committee, listed, mem⟩ := List.mem_flatMap.mp mem
    obtain ⟨i, found⟩ := List.mem_iff_getElem?.mp listed
    have inside := lt_size_of_mem_getActiveValidatorIndices
      (mem_getActiveValidatorIndices_of_getBeaconCommittee (each i committee found).2.2
        (member := index j) (by simpa using List.mem_map_of_mem (f := index) mem))
    rwa [index_toNat h64] at inside
  -- There are at most as many members as validators.
  have small : (committees.val.flatMap (·.committee.val)).length ≤ Usize.max := by
    have most := size_slotCommitteeMembers_le (state := v.abs) (slot := u64 slot)
      (by simp only [slotCommitteeMembers, shuffle, Bind.bind, Except.bind]; exact members)
    have total := same.length
    have room := balances.property
    simp only [List.size_toArray, List.length_map] at most
    omega
  unfold BeaconState.compute_ptc_with_cache computePtc computePtcOf
  rcases get_ptc_attester_seed_corr setting v slot with ⟨_, _, seedRun, value, _, rfl, rfl⟩ | ⟨_, err, seedRun, value, e, rfl⟩
  · rename_i seed
    have hseed : (alloc.vec.Vec.deref (rootVec (seedHash seed slot.val))).val.length = 32 := by
      simp [alloc.vec.Vec.deref]
    have seedVal : sliceBytes _ hseed = seedHash seed slot.val :=
      (sliceBytes_root _ hseed (toRoot (seedHash seed slot.val)) (by simp [alloc.vec.Vec.deref])).trans (root_toRoot _)
    have listVal : (alloc.vec.Vec.deref (.from (committees.val.flatMap (·.committee.val)) small)).val =
        committees.val.flatMap (·.committee.val) := by simp [alloc.vec.Vec.deref]
    have given : Candidates
        BeaconState.compute_ptc_with_cache.closure_1.Insts.CoreOpsFunctionFnTupleUsizeResultU64BeaconStateError balances
        v.abs (alloc.vec.Vec.deref (.from (committees.val.flatMap (·.committee.val)) small)) false :=
      ⟨fun j mem => known j (listVal ▸ mem), fun j mem => read_balance_ok h64 balances same j (known j (listVal ▸ mem)),
        fun h => absurd h Bool.false_ne_true⟩
    have draws := weighted_selection_ptc setting v given _ hseed 512#usize Preset.mainnet.PTC_SIZE rfl
    rw [seedVal, listVal] at draws
    simp only [run, seedRun, value, shuffle, members, lh, core.slice.Slice.iter,
      core.iter.traits.iterator.Iterator.flat_map, collect_members_ok committees small, types.core.eth_spec.EthSpec.ptc_size,
      size_eq]
    -- The committee is the selection, with its length checked.
    rcases draws with ⟨_, picked, drawRun, drawn, l, rfl, values⟩ | ⟨_, err, drawRun, drawn, e, rfl⟩
    · have full : l.val.length = 512 := by
        have := congrArg List.length values
        rw [List.length_map, Vector.length_toList] at this
        exact this
      simp only [drawRun, lh, ssz_types.fixed_vector.FixedVector.new.U512, full, ↓reduceDIte]
      refine .inl ⟨_, _, rfl, drawn, _, rfl, ?_⟩
      exact Vector.toArray_inj.mp (congrArg List.toArray values)
    · simp only [drawRun, lh]
      exact .inr ⟨_, err, rfl, drawn, e, rfl⟩
  · simp only [run, seedRun, value, lh]
    exact .inr ⟨_, err, rfl, rfl, e, rfl⟩

end LeanLh.Refines
