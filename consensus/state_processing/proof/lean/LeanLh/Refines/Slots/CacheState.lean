module

public import LeanLh.Refines.Slots.Root
public import LeanLh.Refines.Committees.Roots
public import LeanLh.Spec.Lemmas

/-!
# `cache_state`

It writes the root of the state and the root of the latest block, as the spec's `processSlot` does.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry Hashing Committees
open types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The vector with another value at a position. -/
def setFixed {N : Nat} {α : Type} (xs : Model.FixedList N α) (i : Nat) (x : α) : Model.FixedList N α :=
  ⟨xs.vals.set i x, by simp [xs.len_eq]⟩

/-- A write into the circular buffer of roots. -/
theorem writeCircularRooted_abs {α β : Type} [SszType β] (g : α → β) {n : UInt64} (nonzero : n ≠ 0)
    (xs : Model.FixedList n.toNat α) (i : UInt64) (x : α) :
    writeCircularRooted (rooted g xs) i (g x) = .ok (rooted g (setFixed xs (i.toNat % n.toNat) x)) := by
  simp only [writeCircularRooted, nonzero, ↓reduceDIte]
  refine congrArg Except.ok (RootedVector.ext ?_)
  simp only [rooted, RootedVector.elements_set, RootedVector.elements_ofVector]
  apply Vector.toArray_inj.mp
  simp [vec, setFixed, UInt64.toNat_mod]

theorem treeRoot_ok {α : Type} [SszType α] {a : α} {r : Root} (h : SszType.hashTreeRoot a = .ok r) :
    treeRoot a = ok (toRoot r) := by simp only [treeRoot, h]

/-- The root of a header is the one of the spec, and it always exists. -/
theorem header_root_ok (h : types.block.beacon_block_header.BeaconBlockHeader) :
    ∃ r, SszType.hashTreeRoot (header h) = .ok (root r) ∧
      types.block.beacon_block_header.BeaconBlockHeader.canonical_root h = ok r := by
  obtain ⟨r, made⟩ := SszType.hashTreeRoot_total (SszType.AlwaysSized.sized (header h))
  refine ⟨toRoot r, by rw [root_toRoot, made], ?_⟩
  simp only [types.block.beacon_block_header.BeaconBlockHeader.canonical_root,
    types.block.beacon_block_header.BeaconBlockHeader.Insts.Tree_hashTreeHash.tree_hash_root, treeRoot_ok made, lh,
    fixed_index_full]
  exact from_slice_ok _ _ (by simp)

/-- The header with its state root filled in. -/
def filled (h : types.block.beacon_block_header.BeaconBlockHeader) (r : B256) :
    types.block.beacon_block_header.BeaconBlockHeader :=
  if h.state_root.val = List.replicate 32 0#u8 then { h with state_root := r } else h

theorem filled_slot (h : types.block.beacon_block_header.BeaconBlockHeader) (r : B256) : (filled h r).slot = h.slot := by
  unfold filled; split <;> rfl

theorem root_eq_zero (a : B256) : root a = Vector.replicate 32 0 ↔ a.val = List.replicate 32 0#u8 := by
  have zero : root (Array.repeat 32#usize 0#u8) = Vector.replicate 32 0 := by decide
  rw [← zero, root_injective.eq_iff]
  constructor
  · rintro rfl; rfl
  · intro same; exact Aeneas.Std.Array.ext _ _ same

theorem header_filled (h : types.block.beacon_block_header.BeaconBlockHeader) (r : B256) :
    header (filled h r) =
      if (header h).stateRoot = Vector.replicate 32 0 then { header h with stateRoot := root r } else header h := by
  have same : (header h).stateRoot = Vector.replicate 32 0 ↔ h.state_root.val = List.replicate 32 0#u8 := root_eq_zero _
  unfold filled
  by_cases empty : h.state_root.val = List.replicate 32 0#u8
  · rw [ite_eq_left empty, ite_eq_left (same.mpr empty)]; rfl
  · rw [ite_eq_right empty, ite_eq_right (mt same.mp empty)]

/-- `set_state_root` for the slot before the one of the state. -/
theorem set_state_root_ok (setting : Setting spec config) (v : View f) (slot : types.core.slot_epoch.Slot) (r : B256)
    (past : slot.val < v.slot.val) (kept : v.slot.val ≤ slot.val + 8192) (room : slot.val + 8192 < 2 ^ 64) :
    BeaconState.set_state_root v.state slot r =
      ok (.Ok (), View.state { v with state_roots := setFixed v.state_roots (slot.val % 8192) r }) := by
  obtain ⟨i, found, value⟩ := get_latest_state_roots_index_ok setting v slot past kept room
  obtain ⟨old, entry⟩ := fixed_entry v.state_roots (Nat.mod_lt slot.val (by decide : 0 < 8192))
  simp only [BeaconState.set_state_root, found, lh, milhouse.vector.Vector.get_mut.U8192,
    value, entry, Model.writeBack]
  rfl

theorem set_block_root_ok (setting : Setting spec config) (v : View f) (slot : types.core.slot_epoch.Slot) (r : B256)
    (past : slot.val < v.slot.val) (kept : v.slot.val ≤ slot.val + 8192) (room : slot.val + 8192 < 2 ^ 64) :
    BeaconState.set_block_root v.state slot r =
      ok (.Ok (), View.state { v with block_roots := setFixed v.block_roots (slot.val % 8192) r }) := by
  obtain ⟨i, found, value⟩ := get_latest_block_roots_index_ok setting v slot past kept room
  obtain ⟨old, entry⟩ := fixed_entry v.block_roots (Nat.mod_lt slot.val (by decide : 0 < 8192))
  simp only [BeaconState.set_block_root, found, lh, milhouse.vector.Vector.get_mut.U8192,
    value, entry, Model.writeBack]
  rfl

/-- The view with the roots of the slot. -/
def View.cached (v : View f) (stateRoot blockRoot : B256) : View f :=
  { v with
    latest_block_header := filled v.latest_block_header stateRoot
    state_roots := setFixed v.state_roots (v.slot.val % 8192) stateRoot
    block_roots := setFixed v.block_roots (v.slot.val % 8192) blockRoot }

theorem CachesOk.with_stored_header {v : View f} (h : CachesOk v) (x : types.block.beacon_block_header.BeaconBlockHeader)
    (same : x.slot = v.latest_block_header.slot) : CachesOk { v with latest_block_header := x } := by
  cases f <;> exact ⟨h.total, h.committees, h.progressive, h.pubkeys, h.exits,
    fun slot built now => h.slashed slot built (now.trans (congrArg u64 same)), h.epoch⟩

theorem cached_caches {v : View f} (h : CachesOk v) (stateRoot blockRoot : B256) : CachesOk (v.cached stateRoot blockRoot) :=
  ((h.with_stored_header _ (filled_slot _ _)).with_state_roots _).with_block_roots _

theorem cacheSlot_ok {fork : Base.Fork} {state : BeaconState Preset.mainnet fork} {stateRoot blockRoot : Root}
    {latest : BeaconBlockHeader} {stateRoots blockRoots}
    (made : SszType.hashTreeRoot state = .ok stateRoot)
    (header : (if state.latestBlockHeader.stateRoot = Vector.replicate 32 0
      then { state.latestBlockHeader with stateRoot } else state.latestBlockHeader) = latest)
    (block : SszType.hashTreeRoot latest = .ok blockRoot)
    (states : writeCircularRooted state.stateRoots state.slot stateRoot = .ok stateRoots)
    (blocks : writeCircularRooted state.blockRoots state.slot blockRoot = .ok blockRoots) :
    cacheSlot state = .ok { state with latestBlockHeader := latest, stateRoots, blockRoots } := by
  simp only [cacheSlot, liftSsz, made, Except.mapError, lh, states, header, block, blocks]

/-- The spec caches the same roots. -/
theorem cacheSlot_abs (v : View f) {stateRoot blockRoot : B256} (made : SszType.hashTreeRoot v.abs = .ok (root stateRoot))
    (block : SszType.hashTreeRoot (header (filled v.latest_block_header stateRoot)) = .ok (root blockRoot)) :
    cacheSlot v.abs = .ok (v.cached stateRoot blockRoot).abs := by
  have nonzero : Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT ≠ 0 := by decide
  have states := writeCircularRooted_abs (β := Root) root nonzero v.state_roots (u64 v.slot) stateRoot
  have blocks := writeCircularRooted_abs (β := Root) root nonzero v.block_roots (u64 v.slot) blockRoot
  cases f <;> exact cacheSlot_ok made (header_filled _ _).symm block states blocks

theorem next_slot {slot : types.core.slot_epoch.Slot} (room : slot.val + 1 < 2 ^ 64) :
    ∃ next : U64, checked (addChecked (u64 slot) 1) = .Ok next ∧ next.val = slot.val + 1 ∧
      checked (subChecked (u64 next) 1) = .Ok slot := by
  have small : (u64 slot).toNat + (1 : UInt64).toNat < 2 ^ 64 := room
  have value : (toU64 (u64 slot + 1)).val = slot.val + 1 := by
    rw [toU64_val, UInt64.toNat_add]; exact Nat.mod_eq_of_lt room
  refine ⟨toU64 (u64 slot + 1), by rw [addChecked, ite_eq_left small, checked_ok], value, ?_⟩
  have above : (1 : UInt64) ≤ u64 (toU64 (u64 slot + 1)) := by
    rw [UInt64.le_iff_toNat_le]
    show 1 ≤ (toU64 (u64 slot + 1)).val
    omega
  rw [subChecked, ite_eq_left above, checked_ok, u64_toU64]
  congr 1
  apply UScalar.eq_of_val_eq
  rw [toU64_val]
  simp

/-- The code after the root of the state is known. -/
theorem cache_state_given (setting : Setting spec config) (v : View f) (stateRoot : B256) {blockRoot : B256}
    (room : v.slot.val + 8192 < 2 ^ 64)
    (block : types.block.beacon_block_header.BeaconBlockHeader.canonical_root (filled v.latest_block_header stateRoot) = ok blockRoot) :
    state_processing.per_slot_processing.cache_state v.state (some stateRoot) =
      ok (.Ok (), (v.cached stateRoot blockRoot).state) := by
  obtain ⟨next, up, value, down⟩ := next_slot (slot := v.slot) (by omega)
  have states := set_state_root_ok setting { v with slot := next } v.slot stateRoot (by simp only; omega) (by simp only; omega) room
  simp only [state_processing.per_slot_processing.cache_state, up, states, lh,
    alloy_primitives.bits.fixed.FixedBytes.Insts.Fixed_bytesFixedBytesExtended.zero,
    alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCmpPartialEqFixedBytes.eq]
  have blocks := fun (w : View f) (same : w.slot = next) (r : B256) => set_block_root_ok setting w v.slot r
    (by rw [same]; omega) (by rw [same]; omega) room
  by_cases empty : v.latest_block_header.state_root.val = List.replicate 32 0#u8
  · have latest : filled v.latest_block_header stateRoot = { v.latest_block_header with state_root := stateRoot } := by
      rw [filled, ite_eq_left empty]
    rw [latest] at block
    simp only [empty, Array.repeat_val, show (32#usize).val = 32 from rfl, decide_true, ↓reduceIte, block, lh]
    rw [blocks _ rfl]
    simp only [down, lh, View.cached, latest]
  · have latest : filled v.latest_block_header stateRoot = v.latest_block_header := by rw [filled, ite_eq_right empty]
    rw [latest] at block
    simp only [empty, Array.repeat_val, show (32#usize).val = 32 from rfl, decide_false, Bool.false_eq_true, ↓reduceIte, block, lh]
    rw [blocks _ rfl]
    simp only [down, lh, View.cached, latest]

/-- `cache_state` computes the root that a caller may give. -/
theorem cache_state_none (v : View f) {stateRoot : B256} (made : SszType.hashTreeRoot v.abs = .ok (root stateRoot)) :
    state_processing.per_slot_processing.cache_state v.state none =
      state_processing.per_slot_processing.cache_state v.state (some stateRoot) := by
  simp only [state_processing.per_slot_processing.cache_state, BeaconState.update_tree_hash_cache, View.absState_state,
    treeRoot_ok made, toRoot_root, lh]

/-- `cache_state` never fails, and it is the spec's `processSlot` without the availability of the next payload. -/
theorem cache_state_ok (setting : Setting spec config) (v : View f)
    (passed : Option (alloy_primitives.bits.fixed.FixedBytes 32#usize)) (right : RootGiven v passed)
    (room : v.slot.val + 8192 < 2 ^ 64) :
    ∃ stateRoot blockRoot, state_processing.per_slot_processing.cache_state v.state passed =
        ok (.Ok (), (v.cached stateRoot blockRoot).state) ∧
      cacheSlot v.abs = .ok (v.cached stateRoot blockRoot).abs := by
  obtain ⟨computed, made⟩ := v.hashTreeRoot_ok setting.h64
  rw [← root_toRoot computed] at made
  generalize toRoot computed = stateRoot at made
  obtain ⟨blockRoot, block, run⟩ := header_root_ok (filled v.latest_block_header stateRoot)
  refine ⟨stateRoot, blockRoot, ?_, cacheSlot_abs v made block⟩
  cases passed with
  | none => rw [cache_state_none v made, cache_state_given setting v stateRoot room run]
  | some r =>
    have same : r = stateRoot := root_injective (Except.ok.inj ((right r rfl).symm.trans made))
    rw [same, cache_state_given setting v stateRoot room run]

theorem cache_state_corr (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (passed : Option (alloy_primitives.bits.fixed.FixedBytes 32#usize)) (right : RootGiven v passed)
    (room : v.slot.val + 8192 < 2 ^ 64) :
    StepCorr (state_processing.per_slot_processing.cache_state v.state passed) (cacheSlot v.abs)
      (fun _ w => (∃ stateRoot blockRoot, w = v.cached stateRoot blockRoot) ∧ CachesOk w) := by
  obtain ⟨stateRoot, blockRoot, run, spec⟩ := cache_state_ok setting v passed right room
  rw [run, spec]
  exact .ok ⟨⟨_, _, rfl⟩, cached_caches caches _ _⟩

end LeanLh.Refines
