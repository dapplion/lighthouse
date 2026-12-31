module

public import LeanLh.Refines.Segment.Defs

/-!
# What the theorems about a segment assume

The conditions on the states are the ones of `lighthouse_import_chain`. Three things are new. The signatures of a block are read before
the blocks before it are known to be good, so the shape and the time of each block are asked for all of them. A block that the node has
already needs a good state in the store. And the store gives the state of the parent of each later block.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Bulk lean_entry

variable {config : Config} {budget scoreBound : Nat} {f : Live}

/-- The epoch of a block. -/
def AnyBlock.epoch (b : AnyBlock) : Epoch := computeEpochAtSlot Preset.mainnet b.block.abs.message.slot

/-- A block of a segment. -/
structure SyncBlock where
  root : B256
  block : AnyBlock
  seen : Seen := .no

/-- The block as the code has it. -/
def SyncBlock.code (b : SyncBlock) : RootedBlock × Seen := ((b.root, b.block.block.signed), b.seen)

/-- EIP-8560 does not refuse the block, or the filter does not ask. -/
def SyncBlock.Allowed (disabledEpoch : types.core.slot_epoch.Epoch) (b : SyncBlock) : Prop :=
  b.seen.asked = true → ¬ SlashingsRefused disabledEpoch b.block.block

instance (disabledEpoch : types.core.slot_epoch.Epoch) (b : SyncBlock) : Decidable (b.Allowed disabledEpoch) :=
  inferInstanceAs (Decidable (_ → _))

/-- `state` is what the import of the block has stored. `s` is the state of the spec right after the parent. The import has checked the rule
of EIP-8560 and the state transition: `specImport`. -/
def Stored (config : Config) (disabledEpoch : types.core.slot_epoch.Epoch) (s : ForkedBeaconState Preset.mainnet) (b : AnyBlock)
    (state : types.state.beacon_state.BeaconState) : Prop :=
  ∃ z : View b.live, state = z.state ∧ specImport config disabledEpoch s b.block = .ok z.abs ∧ BlockKeep z

/-- An accepted result of `lighthouse_import` is `Stored`. -/
theorem stored_of_import {disabledEpoch : types.core.slot_epoch.Epoch} {s : ForkedBeaconState Preset.mainnet} {b : AnyBlock}
    {r : core.result.Result Unit ImportError × types.state.beacon_state.BeaconState} {t : BeaconState Preset.mainnet b.live.fork}
    (accepted : specImport config disabledEpoch s b.block = .ok t) (imported : ImportAccepts r t) :
    Stored config disabledEpoch s b r.2 := by
  obtain ⟨z, rfl, rfl, keep⟩ := imported
  exact ⟨z, rfl, accepted, keep⟩

theorem Stored.accepted {disabledEpoch : types.core.slot_epoch.Epoch} {s : ForkedBeaconState Preset.mainnet} {b : AnyBlock}
    {blockRoot : B256}
    (hashed : treeRoot b.block.message.abs = ok blockRoot) {state : types.state.beacon_state.BeaconState}
    (stored : Stored config disabledEpoch s b state) : ∃ z : View b.live, state = z.state ∧
      stateTransitionAcross config .bls (.constant true) s b.block.abs true = .ok z.abs ∧ BlockKeep z := by
  obtain ⟨z, same, accepted, keep⟩ := stored
  exact ⟨z, same, specImport_accepted hashed accepted, keep⟩

/-- EIP-8560 does not refuse a block that the node has already. -/
theorem Stored.allowed {disabledEpoch : types.core.slot_epoch.Epoch} {s : ForkedBeaconState Preset.mainnet} {b : AnyBlock}
    {state : types.state.beacon_state.BeaconState} (stored : Stored config disabledEpoch s b state) :
    ¬ SlashingsRefused disabledEpoch b.block := by
  obtain ⟨z, -, accepted, -⟩ := stored
  intro refused
  obtain ⟨e, no⟩ := specImport_refused (config := config) refused s
  rw [no] at accepted
  cases accepted

/-- What one block assumes of the state `s` of the spec that the accepted blocks before it reach. -/
structure SyncStepNeeds (config : Config) (disabledEpoch : types.core.slot_epoch.Epoch) (budget scoreBound : Nat)
    (s : ForkedBeaconState Preset.mainnet) (b : SyncBlock) : Prop where
  /-- As in `lighthouse_chain`. -/
  block : BlockStepNeeds config budget scoreBound s b.block
  /-- Only for a block that the node has already. `lighthouse_import` gives this for the import by another route:
  `stored_of_import`. -/
  stored : ∀ state, b.seen.stored = some state → Stored config disabledEpoch s b.block state

/-- What a segment of blocks assumes. `s` is the state of the spec right after the parent of the first block. -/
structure SegmentNeeds (config : Config) (disabledEpoch : types.core.slot_epoch.Epoch) (budget scoreBound : Nat)
    (s : ForkedBeaconState Preset.mainnet) (blocks : List SyncBlock) : Prop where
  /-- Sync gives each block with its root. -/
  hashed : ∀ b ∈ blocks, treeRoot b.block.block.message.abs = ok b.root
  shaped : ∀ b ∈ blocks, BlockShaped b.block.block
  /-- The root of a real state is not zero, but no proof can say so: `ImportFrom.nonzero`, for the parent of each block. -/
  nonzero : ∀ b ∈ blocks, NotEmpty b.block.block.abs.message.stateRoot
  /-- The time does not reach the end of 64 bits: `SlotsNeeds.time`, for each block. -/
  time : ∀ b ∈ blocks, 1000 * s.state.genesisTime.toNat + b.block.block.abs.message.slot.toNat * config.SLOT_DURATION_MS.toNat < 2 ^ 64
  steps : ∀ before b rest t, blocks = before ++ b :: rest → specBlocks config (before.map (·.block)) s = .ok t →
    SyncStepNeeds config disabledEpoch budget scoreBound t b

/-- **What the segment needs of the store.** `x` is the state right after the block `parent`, as an import has stored it. For a child at
the slot, the store gives that state, or that state after some slots, with right caches: `ImportLoads`. -/
def Loads (config : Config) (budget scoreBound : Nat) (load : Loader) : Prop :=
  ∀ (parent : Parent) (x : AnyView) (slot : types.core.slot_epoch.Slot), Imported config parent x →
    parent.root.val ≠ List.replicate 32 0#u8 → SlotsNeeds config budget scoreBound x.forked (u64 slot) →
    ImportLoads config slot.val parent x (load parent slot)

/-- A store that gives the state right after the parent. -/
theorem loads_same (config : Config) (budget scoreBound : Nat) : Loads config budget scoreBound fun _ _ state => ok state :=
  fun _ _ _ start nonzero _ => importLoads_same start.keep start.right nonzero _

/-- A store where the timer has advanced the state by some slots, up to the slot of the child. -/
theorem loads_advanced {spec : types.core.chain_spec.ChainSpec} (setting : Setting spec config) (ready : ConfigReady config budget scoreBound)
    (cache : Option BuildersCache) (count : Parent → types.core.slot_epoch.Slot → Nat)
    (upTo : ∀ parent slot, count parent slot = 0 ∨ parent.slot.val + count parent slot ≤ slot.val) :
    Loads config budget scoreBound fun parent slot => advanceHeads cache parent spec (count parent slot) := by
  intro parent x slot start nonzero needs
  have := start.loads setting ready cache nonzero needs (count := count parent slot) (by rw [u64_toNat]; exact upTo parent slot)
  rwa [u64_toNat] at this

/-- What the import of a child reads of the last block. -/
def lastOf : Parent → List SyncBlock → Parent
  | parent, [] => parent
  | _, b :: rest => lastOf b.block.block.parent rest

/-- Block `j` is the first one that the spec rejects. -/
def StopsAt (config : Config) (s : ForkedBeaconState Preset.mainnet) (blocks : List AnyBlock) (j : Nat) : Prop :=
  (∃ t, specBlocks config (blocks.take j) s = .ok t) ∧ ∃ err, specBlocks config (blocks.take (j + 1)) s = .error err

/-- What an error says of the spec, more than that it rejects a block. When all the signatures of a run are good, the import stops at the
first block that the spec rejects, and the blocks before are good. -/
def StoppedAt (config : Config) (s : ForkedBeaconState Preset.mainnet) (blocks : List AnyBlock) : SegmentError → Prop
  | .block imported _ => StopsAt config s blocks imported
  | .fork => True
  | .parentRoot => True
  | .slotOrder => True
  | .attesterSlashingsDisabled => False
  | .signatureState _ => True
  | .signatures _ => True

/-- `StoppedAt` for blocks that come after `n` others of the segment. -/
def StoppedFrom (config : Config) (s : ForkedBeaconState Preset.mainnet) (blocks : List AnyBlock) (n : Nat) : SegmentError → Prop
  | .block imported _ => ∃ j, imported = n + j ∧ StopsAt config s blocks j
  | .fork => True
  | .parentRoot => True
  | .slotOrder => True
  | .attesterSlashingsDisabled => False
  | .signatureState _ => True
  | .signatures _ => True

theorem StoppedFrom.whole {s : ForkedBeaconState Preset.mainnet} {blocks : List AnyBlock} {e : SegmentError}
    (stopped : StoppedFrom config s blocks 0 e) : StoppedAt config s blocks e := by
  cases e with
  | block imported e =>
    obtain ⟨j, rfl, stops⟩ := stopped
    rw [Nat.zero_add]
    exact stops
  | attesterSlashingsDisabled => exact stopped
  | _ => trivial

/-- The accepted results of the code and of the spec. The state is good for the next import: `parent` is of the last block. -/
abbrev SegmentAccepts (config : Config) (parent : Parent)
    (r : core.result.Result Unit SegmentError × types.state.beacon_state.BeaconState) (t : ForkedBeaconState Preset.mainnet) : Prop :=
  ∃ w : AnyView, r = (.Ok (), w.state) ∧ w.forked = t ∧ Imported config parent w

/-- The rejected results. -/
abbrev SegmentRejects (config : Config) (s : ForkedBeaconState Preset.mainnet) (blocks : List AnyBlock)
    (r : core.result.Result Unit SegmentError × types.state.beacon_state.BeaconState) : Prop :=
  ∃ e, r.1 = .Err e ∧ StoppedAt config s blocks e

/-- `SegmentRejects` for blocks that come after `n` others. -/
abbrev RejectsFrom (config : Config) (s : ForkedBeaconState Preset.mainnet) (blocks : List AnyBlock) (n : Nat)
    (r : core.result.Result Unit SegmentError × types.state.beacon_state.BeaconState) : Prop :=
  ∃ e, r.1 = .Err e ∧ StoppedFrom config s blocks n e

/-! ## The blocks of one fork -/

/-- A block of the fork `f` of a segment. -/
structure LiveBlock (f : Live) where
  root : B256
  block : BlockOf f
  seen : Seen

def LiveBlock.sync (b : LiveBlock f) : SyncBlock := ⟨b.root, ⟨f, b.block⟩, b.seen⟩

abbrev LiveBlock.pair (b : LiveBlock f) : B256 × BlockOf f := (b.root, b.block)

/-- The blocks for the code. -/
def codes (blocks : List (LiveBlock f)) : List (RootedBlock × Seen) := blocks.map fun b => b.sync.code

/-- The blocks for the spec. -/
def anys (blocks : List (LiveBlock f)) : List AnyBlock := blocks.map fun b => b.sync.block

/-- The blocks of the batch. -/
def leftPairs (blocks : List (LiveBlock f)) : List (B256 × BlockOf f) := (blocks.filter fun b => !b.seen.dropped).map (·.pair)

theorem leftOf_codes (blocks : List (LiveBlock f)) : leftOf (codes blocks) = (leftPairs blocks).map fun b => (b.1, b.2.signed) := by
  simp only [leftOf, codes, leftPairs, List.filter_map, List.map_map]
  rfl

theorem mem_leftPairs {blocks : List (LiveBlock f)} {p : B256 × BlockOf f} (member : p ∈ leftPairs blocks) :
    ∃ b ∈ blocks, b.pair = p := by
  obtain ⟨b, inside, same⟩ := List.mem_map.mp member
  exact ⟨b, List.mem_of_mem_filter inside, same⟩

theorem parentOf_eq (block : BlockOf f) : parentOf block.signed = ok block.parent := by
  have slot : types.block.beacon_block.BeaconBlockRef.slot block.message.ref = ok block.parent.slot := by cases f <;> rfl
  have root : types.block.beacon_block.BeaconBlockRef.state_root block.message.ref = ok block.parent.root := by cases f <;> rfl
  simp only [parentOf, signed_message_eq, slot, root, lh]

/-- The slot and the root that the import reads are the ones of the spec. -/
theorem parent_abs (block : BlockOf f) :
    root block.parent.root = block.abs.message.stateRoot ∧ u64 block.parent.slot = block.abs.message.slot := by
  cases f <;> exact ⟨rfl, rfl⟩

end LeanLh.Refines
