module

public import LeanLh.Refines.Segment.AcceptedRun
public import LeanLh.Refines.Segment.CheckBlocks
public import LeanLh.Refines.Final.WrongFork

/-!
# The filter of range sync

`filterBlocks_corr`: the filter passes exactly the segments that are `Linked` and where EIP-8560 refuses no block.
`Linked.live_blocks`: in one epoch, all the blocks then have one fork. `Linked.bounds`: and there are at most 32.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Bulk LeanLh.Refines.Signatures lean_entry

variable {config : Config} {spec : types.core.chain_spec.ChainSpec} {f : Live}

theorem parent_root_eq (block : BlockOf f) :
    ∃ b, types.block.beacon_block.BeaconBlockRef.parent_root block.message.ref = ok b ∧
      root b = block.abs.message.parentRoot := by
  cases f <;> exact ⟨_, rfl, rfl⟩

/-- An error of the checks of a block against its slot and the next block. -/
def SegmentError.OfLinks : SegmentError → Prop
  | .fork => True
  | .parentRoot => True
  | .slotOrder => True
  | .attesterSlashingsDisabled => False
  | .signatureState _ => False
  | .signatures _ => False
  | .block _ _ => False

theorem SegmentError.OfLinks.stopped {e : SegmentError} (kind : e.OfLinks) (s : ForkedBeaconState Preset.mainnet)
    (blocks : List AnyBlock) (n : Nat) : StoppedFrom config s blocks n e := by
  cases e <;> first | trivial | exact kind.elim

theorem linkedTo_corr (b c : SyncBlock) :
    (linkedTo b.root b.block.block.signed (some c.block.block.signed) = ok (.Ok ()) ∧ LinkedTo b c) ∨
      ∃ e, linkedTo b.root b.block.block.signed (some c.block.block.signed) = ok (.Err e) ∧ e.OfLinks ∧ ¬ LinkedTo b c := by
  obtain ⟨p, parent, same⟩ := parent_root_eq c.block.block
  have roots : c.block.block.abs.message.parentRoot = root b.root ↔ p.val = b.root.val := by
    rw [← same]
    exact ⟨fun h => congrArg _ (Hashing.root_injective h), fun h => congrArg root (Aeneas.Std.Array.ext _ _ h)⟩
  have order : b.block.block.abs.message.slot < c.block.block.abs.message.slot ↔
      ¬ (blockSlot c.block.block.message).val ≤ (blockSlot b.block.block.message).val := by
    rw [block_slot_abs, block_slot_abs, UInt64.lt_iff_toNat_lt, u64_toNat, u64_toNat]
    omega
  have code : linkedTo b.root b.block.block.signed (some c.block.block.signed) =
      if p.val ≠ b.root.val then ok (.Err .parentRoot) else
      if (blockSlot c.block.block.message).val ≤ (blockSlot b.block.block.message).val then ok (.Err .slotOrder) else ok (.Ok ()) := by
    simp only [linkedTo, lh, parent, blockSlotOf_eq]
  rw [code]
  by_cases sameRoot : p.val = b.root.val
  swap
  · exact .inr ⟨.parentRoot, ite_eq_left sameRoot, trivial, fun linked => sameRoot (roots.mp linked.1)⟩
  by_cases early : (blockSlot c.block.block.message).val ≤ (blockSlot b.block.block.message).val
  · exact .inr ⟨.slotOrder, by simp only [sameRoot, early, ne_eq, not_true_eq_false, ↓reduceIte], trivial, fun linked =>
      order.mp linked.2 early⟩
  · exact .inl ⟨by simp only [sameRoot, early, ne_eq, not_true_eq_false, ↓reduceIte], roots.mpr sameRoot, order.mpr early⟩

/-- What the filter reads for EIP-8560. -/
theorem refused_eq (setting : Setting spec config) (disabledEpoch : types.core.slot_epoch.Epoch) (b : SyncBlock) :
    (if b.seen.asked then refusesSlashings disabledEpoch b.block.block.message.ref spec else ok false) =
      ok (decide (¬ b.Allowed disabledEpoch)) := by
  rw [refusesSlashings_eq setting.fits]
  cases asked : b.seen.asked <;> simp [SyncBlock.Allowed, asked]

theorem filterBlocks_corr (setting : Setting spec config) (disabledEpoch : types.core.slot_epoch.Epoch) (blocks : List SyncBlock) :
    (filterBlocks disabledEpoch spec (blocks.map (·.code)) = ok (.Ok ()) ∧ Linked config blocks ∧
      ∀ b ∈ blocks, b.Allowed disabledEpoch) ∨
    (∃ e, filterBlocks disabledEpoch spec (blocks.map (·.code)) = ok (.Err e) ∧ e.OfLinks ∧ ¬ Linked config blocks) ∨
    (filterBlocks disabledEpoch spec (blocks.map (·.code)) = ok (.Err .attesterSlashingsDisabled) ∧
      ∃ b ∈ blocks, ¬ b.Allowed disabledEpoch) := by
  induction blocks with
  | nil => exact .inl ⟨rfl, ⟨fun _ member => (nomatch member), .nil⟩, fun _ member => nomatch member⟩
  | cons b rest ih =>
    obtain ⟨named, read, good, bad⟩ := LeanLh.Refines.block_fork_name_ok setting b.block.block (by
      have := epoch_of_slot_near (blockSlot b.block.block.message)
      rwa [u64_toU64, ← block_slot_abs] at this)
    have headed : (rest.map (·.code)).head?.map (·.1.2) = rest.head?.map fun c => c.block.block.signed := by
      cases rest <;> rfl
    by_cases scheduled : config.consensusForkAtEpoch b.block.epoch = b.block.live.fork
    swap
    · obtain ⟨e, rfl⟩ := bad scheduled
      refine .inr (.inl ⟨.fork, ?_, trivial, fun linked => scheduled (linked.forks b List.mem_cons_self)⟩)
      simp only [List.map_cons, SyncBlock.code, filterBlocks, read, lh]
    obtain rfl := good scheduled
    -- The next block.
    rcases (by
        cases rest with
        | nil => exact .inl ⟨rfl, trivial⟩
        | cons c rest => exact linkedTo_corr b c :
        (linkedTo b.root b.block.block.signed (rest.head?.map fun c => c.block.block.signed) = ok (.Ok ()) ∧
            (match rest with | [] => True | c :: _ => LinkedTo b c)) ∨
          ∃ e, linkedTo b.root b.block.block.signed (rest.head?.map fun c => c.block.block.signed) = ok (.Err e) ∧ e.OfLinks ∧
            ¬ (match rest with | [] => True | c :: _ => LinkedTo b c)) with ⟨next, linked⟩ | ⟨e, next, kind, never⟩
    swap
    · refine .inr (.inl ⟨e, ?_, kind, fun all => never ?_⟩)
      · simp only [List.map_cons, SyncBlock.code, filterBlocks, read, lh] at headed ⊢
        simp only [headed, next, lh]
      · cases rest with
        | nil => trivial
        | cons c rest => exact (List.isChain_cons_cons.mp all.chain).1
    have refused := refused_eq setting disabledEpoch b
    have code : filterBlocks disabledEpoch spec ((b :: rest).map (·.code)) =
        if ¬ b.Allowed disabledEpoch then ok (.Err .attesterSlashingsDisabled) else filterBlocks disabledEpoch spec (rest.map (·.code)) := by
      simp only [List.map_cons, SyncBlock.code, filterBlocks, read, lh] at headed ⊢
      simp only [headed, next, lh, refused, decide_eq_true_eq]
    rw [code]
    by_cases allowed : b.Allowed disabledEpoch
    swap
    · exact .inr (.inr ⟨ite_eq_left allowed, b, List.mem_cons_self, allowed⟩)
    rw [ite_eq_right (not_not.mpr allowed)]
    rcases ih with ⟨run, more, all⟩ | ⟨e, run, kind, never⟩ | ⟨run, c, member, refuse⟩
    · refine .inl ⟨run, ⟨fun c member => ?_, ?_⟩, fun c member => ?_⟩
      · rcases List.mem_cons.mp member with rfl | member
        · exact scheduled
        · exact more.forks c member
      · cases rest with
        | nil => exact .singleton _
        | cons c rest => exact .cons_cons linked more.chain
      · rcases List.mem_cons.mp member with rfl | member
        · exact allowed
        · exact all c member
    · exact .inr (.inl ⟨e, run, kind, fun all => never ⟨fun c member => all.forks c (List.mem_cons_of_mem _ member), all.chain.tail⟩⟩)
    · exact .inr (.inr ⟨run, c, List.mem_cons_of_mem _ member, refuse⟩)

/-- Blocks of one fork, as blocks of that fork. -/
theorem live_blocks (blocks : List SyncBlock) (lives : ∀ b ∈ blocks, b.block.live = f) :
    ∃ same : List (LiveBlock f), blocks = same.map (·.sync) := by
  induction blocks with
  | nil => exact ⟨[], rfl⟩
  | cons b rest ih =>
    obtain ⟨same, rfl⟩ := ih fun c member => lives c (List.mem_cons_of_mem _ member)
    have live := lives b List.mem_cons_self
    obtain ⟨r, ⟨g, block⟩, seen⟩ := b
    dsimp only at live
    subst live
    exact ⟨⟨r, block, seen⟩ :: same, rfl⟩

/-- All the blocks of a linked run of one epoch have the fork of the first one. -/
theorem Linked.live_blocks {first : SyncBlock} {rest : List SyncBlock} (linked : Linked config (first :: rest))
    (epoch : ∀ b ∈ rest, b.block.epoch = first.block.epoch) :
    ∃ (one : LiveBlock first.block.live) (more : List (LiveBlock first.block.live)), first = one.sync ∧ rest = more.map (·.sync) := by
  obtain ⟨more, same⟩ := LeanLh.Refines.live_blocks (f := first.block.live) rest fun b member => Live.fork_injective (by
    rw [← linked.forks b (List.mem_cons_of_mem _ member), ← linked.forks first List.mem_cons_self, epoch b member])
  exact ⟨⟨first.root, first.block.block, first.seen⟩, more, rfl, same⟩

/-- Slots that go up inside of a range of numbers are few, and the first is the lowest. -/
theorem chain_bounds (slot : Consensus.Slot) (rest : List Consensus.Slot) : (slot :: rest).IsChain (· < ·) → ∀ top : Nat,
    (∀ c ∈ slot :: rest, c.toNat < top) → slot.toNat + (slot :: rest).length ≤ top ∧ ∀ c ∈ rest, slot.toNat < c.toNat := by
  induction rest generalizing slot with
  | nil =>
    intro _ top below
    have := below slot List.mem_cons_self
    exact ⟨by simpa using this, fun _ member => nomatch member⟩
  | cons c rest ih =>
    intro chain top below
    obtain ⟨linked, tail⟩ := List.isChain_cons_cons.mp chain
    obtain ⟨bound, after⟩ := ih c tail top fun d member => below d (List.mem_cons_of_mem _ member)
    have later := UInt64.lt_iff_toNat_lt.mp linked
    refine ⟨by simp only [List.length_cons] at bound ⊢; omega, fun d member => ?_⟩
    rcases List.mem_cons.mp member with rfl | member
    · exact later
    · exact Nat.lt_trans later (after d member)

end LeanLh.Refines
