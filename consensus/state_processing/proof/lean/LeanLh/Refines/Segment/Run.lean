module

public import LeanLh.Refines.Segment.EarlyRun

/-!
# A run from its loaded state

`run_corr`: the import of a linked run of one epoch, after the filter, is the fold of the spec. The run starts from the state that the
node has loaded for the first block.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Bulk LeanLh.Refines.Signatures lean_entry

variable {config : Config} {spec : types.core.chain_spec.ChainSpec} {budget scoreBound : Nat} {f : Live}
variable {disabledEpoch : types.core.slot_epoch.Epoch}

/-- The run, with all the blocks of one fork. -/
theorem live_run_corr (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) (cache : Option BuildersCache)
    {s : ForkedBeaconState Preset.mainnet} (held : ChainSpecState config s) {first : LiveBlock f} {rest : List (LiveBlock f)}
    (needs : SegmentNeeds config disabledEpoch budget scoreBound s ((first :: rest).map (·.sync))) (start : first.seen.dropped = false)
    (run : LiveRun config first rest) {x : AnyView} {parent : Parent} (keep : LoadedKeep first.block.abs.message.slot.toNat x.view)
    (loaded : ImportFrom config s x parent.root) (parentIs : s.state.slot = u64 parent.slot)
    (order : x.view.abs.slot ≤ first.block.abs.message.slot ∨ x.forked = s) {load : Loader} (loads : Loads config budget scoreBound load)
    (n : Nat) :
    Corr (importLoaded cache load spec n x.state parent (codes (first :: rest))) (specBlocks config (anys (first :: rest)) s)
      (SegmentAccepts config (lastOf parent ((first :: rest).map (·.sync)))) (RejectsFrom config s (anys (first :: rest)) n) := by
  have at_slot := block_slot_abs first.block
  by_cases later : s.state.slot < first.block.abs.message.slot
  swap
  · -- The first block is not after its parent.
    obtain rfl : x.forked = s := by
      rcases order with below | same
      · rcases loaded.state with same | slots
        · exact same
        · exact absurd (UInt64.lt_of_lt_of_le (slotNotAfter_lt slots) below) later
      · exact same
    exact .inr (early_rejected setting ready cache held run start keep.slots needs later parentIs load n)
  have order : x.view.slot.val ≤ (blockSlot first.block.message).val := by
    have : x.view.abs.slot ≤ first.block.abs.message.slot := by
      rcases order with below | same
      · exact below
      · rw [show x.view.abs.slot = s.state.slot by rw [← same]; rfl]; exact UInt64.le_of_lt later
    have := UInt64.le_iff_toNat_le.mp this
    rwa [View.abs_slot, at_slot, u64_toNat, u64_toNat] at this
  have after : ¬ (blockSlot first.block.message).val ≤ parent.slot.val := by
    have := UInt64.lt_iff_toNat_lt.mp later
    rw [parentIs, at_slot, u64_toNat, u64_toNat] at this
    omega
  have between : ¬ (x.view.slot.val < parent.slot.val ∨ (blockSlot first.block.message).val < x.view.slot.val) := by
    have := UInt64.le_iff_toNat_le.mp loaded.order
    rw [parentIs, View.abs_slot, u64_toNat, u64_toNat] at this
    omega
  obtain ⟨last, lastIn, lastRun⟩ := last_block first.pair (leftPairs rest)
  rw [← leftPairs_first start] at lastIn
  obtain ⟨final, finalIn, rfl⟩ := mem_leftPairs lastIn
  let slots := (first :: rest).map fun b => blockSlot b.block.message
  have slotIn : ∀ b ∈ first :: rest, blockSlot b.block.message ∈ slots := fun b member => List.mem_map_of_mem member
  have ofSlots : ∀ {p : types.core.slot_epoch.Slot → Prop}, (∀ b ∈ first :: rest, p (blockSlot b.block.message)) →
      ∀ slot ∈ slots, p slot := fun all slot member => by
    obtain ⟨b, inside, rfl⟩ := List.mem_map.mp member
    exact all b inside
  have needs1 : SlotsNeeds config budget scoreBound s first.block.abs.message.slot := needs.here.block.slots
  rcases run_slots (first := blockSlot first.block.message) (highest := blockSlot final.block.message) setting ready cache
      (by rw [← at_slot]; exact keep) held (by rw [← at_slot]; exact later) loaded order parentIs slots (slotIn first List.mem_cons_self)
      (slotIn final finalIn)
      (ofSlots fun b inside => by
        rw [← block_slot_abs]
        exact needs1.same_epoch (run.epoch b inside) (needs.time b.sync (List.mem_map_of_mem inside)))
      (ofSlots fun b inside => by rw [← block_slot_abs, ← block_slot_abs]; exact run.epoch b inside)
      (ofSlots run.lowest) with
    ⟨⟨liveW, w⟩, y, ⟨live, u⟩, signing, same, ran, walked, way, advanced, filled, early⟩ | ⟨e, y, err, signing, walked⟩
  swap
  · -- The slots fail.
    rw [← at_slot] at walked
    have rejected : stateTransitionAcross config .bls (.constant true) s first.block.abs true = .error err := by
      rw [stateTransitionAcross, walked]; rfl
    exact .inr ⟨_, err, importLoaded_signature_state_error start lastRun signing,
      specBlocks_error (b := ⟨f, first.block⟩) rejected, _, rfl, trivial⟩
  rw [← at_slot] at walked advanced way
  have walked : processSlotsAcross config .bls s first.block.abs.message.slot = .ok ⟨live.fork, u.abs⟩ := walked
  obtain rfl : f = live := Live.fork_injective (run.scheduled.symm.trans (scheduled_after_slots held needs1 walked))
  obtain ⟨signer, t1, whole, now, sources, signs⟩ := early
  obtain rfl : f = liveW := Live.fork_injective (congrArg ForkedBeaconState.fork whole)
  obtain rfl : t1 = u.abs := (eq_of_heq (ForkedBeaconState.mk.inj whole).2).symm
  have states : RunStates config s first rest w u := ⟨walked, advanced, filled, signer, now, sources, fun b member => by
    rw [with_slot_abs, block_slot_abs]
    exact signs _ (slotIn b member)⟩
  have slotY : y.view.slot = x.view.slot := by
    have := congrArg (fun forked : ForkedBeaconState Preset.mainnet => forked.state.slot) same
    exact u64_injective ((View.abs_slot y.view).symm.trans (this.trans (View.abs_slot x.view)))
  rcases batch_or_reject setting ready held needs start run states with ⟨ctxts, checked, batched⟩ | ⟨e, err, checked, rejected⟩
  · rw [importLoaded_checked start lastRun signing checked]
    exact after_batch setting ready cache held needs start run states loads n (by rw [same]; exact way) after
      (by rw [slotY]; exact between) (by rw [slotY]; exact ran) batched
  · exact .inr ⟨_, err, importLoaded_signatures_error start lastRun signing checked, rejected, _, rfl, trivial⟩

/-- **A run from its loaded state.** `s` is the state of the spec right after the block `parent`, and `x` the loaded state: `s`, or `s`
after some of the slots before the first block. `n` blocks of the segment are before the run. -/
theorem run_corr (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) (cache : Option BuildersCache)
    {s : ForkedBeaconState Preset.mainnet} (held : ChainSpecState config s) {first : SyncBlock} {rest : List SyncBlock}
    (needs : SegmentNeeds config disabledEpoch budget scoreBound s (first :: rest)) (start : first.seen.dropped = false)
    (linked : Linked config (first :: rest)) (epoch : ∀ b ∈ rest, b.block.epoch = first.block.epoch) {x : AnyView} {parent : Parent}
    (keep : LoadedKeep first.block.block.abs.message.slot.toNat x.view) (loaded : ImportFrom config s x parent.root)
    (parentIs : s.state.slot = u64 parent.slot) (order : x.view.abs.slot ≤ first.block.block.abs.message.slot ∨ x.forked = s)
    {load : Loader} (loads : Loads config budget scoreBound load) (n : Nat) :
    Corr (importLoaded cache load spec n x.state parent ((first :: rest).map (·.code)))
      (specBlocks config ((first :: rest).map (·.block)) s) (SegmentAccepts config (lastOf parent (first :: rest)))
      (RejectsFrom config s ((first :: rest).map (·.block)) n) := by
  obtain ⟨one, more, oneIs, moreIs⟩ := linked.live_blocks epoch
  generalize first.block.live = f at one more
  subst oneIs moreIs
  have run := liveRun_of linked fun b member => epoch b.sync (List.mem_map_of_mem member)
  have code : (one.sync :: more.map (·.sync)).map (·.code) = codes (one :: more) := by
    simp only [codes, List.map_cons, List.map_map]; rfl
  have blocks : (one.sync :: more.map (·.sync)).map (·.block) = anys (one :: more) := by
    simp only [anys, List.map_cons, List.map_map]; rfl
  rw [code, blocks]
  exact live_run_corr setting ready cache held needs start run keep loaded parentIs order loads n

end LeanLh.Refines
