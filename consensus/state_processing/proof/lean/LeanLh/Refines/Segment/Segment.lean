module

public import LeanLh.Refines.Segment.Epochs

/-!
# Range sync is the fold of the spec's transition

`lighthouse_segment`: the import of a segment of one epoch, which checks all the signatures at once on a state from before the segment,
accepts exactly the segments that the spec accepts block by block, with the same last state. `lighthouse_segment_epochs` is the same for a
segment of many epochs. `lighthouse_segment_refused`: if EIP-8560 refuses one block, the import refuses the whole segment, whatever the
spec says.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Bulk LeanLh.Refines.Signatures lean_entry

variable {config : Config} {spec : types.core.chain_spec.ChainSpec} {budget scoreBound : Nat}

/-- **Range sync is the fold of the spec.** The import of a segment of one epoch checks all the signatures at once, on a state from
before the segment, and then runs the blocks with no check. It accepts the segment exactly when the spec accepts the blocks one after the
other, and the last state is then the one of the spec. Else it returns an error. It never panics.

`s` is the state of the spec right after the block `parent`, the parent of the first block. `x` is the state that the import loads: `s`,
or `s` after some or all of the slots before the first block (`ImportFrom`). If the import stops at a block, that block is the first one
that the spec rejects (`StoppedAt`). Another route can have imported some of the blocks (`Seen`). -/
theorem lighthouse_segment (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) (cache : Option BuildersCache)
    {s : ForkedBeaconState Preset.mainnet} (held : ChainSpecState config s) (first : SyncBlock) (rest : List SyncBlock)
    {disabledEpoch : types.core.slot_epoch.Epoch} (allowed : ∀ b ∈ first :: rest, b.Allowed disabledEpoch)
    (needs : SegmentNeeds config budget scoreBound s (first :: rest)) (epoch : ∀ b ∈ rest, b.block.epoch = first.block.epoch)
    (start : first.seen.dropped = false) {x : AnyView} {parent : Parent}
    (keep : LoadedKeep first.block.block.abs.message.slot.toNat x.view) (loaded : ImportFrom config s x parent.root)
    (parentIs : s.state.slot = u64 parent.slot) (order : x.view.abs.slot ≤ first.block.block.abs.message.slot ∨ x.forked = s)
    {load : Loader} (loads : Loads config budget scoreBound load) :
    Corr (importSegment disabledEpoch cache load spec x.state parent ((first :: rest).map (·.code)))
      (specBlocks config ((first :: rest).map (·.block)) s) (SegmentAccepts config (lastOf parent (first :: rest)))
      (SegmentRejects config s ((first :: rest).map (·.block))) := by
  rcases filterBlocks_corr setting disabledEpoch (first :: rest) with ⟨passed, linked, -⟩ | ⟨e, failed, kind, never⟩ | ⟨-, b, member, no⟩
  · have code : importSegment disabledEpoch cache load spec x.state parent ((first :: rest).map (·.code)) =
        importLoaded cache load spec 0 x.state parent ((first :: rest).map (·.code)) := by
      simp only [importSegment, passed, lh]
    rw [code]
    rcases run_corr setting ready cache held needs start linked epoch keep loaded parentIs order loads 0 with
      good | ⟨r, err, run, rejected, e, stopped, facts⟩
    · exact .inl good
    · exact .inr ⟨r, err, run, rejected, e, stopped, facts.whole⟩
  · -- The filter rejects the segment, and so does the spec.
    cases result : specBlocks config ((first :: rest).map (·.block)) s with
    | ok t => exact absurd (linked_of_accepted ready held needs result) never
    | error err => exact .inr ⟨(.Err e, x.state), err, by simp only [importSegment, failed, lh], rfl, e, rfl,
        (kind.stopped s _ 0).whole⟩
  · exact absurd (allowed b member) no

/-- **EIP-8560 refuses the whole segment for one block.** The blocks before that block are not imported either. The spec can accept
all of them: this is a rule of the import. -/
theorem lighthouse_segment_refused (setting : Setting spec config) (disabledEpoch : types.core.slot_epoch.Epoch)
    (cache : Option BuildersCache) (load : Loader) (state : types.state.beacon_state.BeaconState) (parent : Parent)
    (blocks : List SyncBlock) (refused : ∃ b ∈ blocks, ¬ b.Allowed disabledEpoch) :
    ∃ e, importSegment disabledEpoch cache load spec state parent (blocks.map (·.code)) = ok (.Err e, state) ∧
      (Linked config blocks → e = .attesterSlashingsDisabled) := by
  rcases filterBlocks_corr setting disabledEpoch blocks with ⟨-, -, all⟩ | ⟨e, failed, -, never⟩ | ⟨failed, -⟩
  · obtain ⟨b, member, no⟩ := refused
    exact absurd (all b member) no
  · exact ⟨e, by simp only [importSegment, failed, lh], fun linked => absurd linked never⟩
  · exact ⟨_, by simp only [importSegment, failed, lh], fun _ => rfl⟩

/-- **A segment of many epochs.** The import takes the epochs one after the other, each with one check of all its signatures. It starts from
the state `x` right after the block `parent`, as the store has it, and the accepted result is a start again. -/
theorem lighthouse_segment_epochs (setting : Setting spec config) (ready : ConfigReady config budget scoreBound)
    (cache : Option BuildersCache) {parent : Parent} {x : AnyView} (start : Imported config parent x) (nonzero : NotEmpty (root parent.root))
    (blocks : List SyncBlock) {disabledEpoch : types.core.slot_epoch.Epoch} (allowed : ∀ b ∈ blocks, b.Allowed disabledEpoch)
    (needs : SegmentNeeds config budget scoreBound x.forked blocks) {load : Loader} (loads : Loads config budget scoreBound load) :
    Corr (importEpochs disabledEpoch cache load spec x.state parent (blocks.map (·.code)))
      (specBlocks config (blocks.map (·.block)) x.forked) (SegmentAccepts config (lastOf parent blocks))
      (SegmentRejects config x.forked (blocks.map (·.block))) := by
  rcases filterBlocks_corr setting disabledEpoch blocks with ⟨passed, linked, -⟩ | ⟨e, failed, kind, never⟩ | ⟨-, b, member, no⟩
  · obtain ⟨runs, cut, rfl, all⟩ := splitEpochs_corr blocks linked.chain
    have code : importEpochs disabledEpoch cache load spec x.state parent (runs.flatten.map (·.code)) =
        importRuns cache load spec 0 x.state parent (runCodes runs) := by
      simp only [importEpochs, passed, cut, lh]
    rw [code]
    rcases importRuns_corr setting ready cache loads runs 0 parent x start nonzero linked (fun run member => (all run member).2) needs with
      good | ⟨r, err, run, rejected, e, stopped, facts⟩
    · exact .inl good
    · exact .inr ⟨r, err, run, rejected, e, stopped, facts.whole⟩
  · -- The filter rejects the segment, and so does the spec.
    cases result : specBlocks config (blocks.map (·.block)) x.forked with
    | ok t => exact absurd (linked_of_accepted ready start.spec needs result) never
    | error err => exact .inr ⟨(.Err e, x.state), err, by simp only [importEpochs, failed, lh], rfl, e, rfl,
        (kind.stopped x.forked _ 0).whole⟩
  · exact absurd (allowed b member) no

/-- **The same for a segment of many epochs**: no epoch of it is imported. -/
theorem lighthouse_segment_epochs_refused (setting : Setting spec config) (disabledEpoch : types.core.slot_epoch.Epoch)
    (cache : Option BuildersCache) (load : Loader) (state : types.state.beacon_state.BeaconState) (parent : Parent)
    (blocks : List SyncBlock) (refused : ∃ b ∈ blocks, ¬ b.Allowed disabledEpoch) :
    ∃ e, importEpochs disabledEpoch cache load spec state parent (blocks.map (·.code)) = ok (.Err e, state) ∧
      (Linked config blocks → e = .attesterSlashingsDisabled) := by
  rcases filterBlocks_corr setting disabledEpoch blocks with ⟨-, -, all⟩ | ⟨e, failed, -, never⟩ | ⟨failed, -⟩
  · obtain ⟨b, member, no⟩ := refused
    exact absurd (all b member) no
  · exact ⟨e, by simp only [importEpochs, failed, lh], fun linked => absurd linked never⟩
  · exact ⟨_, by simp only [importEpochs, failed, lh], fun _ => rfl⟩

/-- **Range sync on mainnet**, with the constants of `ChainSpec::mainnet()`. From the epoch 501248 `allowed` asks for blocks with no
attester slashing. -/
theorem lighthouse_segment_mainnet (h64 : System.Platform.numBits = 64) (others : types.core.chain_spec.ChainSpec)
    (cache : Option BuildersCache) {s : ForkedBeaconState Preset.mainnet} (held : ChainSpecState (mainnetWithGloas 505600) s)
    (first : SyncBlock) (rest : List SyncBlock) (allowed : ∀ b ∈ first :: rest, b.Allowed 501248#u64)
    (needs : SegmentNeeds (mainnetWithGloas 505600) (2 ^ 57) (2 ^ 23) s (first :: rest))
    (epoch : ∀ b ∈ rest, b.block.epoch = first.block.epoch) (start : first.seen.dropped = false) {x : AnyView} {parent : Parent}
    (keep : LoadedKeep first.block.block.abs.message.slot.toNat x.view)
    (loaded : ImportFrom (mainnetWithGloas 505600) s x parent.root) (parentIs : s.state.slot = u64 parent.slot)
    (order : x.view.abs.slot ≤ first.block.block.abs.message.slot ∨ x.forked = s) {load : Loader}
    (loads : Loads (mainnetWithGloas 505600) (2 ^ 57) (2 ^ 23) load) :
    Corr (importSegment 501248#u64 cache load (mainnetSpec others) x.state parent ((first :: rest).map (·.code)))
      (specBlocks (mainnetWithGloas 505600) ((first :: rest).map (·.block)) s)
      (SegmentAccepts (mainnetWithGloas 505600) (lastOf parent (first :: rest)))
      (SegmentRejects (mainnetWithGloas 505600) s ((first :: rest).map (·.block))) :=
  lighthouse_segment ⟨h64, specFits_mainnet others⟩ (configReady_mainnetWithGloas (by decide)) cache held first rest allowed needs epoch
    start keep loaded parentIs order loads

/-- **A segment of many epochs on mainnet.** -/
theorem lighthouse_segment_epochs_mainnet (h64 : System.Platform.numBits = 64) (others : types.core.chain_spec.ChainSpec)
    (cache : Option BuildersCache) {parent : Parent} {x : AnyView} (start : Imported (mainnetWithGloas 505600) parent x)
    (nonzero : NotEmpty (root parent.root)) (blocks : List SyncBlock) (allowed : ∀ b ∈ blocks, b.Allowed 501248#u64)
    (needs : SegmentNeeds (mainnetWithGloas 505600) (2 ^ 57) (2 ^ 23) x.forked blocks) {load : Loader}
    (loads : Loads (mainnetWithGloas 505600) (2 ^ 57) (2 ^ 23) load) :
    Corr (importEpochs 501248#u64 cache load (mainnetSpec others) x.state parent (blocks.map (·.code)))
      (specBlocks (mainnetWithGloas 505600) (blocks.map (·.block)) x.forked)
      (SegmentAccepts (mainnetWithGloas 505600) (lastOf parent blocks))
      (SegmentRejects (mainnetWithGloas 505600) x.forked (blocks.map (·.block))) :=
  lighthouse_segment_epochs ⟨h64, specFits_mainnet others⟩ (configReady_mainnetWithGloas (by decide)) cache start nonzero blocks allowed
    needs loads

/-- **The segment that EIP-8560 refuses on mainnet.** -/
theorem lighthouse_segment_refused_mainnet (h64 : System.Platform.numBits = 64) (others : types.core.chain_spec.ChainSpec)
    (cache : Option BuildersCache) (load : Loader) (state : types.state.beacon_state.BeaconState) (parent : Parent)
    (blocks : List SyncBlock) (refused : ∃ b ∈ blocks, ¬ b.Allowed 501248#u64) :
    ∃ e, importSegment 501248#u64 cache load (mainnetSpec others) state parent (blocks.map (·.code)) = ok (.Err e, state) ∧
      (Linked (mainnetWithGloas 505600) blocks → e = .attesterSlashingsDisabled) :=
  lighthouse_segment_refused ⟨h64, specFits_mainnet others⟩ 501248#u64 cache load state parent blocks refused

end LeanLh.Refines
