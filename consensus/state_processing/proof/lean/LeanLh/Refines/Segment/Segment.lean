module

public import LeanLh.Refines.Segment.Epochs

/-!
# Range sync is the fold of the spec's transition

`lighthouse_segment`: the import of a segment of one epoch, which checks all the signatures at once on a state from before the segment,
accepts exactly the segments that the spec accepts block by block, with the same last state. `lighthouse_segment_epochs` is the same for a
segment of many epochs. The side of the spec is `specImports`: the state transition of each block, after the rule of EIP-8560.
`lighthouse_segment_refused`: if this rule refuses one block, no block of the segment is imported, also not the ones before it.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Bulk LeanLh.Refines.Signatures lean_entry

variable {config : Config} {spec : types.core.chain_spec.ChainSpec} {budget scoreBound : Nat}

/-- `lighthouse_segment` for blocks that the rule of EIP-8560 lets through. -/
theorem segment_of_allowed (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) (cache : Option BuildersCache)
    {s : ForkedBeaconState Preset.mainnet} (held : ChainSpecState config s) (first : SyncBlock) (rest : List SyncBlock)
    {disabledEpoch : types.core.slot_epoch.Epoch} (allowed : ∀ b ∈ first :: rest, b.Allowed disabledEpoch)
    (needs : SegmentNeeds config disabledEpoch budget scoreBound s (first :: rest)) (epoch : ∀ b ∈ rest, b.block.epoch = first.block.epoch)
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

/-- `lighthouse_segment_epochs` for blocks that the rule of EIP-8560 lets through. -/
theorem segment_epochs_of_allowed (setting : Setting spec config) (ready : ConfigReady config budget scoreBound)
    (cache : Option BuildersCache) {parent : Parent} {x : AnyView} (start : Imported config parent x) (nonzero : NotEmpty (root parent.root))
    (blocks : List SyncBlock) {disabledEpoch : types.core.slot_epoch.Epoch} (allowed : ∀ b ∈ blocks, b.Allowed disabledEpoch)
    (needs : SegmentNeeds config disabledEpoch budget scoreBound x.forked blocks) {load : Loader}
    (loads : Loads config budget scoreBound load) :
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

/-- **EIP-8560 refuses the whole segment for one block.** The blocks before that block are not imported either: the import looks for such
a block before it runs the first one. -/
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

/-- With no block that the rule of EIP-8560 refuses, the spec for the import is the fold of the state transition. -/
theorem specImports_allowed {disabledEpoch : types.core.slot_epoch.Epoch} :
    ∀ (blocks : List SyncBlock) (s : ForkedBeaconState Preset.mainnet),
    (∀ b ∈ blocks, treeRoot b.block.block.message.abs = ok b.root) → (∀ b ∈ blocks, ¬ SlashingsRefused disabledEpoch b.block.block) →
    specImports config disabledEpoch (blocks.map (·.block)) s = (specBlocks config (blocks.map (·.block)) s).mapError .transition
  | [], _, _, _ => rfl
  | b :: rest, s, hashed, allowed => by
    rw [List.map_cons, specImports, specBlocks, specImport_allowed (allowed b List.mem_cons_self) (hashed b List.mem_cons_self)]
    cases stateTransitionAcross config .bls (.constant true) s b.block.block.abs true with
    | error e => rfl
    | ok t =>
      exact specImports_allowed rest ⟨b.block.live.fork, t⟩ (fun c member => hashed c (List.mem_cons_of_mem _ member))
        (fun c member => allowed c (List.mem_cons_of_mem _ member))

/-- With one block that the rule refuses, the spec rejects the blocks. -/
theorem specImports_refused {disabledEpoch : types.core.slot_epoch.Epoch} :
    ∀ (blocks : List SyncBlock) (s : ForkedBeaconState Preset.mainnet),
    (∃ b ∈ blocks, SlashingsRefused disabledEpoch b.block.block) → ∃ e, specImports config disabledEpoch (blocks.map (·.block)) s = .error e
  | [], _, ⟨_, member, _⟩ => nomatch member
  | b :: rest, s, ⟨c, member, refused⟩ => by
    rw [List.map_cons, specImports]
    rcases List.mem_cons.mp member with rfl | member
    · obtain ⟨e, no⟩ := specImport_refused (config := config) refused s
      exact ⟨e, by rw [no]; rfl⟩
    · cases specImport config disabledEpoch s b.block.block with
      | error e => exact ⟨e, rfl⟩
      | ok t => exact specImports_refused rest _ ⟨c, member, refused⟩

/-- The rejected results. If the import stops at a block, that block is the first one that the spec rejects (`StoppedAt`), or else the
rule of EIP-8560 refuses a block of the segment. -/
abbrev ImportRejects (config : Config) (disabledEpoch : types.core.slot_epoch.Epoch) (s : ForkedBeaconState Preset.mainnet)
    (blocks : List SyncBlock) (r : core.result.Result Unit SegmentError × types.state.beacon_state.BeaconState) : Prop :=
  ∃ e, r.1 = .Err e ∧ (StoppedAt config s (blocks.map (·.block)) e ∨ ∃ b ∈ blocks, SlashingsRefused disabledEpoch b.block.block)

/-- What the spec for the import accepts, the fold of the state transition accepts. -/
theorem specImports_accepted {disabledEpoch : types.core.slot_epoch.Epoch} :
    ∀ (blocks : List SyncBlock) {s t : ForkedBeaconState Preset.mainnet}, (∀ b ∈ blocks, treeRoot b.block.block.message.abs = ok b.root) →
    specImports config disabledEpoch (blocks.map (·.block)) s = .ok t → specBlocks config (blocks.map (·.block)) s = .ok t
  | [], _, _, _, accepted => by cases accepted; rfl
  | b :: rest, s, t, hashed, accepted => by
    rw [List.map_cons, specImports] at accepted
    cases one : specImport config disabledEpoch s b.block.block with
    | error e => rw [one] at accepted; cases accepted
    | ok after =>
      rw [one] at accepted
      rw [List.map_cons, specBlocks_cons (specImport_accepted (hashed b List.mem_cons_self) one)]
      exact specImports_accepted rest (fun c member => hashed c (List.mem_cons_of_mem _ member)) accepted

/-- In a segment that the state transition accepts, EIP-8560 refuses no block: the filter has asked, or an import before. -/
theorem SegmentNeeds.allowed {disabledEpoch : types.core.slot_epoch.Epoch} {blocks : List SyncBlock}
    {s t : ForkedBeaconState Preset.mainnet}
    (needs : SegmentNeeds config disabledEpoch budget scoreBound s blocks) (asked : ∀ b ∈ blocks, b.Allowed disabledEpoch)
    (accepted : specBlocks config (blocks.map (·.block)) s = .ok t) : ∀ b ∈ blocks, ¬ SlashingsRefused disabledEpoch b.block.block := by
  intro b member
  obtain ⟨before, rest, split⟩ := List.append_of_mem member
  obtain ⟨u, reached⟩ : ∃ u, specBlocks config (before.map (·.block)) s = .ok u := by
    cases result : specBlocks config (before.map (·.block)) s with
    | ok u => exact ⟨u, rfl⟩
    | error e =>
      rw [split, List.map_append, specBlocks_append_error result] at accepted
      cases accepted
  have here := (needs.steps before b rest u split reached).stored
  cases seen : b.seen with
  | no => exact asked b member (by rw [seen]; rfl)
  | atImport stored => exact asked b member (by rw [seen]; rfl)
  | forEnvelope stored => exact (here stored (by rw [seen]; rfl)).allowed
  | atFilter stored => exact (here stored (by rw [seen]; rfl)).allowed

/-- The rule of EIP-8560 on both sides of a segment. -/
theorem segment_corr {disabledEpoch : types.core.slot_epoch.Epoch} {blocks : List SyncBlock} {s : ForkedBeaconState Preset.mainnet}
    {parent : Parent} {state : types.state.beacon_state.BeaconState}
    {run : Result (core.result.Result Unit SegmentError × types.state.beacon_state.BeaconState)}
    (needs : SegmentNeeds config disabledEpoch budget scoreBound s blocks)
    (good : (∀ b ∈ blocks, b.Allowed disabledEpoch) →
      Corr run (specBlocks config (blocks.map (·.block)) s) (SegmentAccepts config parent) (SegmentRejects config s (blocks.map (·.block))))
    (bad : (∃ b ∈ blocks, ¬ b.Allowed disabledEpoch) → ∃ e, run = ok (.Err e, state)) :
    Corr run (specImports config disabledEpoch (blocks.map (·.block)) s) (SegmentAccepts config parent)
      (ImportRejects config disabledEpoch s blocks) := by
  by_cases asked : ∀ b ∈ blocks, b.Allowed disabledEpoch
  · rcases good asked with ⟨r, t, ran, accepted, facts⟩ | ⟨r, err, ran, rejected, e, stopped, facts⟩
    · refine .inl ⟨r, t, ran, ?_, facts⟩
      rw [specImports_allowed blocks s needs.hashed (needs.allowed asked accepted), accepted]
      rfl
    · cases result : specImports config disabledEpoch (blocks.map (·.block)) s with
      | ok t => cases rejected.symm.trans (specImports_accepted blocks needs.hashed result)
      | error no => exact .inr ⟨r, no, ran, rfl, e, stopped, .inl facts⟩
  · have one : ∃ b ∈ blocks, ¬ b.Allowed disabledEpoch := by simpa only [not_forall, exists_prop] using asked
    obtain ⟨e, ran⟩ := bad one
    obtain ⟨b, member, no⟩ := one
    have refused : SlashingsRefused disabledEpoch b.block.block := by
      by_contra allowed
      exact no fun _ => allowed
    obtain ⟨err, rejected⟩ := specImports_refused (config := config) blocks s ⟨b, member, refused⟩
    exact .inr ⟨_, err, ran, rejected, e, rfl, .inr ⟨b, member, refused⟩⟩

/-- **Range sync is the fold of the spec.** The import of a segment of one epoch checks all the signatures at once, on a state from
before the segment, and then runs the blocks with no check. It accepts the segment exactly when the spec accepts the blocks one after the
other (`specImports`), and the last state is then the one of the spec. Else it returns an error. It never panics.

`s` is the state of the spec right after the block `parent`, the parent of the first block. `x` is the state that the import loads: `s`,
or `s` after some or all of the slots before the first block (`ImportFrom`). If the import stops at a block, that block is the first one
that the spec rejects (`StoppedAt`), or EIP-8560 refuses a block of the segment.

Another route can have imported some of the blocks (`Seen`). The filter does not look for attester slashings in them again. The state that
such an import has stored is one that `specImport` accepts (`Stored`), so the rule holds for them too. -/
theorem lighthouse_segment (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) (cache : Option BuildersCache)
    {s : ForkedBeaconState Preset.mainnet} (held : ChainSpecState config s) (first : SyncBlock) (rest : List SyncBlock)
    {disabledEpoch : types.core.slot_epoch.Epoch}
    (needs : SegmentNeeds config disabledEpoch budget scoreBound s (first :: rest)) (epoch : ∀ b ∈ rest, b.block.epoch = first.block.epoch)
    (start : first.seen.dropped = false) {x : AnyView} {parent : Parent}
    (keep : LoadedKeep first.block.block.abs.message.slot.toNat x.view) (loaded : ImportFrom config s x parent.root)
    (parentIs : s.state.slot = u64 parent.slot) (order : x.view.abs.slot ≤ first.block.block.abs.message.slot ∨ x.forked = s)
    {load : Loader} (loads : Loads config budget scoreBound load) :
    Corr (importSegment disabledEpoch cache load spec x.state parent ((first :: rest).map (·.code)))
      (specImports config disabledEpoch ((first :: rest).map (·.block)) s) (SegmentAccepts config (lastOf parent (first :: rest)))
      (ImportRejects config disabledEpoch s (first :: rest)) :=
  segment_corr needs
    (fun allowed => segment_of_allowed setting ready cache held first rest allowed needs epoch start keep loaded parentIs order loads)
    fun refused => (lighthouse_segment_refused setting disabledEpoch cache load x.state parent _ refused).imp fun _ both => both.1

/-- **A segment of many epochs.** The import takes the epochs one after the other, each with one check of all its signatures. It starts from
the state `x` right after the block `parent`, as the store has it, and the accepted result is a start again. -/
theorem lighthouse_segment_epochs (setting : Setting spec config) (ready : ConfigReady config budget scoreBound)
    (cache : Option BuildersCache) {parent : Parent} {x : AnyView} (start : Imported config parent x) (nonzero : NotEmpty (root parent.root))
    (blocks : List SyncBlock) {disabledEpoch : types.core.slot_epoch.Epoch}
    (needs : SegmentNeeds config disabledEpoch budget scoreBound x.forked blocks) {load : Loader}
    (loads : Loads config budget scoreBound load) :
    Corr (importEpochs disabledEpoch cache load spec x.state parent (blocks.map (·.code)))
      (specImports config disabledEpoch (blocks.map (·.block)) x.forked) (SegmentAccepts config (lastOf parent blocks))
      (ImportRejects config disabledEpoch x.forked blocks) :=
  segment_corr needs (fun allowed => segment_epochs_of_allowed setting ready cache start nonzero blocks allowed needs loads)
    fun refused => (lighthouse_segment_epochs_refused setting disabledEpoch cache load x.state parent _ refused).imp fun _ both => both.1

/-- **Range sync on mainnet**, with the constants of `ChainSpec::mainnet()`. The rule of EIP-8560 starts at the epoch 501248. -/
theorem lighthouse_segment_mainnet (h64 : System.Platform.numBits = 64) (others : types.core.chain_spec.ChainSpec)
    (cache : Option BuildersCache) {s : ForkedBeaconState Preset.mainnet} (held : ChainSpecState Config.mainnet s)
    (first : SyncBlock) (rest : List SyncBlock)
    (needs : SegmentNeeds Config.mainnet 501248#u64 (2 ^ 57) (2 ^ 23) s (first :: rest))
    (epoch : ∀ b ∈ rest, b.block.epoch = first.block.epoch) (start : first.seen.dropped = false) {x : AnyView} {parent : Parent}
    (keep : LoadedKeep first.block.block.abs.message.slot.toNat x.view)
    (loaded : ImportFrom Config.mainnet s x parent.root) (parentIs : s.state.slot = u64 parent.slot)
    (order : x.view.abs.slot ≤ first.block.block.abs.message.slot ∨ x.forked = s) {load : Loader}
    (loads : Loads Config.mainnet (2 ^ 57) (2 ^ 23) load) :
    Corr (importSegment 501248#u64 cache load (mainnetSpec others) x.state parent ((first :: rest).map (·.code)))
      (specImports Config.mainnet 501248#u64 ((first :: rest).map (·.block)) s)
      (SegmentAccepts Config.mainnet (lastOf parent (first :: rest)))
      (ImportRejects Config.mainnet 501248#u64 s (first :: rest)) :=
  lighthouse_segment ⟨h64, specFits_mainnet others⟩ configReady_mainnet cache held first rest needs epoch
    start keep loaded parentIs order loads

/-- **A segment of many epochs on mainnet.** -/
theorem lighthouse_segment_epochs_mainnet (h64 : System.Platform.numBits = 64) (others : types.core.chain_spec.ChainSpec)
    (cache : Option BuildersCache) {parent : Parent} {x : AnyView} (start : Imported Config.mainnet parent x)
    (nonzero : NotEmpty (root parent.root)) (blocks : List SyncBlock)
    (needs : SegmentNeeds Config.mainnet 501248#u64 (2 ^ 57) (2 ^ 23) x.forked blocks) {load : Loader}
    (loads : Loads Config.mainnet (2 ^ 57) (2 ^ 23) load) :
    Corr (importEpochs 501248#u64 cache load (mainnetSpec others) x.state parent (blocks.map (·.code)))
      (specImports Config.mainnet 501248#u64 (blocks.map (·.block)) x.forked)
      (SegmentAccepts Config.mainnet (lastOf parent blocks))
      (ImportRejects Config.mainnet 501248#u64 x.forked blocks) :=
  lighthouse_segment_epochs ⟨h64, specFits_mainnet others⟩ configReady_mainnet cache start nonzero blocks
    needs loads

/-- **The segment that EIP-8560 refuses on mainnet.** -/
theorem lighthouse_segment_refused_mainnet (h64 : System.Platform.numBits = 64) (others : types.core.chain_spec.ChainSpec)
    (cache : Option BuildersCache) (load : Loader) (state : types.state.beacon_state.BeaconState) (parent : Parent)
    (blocks : List SyncBlock) (refused : ∃ b ∈ blocks, ¬ b.Allowed 501248#u64) :
    ∃ e, importSegment 501248#u64 cache load (mainnetSpec others) state parent (blocks.map (·.code)) = ok (.Err e, state) ∧
      (Linked Config.mainnet blocks → e = .attesterSlashingsDisabled) :=
  lighthouse_segment_refused ⟨h64, specFits_mainnet others⟩ 501248#u64 cache load state parent blocks refused

end LeanLh.Refines
