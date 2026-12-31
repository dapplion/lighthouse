module

public import LeanLh.Refines.Segment.Run

/-!
# The epochs of a segment

`splitEpochs_corr`: the loop of `process_chain_segment` cuts a linked segment into runs, each of one epoch. `importRuns_corr`: the runs one
after the other are the fold of the spec. The state after a run is again a good start, so this is an induction with `run_corr`.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Bulk LeanLh.Refines.Signatures lean_entry

variable {config : Config} {spec : types.core.chain_spec.ChainSpec} {budget scoreBound : Nat} {f : Live}
variable {disabledEpoch : types.core.slot_epoch.Epoch}

/-! ## The cut -/

theorem blockEpochOf_eq (b : SyncBlock) : blockEpochOf b.code.1.2 = ok (toU64 b.block.epoch) := by
  show blockEpochOf b.block.block.signed = _
  rw [blockEpochOf, blockSlotOf_eq, bind_ok, AnyBlock.epoch, block_slot_abs]
  exact slot_epoch_eq _

/-- All the blocks are of one epoch. -/
abbrev OneEpoch (run : List SyncBlock) : Prop := ∀ b ∈ run, ∀ c ∈ run, b.block.epoch = c.block.epoch

/-- The code of a list of runs. -/
abbrev runCodes (runs : List (List SyncBlock)) : List (List (RootedBlock × Seen)) := runs.map fun run => run.map (·.code)

theorem splitEpochs_corr (blocks : List SyncBlock) : blocks.IsChain LinkedTo →
    ∃ runs : List (List SyncBlock), splitEpochs (blocks.map (·.code)) = ok (runCodes runs) ∧ runs.flatten = blocks ∧
      ∀ run ∈ runs, run ≠ [] ∧ OneEpoch run := by
  induction blocks with
  | nil => exact fun _ => ⟨[], rfl, rfl, fun _ member => nomatch member⟩
  | cons b rest ih =>
    intro chain
    obtain ⟨runs, run_, whole, all⟩ := ih chain.tail
    cases rest with
    | nil =>
      refine ⟨[[b]], by simp only [List.map_cons, List.map_nil, splitEpochs, bind_ok], rfl, fun run member => ?_⟩
      obtain rfl := List.mem_singleton.mp member
      exact ⟨List.cons_ne_nil _ _, fun c inC d inD => by rw [List.mem_singleton.mp inC, List.mem_singleton.mp inD]⟩
    | cons c rest =>
      have code : splitEpochs ((b :: c :: rest).map (·.code)) =
          if (toU64 c.block.epoch).val > (toU64 b.block.epoch).val then ok ([b.code] :: runCodes runs) else
            ok (joinFirst b.code (runCodes runs)) := by
        rw [List.map_cons, splitEpochs, run_]
        simp only [bind_ok, List.map_cons, blockEpochOf_eq]
      rw [code, toU64_val, toU64_val]
      by_cases next : c.block.epoch.toNat > b.block.epoch.toNat
      · refine ⟨[b] :: runs, by rw [ite_eq_left next]; rfl, by rw [List.flatten_cons, whole]; rfl, fun run member => ?_⟩
        rcases List.mem_cons.mp member with rfl | member
        · exact ⟨List.cons_ne_nil _ _, fun c inC d inD => by rw [List.mem_singleton.mp inC, List.mem_singleton.mp inD]⟩
        · exact all run member
      · -- The slots go up, so the epoch is the same.
        have same : c.block.epoch = b.block.epoch := by
          have up := UInt64.lt_iff_toNat_lt.mp (List.isChain_cons_cons.mp chain).1.2
          simp only [AnyBlock.epoch, slot_div] at next
          exact UInt64.toNat_inj.mp (by simp only [AnyBlock.epoch, slot_div]; omega)
        cases runs with
        | nil => exact nomatch whole
        | cons run runs =>
          obtain ⟨some_, one⟩ := all run List.mem_cons_self
          cases run with
          | nil => exact absurd rfl some_
          | cons d run =>
            obtain ⟨rfl, -⟩ := List.cons.inj (show d :: (run ++ runs.flatten) = c :: rest from whole)
            refine ⟨(b :: d :: run) :: runs, by rw [ite_eq_right next]; rfl, by rw [← whole]; rfl, fun r member => ?_⟩
            rcases List.mem_cons.mp member with rfl | member
            · have toD : ∀ e ∈ b :: d :: run, e.block.epoch = d.block.epoch := fun e inE => by
                rcases List.mem_cons.mp inE with rfl | inE
                · exact same.symm
                · exact one e inE d List.mem_cons_self
              exact ⟨List.cons_ne_nil _ _, fun e inE g inG => (toD e inE).trans (toD g inG).symm⟩
            · exact all r (List.mem_cons_of_mem _ member)

/-! ## The spec on two lists -/

theorem specBlocks_append {a b : List AnyBlock} : ∀ {s t : ForkedBeaconState Preset.mainnet}, specBlocks config a s = .ok t →
    specBlocks config (a ++ b) s = specBlocks config b t := by
  induction a with
  | nil => intro s t accepted; cases accepted; rfl
  | cons c a ih =>
    intro s t accepted
    rw [specBlocks] at accepted
    obtain ⟨after, one, more⟩ := bind_ok_iff.mp accepted
    rw [List.cons_append, specBlocks_cons one]
    exact ih more

theorem specBlocks_append_error {a b : List AnyBlock} : ∀ {s : ForkedBeaconState Preset.mainnet} {err}, specBlocks config a s = .error err →
    specBlocks config (a ++ b) s = .error err := by
  induction a with
  | nil => intro s err rejected; exact nomatch rejected
  | cons c a ih =>
    intro s err rejected
    cases one : stateTransitionAcross config .bls (.constant true) s c.block.abs true with
    | ok after =>
      rw [specBlocks_cons one] at rejected
      rw [List.cons_append, specBlocks_cons one]
      exact ih rejected
    | error e =>
      rw [specBlocks_error one] at rejected
      rw [List.cons_append, specBlocks_error one]
      exact rejected

/-- The first bad block of the first list is the first bad one of both. -/
theorem StopsAt.left {a : List AnyBlock} (b : List AnyBlock) {s : ForkedBeaconState Preset.mainnet} {j : Nat} (stops : StopsAt config s a j) :
    StopsAt config s (a ++ b) j := by
  obtain ⟨⟨t, good⟩, err, bad⟩ := stops
  have inside : j + 1 ≤ a.length := by
    by_contra out
    rw [List.take_of_length_le (by omega)] at good bad
    cases good.symm.trans bad
  exact ⟨⟨t, by rw [List.take_append_of_le_length (by omega)]; exact good⟩, err, by
    rw [List.take_append_of_le_length inside]; exact bad⟩

theorem StopsAt.right {a b : List AnyBlock} {s t : ForkedBeaconState Preset.mainnet} (accepted : specBlocks config a s = .ok t) {j : Nat}
    (stops : StopsAt config t b j) : StopsAt config s (a ++ b) (a.length + j) := by
  obtain ⟨⟨u, good⟩, err, bad⟩ := stops
  exact ⟨⟨u, by rw [List.take_length_add_append, specBlocks_append accepted]; exact good⟩, err, by
    rw [Nat.add_assoc, List.take_length_add_append, specBlocks_append accepted]; exact bad⟩

theorem StoppedFrom.left {a : List AnyBlock} (b : List AnyBlock) {s : ForkedBeaconState Preset.mainnet} {n : Nat} {e : SegmentError}
    (stopped : StoppedFrom config s a n e) : StoppedFrom config s (a ++ b) n e := by
  cases e with
  | block imported e =>
    obtain ⟨j, rfl, stops⟩ := stopped
    exact ⟨j, rfl, stops.left b⟩
  | attesterSlashingsDisabled => exact stopped
  | _ => trivial

theorem StoppedFrom.right {a b : List AnyBlock} {s t : ForkedBeaconState Preset.mainnet} (accepted : specBlocks config a s = .ok t) {n : Nat}
    {e : SegmentError} (stopped : StoppedFrom config t b (n + a.length) e) : StoppedFrom config s (a ++ b) n e := by
  cases e with
  | block imported e =>
    obtain ⟨j, rfl, stops⟩ := stopped
    exact ⟨a.length + j, by omega, stops.right accepted⟩
  | attesterSlashingsDisabled => exact stopped
  | _ => trivial

/-! ## The conditions on two lists -/

theorem SegmentNeeds.left {s : ForkedBeaconState Preset.mainnet} {a b : List SyncBlock}
    (needs : SegmentNeeds config disabledEpoch budget scoreBound s (a ++ b)) : SegmentNeeds config disabledEpoch budget scoreBound s a where
  hashed c member := needs.hashed c (List.mem_append_left _ member)
  shaped c member := needs.shaped c (List.mem_append_left _ member)
  nonzero c member := needs.nonzero c (List.mem_append_left _ member)
  time c member := needs.time c (List.mem_append_left _ member)
  steps before c rest t split reached := needs.steps before c (rest ++ b) t (by rw [split, List.append_assoc]; rfl) reached

theorem SegmentNeeds.right (ready : ConfigReady config budget scoreBound) {b : List SyncBlock} (a : List SyncBlock) :
    ∀ {s t : ForkedBeaconState Preset.mainnet}, ChainSpecState config s → SegmentNeeds config disabledEpoch budget scoreBound s (a ++ b) →
      specBlocks config (a.map (·.block)) s = .ok t → SegmentNeeds config disabledEpoch budget scoreBound t b := by
  induction a with
  | nil => intro s t _ needs accepted; cases accepted; exact needs
  | cons c a ih =>
    intro s t held needs accepted
    rw [List.map_cons, specBlocks] at accepted
    obtain ⟨after, one, more⟩ := bind_ok_iff.mp accepted
    have needs : SegmentNeeds config disabledEpoch budget scoreBound s (c :: (a ++ b)) := needs
    exact ih (after_accept ready held needs.here.block one).1 (needs.next ready held one) more

theorem Linked.left {a b : List SyncBlock} (linked : Linked config (a ++ b)) : Linked config a :=
  ⟨fun c member => linked.forks c (List.mem_append_left _ member), (List.isChain_append.mp linked.chain).1⟩

theorem Linked.right {a b : List SyncBlock} (linked : Linked config (a ++ b)) : Linked config b :=
  ⟨fun c member => linked.forks c (List.mem_append_right _ member), (List.isChain_append.mp linked.chain).2.1⟩

theorem lastOf_append (a b : List SyncBlock) : ∀ parent, lastOf parent (a ++ b) = lastOf (lastOf parent a) b := by
  induction a with
  | nil => exact fun _ => rfl
  | cons c a ih => exact fun parent => ih _

theorem lastOf_nonzero (blocks : List SyncBlock) : ∀ {parent : Parent}, NotEmpty (root parent.root) →
    (∀ b ∈ blocks, NotEmpty b.block.block.abs.message.stateRoot) → NotEmpty (root (lastOf parent blocks).root) := by
  induction blocks with
  | nil => exact fun nonzero _ => nonzero
  | cons b rest ih =>
    exact fun _ all => ih (by rw [(parent_abs b.block.block).1]; exact all b List.mem_cons_self) fun c member =>
      all c (List.mem_cons_of_mem _ member)

/-- What the loop reads of the last block of a run. -/
theorem parentOf_last (run : List SyncBlock) : ∀ parent : Parent,
    nextParent parent (run.map (·.code)) = ok (lastOf parent run) := by
  induction run with
  | nil => exact fun _ => rfl
  | cons b rest ih =>
    intro parent
    cases rest with
    | nil => exact parentOf_eq b.block.block
    | cons c rest =>
      have := ih b.block.block.parent
      simp only [nextParent, List.map_cons, List.getLast?_cons_cons] at this ⊢
      simp only [List.getLast?_cons] at this ⊢
      exact this

/-! ## The runs -/

/-- **A run from the store.** `x` is the state right after the block `parent`. -/
theorem importRun_corr (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) (cache : Option BuildersCache)
    {load : Loader} (loads : Loads config budget scoreBound load) (run : List SyncBlock) :
    ∀ (n : Nat) (parent : Parent) (x : AnyView), Imported config parent x → NotEmpty (root parent.root) → Linked config run → OneEpoch run →
      SegmentNeeds config disabledEpoch budget scoreBound x.forked run →
      Corr (importRun cache load spec n x.state parent (run.map (·.code))) (specBlocks config (run.map (·.block)) x.forked)
        (SegmentAccepts config (lastOf parent run)) (RejectsFrom config x.forked (run.map (·.block)) n) := by
  induction run with
  | nil => exact fun _ _ x start _ _ _ _ => .inl ⟨_, _, rfl, rfl, x, rfl, rfl, start⟩
  | cons b rest ih =>
    intro n parent x start nonzero linked one needs
    have here := needs.here
    -- A block that the filter leaves: the state comes from the store.
    have go : b.seen.dropped = false → Corr (do
          let slot ← blockSlotOf b.code.1.2
          let loaded ← load parent slot x.state
          importLoaded cache load spec n loaded parent ((b :: rest).map (·.code)))
        (specBlocks config ((b :: rest).map (·.block)) x.forked) (SegmentAccepts config (lastOf parent (b :: rest)))
        (RejectsFrom config x.forked ((b :: rest).map (·.block)) n) := fun left => by
      have at_slot := block_slot_abs b.block.block
      have size : b.block.block.abs.message.slot.toNat = (blockSlot b.block.block.message).val := by rw [at_slot, u64_toNat]
      obtain ⟨y, loadedAs, loaded, keep, order⟩ := loads parent x (blockSlot b.block.block.message) start (not_empty_val nonzero)
        (by rw [← at_slot]; exact here.block.slots)
      have read : blockSlotOf b.code.1.2 = ok (blockSlot b.block.block.message) := blockSlotOf_eq _
      rw [read, bind_ok, loadedAs, bind_ok]
      refine run_corr setting ready cache start.spec needs left linked (fun c member => one c (List.mem_cons_of_mem _ member) b
        List.mem_cons_self) (by rw [size]; exact keep) loaded start.slot (order.imp_left fun le => ?_) loads n
      rw [UInt64.le_iff_toNat_le, View.abs_slot, u64_toNat, size]
      exact le
    have code : b.seen.dropped = false → importRun cache load spec n x.state parent ((b :: rest).map (·.code)) = (do
        let slot ← blockSlotOf b.code.1.2
        let loaded ← load parent slot x.state
        importLoaded cache load spec n loaded parent ((b :: rest).map (·.code))) := fun left => by
      cases seen : b.seen with
      | no => simp only [List.map_cons, SyncBlock.code, seen, importRun]
      | atImport stored => simp only [List.map_cons, SyncBlock.code, seen, importRun]
      | forEnvelope stored => simp only [List.map_cons, SyncBlock.code, seen, importRun]
      | atFilter stored => rw [seen] at left; exact nomatch left
    cases seen : b.seen with
    | no => rw [code (by rw [seen]; rfl)]; exact go (by rw [seen]; rfl)
    | atImport stored => rw [code (by rw [seen]; rfl)]; exact go (by rw [seen]; rfl)
    | forEnvelope stored => rw [code (by rw [seen]; rfl)]; exact go (by rw [seen]; rfl)
    | atFilter stored =>
      -- The filter has dropped the block: its state is in the store.
      obtain ⟨z, rfl, accepted, keep⟩ := (here.stored stored (by rw [seen]; rfl)).accepted (needs.hashed b List.mem_cons_self)
      have code : importRun cache load spec n x.state parent ((b :: rest).map (·.code)) =
          importRun cache load spec (n + 1) z.state b.block.block.parent (rest.map (·.code)) := by
        simp only [List.map_cons, SyncBlock.code, seen, importRun, parentOf_eq, bind_ok]
      obtain ⟨hashed, slot⟩ := stateRoot_of_accept accepted
      have next : Imported config b.block.block.parent ⟨b.block.live, z⟩ :=
        ⟨keep, (after_accept ready start.spec here.block accepted).1, slot.trans (parent_abs b.block.block).2.symm, by
          rw [(parent_abs b.block.block).1]; exact hashed⟩
      rw [code, List.map_cons, specBlocks_cons accepted]
      rcases ih (n + 1) b.block.block.parent ⟨b.block.live, z⟩ next
          (by rw [(parent_abs b.block.block).1]; exact needs.nonzero b List.mem_cons_self) (Linked.right (a := [b]) linked)
          (fun c inC d inD => one c (List.mem_cons_of_mem _ inC) d (List.mem_cons_of_mem _ inD)) (needs.next ready start.spec accepted) with
        good | ⟨r, err, run, rejected, e, stopped, facts⟩
      · exact .inl good
      · exact .inr ⟨r, err, run, rejected, e, stopped, facts.next accepted⟩

/-- **The runs one after the other.** -/
theorem importRuns_corr (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) (cache : Option BuildersCache)
    {load : Loader} (loads : Loads config budget scoreBound load) (runs : List (List SyncBlock)) :
    ∀ (n : Nat) (parent : Parent) (x : AnyView), Imported config parent x → NotEmpty (root parent.root) → Linked config runs.flatten →
      (∀ run ∈ runs, OneEpoch run) → SegmentNeeds config disabledEpoch budget scoreBound x.forked runs.flatten →
      Corr (importRuns cache load spec n x.state parent (runCodes runs)) (specBlocks config (runs.flatten.map (·.block)) x.forked)
        (SegmentAccepts config (lastOf parent runs.flatten)) (RejectsFrom config x.forked (runs.flatten.map (·.block)) n) := by
  induction runs with
  | nil => exact fun _ _ x start _ _ _ _ => .inl ⟨_, _, rfl, rfl, x, rfl, rfl, start⟩
  | cons run runs ih =>
    intro n parent x start nonzero linked one needs
    rw [List.flatten_cons] at linked needs ⊢
    rw [List.map_append]
    rcases importRun_corr setting ready cache loads run n parent x start nonzero linked.left (one run List.mem_cons_self) needs.left with
      ⟨_, t, code, accepted, w, rfl, rfl, next⟩ | ⟨⟨r, after⟩, err, code, rejected, e, stopped, facts⟩
    · have whole : importRuns cache load spec n x.state parent (runCodes (run :: runs)) =
          importRuns cache load spec (n + run.length) w.state (lastOf parent run) (runCodes runs) := by
        rw [runCodes, List.map_cons, importRuns, code]
        simp only [bind_ok, lh]
        rw [parentOf_last run parent, bind_ok, List.length_map]
      rw [whole, specBlocks_append accepted, lastOf_append]
      rcases ih (n + run.length) (lastOf parent run) w next
          (lastOf_nonzero run nonzero fun b member => needs.nonzero b (List.mem_append_left _ member)) linked.right
          (fun r member => one r (List.mem_cons_of_mem _ member)) (needs.right ready run start.spec accepted) with
        good | ⟨r, err, code, rejected, e, stopped, facts⟩
      · exact .inl good
      · exact .inr ⟨r, err, code, rejected, e, stopped, .right accepted (by rw [List.length_map]; exact facts)⟩
    · dsimp only at stopped
      subst stopped
      refine .inr ⟨(.Err e, after), err, ?_, specBlocks_append_error rejected, e, rfl, facts.left _⟩
      rw [runCodes, List.map_cons, importRuns, code]
      simp only [bind_ok, lh]

end LeanLh.Refines
