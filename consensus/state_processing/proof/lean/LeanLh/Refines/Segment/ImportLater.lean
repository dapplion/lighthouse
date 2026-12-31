module

public import LeanLh.Refines.Segment.ImportStep

/-!
# The blocks of the run one after the other

`importLater_corr`: from a good state of the epoch, the import of the other blocks is the fold of the spec. A block that the node has
already changes nothing: its state in the store is the one that the spec reaches. If a block is bad, the import stops at the first one that
the spec rejects, and the blocks before it stay imported.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Bulk LeanLh.Refines.Signatures lean_entry

variable {config : Config} {spec : types.core.chain_spec.ChainSpec} {budget scoreBound : Nat} {f : Live}
variable {disabledEpoch : types.core.slot_epoch.Epoch}

/-! ## The contexts of the batch -/

section Contexts

variable {b : LiveBlock f} {rest : List (LiveBlock f)} {ctxts : List state_processing.consensus_context.ConsensusContext}

theorem withContexts_dropped {stored} (seen : b.seen = .atFilter stored) :
    withContexts (codes (b :: rest)) ctxts = .known b.block.signed stored :: withContexts (codes rest) ctxts ∧
      leftPairs (b :: rest) = leftPairs rest := by
  obtain ⟨r, block, seen'⟩ := b
  obtain rfl : seen' = _ := seen
  exact ⟨rfl, rfl⟩

theorem withContexts_known {stored} (seen : b.seen = .atImport stored ∨ b.seen = .forEnvelope stored) :
    withContexts (codes (b :: rest)) ctxts = .known b.block.signed stored :: withContexts (codes rest) ctxts.tail ∧
      leftPairs (b :: rest) = b.pair :: leftPairs rest := by
  obtain ⟨r, block, seen'⟩ := b
  rcases seen with seen | seen <;> obtain rfl : seen' = _ := seen <;> exact ⟨rfl, rfl⟩

theorem withContexts_fresh (seen : b.seen = .no) : leftPairs (b :: rest) = b.pair :: leftPairs rest ∧ ∀ ctxt,
    withContexts (codes (b :: rest)) (ctxt :: ctxts) = .fresh b.block.signed ctxt :: withContexts (codes rest) ctxts := by
  obtain ⟨r, block, seen'⟩ := b
  obtain rfl : seen' = _ := seen
  exact ⟨rfl, fun _ => rfl⟩

end Contexts

/-! ## One block, and then the others -/

section Join

variable {cache : Option BuildersCache} {load : Loader} {s : ForkedBeaconState Preset.mainnet} {t1 : BeaconState Preset.mainnet f.fork}
  {b : LiveBlock f} {rest : List (LiveBlock f)} {n : Nat} {later : List Later}

theorem lastOf_cons (parent : Parent) : lastOf parent ((b :: rest).map (·.sync)) = lastOf b.block.parent (rest.map (·.sync)) := rfl

/-- What a good block leaves to prove. -/
abbrev Tail (config : Config) (spec : types.core.chain_spec.ChainSpec) (cache : Option BuildersCache) (load : Loader)
    (rest : List (LiveBlock f)) (n : Nat) (later : List Later) (parent : Parent) (z : View f) : Prop :=
  Corr (importLater cache load spec none n z.state parent later) (specBlocks config (anys rest) ⟨f.fork, z.abs⟩)
    (SegmentAccepts config (lastOf parent (rest.map (·.sync)))) (RejectsFrom config ⟨f.fork, z.abs⟩ (anys rest) n)

theorem Tail.join {z : View f} (accepted : stateTransitionAcross config .bls (.constant true) s b.block.abs true = .ok z.abs)
    {run : Result (core.result.Result Unit SegmentError × types.state.beacon_state.BeaconState)} (parent : Parent)
    (same : run = importLater cache load spec none (n + 1) z.state b.block.parent later)
    (tail : Tail config spec cache load rest (n + 1) later b.block.parent z) :
    Corr run (specBlocks config (anys (b :: rest)) s) (SegmentAccepts config (lastOf parent ((b :: rest).map (·.sync))))
      (RejectsFrom config s (anys (b :: rest)) n) := by
  rw [same, show anys (b :: rest) = ⟨f, b.block⟩ :: anys rest from rfl, specBlocks_cons (b := ⟨f, b.block⟩) accepted]
  rcases tail with good | ⟨r, err, code, rejected, e, stopped, facts⟩
  · exact .inl good
  · exact .inr ⟨r, err, code, rejected, e, stopped, facts.next (b := ⟨f, b.block⟩) accepted⟩

/-- A block to import. `y` is the state that it starts from. -/
theorem fresh_join {loaded : Option types.state.beacon_state.BeaconState} {state y : types.state.beacon_state.BeaconState} {parent : Parent}
    (taken : takeLoaded load loaded parent (blockSlot b.block.message) state = ok y)
    {ctxt : state_processing.consensus_context.ConsensusContext}
    (step : Corr (importVerified cache y parent.slot parent.root b.block.signed ctxt spec)
      (stateTransitionAcross config .bls (.constant true) s b.block.abs true) (StepAccepts config t1 b.block) (fun r => ∃ e, r.1 = .Err e))
    (tail : ∀ z, AfterBlock config t1 b.block z → stateTransitionAcross config .bls (.constant true) s b.block.abs true = .ok z.abs →
      Tail config spec cache load rest (n + 1) later b.block.parent z) :
    Corr (importLater cache load spec loaded n state parent (.fresh b.block.signed ctxt :: later)) (specBlocks config (anys (b :: rest)) s)
      (SegmentAccepts config (lastOf parent ((b :: rest).map (·.sync)))) (RejectsFrom config s (anys (b :: rest)) n) := by
  rcases step with ⟨_, t, run, accepted, z, rfl, rfl, good⟩ | ⟨⟨r, after⟩, err, run, rejected, e, stopped⟩
  · exact Tail.join accepted parent (by simp only [importLater, blockSlotOf_eq, taken, run, parentOf_eq, lh]) (tail z good accepted)
  · dsimp only at stopped
    subst stopped
    exact .inr ⟨(.Err (.block n e), after), err, by simp only [importLater, blockSlotOf_eq, taken, run, lh],
      specBlocks_error (b := ⟨f, b.block⟩) rejected, _, rfl, 0, rfl, .here (b := ⟨f, b.block⟩) rejected⟩

/-- A block that the node has already. -/
theorem known_join {loaded : Option types.state.beacon_state.BeaconState} {state stored : types.state.beacon_state.BeaconState}
    {parent : Parent} (step : ∃ z : View f, stored = z.state ∧
      stateTransitionAcross config .bls (.constant true) s b.block.abs true = .ok z.abs ∧ AfterBlock config t1 b.block z)
    (tail : ∀ z, AfterBlock config t1 b.block z → stateTransitionAcross config .bls (.constant true) s b.block.abs true = .ok z.abs →
      Tail config spec cache load rest (n + 1) later b.block.parent z) :
    Corr (importLater cache load spec loaded n state parent (.known b.block.signed stored :: later)) (specBlocks config (anys (b :: rest)) s)
      (SegmentAccepts config (lastOf parent ((b :: rest).map (·.sync)))) (RejectsFrom config s (anys (b :: rest)) n) := by
  obtain ⟨z, rfl, accepted, good⟩ := step
  exact Tail.join accepted parent (by simp only [importLater, parentOf_eq, lh]) (tail z good accepted)

end Join

/-! ## The other blocks -/

/-- The slots go up, from the one of the state on. -/
abbrev GoUp (slot : Consensus.Slot) (blocks : List (LiveBlock f)) : Prop :=
  (slot :: blocks.map fun b => b.block.abs.message.slot).IsChain (· < ·)

/-- **The later blocks.** `x` is the state after the block `parent`. -/
theorem importLater_corr (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) (cache : Option BuildersCache)
    {load : Loader} (loads : Loads config budget scoreBound load) {w : View f} (signer : SignReady w)
    {t1 : BeaconState Preset.mainnet f.fork} (now : getCurrentEpoch w.abs = getCurrentEpoch t1) (sources : SameSources w.abs t1)
    (blocks : List (LiveBlock f)) :
    ∀ (ctxts : List state_processing.consensus_context.ConsensusContext) (n : Nat) (parent : Parent) (x : View f),
      List.Forall₂ (Batched config spec w t1) (leftPairs blocks) ctxts →
      Imported config parent ⟨f, x⟩ → InsideEpoch t1 x.abs → NotEmpty (root parent.root) → GoUp x.abs.slot blocks →
      (∀ b ∈ blocks, computeEpochAtSlot Preset.mainnet b.block.abs.message.slot = getCurrentEpoch t1) →
      SegmentNeeds config disabledEpoch budget scoreBound ⟨f.fork, x.abs⟩ (blocks.map (·.sync)) →
      Tail config spec cache load blocks n (withContexts (codes blocks) ctxts) parent x := by
  induction blocks with
  | nil => exact fun _ _ _ x _ start _ _ _ _ _ => .inl ⟨_, _, rfl, rfl, ⟨f, x⟩, rfl, rfl, start⟩
  | cons b rest ih =>
    intro ctxts n parent x batched start inside nonzero up epochs needs
    have here := needs.here
    obtain ⟨later, up'⟩ := List.isChain_cons_cons.mp up
    have tail : ∀ ctxts', List.Forall₂ (Batched config spec w t1) (leftPairs rest) ctxts' → ∀ z, AfterBlock config t1 b.block z →
        stateTransitionAcross config .bls (.constant true) ⟨f.fork, x.abs⟩ b.block.abs true = .ok z.abs →
        Tail config spec cache load rest (n + 1) (withContexts (codes rest) ctxts') b.block.parent z := fun ctxts' more z good accepted =>
      ih ctxts' (n + 1) b.block.parent z more good.imported good.inside
        (by rw [(parent_abs b.block).1]; exact needs.nonzero b.sync List.mem_cons_self) (by rw [GoUp, good.slot]; exact up')
        (fun c member => epochs c (List.mem_cons_of_mem _ member)) (needs.next (b := b.sync) ready start.spec accepted)
    have known : ∀ {stored}, b.seen.stored = some stored → ∃ z : View f, stored = z.state ∧
        stateTransitionAcross config .bls (.constant true) ⟨f.fork, x.abs⟩ b.block.abs true = .ok z.abs ∧
          AfterBlock config t1 b.block z := fun found =>
      known_step ready start.spec here.block (fun u slots => by
        obtain ⟨u', same, -, moved⟩ := InsideEpoch.of_across ((epochs b List.mem_cons_self).trans inside.epoch.symm) slots
        obtain rfl : u = u' := eq_of_heq (ForkedBeaconState.mk.inj same).2
        exact inside.trans moved) (here.stored _ found) (needs.hashed b.sync List.mem_cons_self)
    cases seen : b.seen with
    | atFilter stored =>
      obtain ⟨code, left⟩ := withContexts_dropped (rest := rest) (ctxts := ctxts) seen
      rw [left] at batched
      rw [code]
      exact known_join (known (by rw [seen]; rfl)) (tail ctxts batched)
    | atImport stored =>
      obtain ⟨code, left⟩ := withContexts_known (rest := rest) (ctxts := ctxts) (.inl seen)
      rw [left] at batched
      rw [code]
      cases batched with
      | cons one more => exact known_join (known (by rw [seen]; rfl)) (tail _ more)
    | forEnvelope stored =>
      obtain ⟨code, left⟩ := withContexts_known (rest := rest) (ctxts := ctxts) (.inr seen)
      rw [left] at batched
      rw [code]
      cases batched with
      | cons one more => exact known_join (known (by rw [seen]; rfl)) (tail _ more)
    | no =>
      rw [(withContexts_fresh (ctxts := ctxts) seen).1] at batched
      cases batched with
      | @cons _ ctxt _ ctxts' one more =>
        rw [(withContexts_fresh (rest := rest) seen).2]
        obtain ⟨y, loadedAs, step⟩ := later_step (b := b.pair) setting ready cache loads signer now sources start inside nonzero here.block
          later one
        exact fresh_join (loaded := none) loadedAs step (tail ctxts' more)

end LeanLh.Refines
