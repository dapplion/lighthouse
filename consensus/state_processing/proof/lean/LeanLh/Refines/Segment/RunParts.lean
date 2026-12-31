module

public import LeanLh.Refines.Segment.Filter
public import LeanLh.Refines.Segment.ImportLater

/-!
# The parts of a run

The run is one epoch of blocks of one fork, after the filter. `batch_or_reject`: the batch of all the signatures is good, or the spec
rejects a block. `after_batch`: the blocks one after the other, with no check of a signature.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Bulk LeanLh.Refines.Signatures lean_entry

variable {config : Config} {spec : types.core.chain_spec.ChainSpec} {budget scoreBound : Nat} {f : Live}
variable {disabledEpoch : types.core.slot_epoch.Epoch}

/-! ## The steps of the code -/

/-- The blocks of the batch for the code. -/
def codeBlocks (blocks : LiveBlocks f) : List RootedBlock := blocks.map fun b => (b.1, b.2.signed)

/-- The last block of the batch, whose slot the code takes for the state of the batch. -/
theorem last_block (first : B256 × BlockOf f) (rest : LiveBlocks f) : ∃ last ∈ first :: rest,
    blockSlotOf (((codeBlocks rest).map (·.2)).getLastD first.2.signed) = ok (blockSlot last.2.message) := by
  induction rest generalizing first with
  | nil => exact ⟨first, List.mem_cons_self, blockSlotOf_eq _⟩
  | cons b rest ih =>
    obtain ⟨last, inside, run⟩ := ih b
    refine ⟨last, List.mem_cons_of_mem _ inside, ?_⟩
    rw [← run]
    simp only [codeBlocks, List.map_cons, List.getLastD_cons]

/-- The first block of a run is in the batch. -/
theorem leftPairs_first {first : LiveBlock f} {rest : List (LiveBlock f)} (start : first.seen.dropped = false) :
    leftPairs (first :: rest) = first.pair :: leftPairs rest := by
  simp only [leftPairs, List.filter_cons, start, Bool.not_false, ↓reduceIte, List.map_cons]

section Steps

variable {cache : Option BuildersCache} {load : Loader} {x : AnyView} {parent : Parent} {n : Nat} {first : LiveBlock f}
  {rest : List (LiveBlock f)} (start : first.seen.dropped = false) {highest : types.core.slot_epoch.Slot}
  (last : blockSlotOf (((codeBlocks (leftPairs rest)).map (·.2)).getLastD first.block.signed) = ok highest)
include start last

theorem importLoaded_eq : importLoaded cache load spec n x.state parent (codes (first :: rest)) = (do
    let (made, state1) ← signature_state_cached cache x.state (knownRoot parent.slot x.view.slot parent.root) highest spec
    match made with
    | .Err e => ok (.Err (.signatureState e), state1)
    | .Ok signing => do
      let checked ← checkBlocks signing (codeBlocks (leftPairs (first :: rest))) spec
      match checked with
      | .Err e => ok (.Err (.signatures e), state1)
      | .Ok ctxts => importLater cache load spec (some state1) n state1 parent (withContexts (codes (first :: rest)) ctxts)) := by
  have read : types.state.beacon_state.BeaconState.slot x.state = ok x.view.slot := View.slot_state x.view
  have left : leftOf (codes (first :: rest)) = (first.root, first.block.signed) :: codeBlocks (leftPairs rest) := by
    rw [leftOf_codes, leftPairs_first start]; rfl
  have batch : codeBlocks (leftPairs (first :: rest)) = (first.root, first.block.signed) :: codeBlocks (leftPairs rest) := by
    rw [leftPairs_first start]; rfl
  rw [batch, importLoaded, left]
  simp only [last, read, lh]
  rfl

theorem importLoaded_signature_state_error {e} {state1 : types.state.beacon_state.BeaconState}
    (signing : signature_state_cached cache x.state (knownRoot parent.slot x.view.slot parent.root) highest spec = ok (.Err e, state1)) :
    importLoaded cache load spec n x.state parent (codes (first :: rest)) = ok (.Err (.signatureState e), state1) := by
  rw [importLoaded_eq start last, signing]
  simp only [lh]

variable {w state1 : types.state.beacon_state.BeaconState}
  (signing : signature_state_cached cache x.state (knownRoot parent.slot x.view.slot parent.root) highest spec = ok (.Ok w, state1))
include signing

theorem importLoaded_signatures_error {e} (checked : checkBlocks w (codeBlocks (leftPairs (first :: rest))) spec = ok (.Err e)) :
    importLoaded cache load spec n x.state parent (codes (first :: rest)) = ok (.Err (.signatures e), state1) := by
  rw [importLoaded_eq start last, signing]
  simp only [lh, checked]

theorem importLoaded_checked {ctxts} (checked : checkBlocks w (codeBlocks (leftPairs (first :: rest))) spec = ok (.Ok ctxts)) :
    importLoaded cache load spec n x.state parent (codes (first :: rest)) =
      importLater cache load spec (some state1) n state1 parent (withContexts (codes (first :: rest)) ctxts) := by
  rw [importLoaded_eq start last, signing]
  simp only [lh, checked]

end Steps

/-! ## The conditions, for blocks of one fork -/

/-- What `Linked` adds for a run of one epoch: one fork, at most 32 blocks, and slots that go up. -/
structure LiveRun (config : Config) (first : LiveBlock f) (rest : List (LiveBlock f)) : Prop where
  epoch : ∀ b ∈ first :: rest, computeEpochAtSlot Preset.mainnet b.block.abs.message.slot =
    computeEpochAtSlot Preset.mainnet first.block.abs.message.slot
  scheduled : config.consensusForkAtEpoch (computeEpochAtSlot Preset.mainnet first.block.abs.message.slot) = f.fork
  up : GoUp first.block.abs.message.slot rest
  few : (first :: rest).length ≤ 32
  lowest : ∀ b ∈ first :: rest, (blockSlot first.block.message).val ≤ (blockSlot b.block.message).val

theorem liveRun_of {first : LiveBlock f} {rest : List (LiveBlock f)}
    (linked : Linked config (first.sync :: rest.map (·.sync)))
    (epoch : ∀ b ∈ rest, computeEpochAtSlot Preset.mainnet b.block.abs.message.slot =
      computeEpochAtSlot Preset.mainnet first.block.abs.message.slot) : LiveRun config first rest := by
  have up : GoUp first.block.abs.message.slot rest := by
    have chain : ((first :: rest).map (·.sync)).IsChain LinkedTo := linked.chain
    have := (List.isChain_map (fun b : LiveBlock f => b.sync) (l := first :: rest)).mp chain
    exact (List.isChain_map (fun b : LiveBlock f => b.block.abs.message.slot) (l := first :: rest)).mpr
      (this.imp fun _ _ linked => linked.2)
  have epochs : ∀ b ∈ first :: rest, computeEpochAtSlot Preset.mainnet b.block.abs.message.slot =
      computeEpochAtSlot Preset.mainnet first.block.abs.message.slot := fun b member => by
    rcases List.mem_cons.mp member with rfl | member
    · rfl
    · exact epoch b member
  obtain ⟨low, after⟩ := chain_bounds first.block.abs.message.slot _ up ((first.block.abs.message.slot.toNat / 32 + 1) * 32) (by
    intro c member
    rw [← List.map_cons (f := fun b : LiveBlock f => b.block.abs.message.slot)] at member
    obtain ⟨b, inside, rfl⟩ := List.mem_map.mp member
    have := congrArg UInt64.toNat (epochs b inside)
    rw [slot_div, slot_div] at this
    omega)
  simp only [List.length_cons, List.length_map] at low
  refine ⟨epochs, linked.forks first.sync List.mem_cons_self, up, by simp only [List.length_cons]; omega, fun b member => ?_⟩
  rcases List.mem_cons.mp member with rfl | member
  · exact Nat.le_refl _
  · have := after _ (List.mem_map_of_mem (f := fun b : LiveBlock f => b.block.abs.message.slot) member)
    rw [block_slot_abs, block_slot_abs, u64_toNat, u64_toNat] at this
    exact Nat.le_of_lt this

/-- What the slots to a block need, the slots to another block of the epoch need too. -/
theorem SlotsNeeds.same_epoch {s : ForkedBeaconState Preset.mainnet} {a b : Consensus.Slot} (needs : SlotsNeeds config budget scoreBound s a)
    (epoch : computeEpochAtSlot Preset.mainnet b = computeEpochAtSlot Preset.mainnet a)
    (time : 1000 * s.state.genesisTime.toNat + b.toNat * config.SLOT_DURATION_MS.toNat < 2 ^ 64) :
    SlotsNeeds config budget scoreBound s b := by
  have number := congrArg UInt64.toNat epoch
  rw [slot_div, slot_div] at number
  have early := needs.early
  refine ⟨by omega, time, needs.few, fun m g u c altair ran one last before => needs.supplies m g u c altair ran one last ?_⟩
  omega

/-! ## The batch -/

/-- The states of the import after the slots. `u` is the state at the slot of the first block, and `w` the state of the batch. -/
structure RunStates (config : Config) (s : ForkedBeaconState Preset.mainnet) (first : LiveBlock f) (rest : List (LiveBlock f))
    (w u : View f) : Prop where
  walked : processSlotsAcross config .bls s first.block.abs.message.slot = .ok ⟨f.fork, u.abs⟩
  advanced : Advanced first.block.abs.message.slot ⟨f, u⟩
  pubkeys : f = .gloas → PubkeysBuilt u
  signer : SignReady w
  now : getCurrentEpoch w.abs = getCurrentEpoch u.abs
  sources : SameSources w.abs u.abs
  signs : ∀ b ∈ first :: rest, SignsLike config (w.forBlock b.block).abs { u.abs with slot := b.block.abs.message.slot }

/-- The first block gives what the batch needs of the state, for each block of its epoch. -/
theorem signNeeds_later {t1 : BeaconState Preset.mainnet f.fork} {first block : BlockOf f} (needs : SignNeeds config t1 first)
    (epoch : computeEpochAtSlot Preset.mainnet block.abs.message.slot = getCurrentEpoch t1) (shaped : BlockShaped block) :
    SignNeeds config { t1 with slot := block.abs.message.slot } block where
  body := shaped.body
  schedule := (congrArg config.consensusForkAtEpoch epoch).trans needs.schedule
  versionsOk := by
    have now : getCurrentEpoch ({ t1 with slot := block.abs.message.slot } : BeaconState Preset.mainnet f.fork) =
        getCurrentEpoch t1 := epoch
    have previous : getPreviousEpoch ({ t1 with slot := block.abs.message.slot } : BeaconState Preset.mainnet f.fork) =
        getPreviousEpoch t1 := by simp only [getPreviousEpoch, now]
    intro e after before
    exact needs.versionsOk e (previous ▸ after) (now ▸ before)
  syncKeys := needs.syncKeys
  roots := shaped.roots
  payloadRoots := shaped.payloadRoots

/-- Good signatures on the state of the spec are good on the state of the batch. -/
theorem SignedAt.early {w : View f} {t1 : BeaconState Preset.mainnet f.fork} {block : BlockOf f}
    (signs : SignsLike config (w.forBlock block).abs { t1 with slot := block.abs.message.slot })
    (signed : SignedAt config t1 block) : SignedEarly config w block :=
  ⟨(signs.block _).mpr signed.1, fun a listed => (signs.countable a).mpr (signed.2 a listed)⟩

/-- A fact of each block joins the facts of the pairs. -/
theorem forall₂_with {α β : Type} {R S : α → β → Prop} {xs : List α} {ys : List β} (all : List.Forall₂ R xs ys)
    (more : ∀ x ∈ xs, ∀ y, R x y → S x y) : List.Forall₂ S xs ys := by
  induction all with
  | nil => exact .nil
  | cons one _ ih =>
    exact .cons (more _ List.mem_cons_self _ one) (ih fun x member => more x (List.mem_cons_of_mem _ member))

theorem leftPairs_length (blocks : List (LiveBlock f)) : (leftPairs blocks).length ≤ blocks.length := by
  rw [leftPairs, List.length_map]; exact List.length_filter_le _ _

variable {s : ForkedBeaconState Preset.mainnet} {first : LiveBlock f} {rest : List (LiveBlock f)} {w u : View f}

theorem LiveRun.epoch_first (run : LiveRun config first rest) (states : RunStates config s first rest w u) :
    ∀ b ∈ first :: rest, computeEpochAtSlot Preset.mainnet b.block.abs.message.slot = getCurrentEpoch u.abs := fun b member => by
  rw [run.epoch b member, getCurrentEpoch, show u.abs.slot = first.block.abs.message.slot from states.advanced.slot]

/-- All the blocks of a run that the spec accepts have good signatures on the early state. -/
theorem run_signed {t : ForkedBeaconState Preset.mainnet} (run : LiveRun config first rest)
    (states : RunStates config s first rest w u)
    (needs : SegmentNeeds config disabledEpoch budget scoreBound s ((first :: rest).map (·.sync)))
    (versions : Signatures.VersionsOk config u.abs) (old : u.abs.finalizedCheckpoint.epoch ≤ getCurrentEpoch u.abs)
    (accepted : specBlocks config (anys (first :: rest)) s = .ok t) : ∀ b ∈ first :: rest, SignedAt config u.abs b.block := by
  have epoch1 := run.epoch_first states
  have early1 := needs.here.block.slots.early
  have early : ∀ b ∈ first :: rest, b.block.abs.message.slot.toNat < 2 ^ 61 := fun b member => by
    have number := congrArg UInt64.toNat (run.epoch b member)
    rw [slot_div, slot_div] at number
    have early1 : first.block.abs.message.slot.toNat < 2 ^ 61 := early1
    omega
  rw [show anys (first :: rest) = ⟨f, first.block⟩ :: anys rest from rfl, specBlocks] at accepted
  obtain ⟨after1, one, more⟩ := bind_ok_iff.mp accepted
  obtain ⟨signed1, inside1⟩ := accepted_step versions old early1 states.walked (.refl _) one
  intro b member
  rcases List.mem_cons.mp member with rfl | inRest
  · exact signed1
  · have pairs : (rest.map (·.pair)).map (fun p : B256 × BlockOf f => (⟨f, p.2⟩ : AnyBlock)) = anys rest := by
      rw [List.map_map]; rfl
    have all := accepted_signed versions old (rest.map (·.pair)) after1 inside1
      (fun p listed => by
        obtain ⟨c, inside, rfl⟩ := List.mem_map.mp listed
        exact epoch1 c (List.mem_cons_of_mem _ inside))
      (fun p listed => by
        obtain ⟨c, inside, rfl⟩ := List.mem_map.mp listed
        exact early c (List.mem_cons_of_mem _ inside)) (by rw [pairs]; exact more)
    exact all b.pair (List.mem_map_of_mem inRest)

/-- **The batch of all the signatures.** If it is good, each block can run with no check. If it is bad, the spec rejects a block. -/
theorem batch_or_reject (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) (held : ChainSpecState config s)
    (needs : SegmentNeeds config disabledEpoch budget scoreBound s ((first :: rest).map (·.sync))) (start : first.seen.dropped = false)
    (run : LiveRun config first rest) (states : RunStates config s first rest w u) :
    (∃ ctxts, checkBlocks w.state (codeBlocks (leftPairs (first :: rest))) spec = ok (.Ok ctxts) ∧
      List.Forall₂ (Batched config spec w u.abs) (leftPairs (first :: rest)) ctxts) ∨
    (∃ e err, checkBlocks w.state (codeBlocks (leftPairs (first :: rest))) spec = ok (.Err e) ∧
      specBlocks config (anys (first :: rest)) s = .error err) := by
  have here : AtBlock config budget scoreBound s first.block u :=
    ⟨held, needs.here.block.slots, states.walked, states.advanced, states.pubkeys, needs.here.block.formed _ states.walked⟩
  obtain ⟨v, -, sameV, ready1⟩ := here.caches setting ready
  have firstNeeds : SignNeeds config u.abs first.block := by rw [← sameV]; exact ready1.needs.sign
  have old : u.abs.finalizedCheckpoint.epoch ≤ getCurrentEpoch u.abs := by rw [← sameV]; exact ready1.finalized
  have epoch1 := run.epoch_first states
  have ofPairs : ∀ {P : B256 × BlockOf f → Prop}, (∀ b ∈ first :: rest, P b.pair) → ∀ p ∈ leftPairs (first :: rest), P p :=
    fun all p member => by
      obtain ⟨b, inside, rfl⟩ := mem_leftPairs member
      exact all b inside
  have batchNeeds : ∀ p ∈ leftPairs (first :: rest), EarlyNeeds config w p := ofPairs fun b member =>
    ⟨(epoch1 b member).trans states.now.symm, ((states.signs b member).needs b.block).mpr
      (signNeeds_later firstNeeds (epoch1 b member) (needs.shaped b.sync (List.mem_map_of_mem member))),
      needs.hashed b.sync (List.mem_map_of_mem member)⟩
  rcases checkBlocks_corr setting w states.signer (leftPairs (first :: rest)) (by rw [leftPairs_first start]; exact List.cons_ne_nil _ _)
      (Nat.le_trans (leftPairs_length _) run.few) batchNeeds with ⟨ctxts, checked, known, signed⟩ | ⟨e, checked, bad⟩
  · refine .inl ⟨ctxts, checked, forall₂_with known fun p member ctxt known => ?_⟩
    obtain ⟨b, inside, rfl⟩ := mem_leftPairs member
    exact ⟨epoch1 b inside, states.signs b inside, known, signed _ member⟩
  · cases result : specBlocks config (anys (first :: rest)) s with
    | error err => exact .inr ⟨e, err, checked, rfl⟩
    | ok t =>
      exact absurd (ofPairs fun b member => SignedAt.early (states.signs b member)
        (run_signed run states needs firstNeeds.versionsOk old result b member)) bad

/-! ## The blocks after the batch -/

/-- **The blocks one after the other, with no check of a signature.** `y` is the loaded state after the batch. -/
theorem after_batch (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) (cache : Option BuildersCache)
    (held : ChainSpecState config s) (needs : SegmentNeeds config disabledEpoch budget scoreBound s ((first :: rest).map (·.sync)))
    (start : first.seen.dropped = false) (run : LiveRun config first rest) (states : RunStates config s first rest w u) {load : Loader}
    (loads : Loads config budget scoreBound load) (n : Nat) {parent : Parent} {y : AnyView}
    (way : y.forked = ⟨f.fork, u.abs⟩ ∨ processSlotsAcross config .bls y.forked first.block.abs.message.slot = .ok ⟨f.fork, u.abs⟩)
    (later : ¬ (blockSlot first.block.message).val ≤ parent.slot.val)
    (between : ¬ (y.view.slot.val < parent.slot.val ∨ (blockSlot first.block.message).val < y.view.slot.val))
    (ran : importSlots cache parent.slot parent.root spec ((blockSlot first.block.message).val - y.view.slot.val) y.state =
      ok (.Ok (), u.state)) {ctxts} (batched : List.Forall₂ (Batched config spec w u.abs) (leftPairs (first :: rest)) ctxts) :
    Corr (importLater cache load spec (some y.state) n y.state parent (withContexts (codes (first :: rest)) ctxts))
      (specBlocks config (anys (first :: rest)) s) (SegmentAccepts config (lastOf parent ((first :: rest).map (·.sync))))
      (RejectsFrom config s (anys (first :: rest)) n) := by
  have here := needs.here
  have tail : ∀ ctxts', List.Forall₂ (Batched config spec w u.abs) (leftPairs rest) ctxts' → ∀ z, AfterBlock config u.abs first.block z →
      stateTransitionAcross config .bls (.constant true) s first.block.abs true = .ok z.abs →
      Tail config spec cache load rest (n + 1) (withContexts (codes rest) ctxts') first.block.parent z := fun ctxts' more z good accepted =>
    importLater_corr setting ready cache loads states.signer states.now states.sources rest ctxts' (n + 1) first.block.parent z more
      good.imported good.inside (by rw [(parent_abs first.block).1]; exact needs.nonzero first.sync List.mem_cons_self)
      (by rw [good.slot]; exact run.up) (fun c member => run.epoch_first states c (List.mem_cons_of_mem _ member))
      (needs.next (b := first.sync) ready held accepted)
  rw [leftPairs_first start] at batched
  cases batched with
  | @cons _ ctxt _ ctxts' one more =>
  have known : ∀ {stored}, first.seen.stored = some stored → ∃ z : View f, stored = z.state ∧
      stateTransitionAcross config .bls (.constant true) s first.block.abs true = .ok z.abs ∧
        AfterBlock config u.abs first.block z := fun found =>
    known_step ready held here.block (fun u' slots => by cases states.walked.symm.trans slots; exact .refl _) (here.stored _ found)
      (needs.hashed first.sync List.mem_cons_self)
  cases seen : first.seen with
  | atFilter stored => rw [seen] at start; exact nomatch start
  | atImport stored =>
    rw [(withContexts_known (rest := rest) (.inl seen)).1]
    exact known_join (known (by rw [seen]; rfl)) (tail ctxts' more)
  | forEnvelope stored =>
    rw [(withContexts_known (rest := rest) (.inr seen)).1]
    exact known_join (known (by rw [seen]; rfl)) (tail ctxts' more)
  | no =>
    rw [(withContexts_fresh (rest := rest) seen).2]
    exact fresh_join (loaded := some y.state) rfl (import_step (b := first.pair) setting ready cache held here.block states.walked
      states.advanced states.pubkeys way later between ran states.signer states.now states.sources (.refl _) one) (tail ctxts' more)

end LeanLh.Refines
