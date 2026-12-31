module

public import LeanLh.Refines.Final.Import
public import LeanLh.Refines.Final.Chain

/-!
# A chain of imports

`lighthouse_import` starts from a state of the spec and the state that the import loads. Here the result of each import is the start of
the next one, as in `lighthouse_chain`. The facts that the first import needs hold again after each block: the root of the state is the
one in the block, as the import compares the two, and the caches are right.

Between two imports is the store. It gives the state that the last import stored, or this state after some slots. `ImportLoads` says so, and
it is proved for the two ways of the node: the state itself (`importLoads_same`), and the state that the timer advanced
(`importLoads_advanced`). `Imported.loads` has both.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Bulk LeanLh.Refines.Signatures lean_entry
open state_processing.state_advance

variable {config : Config} {spec : types.core.chain_spec.ChainSpec} {budget scoreBound : Nat} {f : Live}

/-! ## The code -/

/-- What the import reads of the block of the parent. -/
structure Parent where
  slot : types.core.slot_epoch.Slot
  root : B256

/-- One block of a chain, with what the node adds to it. -/
structure ImportStep where
  block : AnyBlock
  route : Route
  blockRoot : B256
  /-- The store: from the state that the last import stored to the one that this import loads. -/
  load : types.state.beacon_state.BeaconState → Result types.state.beacon_state.BeaconState

/-- The import of a list of blocks. It stops at the first error. -/
noncomputable def importBlocks (disabled_epoch : types.core.slot_epoch.Epoch) (cache : Option BuildersCache)
    (spec : types.core.chain_spec.ChainSpec) : List ImportStep → Parent → types.state.beacon_state.BeaconState →
      Result (core.result.Result Unit ImportError × types.state.beacon_state.BeaconState)
  | [], _, state => ok (.Ok (), state)
  | step :: rest, parent, state => do
    let loaded ← step.load state
    let (r, next) ← importBlock disabled_epoch cache step.route loaded parent.slot parent.root step.blockRoot step.block.block.signed spec
    match r with
    | .Err e => ok (.Err e, next)
    | .Ok _ =>
      let message ← types.block.signed_beacon_block.SignedBeaconBlock.message step.block.block.signed
      let slot ← types.block.beacon_block.BeaconBlockRef.slot message
      let root ← types.block.beacon_block.BeaconBlockRef.state_root message
      importBlocks disabled_epoch cache spec rest ⟨slot, root⟩ next

/-- `advance_head` of `state_advance_timer.rs`, up to the state that it stores. It moves the state of the head by one slot, with the root
that the store has for it (`importSlots` has the same step), and builds the committees of the current and of the next epoch. On an error
it stores nothing, and the store still gives the old state. `parent` is the block of the head. -/
noncomputable def advanceHead (cache : Option BuildersCache) (parent : Parent) (spec : types.core.chain_spec.ChainSpec)
    (state : types.state.beacon_state.BeaconState) : Result types.state.beacon_state.BeaconState := do
  let (advanced, state1) ← importSlots cache parent.slot parent.root spec 1 state
  match advanced with
  | .Err _ => ok state
  | .Ok _ =>
    let (built, state2) ← types.state.beacon_state.BeaconState.build_committee_cache state1 .Current spec
    match built with
    | .Err _ => ok state
    | .Ok _ =>
      let (built, state3) ← types.state.beacon_state.BeaconState.build_committee_cache state2 .Next spec
      match built with
      | .Err _ => ok state
      | .Ok _ => ok state3

/-- The timer runs once in each slot, while no block comes. -/
noncomputable def advanceHeads (cache : Option BuildersCache) (parent : Parent) (spec : types.core.chain_spec.ChainSpec) :
    Nat → types.state.beacon_state.BeaconState → Result types.state.beacon_state.BeaconState
  | 0, state => ok state
  | count + 1, state => do
    let next ← advanceHead cache parent spec state
    advanceHeads cache parent spec count next

/-! ## What the store gives -/

/-- The slot and the root of the state, from a block. -/
def BlockOf.parent : {f : Live} → BlockOf f → Parent
  | .fulu, block => ⟨block.message.slot, block.message.state_root⟩
  | .gloas, block => ⟨block.message.slot, block.message.state_root⟩

/-- **What the import of a block at `slot` needs of the store.** `x` is the state right after the parent, as the last import stored
it. -/
def ImportLoads (config : Config) (slot : Nat) (parent : Parent) (x : AnyView)
    (load : types.state.beacon_state.BeaconState → Result types.state.beacon_state.BeaconState) : Prop :=
  ∃ y : AnyView, load x.state = ok y.state ∧ ImportFrom config x.forked y parent.root ∧ LoadedKeep slot y.view ∧
    (y.view.slot.val ≤ slot ∨ y.forked = x.forked)

/-- The state of the parent itself. `nonzero`: a real root is not zero, but no proof can say so. -/
theorem importLoads_same {x : AnyView} {parent : Parent} (keep : BlockKeep x.view)
    (right : SszType.hashTreeRoot x.forked.state = .ok (root parent.root)) (nonzero : parent.root.val ≠ List.replicate 32 0#u8)
    (slot : Nat) : ImportLoads config slot parent x (fun state => ok state) :=
  ⟨x, rfl, ⟨right, nonzero, .inl rfl⟩, keep.loaded slot, .inr rfl⟩

/-- A committee cache more does not matter to the import. -/
theorem LoadedKeep.build (setting : Setting spec config) {slot : Nat} {v : View f} (keep : LoadedKeep slot v) (fits : RegistryFits v.abs)
    (relative : types.core.relative_epoch.RelativeEpoch) :
    ∃ w : View f, types.state.beacon_state.BeaconState.build_committee_cache v.state relative spec = ok (.Ok (), w.state) ∧
      w.abs = v.abs ∧ LoadedKeep slot w := by
  obtain ⟨w, run, builds, -, total, kept⟩ := build_committee_cache_ok setting v fits relative
  have fresh : TotalFresh w := by
    rcases keep.slots.total with empty | built
    · by_cases current : relative = .Current
      · exact .inr (total current (.inl empty))
      · rcases Committees.build_committee_cache_total setting v fits relative with ⟨w', run', -, -, -, -, still⟩
        have : w'.state = w.state := by
          have := run'.symm.trans run
          simp only [Result.ok.injEq, Prod.mk.injEq, true_and] at this
          exact this
        obtain rfl := View.state_injective this
        exact .inl ((still current).trans empty)
    · exact .inr (builds.total built)
  have caches := builds.caches keep.slots.caches
  refine ⟨w, run, builds.abs, ?_⟩
  obtain ⟨committees, balance, rfl⟩ := builds.same
  exact ⟨⟨caches, ⟨keep.slots.bits.justification, by have := keep.slots.bits.availability; cases f <;> exact this⟩, fresh,
    keep.slots.progressive.moved rfl (currentEpoch_congr rfl), keep.slots.slashings⟩, keep.pubkeys⟩

/-- What a slot needs of the caches, an earlier one needs too. -/
theorem SlotsKeep.earlier {limit first : Nat} {v : View f} (keep : SlotsKeep limit v) (le : first ≤ limit) : SlotsKeep first v :=
  ⟨keep.caches, keep.bits, keep.total, keep.progressive, fun gloas early =>
    keep.slashings gloas (Nat.lt_of_lt_of_le early (Nat.div_le_div_right le))⟩

/-- One run of the timer. If the slot fails, the state stays. -/
theorem advanceHead_ok (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) (cache : Option BuildersCache)
    {s : ForkedBeaconState Preset.mainnet} {y : AnyView} {parent : Parent} (held : ChainSpecState config s)
    (start : s.state.slot = u64 parent.slot) {slot : Consensus.Slot} (needs : SlotsNeeds config budget scoreBound s slot)
    (loaded : ImportFrom config s y parent.root) (keep : LoadedKeep slot.toNat y.view) (before : y.view.slot.val < slot.toNat) :
    ∃ z : AnyView, advanceHead cache parent spec y.state = ok z.state ∧ ImportFrom config s z parent.root ∧
      LoadedKeep slot.toNat z.view ∧ z.view.slot.val ≤ y.view.slot.val + 1 := by
  -- The next slot.
  obtain ⟨target, next⟩ : ∃ target : types.core.slot_epoch.Slot, target.val = y.view.slot.val + 1 := by
    have small := slot.toNat_lt
    refine ⟨toU64 (UInt64.ofNat (y.view.slot.val + 1)), ?_⟩
    rw [toU64_val, UInt64.toNat_ofNat_of_lt' (by simp only [UInt64.size]; omega)]
  have size : (u64 target).toNat = target.val := u64_toNat target
  have le : (u64 target).toNat ≤ slot.toNat := by omega
  have slotY : y.forked.state.slot = u64 y.view.slot := View.abs_slot y.view
  -- The state is not before the parent, and at its slot it is the state of the parent.
  have facts : ChainSpecState config y.forked ∧ SlotsNeeds config budget scoreBound y.forked slot ∧
      parent.slot.val ≤ y.view.slot.val ∧ (y.view.slot.val = parent.slot.val → y.forked = s) := by
    rcases loaded.state with same | slots
    · have : u64 y.view.slot = u64 parent.slot := by rw [← slotY, same, start]
      exact ⟨same ▸ held, same ▸ needs, Nat.le_of_eq (congrArg _ (u64_injective this)).symm, fun _ => same⟩
    · have ahead : s.state.slot < y.view.abs.slot := by
        simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at slots
        exact slots.choose_spec.1
      rw [start, UInt64.lt_iff_toNat_lt, View.abs_slot, u64_toNat, u64_toNat] at ahead
      exact ⟨held.after_slots (needs.earlier (by rw [View.abs_slot, u64_toNat]; omega)) slots, needs.after held slots,
        Nat.le_of_lt ahead, fun same => absurd same (by omega)⟩
  obtain ⟨heldY, needsY, order, first⟩ := facts
  have one : target.val - y.view.slot.val = 1 := by omega
  have run := importSlots_corr setting (areaSteps setting) ready cache (x := y) (slot := target) (parentSlot := parent.slot)
    (stateRoot := parent.root) ⟨keep.slots.earlier le, heldY⟩ (needsY.earlier le) (by omega) order (fun here => by
      have := loaded.right
      rw [← first here] at this
      exact this)
  rw [one] at run
  rcases run with ⟨_, t, ran, walked, u, rfl, rfl, advanced, give⟩ | ⟨⟨r, state1⟩, err, ran, -, e, stopped⟩
  · have fits : RegistryFits u.view.abs :=
      heldY.registry (heldY.after_slots (needsY.earlier le) walked) needsY.few walked
    obtain ⟨w₁, run₁, same₁, keep₁⟩ := (keep.after give).build setting fits .Current
    obtain ⟨w₂, run₂, same₂, keep₂⟩ := keep₁.build setting (by rw [same₁]; exact fits) .Next
    have abs := same₂.trans same₁
    have reached : w₂.abs.slot = u64 target := by rw [abs]; exact advanced.slot
    have forked : AnyView.forked ⟨u.live, w₂⟩ = u.forked := by simp only [AnyView.forked, abs]
    refine ⟨⟨u.live, w₂⟩, ?_, ⟨loaded.right, loaded.nonzero, .inr ?_⟩, keep₂, ?_⟩
    · show advanceHead cache parent spec y.state = ok w₂.state
      have run₁ : types.state.beacon_state.BeaconState.build_committee_cache u.state .Current spec = ok (.Ok (), w₁.state) := run₁
      simp only [advanceHead, ran, bind_ok, run₁, run₂, lh]
    · show processSlotsAcross config .bls s w₂.abs.slot = .ok (AnyView.forked ⟨u.live, w₂⟩)
      rw [reached, forked]
      rcases loaded.state with same | slots
      · rw [← same]; exact walked
      · rw [processSlotsAcross_split slots (by rw [UInt64.lt_iff_toNat_lt, View.abs_slot, u64_toNat, size]; omega)]
        exact walked
    · have := congrArg UInt64.toNat reached
      rw [View.abs_slot, u64_toNat, u64_toNat] at this
      show w₂.slot.val ≤ _
      omega
  · dsimp only at stopped
    subst stopped
    exact ⟨y, by simp only [advanceHead, ran, bind_ok, lh], loaded, keep, by omega⟩

/-- **The state that the timer advanced**, by at most `count` slots, all up to the slot of the block. -/
theorem importLoads_advanced (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) (cache : Option BuildersCache)
    {x : AnyView} {parent : Parent} (keep : BlockKeep x.view) (held : ChainSpecState config x.forked)
    (start : x.forked.state.slot = u64 parent.slot)
    (right : SszType.hashTreeRoot x.forked.state = .ok (root parent.root)) (nonzero : parent.root.val ≠ List.replicate 32 0#u8)
    {slot : Consensus.Slot} (needs : SlotsNeeds config budget scoreBound x.forked slot) (count : Nat)
    (upTo : x.view.slot.val + count ≤ slot.toNat) :
    ImportLoads config slot.toNat parent x (advanceHeads cache parent spec count) := by
  have runs : ∀ (count : Nat) (y : AnyView), ImportFrom config x.forked y parent.root → LoadedKeep slot.toNat y.view →
      y.view.slot.val + count ≤ slot.toNat → ∃ z : AnyView, advanceHeads cache parent spec count y.state = ok z.state ∧
        ImportFrom config x.forked z parent.root ∧ LoadedKeep slot.toNat z.view ∧ z.view.slot.val ≤ slot.toNat := by
    intro count
    induction count with
    | zero => exact fun y loaded keep upTo => ⟨y, rfl, loaded, keep, upTo⟩
    | succ count ih =>
      intro y loaded keep upTo
      obtain ⟨z, ran, loaded', keep', small⟩ := advanceHead_ok setting ready cache held start needs loaded keep (by omega)
      obtain ⟨last, rest, facts⟩ := ih z loaded' keep' (by omega)
      exact ⟨last, by rw [advanceHeads, ran, bind_ok, rest], facts⟩
  obtain ⟨z, ran, loaded, keep', small⟩ := runs count x ⟨right, nonzero, .inl rfl⟩ (keep.loaded _) upTo
  exact ⟨z, ran, loaded, keep', .inl small⟩

/-! ## The chain -/

/-- The state after an accepted block, as the import stored it. `parent` is of this block. -/
structure Imported (config : Config) (parent : Parent) (x : AnyView) : Prop where
  /-- The caches are right. An accepted block gives it, and so does a start state with all caches built. -/
  keep : BlockKeep x.view
  spec : ChainSpecState config x.forked
  slot : x.forked.state.slot = u64 parent.slot
  /-- The root in the block is the one of its state. -/
  right : SszType.hashTreeRoot x.forked.state = .ok (root parent.root)

/-- **The store after an import.** It gives the state of the parent, or the one after `count` runs of the timer. This is
`ImportStepNeeds.loads` for a node that has the state in its cache. -/
theorem Imported.loads (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) (cache : Option BuildersCache)
    {parent : Parent} {x : AnyView} (start : Imported config parent x) (nonzero : parent.root.val ≠ List.replicate 32 0#u8)
    {slot : Consensus.Slot} (needs : SlotsNeeds config budget scoreBound x.forked slot) {count : Nat}
    (upTo : count = 0 ∨ parent.slot.val + count ≤ slot.toNat) :
    ImportLoads config slot.toNat parent x (advanceHeads cache parent spec count) := by
  rcases upTo with rfl | upTo
  · exact importLoads_same start.keep start.right nonzero _
  · have here : x.view.slot = parent.slot := u64_injective ((View.abs_slot x.view).symm.trans start.slot)
    exact importLoads_advanced setting ready cache start.keep start.spec start.slot start.right nonzero needs count (by rw [here]; exact upTo)

/-- What one import of a chain assumes. `s` is the state of the spec after the parent, and `parent` is of the block of the parent. -/
structure ImportStepNeeds (config : Config) (budget scoreBound : Nat) (s : ForkedBeaconState Preset.mainnet)
    (parent : Parent) (step : ImportStep) : Prop where
  /-- As in `lighthouse_chain`. -/
  block : BlockStepNeeds config budget scoreBound s step.block
  shaped : BlockShaped step.block.block
  /-- The import knows the root of the block. -/
  hashed : treeRoot step.block.block.message.abs = ok step.blockRoot
  /-- Gossip has checked the slot, the proposer and the signature of the block. -/
  proposal : step.route = .gossip → s.state.slot < step.block.block.abs.message.slot ∧
    ∀ t, processSlotsAcross config .bls s step.block.block.abs.message.slot = .ok ⟨step.block.live.fork, t⟩ →
      ProposalChecked config t step.block.block
  /-- The store gives the state of the parent, or a later one that is not after the block: `Imported.loads`. -/
  loads : ∀ x : AnyView, x.forked = s → Imported config parent x →
    ImportLoads config step.block.block.abs.message.slot.toNat parent x step.load

/-- The parent of the block after `steps`. -/
def lastParent : Parent → List ImportStep → Parent
  | parent, [] => parent
  | _, step :: rest => lastParent step.block.block.parent rest

/-- The spec for the import, on a list of blocks: `specBlocks` with the rule of EIP-8560 for each block. -/
def specImports (config : Config) (disabledEpoch : types.core.slot_epoch.Epoch) :
    List AnyBlock → ForkedBeaconState Preset.mainnet → Except ForkChoiceError (ForkedBeaconState Preset.mainnet)
  | [], s => .ok s
  | b :: rest, s => do
    let after ← specImport config disabledEpoch s b.block
    specImports config disabledEpoch rest ⟨b.live.fork, after⟩

/-- The root of the state after a block that the spec accepts is the one in the block. -/
theorem stateRoot_of_accept {fork : Base.Fork} {s : ForkedBeaconState Preset.mainnet} {engine : ExecutionEngine Preset.mainnet fork}
    {signed : SignedBeaconBlock Preset.mainnet fork} {d : BeaconState Preset.mainnet fork}
    (accepted : stateTransitionAcross config .bls engine s signed true = .ok d) :
    SszType.hashTreeRoot d = .ok signed.message.stateRoot ∧ d.slot = signed.message.slot := by
  obtain ⟨t, slots, applied⟩ := stateTransitionAcross_ok accepted
  obtain ⟨run, rfl⟩ := applySignedBlock_steps applied
  exact ⟨run.rootOk rfl, (frame_processBlock run.processedOk).slot.trans (processSlotsAcross_slot slots)⟩

/-- **On a chain of imports, Lighthouse and the spec accept the same blocks and reach the same state.** The import starts from the state
`x` right after the block `parent`. No import panics. `needs` is about each state of the spec that the accepted blocks before a block
reach. The result is again the start of a chain. -/
theorem lighthouse_import_chain (setting : Setting spec config) (ready : ConfigReady config budget scoreBound)
    (disabledEpoch : types.core.slot_epoch.Epoch) (cache : Option BuildersCache) :
    ∀ (steps : List ImportStep) (parent : Parent) (x : AnyView), Imported config parent x →
      (∀ before step rest s, steps = before ++ step :: rest → specImports config disabledEpoch (before.map (·.block)) x.forked = .ok s →
        ImportStepNeeds config budget scoreBound s (lastParent parent before) step) →
      Corr (importBlocks disabledEpoch cache spec steps parent x.state) (specImports config disabledEpoch (steps.map (·.block)) x.forked)
        (fun r t => ∃ w : AnyView, r = (.Ok (), w.state) ∧ w.forked = t ∧ Imported config (lastParent parent steps) w)
        (fun r => ∃ e, r.1 = .Err e)
  | [], parent, x, start, _ => .inl ⟨_, _, rfl, rfl, x, rfl, rfl, start⟩
  | step :: rest, parent, x, start, needs => by
    have here : ImportStepNeeds config budget scoreBound x.forked parent step := needs [] step rest x.forked rfl rfl
    obtain ⟨y, load, loaded, keep, order⟩ := here.loads x rfl start
    have order : y.view.abs.slot ≤ step.block.block.abs.message.slot ∨ y.forked = x.forked := order.imp_left fun le => by
      rw [UInt64.le_iff_toNat_le, View.abs_slot, u64_toNat]; exact le
    rcases lighthouse_import setting ready cache step.route start.spec step.block.block here.block.slots here.shaped
        here.block.formed keep loaded start.slot order here.hashed here.proposal with
      ⟨r, t, ran, accepted, w, rfl, rfl, kept⟩ | ⟨⟨r, after⟩, err, ran, rejected, e, stopped⟩
    · have accepted' := specImport_accepted here.hashed accepted
      obtain ⟨hashes, reached⟩ := stateRoot_of_accept accepted'
      have same : root step.block.block.parent.root = step.block.block.abs.message.stateRoot ∧
          u64 step.block.block.parent.slot = step.block.block.abs.message.slot := by
        obtain ⟨⟨live, block⟩, _, _, _⟩ := step
        cases live <;> exact ⟨rfl, rfl⟩
      have next : Imported config step.block.block.parent ⟨step.block.live, w⟩ :=
        ⟨kept, start.spec.after_transition ready here.block.slots accepted' here.block.hands,
          reached.trans same.2.symm, by rw [same.1]; exact hashes⟩
      have tail := lighthouse_import_chain setting ready disabledEpoch cache rest step.block.block.parent ⟨step.block.live, w⟩ next
        fun before step' rest' s split reached => needs (step :: before) step' rest' s (by rw [split]; rfl) (by
          rw [List.map_cons, specImports]
          exact bind_ok_iff.mpr ⟨_, accepted, reached⟩)
      have run : importBlocks disabledEpoch cache spec (step :: rest) parent x.state =
          importBlocks disabledEpoch cache spec rest step.block.block.parent w.state := by
        have message : ∃ message, types.block.signed_beacon_block.SignedBeaconBlock.message step.block.block.signed = ok message ∧
            types.block.beacon_block.BeaconBlockRef.slot message = ok step.block.block.parent.slot ∧
            types.block.beacon_block.BeaconBlockRef.state_root message = ok step.block.block.parent.root := by
          obtain ⟨⟨live, block⟩, _, _, _⟩ := step
          cases live <;> exact ⟨_, signed_message_eq _, rfl, rfl⟩
        obtain ⟨message, read, slot, root⟩ := message
        rw [importBlocks, load, bind_ok, ran]
        simp only [lh, read, slot, root]
      have spec_ : specImports config disabledEpoch ((step :: rest).map (·.block)) x.forked =
          specImports config disabledEpoch (rest.map (·.block)) ⟨step.block.live.fork, w.abs⟩ := by
        rw [List.map_cons, specImports]
        exact congrArg (· >>= _) accepted
      rw [run, spec_]
      exact tail
    · dsimp only at stopped
      subst stopped
      refine .inr ⟨(.Err e, after), err, by rw [importBlocks, load, bind_ok, ran]; simp only [lh], ?_, e, rfl⟩
      rw [List.map_cons, specImports]
      exact congrArg (· >>= _) rejected

/-- **A chain of imports on mainnet**, with the constants of `ChainSpec::mainnet()`. The rule of EIP-8560 starts at the epoch 501248. -/
theorem lighthouse_import_chain_mainnet (h64 : System.Platform.numBits = 64) (rest : types.core.chain_spec.ChainSpec)
    (cache : Option BuildersCache) (steps : List ImportStep) (parent : Parent) (x : AnyView)
    (start : Imported Config.mainnet parent x)
    (needs : ∀ before step rest s, steps = before ++ step :: rest →
      specImports Config.mainnet 501248#u64 (before.map (·.block)) x.forked = .ok s →
        ImportStepNeeds Config.mainnet (2 ^ 57) (2 ^ 23) s (lastParent parent before) step) :
    Corr (importBlocks 501248#u64 cache (mainnetSpec rest) steps parent x.state)
      (specImports Config.mainnet 501248#u64 (steps.map (·.block)) x.forked)
      (fun r t => ∃ w : AnyView, r = (.Ok (), w.state) ∧ w.forked = t ∧
        Imported Config.mainnet (lastParent parent steps) w)
      (fun r => ∃ e, r.1 = .Err e) :=
  lighthouse_import_chain ⟨h64, specFits_mainnet rest⟩ configReady_mainnet 501248#u64 cache steps parent x start
    needs

end LeanLh.Refines
