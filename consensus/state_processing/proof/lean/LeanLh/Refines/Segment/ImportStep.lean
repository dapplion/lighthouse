module

public import LeanLh.Refines.Segment.ImportOne
public import LeanLh.Refines.Segment.AcceptedRun

/-!
# One block of the run

`import_step`: after the batch, the import of one block is the transition of the spec, and the state after it is again a state
of the epoch of the batch. So the next block can start from it. `known_step` is the same for a block that the node has already, and
`later_step` for a block whose parent comes from the store.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Bulk LeanLh.Refines.Signatures lean_entry

variable {config : Config} {spec : types.core.chain_spec.ChainSpec} {budget scoreBound : Nat} {f : Live}
variable {disabledEpoch : types.core.slot_epoch.Epoch}

/-- The state of the batch `w` has the duties of each later state of the epoch. -/
theorem duties_inside {w : View f} {t1 u : BeaconState Preset.mainnet f.fork} {block : BlockOf f}
    (now : getCurrentEpoch w.abs = getCurrentEpoch t1) (sources : SameSources w.abs t1) (inside : InsideEpoch t1 u)
    (reached : u.slot = block.abs.message.slot) : EpochDuties (w.forBlock block).abs u := by
  rw [with_slot_abs]
  have slot : u.slot = u64 (blockSlot block.message) := by rw [reached, block_slot_abs]
  have epoch : computeEpochAtSlot Preset.mainnet (u64 (blockSlot block.message)) = getCurrentEpoch t1 := by
    rw [← slot]; exact inside.epoch
  have current : getCurrentEpoch ({ w.abs with slot := u64 (blockSlot block.message) } : BeaconState Preset.mainnet f.fork) =
      getCurrentEpoch t1 := epoch
  have current1 : getCurrentEpoch ({ t1 with slot := u.slot } : BeaconState Preset.mainnet f.fork) = getCurrentEpoch t1 := by
    rw [slot]; exact epoch
  refine ⟨slot, ?_, ?_, inside.signers.lookahead.trans sources.proposerLookahead, inside.signers.window.trans sources.ptcWindow⟩
  · have fixed : activityFixedEpoch ({ w.abs with slot := u64 (blockSlot block.message) } : BeaconState Preset.mainnet f.fork) =
        activityFixedEpoch t1 := by simp only [activityFixedEpoch, current]
    rw [fixed]
    have first : ActiveKept (activityFixedEpoch t1)
        ({ w.abs with slot := u64 (blockSlot block.message) } : BeaconState Preset.mainnet f.fork) t1 :=
      .of_validators (congrArg (·.data) sources.validators) _
    exact first.trans inside.active
  · rw [current]
    intro epoch other
    have one := inside.signers.mixes epoch (by rw [current1]; exact other)
    refine one.trans ?_
    show readCircular t1.randaoMixes.elements epoch = readCircular w.abs.randaoMixes.elements epoch
    rw [sources.randaoMixes]

/-- What the batch on `w` says about one block of the run. `t1` is the state of the spec at the slot of the first block. -/
structure Batched (config : Config) (spec : types.core.chain_spec.ChainSpec) (w : View f)
    (t1 : BeaconState Preset.mainnet f.fork) (b : B256 × BlockOf f) (ctxt : state_processing.consensus_context.ConsensusContext) :
    Prop where
  epoch : computeEpochAtSlot Preset.mainnet b.2.abs.message.slot = getCurrentEpoch t1
  signs : SignsLike config (w.forBlock b.2).abs { t1 with slot := b.2.abs.message.slot }
  known : KnownContext spec (w.forBlock b.2) b.2 ctxt
  signed : BlockSigned config (w.forBlock b.2).abs b.2.abs

/-- The state after a good block of the run. -/
structure AfterBlock (config : Config) (t1 : BeaconState Preset.mainnet f.fork) (block : BlockOf f) (x : View f) : Prop where
  imported : Imported config block.parent ⟨f, x⟩
  inside : InsideEpoch t1 x.abs

theorem AfterBlock.slot {t1 : BeaconState Preset.mainnet f.fork} {block : BlockOf f} {x : View f} (after : AfterBlock config t1 block x) :
    x.abs.slot = block.abs.message.slot := after.imported.slot.trans (parent_abs block).2

/-- An accepted block and good caches are all that the next import needs. -/
theorem AfterBlock.of_accept (ready : ConfigReady config budget scoreBound) {s : ForkedBeaconState Preset.mainnet}
    (held : ChainSpecState config s) {block : BlockOf f} (needs : BlockStepNeeds config budget scoreBound s ⟨f, block⟩)
    {t1 u : BeaconState Preset.mainnet f.fork} (walked : processSlotsAcross config .bls s block.abs.message.slot = .ok ⟨f.fork, u⟩)
    (inside : InsideEpoch t1 u) {x : View f} (keep : BlockKeep x)
    (accepted : stateTransitionAcross config .bls (.constant true) s block.abs true = .ok x.abs) : AfterBlock config t1 block x := by
  obtain ⟨hashed, slot⟩ := stateRoot_of_accept accepted
  obtain ⟨u', slots, -, processed, -⟩ := transition_parts accepted
  cases walked.symm.trans slots
  exact ⟨⟨keep, (after_accept (b := ⟨f, block⟩) ready held needs accepted).1, slot.trans (parent_abs block).2.symm, by
    rw [(parent_abs block).1]; exact hashed⟩, inside.trans (.of_block processed)⟩

/-- The accepted results of one step. -/
abbrev StepAccepts (config : Config) (t1 : BeaconState Preset.mainnet f.fork) (block : BlockOf f)
    (r : core.result.Result Unit ImportError × types.state.beacon_state.BeaconState) (t : BeaconState Preset.mainnet f.fork) : Prop :=
  ∃ x : View f, r = (.Ok (), x.state) ∧ x.abs = t ∧ AfterBlock config t1 block x

/-- **The import of a block on a state at its slot.** `y` is the loaded state. -/
theorem import_step (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) (cache : Option BuildersCache)
    {s : ForkedBeaconState Preset.mainnet} (held : ChainSpecState config s) {b : B256 × BlockOf f}
    (needs : BlockStepNeeds config budget scoreBound s ⟨f, b.2⟩) {u w : View f}
    (walked : processSlotsAcross config .bls s b.2.abs.message.slot = .ok ⟨f.fork, u.abs⟩)
    (advanced : Advanced b.2.abs.message.slot ⟨f, u⟩) (filled : f = .gloas → PubkeysBuilt u) {y : AnyView}
    (way : y.forked = ⟨f.fork, u.abs⟩ ∨ processSlotsAcross config .bls y.forked b.2.abs.message.slot = .ok ⟨f.fork, u.abs⟩)
    {parentSlot : types.core.slot_epoch.Slot} {r : B256} (later : ¬ (blockSlot b.2.message).val ≤ parentSlot.val)
    (between : ¬ (y.view.slot.val < parentSlot.val ∨ (blockSlot b.2.message).val < y.view.slot.val))
    (ran : importSlots cache parentSlot r spec ((blockSlot b.2.message).val - y.view.slot.val) y.state = ok (.Ok (), u.state))
    (signer : SignReady w) {t1 : BeaconState Preset.mainnet f.fork} (now : getCurrentEpoch w.abs = getCurrentEpoch t1)
    (sources : SameSources w.abs t1) (inside : InsideEpoch t1 u.abs)
    {ctxt : state_processing.consensus_context.ConsensusContext} (batched : Batched config spec w t1 b ctxt) :
    Corr (importVerified cache y.state parentSlot r b.2.signed ctxt spec)
      (stateTransitionAcross config .bls (.constant true) s b.2.abs true) (StepAccepts config t1 b.2) (fun r => ∃ e, r.1 = .Err e) := by
  have here : AtBlock config budget scoreBound s b.2 u := ⟨held, needs.slots, walked, advanced, filled, needs.formed _ walked⟩
  obtain ⟨v, -, sameV, at_⟩ := here.caches setting ready
  have reached : u.abs.slot = b.2.abs.message.slot := advanced.slot
  have finalized : u.abs.finalizedCheckpoint.epoch ≤ getCurrentEpoch u.abs := by rw [← sameV]; exact at_.finalized
  have signed : BlockSigned config { t1 with slot := u.abs.slot } b.2.abs := by
    rw [reached]; exact (batched.signs.block _).mp batched.signed
  rcases importVerified_corr setting ready cache here way later between ran signer (batched.epoch.trans now.symm)
      (duties_inside now sources inside reached) batched.known (fun p parent => inside.rest_signed finalized signed parent) with
    ⟨r, t, run, accepted, x, rfl, rfl, keep⟩ | stopped
  · exact .inl ⟨_, _, run, accepted, x, rfl, rfl, .of_accept ready held needs walked inside keep accepted⟩
  · exact .inr stopped

/-- A block that the node has already. -/
theorem known_step (ready : ConfigReady config budget scoreBound) {s : ForkedBeaconState Preset.mainnet} (held : ChainSpecState config s)
    {block : BlockOf f} (needs : BlockStepNeeds config budget scoreBound s ⟨f, block⟩) {t1 : BeaconState Preset.mainnet f.fork}
    (inside : ∀ u, processSlotsAcross config .bls s block.abs.message.slot = .ok ⟨f.fork, u⟩ → InsideEpoch t1 u)
    {stored : types.state.beacon_state.BeaconState} (known : Stored config disabledEpoch s ⟨f, block⟩ stored) {blockRoot : B256}
    (hashed : treeRoot block.message.abs = ok blockRoot) :
    ∃ z : View f, stored = z.state ∧ stateTransitionAcross config .bls (.constant true) s block.abs true = .ok z.abs ∧
      AfterBlock config t1 block z := by
  obtain ⟨z, same, accepted, keep⟩ := Stored.accepted (b := ⟨f, block⟩) hashed known
  obtain ⟨u, slots, -⟩ := transition_parts accepted
  exact ⟨z, same, accepted, .of_accept ready held needs slots (inside u slots) keep accepted⟩

/-- **The import of a later block of the epoch**, from the state that the store gives. `x` is the state after the block before. -/
theorem later_step (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) (cache : Option BuildersCache)
    {load : Loader} (loads : Loads config budget scoreBound load) {w : View f} (signer : SignReady w)
    {t1 : BeaconState Preset.mainnet f.fork} (now : getCurrentEpoch w.abs = getCurrentEpoch t1) (sources : SameSources w.abs t1)
    {parent : Parent} {x : View f} (start : Imported config parent ⟨f, x⟩) (inside : InsideEpoch t1 x.abs)
    (nonzero : NotEmpty (root parent.root)) {b : B256 × BlockOf f}
    (needs : BlockStepNeeds config budget scoreBound ⟨f.fork, x.abs⟩ ⟨f, b.2⟩) (later : x.abs.slot < b.2.abs.message.slot)
    {ctxt : state_processing.consensus_context.ConsensusContext} (batched : Batched config spec w t1 b ctxt) :
    ∃ y : AnyView, load parent (blockSlot b.2.message) x.state = ok y.state ∧
      Corr (importVerified cache y.state parent.slot parent.root b.2.signed ctxt spec)
        (stateTransitionAcross config .bls (.constant true) ⟨f.fork, x.abs⟩ b.2.abs true) (StepAccepts config t1 b.2)
        (fun r => ∃ e, r.1 = .Err e) := by
  have at_slot := block_slot_abs b.2
  have held : ChainSpecState config ⟨f.fork, x.abs⟩ := start.spec
  have parentIs : (ForkedBeaconState.mk f.fork x.abs).state.slot = u64 parent.slot := start.slot
  have epoch : computeEpochAtSlot Preset.mainnet b.2.abs.message.slot = getCurrentEpoch x.abs := batched.epoch.trans inside.epoch.symm
  have after : ¬ (blockSlot b.2.message).val ≤ parent.slot.val := by
    have := UInt64.lt_iff_toNat_lt.mp later
    rw [show x.abs.slot = u64 parent.slot from start.slot, at_slot, u64_toNat, u64_toNat] at this
    omega
  obtain ⟨y, loadedAs, loaded, keep, order⟩ := loads parent ⟨f, x⟩ (blockSlot b.2.message) start (not_empty_val nonzero)
    (by rw [← at_slot]; exact needs.slots)
  have order : y.view.slot.val ≤ (blockSlot b.2.message).val := by
    rcases order with le | same
    · exact le
    · have : u64 y.view.slot = u64 parent.slot := by
        rw [← parentIs, show (ForkedBeaconState.mk f.fork x.abs) = y.forked from same.symm]; exact (View.abs_slot y.view).symm
      rw [u64_injective this]
      omega
  have between : ¬ (y.view.slot.val < parent.slot.val ∨ (blockSlot b.2.message).val < y.view.slot.val) := by
    have := UInt64.le_iff_toNat_le.mp loaded.order
    rw [show (AnyView.forked ⟨f, x⟩).state.slot = u64 parent.slot from start.slot, View.abs_slot, u64_toNat, u64_toNat] at this
    omega
  refine ⟨y, loadedAs, ?_⟩
  rcases loaded_slots setting ready cache keep held (by rw [← at_slot]; exact needs.slots) (by rw [← at_slot]; exact later) loaded order
      parentIs with ⟨⟨live, u⟩, ran, walked, way, advanced, filled⟩ | ⟨e, state1, err, ran, walked⟩
  · rw [← at_slot] at walked advanced way
    have walked : processSlotsAcross config .bls ⟨f.fork, x.abs⟩ b.2.abs.message.slot = .ok ⟨live.fork, u.abs⟩ := walked
    obtain ⟨t, same, -, moved⟩ := InsideEpoch.of_across epoch walked
    obtain rfl : f = live := (Live.fork_injective (congrArg ForkedBeaconState.fork same)).symm
    obtain rfl : u.abs = t := eq_of_heq (ForkedBeaconState.mk.inj same).2
    exact import_step setting ready cache held needs walked advanced filled way after between ran signer now sources (inside.trans moved)
      batched
  · -- The slots fail. Inside of an epoch they do not, but the proof does not need this.
    rw [← at_slot] at walked
    have rejected : stateTransitionAcross config .bls (.constant true) ⟨f.fork, x.abs⟩ b.2.abs true = .error err := by
      rw [stateTransitionAcross, walked]; rfl
    -- The loaded state is in the epoch of the block, so the first check of the payload does not panic.
    obtain ⟨t, same, insideY⟩ : ∃ t, y.forked = ⟨f.fork, t⟩ ∧ InsideEpoch x.abs t := by
      rcases loaded.state with same | slots
      · exact ⟨x.abs, same, .refl _⟩
      · have between : computeEpochAtSlot Preset.mainnet y.view.abs.slot = getCurrentEpoch x.abs := by
          have low : x.abs.slot.toNat ≤ y.view.abs.slot.toNat := UInt64.le_iff_toNat_le.mp loaded.order
          have high : y.view.abs.slot.toNat ≤ b.2.abs.message.slot.toNat := by
            rw [View.abs_slot, at_slot, u64_toNat, u64_toNat]; exact order
          have number := congrArg UInt64.toNat epoch
          rw [getCurrentEpoch, slot_div, slot_div] at number
          exact UInt64.toNat_inj.mp (by rw [getCurrentEpoch, slot_div, slot_div]; omega)
        obtain ⟨t, same, -, moved⟩ := InsideEpoch.of_across between slots
        exact ⟨t, same, moved⟩
    obtain ⟨live, y⟩ := y
    obtain rfl : f = live := (Live.fork_injective (congrArg ForkedBeaconState.fork same)).symm
    obtain rfl : y.abs = t := eq_of_heq (ForkedBeaconState.mk.inj same).2
    have time : y.abs.genesisTime = x.abs.genesisTime := by
      rcases loaded.state with same | slots
      · exact congrArg (fun forked : ForkedBeaconState Preset.mainnet => forked.state.genesisTime) same
      · exact genesisTime_processSlotsAcross held.fulu slots
    obtain ⟨paid, payload⟩ := earlyPayload_inside setting ready y b.2 (epoch.trans insideY.epoch.symm)
      (by rw [insideY.epoch]; exact held.started) (by rw [time]; exact needs.slots.time)
    cases paid with
    | Err e => exact .inr ⟨_, err, importVerified_payload_error payload, rejected, _, rfl⟩
    | Ok unit => exact .inr ⟨_, err, importVerified_slots_error (y := ⟨f, y⟩) payload after between ran, rejected, _, rfl⟩

end LeanLh.Refines
