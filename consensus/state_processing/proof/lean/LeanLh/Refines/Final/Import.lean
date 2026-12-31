module

public import LeanLh.Refines.Final.ImportStart
public import LeanLh.Refines.Final.WrongFork
public import LeanLh.Refines.Final.ImportEarly
public import LeanLh.Refines.Bulk.ImportCore
public import LeanLh.Refines.Bulk.ImportSlashings

/-!
# The import of a block is the spec's transition

`lighthouse_transition` checks each signature where the spec does. The import checks them all at once before, on a cheap state,
and then runs the block with no check: `importBlock`. This is the same theorem for that route.

The import has one more rule. From the epoch of EIP-8560 (501248 on mainnet) it refuses each block with an attester slashing. The spec has
this rule in `on_block` of the fork choice, and not in the state transition. So the side of the spec is `specImport`, which has both.
`lighthouse_import_refused` says which error the import gives for such a block.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Bulk LeanLh.Refines.Signatures lean_entry

variable {config : Config} {spec : types.core.chain_spec.ChainSpec} {budget scoreBound : Nat} {f : Live}

/-- The accepted results of the import and of the spec. -/
abbrev ImportAccepts (r : core.result.Result Unit ImportError × types.state.beacon_state.BeaconState)
    (t : BeaconState Preset.mainnet f.fork) : Prop :=
  ∃ w : View f, r = (.Ok (), w.state) ∧ w.abs = t ∧ BlockKeep w

/-- **The spec for the import**: the two checks of `on_block` that this proof is about, in its order. The first is the rule of EIP-8560
from the epoch `disabledEpoch`, and the second the state transition from the state `s` after the parent. `on_block` also has checks of the
store, which `Bulk/ImportDefs.lean` names. -/
def specImport (config : Config) (disabledEpoch : types.core.slot_epoch.Epoch) (s : ForkedBeaconState Preset.mainnet) (block : BlockOf f) :
    Except ForkChoiceError (BeaconState Preset.mainnet f.fork) := do
  let blockRoot ← (SszType.hashTreeRoot block.abs.message).mapError .ssz
  unless attesterSlashingsAllowed (withDisabledEpoch config disabledEpoch) block.abs.message do
    throw (.attesterSlashingsDisabled blockRoot)
  (stateTransitionAcross config .bls (.constant true) s block.abs true).mapError .transition

theorem specImport_refused {disabledEpoch : types.core.slot_epoch.Epoch} {block : BlockOf f}
    (refused : SlashingsRefused disabledEpoch block)
    (s : ForkedBeaconState Preset.mainnet) : ∃ e, specImport config disabledEpoch s block = .error e := by
  have no : attesterSlashingsAllowed (withDisabledEpoch config disabledEpoch) block.abs.message = false :=
    Bool.eq_false_iff.mpr fun yes => (attesterSlashingsAllowed_iff config disabledEpoch block).mp yes refused
  unfold specImport
  cases SszType.hashTreeRoot block.abs.message with
  | error e => exact ⟨_, rfl⟩
  | ok r => exact ⟨.attesterSlashingsDisabled r,
      by simp [no, Except.mapError, Bind.bind, Except.bind, throw, throwThe, MonadExceptOf.throw]⟩

theorem specImport_allowed {disabledEpoch : types.core.slot_epoch.Epoch} {block : BlockOf f}
    (allowed : ¬ SlashingsRefused disabledEpoch block)
    {blockRoot : B256} (hashed : treeRoot block.message.abs = ok blockRoot) (s : ForkedBeaconState Preset.mainnet) :
    specImport config disabledEpoch s block =
      (stateTransitionAcross config .bls (.constant true) s block.abs true).mapError .transition := by
  have yes := (attesterSlashingsAllowed_iff config disabledEpoch block).mpr allowed
  have message : block.abs.message = block.message.abs := by cases f <;> rfl
  unfold treeRoot at hashed
  unfold specImport
  rw [message] at yes ⊢
  cases root : SszType.hashTreeRoot block.message.abs with
  | error e => rw [root] at hashed; exact absurd hashed (by simp)
  | ok r => simp [yes, Except.mapError, Bind.bind, Except.bind, pure, Except.pure]

/-- The spec for the import accepts a block exactly when `attesterSlashingsAllowed` and the state transition do. -/
theorem specImport_ok_iff {disabledEpoch : types.core.slot_epoch.Epoch}
    (rule : u64 disabledEpoch = config.ATTESTER_SLASHINGS_DISABLED_EPOCH)
    {block : BlockOf f} {blockRoot : B256} (hashed : treeRoot block.message.abs = ok blockRoot) {s : ForkedBeaconState Preset.mainnet}
    {t : BeaconState Preset.mainnet f.fork} :
    specImport config disabledEpoch s block = .ok t ↔
      attesterSlashingsAllowed config block.abs.message = true ∧
        stateTransitionAcross config .bls (.constant true) s block.abs true = .ok t := by
  have same : withDisabledEpoch config disabledEpoch = config := by rw [withDisabledEpoch, rule]
  have rule := attesterSlashingsAllowed_iff config disabledEpoch block
  rw [same] at rule
  by_cases refused : SlashingsRefused disabledEpoch block
  · obtain ⟨e, no⟩ := specImport_refused (config := config) refused s
    rw [no]
    exact ⟨nofun, fun ⟨yes, _⟩ => absurd refused (rule.mp yes)⟩
  · rw [specImport_allowed refused hashed, mapError_ok_iff]
    exact (and_iff_right (rule.mpr refused)).symm

theorem specImport_accepted {disabledEpoch : types.core.slot_epoch.Epoch} {block : BlockOf f} {blockRoot : B256}
    (hashed : treeRoot block.message.abs = ok blockRoot) {s : ForkedBeaconState Preset.mainnet} {t : BeaconState Preset.mainnet f.fork}
    (accepted : specImport config disabledEpoch s block = .ok t) :
    stateTransitionAcross config .bls (.constant true) s block.abs true = .ok t := by
  by_cases refused : SlashingsRefused disabledEpoch block
  · obtain ⟨e, no⟩ := specImport_refused (config := config) refused s
    rw [no] at accepted; cases accepted
  · rwa [specImport_allowed refused hashed, mapError_ok_iff] at accepted

/-- After the slots, the state has the fork of the schedule. -/
theorem scheduled_after_slots {s : ForkedBeaconState Preset.mainnet} {slot : Consensus.Slot} {live : Live}
    {t : BeaconState Preset.mainnet live.fork} (held : ChainSpecState config s)
    (needs : SlotsNeeds config budget scoreBound s slot)
    (walked : processSlotsAcross config .bls s slot = .ok ⟨live.fork, t⟩) :
    config.consensusForkAtEpoch (computeEpochAtSlot Preset.mainnet slot) = live.fork := by
  have after : ChainSpecState config ⟨live.fork, t⟩ := held.after_slots needs walked
  have reached : t.slot = slot := processSlotsAcross_slot walked
  have number : (getCurrentEpoch t).toNat = slot.toNat / 32 := by rw [← reached]; exact getCurrentEpoch_toNat t
  have epoch : computeEpochAtSlot Preset.mainnet slot = getCurrentEpoch t := by rw [← reached]; rfl
  rw [epoch]
  exact forkAtEpoch_of_tracks after.tracks after.started

/-! ## The steps of the code -/

theorem block_proposer_abs (block : BlockOf f) : block.abs.message.proposerIndex = u64 (blockProposer block.message) := by
  cases f <;> rfl

section Run
variable {route : Route} {x y : AnyView} {block : BlockOf f} {parentSlot : types.core.slot_epoch.Slot} {r blockRoot : B256}
  {disabledEpoch : types.core.slot_epoch.Epoch} {cache : Option BuildersCache}

theorem importBlock_refused (refused : refusesSlashings disabledEpoch block.message.ref spec = ok true) :
    importBlock disabledEpoch cache route x.state parentSlot r blockRoot block.signed spec =
      ok (.Err .attesterSlashingsDisabled, x.state) := by
  simp [importBlock, lh, refused]

/-! ### After the signatures -/

section Verified
variable {ctxt ctxt1 : state_processing.consensus_context.ConsensusContext} {state : types.state.beacon_state.BeaconState}

theorem importVerified_payload_error {e} (paid : earlyPayload state block.message.ref spec = ok (.Err e)) :
    importVerified cache state parentSlot r block.signed ctxt spec = ok (.Err (.payload e), state) := by
  simp [importVerified, lh, paid]

theorem importVerified_early (paid : earlyPayload state block.message.ref spec = ok (.Ok ()))
    (early : (blockSlot block.message).val ≤ parentSlot.val) :
    importVerified cache state parentSlot r block.signed ctxt spec = ok (.Err .early, state) := by
  simp [importVerified, lh, paid, early]

variable (paid : earlyPayload y.state block.message.ref spec = ok (.Ok ()))
  (later : ¬ (blockSlot block.message).val ≤ parentSlot.val)
  (between : ¬ (y.view.slot.val < parentSlot.val ∨ (blockSlot block.message).val < y.view.slot.val))
  {state1 state2 state3 : types.state.beacon_state.BeaconState}
  (ran : importSlots cache parentSlot r spec ((blockSlot block.message).val - y.view.slot.val) y.state = ok (.Ok (), state1))
  (built : types.state.beacon_state.BeaconState.build_all_committee_caches state1 spec = ok (.Ok (), state2))
include paid later between ran built

theorem importVerified_block_error {e}
    (applied : state_processing.per_block_processing.per_block_processing state2 block.signed .NoVerification .True
      ctxt spec = ok (.Err e, state3, ctxt1)) :
    importVerified cache y.state parentSlot r block.signed ctxt spec = ok (.Err (.block e), state3) := by
  have read : types.state.beacon_state.BeaconState.slot y.state = ok y.view.slot := View.slot_state y.view
  simp only [importVerified, lh, paid, read, later, between, ↓reduceIte, ran, built, applied]

theorem importVerified_block_ok
    (applied : state_processing.per_block_processing.per_block_processing state2 block.signed .NoVerification .True
      ctxt spec = ok (.Ok (), state3, ctxt1))
    {b : B256} (rooted : types.state.beacon_state.BeaconState.canonical_root state3 = ok (.Ok b, state3)) :
    importVerified cache y.state parentSlot r block.signed ctxt spec =
      if block.abs.message.stateRoot = root b then ok (.Ok (), state3) else ok (.Err .stateRootMismatch, state3) := by
  have read : types.state.beacon_state.BeaconState.slot y.state = ok y.view.slot := View.slot_state y.view
  obtain ⟨c, committed, same⟩ := message_state_root_eq block
  have equal : block.abs.message.stateRoot = root b ↔ c.val = b.val := by
    rw [← same]
    exact ⟨fun h => congrArg _ (Hashing.root_injective h), fun h => congrArg root (Aeneas.Std.Array.ext _ _ h)⟩
  simp only [equal]
  simp only [importVerified, lh, paid, read, later, between, ↓reduceIte, ran, built, applied, rooted, committed]

end Verified

/-! ### Up to the signatures -/

variable (allowed : refusesSlashings disabledEpoch block.message.ref spec = ok false)
include allowed

theorem importBlock_other_fork {e} (named : types.block.signed_beacon_block.SignedBeaconBlock.fork_name block.signed spec =
    ok (.Err e)) :
    importBlock disabledEpoch cache route x.state parentSlot r blockRoot block.signed spec = ok (.Err .fork, x.state) := by
  simp [importBlock, lh, allowed, named]

variable {called : types.fork.fork_name.ForkName}
  (named : types.block.signed_beacon_block.SignedBeaconBlock.fork_name block.signed spec = ok (.Ok called))
  {state1 : types.state.beacon_state.BeaconState}
include named

theorem importBlock_signature_state_error {e}
    (signing : signature_state_cached cache x.state (knownRoot parentSlot x.view.slot r) (blockSlot block.message) spec =
      ok (.Err e, state1)) :
    importBlock disabledEpoch cache route x.state parentSlot r blockRoot block.signed spec =
      ok (.Err (.signatureState e), state1) := by
  have read : types.state.beacon_state.BeaconState.slot x.state = ok x.view.slot := View.slot_state x.view
  simp only [importBlock, lh, allowed, Bool.false_eq_true, named, read, ↓reduceIte, signing]

variable {w : types.state.beacon_state.BeaconState} {ctxt ctxt1 : state_processing.consensus_context.ConsensusContext}
  (signing : signature_state_cached cache x.state (knownRoot parentSlot x.view.slot r) (blockSlot block.message) spec =
    ok (.Ok w, state1))
  (made : state_processing.consensus_context.ConsensusContext.new (blockSlot block.message) = ok ctxt)
include signing made

theorem importBlock_signatures_error {e}
    (checked : route.check w block.signed (route.context blockRoot (blockProposer block.message) ctxt) spec =
      ok (.Err e, ctxt1)) :
    importBlock disabledEpoch cache route x.state parentSlot r blockRoot block.signed spec =
      ok (.Err (.signatures e), state1) := by
  have read : types.state.beacon_state.BeaconState.slot x.state = ok x.view.slot := View.slot_state x.view
  simp only [importBlock, lh, allowed, Bool.false_eq_true, named, read, ↓reduceIte, signing, made, checked]

/-- With good signatures the rest of the import decides. -/
theorem importBlock_verified
    (checked : route.check w block.signed (route.context blockRoot (blockProposer block.message) ctxt) spec =
      ok (.Ok (), ctxt1)) :
    importBlock disabledEpoch cache route x.state parentSlot r blockRoot block.signed spec =
      importVerified cache state1 parentSlot r block.signed ctxt1 spec := by
  have read : types.state.beacon_state.BeaconState.slot x.state = ok x.view.slot := View.slot_state x.view
  simp only [importBlock, lh, allowed, Bool.false_eq_true, named, read, ↓reduceIte, signing, made, checked]

end Run

/-! ## The theorem -/

/-- The loaded state is not before the parent. -/
theorem ImportFrom.order {s : ForkedBeaconState Preset.mainnet} {x : AnyView} {stateRoot : B256}
    (loaded : ImportFrom config s x stateRoot) : s.state.slot ≤ x.view.abs.slot := by
  obtain ⟨-, -, same | slots⟩ := loaded
  · subst same; exact UInt64.le_refl _
  · simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at slots
    obtain ⟨_, later, _⟩ := slots
    exact UInt64.le_of_lt later

/-- The epoch of a justified checkpoint is not after the current one, so the finalized one is not either. -/
theorem finalized_le {fork : Fork} {t : BeaconState Preset.mainnet fork} (held : ChainSpecState config ⟨fork, t⟩) :
    t.finalizedCheckpoint.epoch ≤ getCurrentEpoch t := by
  obtain ⟨one, two⟩ := held.carried.invariant.ordered
  exact UInt64.le_trans one (UInt64.le_trans two (UInt64.le_trans held.carried.invariant.settled (getPreviousEpoch_le t)))

/-- The context of each route is one that the import can start with. -/
theorem Route.startContext (route : Route) {v : View f} {block : BlockOf f} {blockRoot : B256}
    (hashed : treeRoot block.message.abs = ok blockRoot) (proposal : route = .gossip → ProposalChecked config v.abs block)
    {ctxt : state_processing.consensus_context.ConsensusContext} (fresh : FreshContext v ctxt) :
    StartContext v block (route.context blockRoot (blockProposer block.message) ctxt) := by
  have known : ∀ r, some blockRoot = some r → treeRoot block.message.abs = ok r := fun r same => by
    rw [← Option.some.inj same]; exact hashed
  cases route with
  | whole =>
    exact ⟨⟨fresh.context.slot, fresh.context.current, fresh.context.previous, fun i found => fresh.context.proposer i found⟩,
      known, fresh.attestations, fresh.payloadAttestations⟩
  | gossip =>
    refine ⟨⟨fresh.context.slot, fresh.context.current, fresh.context.previous, fun i found => ?_⟩,
      known, fresh.attestations, fresh.payloadAttestations⟩
    rw [← Option.some.inj found, ← block_proposer_abs]
    exact (proposal rfl).proposer

/-- Each route checks the block, on the states of the import. -/
theorem Route.checksBlock (setting : Setting spec config) (route : Route) {v w : View f}
    {slot : types.core.slot_epoch.Slot} {block : BlockOf f} (states : ImportStates config v w slot block)
    (proposal : route = .gossip → ProposalChecked config v.abs block)
    {ctxt : state_processing.consensus_context.ConsensusContext} (start : StartContext v block ctxt) :
    ChecksBlock config spec v block (route.check w.state block.signed ctxt spec) := by
  cases route with
  | whole => exact bulk_then_block setting states start
  | gossip => exact body_then_block setting states start (proposal rfl)

/-- **EIP-8560: the import refuses a block with an attester slashing** from the epoch `disabledEpoch`, before it reads the state. The
theorem holds also when `stateTransitionAcross` accepts the block, as the spec has the rule in `on_block`: `specImport`. -/
theorem lighthouse_import_refused (setting : Setting spec config) (cache : Option BuildersCache) (route : Route) (block : BlockOf f)
    {disabledEpoch : types.core.slot_epoch.Epoch} (refused : SlashingsRefused disabledEpoch block) (x : AnyView)
    (parentSlot : types.core.slot_epoch.Slot) (stateRoot blockRoot : B256) :
    importBlock disabledEpoch cache route x.state parentSlot stateRoot blockRoot block.signed spec =
      ok (.Err .attesterSlashingsDisabled, x.state) :=
  importBlock_refused ((refusesSlashings_eq setting.fits disabledEpoch block).trans (by simp [refused]))

/-- `lighthouse_import` for a block that the rule of EIP-8560 lets through. -/
theorem import_of_allowed (setting : Setting spec config) (ready : ConfigReady config budget scoreBound)
    (cache : Option BuildersCache) (route : Route)
    {s : ForkedBeaconState Preset.mainnet} (held : ChainSpecState config s) (block : BlockOf f)
    {disabledEpoch : types.core.slot_epoch.Epoch} (allowed : ¬ SlashingsRefused disabledEpoch block)
    (needs : SlotsNeeds config budget scoreBound s block.abs.message.slot) (shaped : BlockShaped block)
    (formed : ∀ t, processSlotsAcross config .bls s block.abs.message.slot = .ok ⟨f.fork, t⟩ → BlockWellFormed config t block)
    {x : AnyView} {parentSlot : types.core.slot_epoch.Slot} {stateRoot blockRoot : B256}
    (keep : LoadedKeep block.abs.message.slot.toNat x.view)
    (loaded : ImportFrom config s x stateRoot) (parent : s.state.slot = u64 parentSlot)
    (order : x.view.abs.slot ≤ block.abs.message.slot ∨ x.forked = s)
    (hashed : treeRoot block.message.abs = ok blockRoot)
    (proposal : route = .gossip → s.state.slot < block.abs.message.slot ∧
      ∀ t, processSlotsAcross config .bls s block.abs.message.slot = .ok ⟨f.fork, t⟩ → ProposalChecked config t block) :
    Corr (importBlock disabledEpoch cache route x.state parentSlot stateRoot blockRoot block.signed spec)
      (stateTransitionAcross config .bls (.constant true) s block.abs true) ImportAccepts (fun r => ∃ e, r.1 = .Err e) := by
  have allowed : refusesSlashings disabledEpoch block.message.ref spec = ok false :=
    (refusesSlashings_eq setting.fits disabledEpoch block).trans (by simp [allowed])
  have early := needs.early
  have near : computeEpochAtSlot Preset.mainnet block.abs.message.slot ≠ FAR_FUTURE_EPOCH := by
    intro far
    have number : (computeEpochAtSlot Preset.mainnet block.abs.message.slot).toNat = block.abs.message.slot.toNat / 32 :=
      UInt64.toNat_div _ _
    rw [far, show FAR_FUTURE_EPOCH.toNat = 2 ^ 64 - 1 by decide] at number
    omega
  have at_slot := block_slot_abs block
  obtain ⟨named, read, good, bad⟩ := LeanLh.Refines.block_fork_name_ok setting block near
  by_cases later : s.state.slot < block.abs.message.slot
  swap
  · -- The block is not after its parent.
    have rejected : stateTransitionAcross config .bls (.constant true) s block.abs true =
        .error (.slotNotAfter block.abs.message.slot s.state.slot) := by
      simp only [stateTransitionAcross, processSlotsAcross, ensure, later, ↓reduceIte]
      rfl
    cases named with
    | Err e => exact .inr ⟨_, _, importBlock_other_fork allowed read, rejected, _, rfl⟩
    | Ok called =>
      have early : (blockSlot block.message).val ≤ parentSlot.val := by
        have := UInt64.le_iff_toNat_le.mp (UInt64.not_lt.mp later)
        rwa [parent, at_slot, u64_toNat, u64_toNat] at this
      cases route with
      | gossip => exact absurd (proposal rfl).1 later
      | whole =>
        obtain rfl : x.forked = s := by
          rcases order with below | same
          · rcases loaded.state with same | slots
            · exact same
            · -- A state after some slots is after the block too.
              have ahead : s.state.slot < x.view.abs.slot := by
                simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at slots
                obtain ⟨_, ahead, _⟩ := slots
                exact ahead
              exact absurd (UInt64.lt_of_lt_of_le ahead below) later
          · exact same
        have scheduled : config.consensusForkAtEpoch (computeEpochAtSlot Preset.mainnet block.abs.message.slot) = f.fork := by
          by_contra other
          obtain ⟨e, same⟩ := bad other
          cases same
        rcases early_steps setting ready cache held block keep.slots needs.few shaped (UInt64.not_lt.mp later) needs.time scheduled
            (knownRoot parentSlot x.view.slot stateRoot) hashed (blockProposer block.message) with
          ⟨e, after, signing⟩ | ⟨w, y, ctxt, r, ctxt1, paid, signing, made, checked, payload⟩
        · exact .inr ⟨_, _, importBlock_signature_state_error allowed read signing, rejected, _, rfl⟩
        · cases r with
          | Err e => exact .inr ⟨_, _, importBlock_signatures_error allowed read signing made checked, rejected, _, rfl⟩
          | Ok _ =>
            have rest := importBlock_verified (r := stateRoot) allowed read signing made checked
            cases paid with
            | Err e => exact .inr ⟨_, _, rest.trans (importVerified_payload_error payload), rejected, _, rfl⟩
            | Ok _ => exact .inr ⟨_, _, rest.trans (importVerified_early payload early), rejected, _, rfl⟩
  have order : x.view.slot.val ≤ (blockSlot block.message).val := by
    have : x.view.abs.slot ≤ block.abs.message.slot := by
      rcases order with below | same
      · exact below
      · rw [show x.view.abs.slot = s.state.slot by rw [← same]; rfl]; exact UInt64.le_of_lt later
    have := UInt64.le_iff_toNat_le.mp this
    rwa [View.abs_slot, at_slot, u64_toNat, u64_toNat] at this
  have after : ¬ (blockSlot block.message).val ≤ parentSlot.val := by
    have := UInt64.lt_iff_toNat_lt.mp later
    rw [parent, at_slot, u64_toNat, u64_toNat] at this
    omega
  have between : ¬ (x.view.slot.val < parentSlot.val ∨ (blockSlot block.message).val < x.view.slot.val) := by
    have := UInt64.le_iff_toNat_le.mp loaded.order
    rw [parent, View.abs_slot, u64_toNat, u64_toNat] at this
    omega
  rcases import_slots setting ready cache (by rw [← at_slot]; exact keep) held (by rw [← at_slot]; exact needs) (by rw [← at_slot]; exact later) loaded order
      parent with
    ⟨⟨liveW, wv⟩, y, ⟨live, u⟩, signing, unmoved, ran, walked, way, signer, advanced, filled⟩ | ⟨e, after', err, signing, walked⟩
  swap
  · -- The slots fail.
    rw [← at_slot] at walked
    have rejected : stateTransitionAcross config .bls (.constant true) s block.abs true = .error err := by
      rw [stateTransitionAcross, walked]; rfl
    cases named with
    | Err e => exact .inr ⟨_, err, importBlock_other_fork allowed read, rejected, _, rfl⟩
    | Ok called => exact .inr ⟨_, err, importBlock_signature_state_error allowed read signing, rejected, _, rfl⟩
  rw [← at_slot] at walked signer advanced way
  have walked : processSlotsAcross config .bls s block.abs.message.slot = .ok ⟨live.fork, u.abs⟩ := walked
  have schedule : config.consensusForkAtEpoch (computeEpochAtSlot Preset.mainnet block.abs.message.slot) = live.fork :=
    scheduled_after_slots held needs walked
  by_cases scheduled : config.consensusForkAtEpoch (computeEpochAtSlot Preset.mainnet block.abs.message.slot) = f.fork
  swap
  · -- The block is of another fork.
    obtain ⟨e, rfl⟩ := bad scheduled
    exact .inr ⟨_, _, importBlock_other_fork allowed read,
      stateTransitionAcross_other (fun same => scheduled (schedule.trans same)) walked, _, rfl⟩
  obtain rfl := good scheduled
  obtain ⟨epoch, t', whole, landed, sources, signs⟩ := signer.signers
  obtain rfl : liveW = live := Live.fork_injective (congrArg ForkedBeaconState.fork whole).symm
  obtain rfl : t' = u.abs := (eq_of_heq (ForkedBeaconState.mk.inj whole).2).symm
  obtain rfl : liveW = f := Live.fork_injective (schedule.symm.trans scheduled)
  -- The caches, and what the block needs.
  have heldT : ChainSpecState config ⟨liveW.fork, u.abs⟩ := held.after_slots needs walked
  have fits : RegistryFits u.abs := held.registry heldT needs.few walked
  have load : registryLoad u.abs ≤ 2 ^ 24 := by
    have advancedOk := walked
    simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at advancedOk
    obtain ⟨_, _, advancedOk⟩ := advancedOk
    exact Nat.le_trans (advanceSlotsAcross_registryLoad_le advancedOk (Nat.le_trans (by decide) held.fulu)) needs.few
  have time : u.abs.genesisTime = s.state.genesisTime := genesisTime_processSlotsAcross held.fulu walked
  have reached : u.abs.slot = block.abs.message.slot := advanced.slot
  have rooted : ParentRooted u.abs := parentRooted_processSlotsAcross later (by
    rw [show Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT.toNat = 8192 from rfl]; omega) walked
  have finalized := finalized_le heldT
  have formed' := formed _ walked
  have proposal' := fun gossip => (proposal gossip).2 _ walked
  obtain ⟨v, built, more, committees, sum⟩ := build_all_committee_caches_ok setting u fits
  have same := more.abs
  have start : BlockReadyStart v := by
    obtain ⟨cached, balance, whole⟩ := more.same
    refine blockReadyStart_of advanced (more.caches advanced.caches) (sum advanced.total) (fun gloas => ?_)
      ⟨cached, balance, u.pubkey_cache, u.exit_cache, u.slashings_cache, whole⟩ same
    have := filled gloas
    rw [whole]
    exact this
  obtain ⟨ctxt, made, fresh⟩ := context_new_ok v
  rw [← same] at heldT fits load time reached rooted finalized formed' proposal' walked sources signs landed
  have made' : state_processing.consensus_context.ConsensusContext.new (blockSlot block.message) = ok ctxt := by
    have : v.slot = blockSlot block.message := u64_injective (by rw [← View.abs_slot, ← at_slot]; exact reached)
    rw [← this]; exact made
  have blockNeeds := blockNeeds_of ready heldT fits load (by rw [reached]; exact early)
    (by rw [reached, time]; exact needs.time) formed'
  have states : ImportStates config v wv (blockSlot block.message) block :=
    { ready := signer.ready, epoch := (by rw [← at_slot]; exact epoch.symm), start, built := committees, needs := blockNeeds,
      landed := (by rw [← at_slot]; exact reached), reached := (by rw [← at_slot]; cases liveW <;> rfl), sources,
      signs := (by rw [← at_slot]; exact signs), rooted, finalized }
  rw [stateTransitionAcross_same (by cases liveW <;> rfl) walked, applySignedBlock_eq]
  rcases route.checksBlock setting states proposal' (route.startContext hashed proposal' fresh) with
    ⟨ctxt1, checked, run⟩ | ⟨e, ctxt1, checked, err, rejected⟩
  swap
  · -- A bad signature.
    rw [rejected]
    exact .inr ⟨_, err, importBlock_signatures_error allowed read signing made' checked, rfl, _, rfl⟩
  have rest := importBlock_verified (r := stateRoot) allowed read signing made' checked
  have here : y.view.slot = x.view.slot := u64_injective (by
    have := congrArg (fun forked => forked.state.slot) unmoved
    simpa only [AnyView.forked, View.abs_slot] using this)
  rcases earlyPayload_corr (y := y) (spec := spec) setting block (by rw [unmoved, same]; exact way) reached
      ⟨ready.schedule, UInt64.le_iff_toNat_le.mpr (by
        have := heldT.started
        rwa [show getCurrentEpoch (ForkedBeaconState.mk liveW.fork v.abs).state = computeEpochAtSlot Preset.mainnet block.abs.message.slot by
          rw [← reached]; rfl] at this)⟩
      ⟨ready.seconds, by rw [time]; exact needs.time⟩ with paid | ⟨e, err, paid, rejected⟩
  swap
  · -- A bad payload.
    rw [rejected]
    exact .inr ⟨_, err, rest.trans (importVerified_payload_error paid), rfl, _, rfl⟩
  rw [← here] at ran between
  rcases run with ⟨_, after, applied, accepted, ⟨⟩, d, ctxt2, rfl, rfl, keep⟩ | ⟨⟨r, state4, ctxt2⟩, err, applied, rejected, e, stopped⟩
  · -- The block is right. The roots decide.
    obtain ⟨b, computed, hash⟩ := canonical_root_ok setting.h64 d
    have whole := rest.trans (importVerified_block_ok paid after between ran built applied computed)
    have check : checkStateRoot true d.abs block.abs.message =
        if block.abs.message.stateRoot = root b then .ok () else
          .error (.wrongStateRoot block.abs.message.stateRoot (root b)) := by
      simp only [checkStateRoot, ↓reduceIte, hash, ensure]
      rfl
    rw [accepted]
    show Corr _ (checkStateRoot true d.abs block.abs.message >>= fun _ => return d.abs) _ _
    rw [whole, check]
    by_cases equal : block.abs.message.stateRoot = root b
    · rw [ite_eq_left equal, ite_eq_left equal]
      exact .inl ⟨_, d.abs, rfl, rfl, d, rfl, rfl, keep⟩
    · rw [ite_eq_right equal, ite_eq_right equal]
      exact .inr ⟨_, _, rfl, rfl, _, rfl⟩
  · dsimp only at stopped
    subst stopped
    rw [rejected]
    exact .inr ⟨_, err, rest.trans (importVerified_block_error paid after between ran built applied), rfl, _, rfl⟩

/-- **The import of a block is the spec's transition**, after the rule of EIP-8560: `specImport`. Lighthouse checks the signatures in bulk
on a cheap state, and then runs the block with no check. It accepts the block exactly when the spec does, and the state is then the one of
the spec. It never panics. This holds for each `cache` of deposit signatures, on the trusted model that it only holds right answers.

`s` is the state of the spec right after the parent. `x` is the state that the import loads: `s`, or `s` after some or all of
the slots before the block (`ImportFrom`).

- `needs`, `formed`: as in `lighthouse_transition`.
- `shaped`: the part of `formed` that needs no state. `formed` says nothing of a block that is not after its parent, as no slots lead
  to it, and the import checks the signatures of such a block too.
- `keep`: the caches of the loaded state. The store gives them.
- `order`: `get_advanced_hot_state` gives a state that is not after the block, or else the one right after the parent.
- `hashed`: the import knows the root of the block.
- `proposal`: for a block from gossip, `GossipVerifiedBlock::new` has checked that it is after its parent, that its proposer is right, and
  the signature of the proposer. -/
theorem lighthouse_import (setting : Setting spec config) (ready : ConfigReady config budget scoreBound)
    (cache : Option BuildersCache) (route : Route)
    {s : ForkedBeaconState Preset.mainnet} (held : ChainSpecState config s) (block : BlockOf f)
    {disabledEpoch : types.core.slot_epoch.Epoch}
    (needs : SlotsNeeds config budget scoreBound s block.abs.message.slot) (shaped : BlockShaped block)
    (formed : ∀ t, processSlotsAcross config .bls s block.abs.message.slot = .ok ⟨f.fork, t⟩ → BlockWellFormed config t block)
    {x : AnyView} {parentSlot : types.core.slot_epoch.Slot} {stateRoot blockRoot : B256}
    (keep : LoadedKeep block.abs.message.slot.toNat x.view)
    (loaded : ImportFrom config s x stateRoot) (parent : s.state.slot = u64 parentSlot)
    (order : x.view.abs.slot ≤ block.abs.message.slot ∨ x.forked = s)
    (hashed : treeRoot block.message.abs = ok blockRoot)
    (proposal : route = .gossip → s.state.slot < block.abs.message.slot ∧
      ∀ t, processSlotsAcross config .bls s block.abs.message.slot = .ok ⟨f.fork, t⟩ → ProposalChecked config t block) :
    Corr (importBlock disabledEpoch cache route x.state parentSlot stateRoot blockRoot block.signed spec)
      (specImport config disabledEpoch s block) ImportAccepts (fun r => ∃ e, r.1 = .Err e) := by
  by_cases refused : SlashingsRefused disabledEpoch block
  · obtain ⟨err, rejected⟩ := specImport_refused (config := config) refused s
    exact .inr ⟨_, err, lighthouse_import_refused setting cache route block refused x parentSlot stateRoot blockRoot, rejected, _, rfl⟩
  · rw [specImport_allowed refused hashed]
    exact (import_of_allowed setting ready cache route held block refused needs shaped formed keep loaded parent order
      hashed proposal).mapError _

/-- **The import of a block on mainnet**, with the constants of `ChainSpec::mainnet()`. The rule of EIP-8560 starts at the epoch 501248. -/
theorem lighthouse_import_mainnet (h64 : System.Platform.numBits = 64) (rest : types.core.chain_spec.ChainSpec)
    (cache : Option BuildersCache) (route : Route) {s : ForkedBeaconState Preset.mainnet}
    (held : ChainSpecState Config.mainnet s) (block : BlockOf f)
    (needs : SlotsNeeds Config.mainnet (2 ^ 57) (2 ^ 23) s block.abs.message.slot) (shaped : BlockShaped block)
    (formed : ∀ t, processSlotsAcross Config.mainnet .bls s block.abs.message.slot = .ok ⟨f.fork, t⟩ →
      BlockWellFormed Config.mainnet t block)
    {x : AnyView} {parentSlot : types.core.slot_epoch.Slot} {stateRoot blockRoot : B256}
    (keep : LoadedKeep block.abs.message.slot.toNat x.view)
    (loaded : ImportFrom Config.mainnet s x stateRoot) (parent : s.state.slot = u64 parentSlot)
    (order : x.view.abs.slot ≤ block.abs.message.slot ∨ x.forked = s)
    (hashed : treeRoot block.message.abs = ok blockRoot)
    (proposal : route = .gossip → s.state.slot < block.abs.message.slot ∧
      ∀ t, processSlotsAcross Config.mainnet .bls s block.abs.message.slot = .ok ⟨f.fork, t⟩ →
        ProposalChecked Config.mainnet t block) :
    Corr (importBlock 501248#u64 cache route x.state parentSlot stateRoot blockRoot block.signed (mainnetSpec rest))
      (specImport Config.mainnet 501248#u64 s block) ImportAccepts
      (fun r => ∃ e, r.1 = .Err e) :=
  lighthouse_import ⟨h64, specFits_mainnet rest⟩ configReady_mainnet cache route held block needs shaped formed keep
    loaded parent order hashed proposal

/-- The epoch of EIP-8560 on mainnet is the one of the spec. -/
theorem specImport_mainnet_ok_iff {block : BlockOf f} {blockRoot : B256} (hashed : treeRoot block.message.abs = ok blockRoot)
    {s : ForkedBeaconState Preset.mainnet} {t : BeaconState Preset.mainnet f.fork} :
    specImport Config.mainnet 501248#u64 s block = .ok t ↔ attesterSlashingsAllowed Config.mainnet block.abs.message = true ∧
      stateTransitionAcross Config.mainnet .bls (.constant true) s block.abs true = .ok t :=
  specImport_ok_iff (by decide) hashed

/-- **The attester slashings on mainnet**: from the epoch 501248, the import refuses each block that has one, before it reads the
state. -/
theorem lighthouse_import_mainnet_refused (h64 : System.Platform.numBits = 64) (rest : types.core.chain_spec.ChainSpec)
    (cache : Option BuildersCache) (route : Route) (block : BlockOf f) (some : block.message.body.attesterSlashings ≠ [])
    (late : 501248 ≤ computeEpochAtSlot Preset.mainnet block.abs.message.slot) (x : AnyView)
    (parentSlot : types.core.slot_epoch.Slot) (stateRoot blockRoot : B256) :
    importBlock 501248#u64 cache route x.state parentSlot stateRoot blockRoot block.signed (mainnetSpec rest) =
      ok (.Err .attesterSlashingsDisabled, x.state) :=
  lighthouse_import_refused ⟨h64, specFits_mainnet rest⟩ cache route block ⟨some, late⟩ x parentSlot stateRoot blockRoot

end LeanLh.Refines
