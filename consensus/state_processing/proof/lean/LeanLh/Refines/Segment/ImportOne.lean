module

public import LeanLh.Refines.Segment.CheckBlocks
public import LeanLh.Refines.Segment.ContextLater
public import LeanLh.Refines.Segment.SignedLater
public import LeanLh.Refines.Segment.EarlyState

/-!
# The import of one block of the run, after the batch

`importVerified_corr`: the import of a block after the signatures is the transition of the spec. The signatures and the context come from
the batch, on another state of the epoch. This is the second half of the proof of `lighthouse_import`.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Bulk LeanLh.Refines.Signatures lean_entry

variable {config : Config} {spec : types.core.chain_spec.ChainSpec} {budget scoreBound : Nat} {f : Live}

/-- `u` is the state of the code at the slot of the block. `s` is the state of the spec right after its parent. -/
structure AtBlock (config : Config) (budget scoreBound : Nat) (s : ForkedBeaconState Preset.mainnet) (block : BlockOf f)
    (u : View f) : Prop where
  held : ChainSpecState config s
  needs : SlotsNeeds config budget scoreBound s block.abs.message.slot
  walked : processSlotsAcross config .bls s block.abs.message.slot = .ok ⟨f.fork, u.abs⟩
  advanced : Advanced block.abs.message.slot ⟨f, u⟩
  pubkeys : f = .gloas → PubkeysBuilt u
  formed : BlockWellFormed config u.abs block

/-- The state `v` with all the caches, ready for the block. -/
structure BlockAt (config : Config) (block : BlockOf f) (v : View f) : Prop where
  start : BlockReadyStart v
  built : ∀ relative, CommitteesBuilt v relative
  needs : BlockNeeds config v block
  reached : v.abs.slot = block.abs.message.slot
  rooted : ParentRooted v.abs
  finalized : v.abs.finalizedCheckpoint.epoch ≤ getCurrentEpoch v.abs

theorem AtBlock.caches (setting : Setting spec config) (ready : ConfigReady config budget scoreBound)
    {s : ForkedBeaconState Preset.mainnet} {block : BlockOf f} {u : View f} (here : AtBlock config budget scoreBound s block u) :
    ∃ v : View f, types.state.beacon_state.BeaconState.build_all_committee_caches u.state spec = ok (.Ok (), v.state) ∧ v.abs = u.abs ∧
      BlockAt config block v := by
  obtain ⟨held, needs, walked, advanced, filled, formed⟩ := here
  have early := needs.early
  have heldT : ChainSpecState config ⟨f.fork, u.abs⟩ := held.after_slots needs f.notHeze walked
  have fits : RegistryFits u.abs := held.registry heldT needs.few walked
  have load : registryLoad u.abs ≤ 2 ^ 24 := by
    have advancedOk := walked
    simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at advancedOk
    obtain ⟨_, _, advancedOk⟩ := advancedOk
    exact Nat.le_trans (advanceSlotsAcross_registryLoad_le advancedOk (Nat.le_trans (by decide) held.fulu)) needs.few
  have time : u.abs.genesisTime = s.state.genesisTime := genesisTime_processSlotsAcross held.fulu walked
  have reached : u.abs.slot = block.abs.message.slot := advanced.slot
  have rooted : ParentRooted u.abs := parentRooted_processSlotsAcross (slotNotAfter_lt walked) (by
    rw [show Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT.toNat = 8192 from rfl]; omega) walked
  have finalized := finalized_le heldT
  obtain ⟨v, built, more, committees, sum⟩ := build_all_committee_caches_ok setting u fits
  have same := more.abs
  have start : BlockReadyStart v := by
    obtain ⟨cached, balance, whole⟩ := more.same
    refine blockReadyStart_of advanced (more.caches advanced.caches) (sum advanced.total) (fun gloas => ?_)
      ⟨cached, balance, u.pubkey_cache, u.exit_cache, u.slashings_cache, whole⟩ same
    have := filled gloas
    rw [whole]
    exact this
  refine ⟨v, built, same, ?_⟩
  rw [← same] at heldT fits load time reached rooted finalized formed
  exact ⟨start, committees, blockNeeds_of ready heldT fits load (by rw [reached]; exact early)
    (by rw [reached, time]; exact needs.time) (by rw [reached]; exact needs.heze) formed, reached, rooted, finalized⟩

/-- The first check of the payload does not panic, on each state of the epoch of the block. -/
theorem earlyPayload_inside (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) (v : View f) (block : BlockOf f)
    (epoch : computeEpochAtSlot Preset.mainnet block.abs.message.slot = getCurrentEpoch v.abs)
    (started : config.FULU_FORK_EPOCH.toNat ≤ (getCurrentEpoch v.abs).toNat)
    (time : 1000 * v.abs.genesisTime.toNat + block.abs.message.slot.toNat * config.SLOT_DURATION_MS.toNat < 2 ^ 64) :
    ∃ paid, earlyPayload v.state block.message.ref spec = ok paid := by
  cases f with
  | gloas => exact ⟨_, earlyPayload_gloas _ block⟩
  | fulu =>
    have source : PayloadSource v.abs { v.abs with slot := block.abs.message.slot } := by
      refine ⟨rfl, rfl, ?_⟩
      rw [show getCurrentEpoch ({ v.abs with slot := block.abs.message.slot } : BeaconState Preset.mainnet .fusaka) =
        getCurrentEpoch v.abs from epoch]
      rfl
    rcases earlyPayload_fulu setting v block source rfl ⟨ready.schedule, UInt64.le_iff_toNat_le.mpr (by rw [epoch]; exact started)⟩
        ⟨ready.seconds, time⟩ with ran | ⟨e, _, ran, -⟩
    · exact ⟨_, ran⟩
    · exact ⟨_, ran⟩

theorem importVerified_slots_error {cache : Option BuildersCache} {y : AnyView} {block : BlockOf f} {parentSlot : types.core.slot_epoch.Slot}
    {r : B256} {ctxt : state_processing.consensus_context.ConsensusContext} {state1 : types.state.beacon_state.BeaconState}
    (paid : earlyPayload y.state block.message.ref spec = ok (.Ok ())) (later : ¬ (blockSlot block.message).val ≤ parentSlot.val)
    (between : ¬ (y.view.slot.val < parentSlot.val ∨ (blockSlot block.message).val < y.view.slot.val)) {e}
    (ran : importSlots cache parentSlot r spec ((blockSlot block.message).val - y.view.slot.val) y.state = ok (.Err e, state1)) :
    importVerified cache y.state parentSlot r block.signed ctxt spec = ok (.Err e, state1) := by
  have read : types.state.beacon_state.BeaconState.slot y.state = ok y.view.slot := View.slot_state y.view
  simp only [importVerified, lh, paid, read, later, between, ↓reduceIte, ran]

/-- **The import of a block whose signatures the batch has checked.** `y` is the loaded state, and `w` the state of the batch. -/
theorem importVerified_corr (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) (cache : Option BuildersCache)
    {s : ForkedBeaconState Preset.mainnet} {block : BlockOf f} {u w : View f} (here : AtBlock config budget scoreBound s block u)
    {y : AnyView} (way : y.forked = ⟨f.fork, u.abs⟩ ∨ processSlotsAcross config .bls y.forked block.abs.message.slot = .ok ⟨f.fork, u.abs⟩)
    {parentSlot : types.core.slot_epoch.Slot} {r : B256} (later : ¬ (blockSlot block.message).val ≤ parentSlot.val)
    (between : ¬ (y.view.slot.val < parentSlot.val ∨ (blockSlot block.message).val < y.view.slot.val))
    (ran : importSlots cache parentSlot r spec ((blockSlot block.message).val - y.view.slot.val) y.state = ok (.Ok (), u.state))
    (signer : SignReady w) (epoch : computeEpochAtSlot Preset.mainnet block.abs.message.slot = getCurrentEpoch w.abs)
    (duties : EpochDuties (w.forBlock block).abs u.abs) {ctxt : state_processing.consensus_context.ConsensusContext}
    (known : KnownContext spec (w.forBlock block) block ctxt)
    (signed : ∀ p, parentPart config u.abs block.abs.message.body = .ok p → RestSigned config p block.abs) :
    Corr (importVerified cache y.state parentSlot r block.signed ctxt spec)
      (stateTransitionAcross config .bls (.constant true) s block.abs true) ImportAccepts (fun r => ∃ e, r.1 = .Err e) := by
  obtain ⟨v, built, same, state⟩ := here.caches setting ready
  have walked := here.walked
  have reached : u.abs.slot = block.abs.message.slot := here.advanced.slot
  have started : config.FULU_FORK_EPOCH ≤ computeEpochAtSlot Preset.mainnet block.abs.message.slot := by
    have := (here.held.after_slots here.needs f.notHeze walked).started
    rw [UInt64.le_iff_toNat_le, ← reached]
    exact this
  have time : u.abs.genesisTime = s.state.genesisTime := genesisTime_processSlotsAcross here.held.fulu walked
  have payload := earlyPayload_corr (spec := spec) setting block way reached ⟨ready.schedule, started⟩
    ⟨ready.seconds, by rw [time]; exact here.needs.time⟩
  rw [← same] at walked duties signed payload
  have moved : KnownContext spec v block ctxt := known.later setting
    (signer.with_slot (by rw [← block_slot_abs]; exact epoch)) state.start.caches state.built duties
  rw [stateTransitionAcross_same (by cases f <;> rfl) walked, applySignedBlock_eq]
  rcases payload with paid | ⟨e, err, paid, rejected⟩
  swap
  · -- A bad payload.
    rw [rejected]
    exact .inr ⟨_, err, importVerified_payload_error paid, rfl, _, rfl⟩
  rcases per_block_processing_known_corr setting v state.start block state.needs state.rooted ctxt moved signed with
    ⟨_, after, applied, accepted, ⟨⟩, d, ctxt2, rfl, rfl, keep⟩ | ⟨⟨r, state4, ctxt2⟩, err, applied, rejected, e, stopped⟩
  · -- The block is right. The roots decide.
    obtain ⟨b, computed, hash⟩ := canonical_root_ok setting.h64 d
    have whole := importVerified_block_ok paid later between ran built applied computed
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
    exact .inr ⟨_, err, importVerified_block_error paid later between ran built applied, rfl, _, rfl⟩

end LeanLh.Refines
