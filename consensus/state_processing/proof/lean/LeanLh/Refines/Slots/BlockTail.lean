module

public import LeanLh.Refines.Slots.BlockCode
public import LeanLh.Refines.Operations.ProcessDefs
public import LeanLh.Refines.Slots.BlockState
public import LeanLh.Spec.RequestsTotal
public import LeanLh.Refines.Operations.SyncAggregate
public import LeanLh.Refines.EpochRest.Progressive
public import LeanLh.Refines.EpochRest.ProgressiveInit
public import LeanLh.Refines.Withdrawals.Randao
public import LeanLh.Refines.Withdrawals.Eth1
public import LeanLh.Spec.Transition

/-!
# The end of a block: the RANDAO reveal, the eth1 data, the operations and the sync aggregate
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The state between two steps of a block, before its operations. `p` is the proposer. -/
structure Midway (config : Config) (v : View f) (p : U64) : Prop where
  state : BlockState config v.abs
  ready : BlockReady v
  votes : VotesReady config v
  bits : BitsShaped v
  proposes : getBeaconProposerIndex v.abs = .ok (u64 p)
  known : p.val < v.validators.vals.length

theorem BlockKeep.of_ready {w : View f} (ready : BlockReady w) (bits : BitsShaped w) (pubkeys : PubkeysBuilt w) : BlockKeep w where
  pubkeys := pubkeys
  caches := ready.caches
  bits := bits
  total := .inr ready.ready.total
  slashings := ready.ready.slashings
  progressive := by
    obtain ⟨inner, built, now⟩ := ready.ready.progressive
    intro other found
    rw [built] at found
    cases found
    exact now

theorem metrics_ok {w : View f} (ready : BlockReady w) :
    state_processing.common.update_progressive_balances_cache.update_progressive_balances_metrics
      w.progressive_balances_cache = ok (.Ok ()) := by
  obtain ⟨inner, built, now⟩ := ready.ready.progressive
  have epoch : u64 inner.current_epoch = getCurrentEpoch w.abs := by rw [now]; exact u64_toU64 _
  obtain ⟨previous, current⟩ := (ready.caches.progressive inner built).2 (.inl (congrArg UInt64.toNat epoch))
  have whole : w.progressive_balances_cache = ⟨some inner⟩ := by rw [← built]
  rw [whole]
  exact update_progressive_balances_metrics_ok previous current

theorem codeSync_corr (setting : Setting spec config) (v : View f) (ready : BlockReady v) (bits : BitsShaped v)
    (body : BodyOf f) (size : body.sync.sync_committee_bits.bits.length = 512)
    (sums : Signatures.SyncKeysOk (v.abs.currentSyncCommittee f.altair).value) (p : U64)
    (proposes : getBeaconProposerIndex v.abs = .ok (u64 p)) (known : p.val < v.validators.vals.length)
    (ctxt : state_processing.consensus_context.ConsensusContext) :
    BlockStepCorr (BlockCode.codeSync v.state body.ref p .True ctxt spec)
      (processSyncAggregate config .bls v.abs f.altair (body.abs.syncAggregate f.altair))
      (fun _ w _ => BlockKeep w) := by
  have read : types.block.beacon_block_body.BeaconBlockBodyRef.sync_aggregate body.ref = ok (.Ok body.sync) := by
    cases f <;> rfl
  have same : body.abs.syncAggregate f.altair = syncAggregate body.sync := by cases f <;> rfl
  rw [same]
  unfold BlockCode.codeSync
  rcases process_sync_aggregate_corr setting v ready.registry body.sync size sums p proposes known with
    ⟨_, t, run, value, x, w, rfl, rfl, ⟨balances, keys, changed⟩, filled, registry⟩ | ⟨⟨r, s⟩, err, run, value, e, failed⟩
  · have ready' : BlockReady w := by
      refine .of_registry registry ?_
      subst changed
      exact ready.ready.congr rfl rfl rfl rfl rfl
    have bits' : BitsShaped w := by
      subst changed
      exact ⟨bits.justification, by cases f <;> exact bits.availability⟩
    simp only [read, run, lh, metrics_ok ready', is_progressive_balances_enabled_eq, ↓reduceIte]
    exact .inl ⟨_, _, rfl, value, x, w, ctxt, rfl, rfl, .of_ready ready' bits' filled⟩
  · subst failed
    simp only [read, run, lh]
    exact .inr ⟨_, err, rfl, value, e, rfl⟩

theorem RegistryShaped.congr {s t : BeaconState Preset.mainnet f.fork} (h : RegistryShaped s f.altair)
    (slot : t.slot = s.slot) (validators : t.validators = s.validators)
    (balances : t.balances.data.size = s.balances.data.size)
    (previous : t.previousEpochParticipation = s.previousEpochParticipation)
    (current : t.currentEpochParticipation = s.currentEpochParticipation)
    (scores : t.inactivityScores = s.inactivityScores) : RegistryShaped t f.altair := by
  have now : getCurrentEpoch t = getCurrentEpoch s := by simp only [getCurrentEpoch, slot]
  have before : getPreviousEpoch t = getPreviousEpoch s := by simp only [getPreviousEpoch, now]
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · rw [balances, validators]; exact h.balances
  · rw [previous, validators]; exact h.previous
  · rw [current, validators]; exact h.current
  · rw [scores, validators]; exact h.scores
  · rw [validators]; exact h.keys
  · rw [validators, current, now]; exact h.flags.current
  · rw [validators, previous, before]; exact h.flags.previous

theorem ParentKept.of_validators {s t : BeaconState Preset.mainnet f.fork} (slot : t.slot = s.slot)
    (validators : t.validators = s.validators) : ParentKept s t :=
  ⟨(RequestStep.refl s).congr slot validators, .of_validators (congrArg (·.data) validators) slot⟩

/-- `w` is `v` after steps that write only the fields named here. -/
def MidwayWrites (v w : View f) : Prop :=
  ∃ balances nextIndex nextValidator partials mixes data votes extra, w = { v with
    balances := balances, next_withdrawal_index := nextIndex, next_withdrawal_validator_index := nextValidator,
    pending_partial_withdrawals := partials, randao_mixes := mixes, eth1_data := data, eth1_data_votes := votes,
    extra := extra }

/-- The same for the states of the spec, as far as the rest of the block reads them. -/
structure MidwaySame (s t : BeaconState Preset.mainnet f.fork) : Prop where
  slot : t.slot = s.slot
  validators : t.validators = s.validators
  previous : t.previousEpochParticipation = s.previousEpochParticipation
  current : t.currentEpochParticipation = s.currentEpochParticipation
  scores : t.inactivityScores = s.inactivityScores
  forks : t.forkVersions = s.forkVersions
  committee : t.currentSyncCommittee = s.currentSyncCommittee
  lookahead : t.proposerLookahead = s.proposerLookahead
  deposits : DepositsEnded s → DepositsEnded t

theorem MidwayWrites.same {v w : View f} (writes : MidwayWrites v w) : MidwaySame v.abs w.abs := by
  obtain ⟨_, _, _, _, _, _, _, _, rfl⟩ := writes
  cases f <;> exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, id⟩

/-- A step before the operations keeps `Midway`. -/
theorem Midway.step {v w : View f} {p : U64} (h : Midway config v p) (caches : CachesOk w) (writes : MidwayWrites v w)
    (size : w.balances.vals.length = v.balances.vals.length)
    (availability : AvailabilityShaped v → AvailabilityShaped w) (queues : ∀ electra, QueuesFit w.abs electra)
    (partials : PartialsHaveAddress w.abs) (pending : PendingFits w.abs f.electra) : Midway config w p := by
  have balances : w.abs.balances.data.size = v.abs.balances.data.size := by simp [size]
  have same := writes.same
  have shaped := h.state.shaped.congr same.slot same.validators balances same.previous same.current same.scores
  have state := h.state.step (.of_validators same.slot same.validators) same.forks same.committee shaped queues partials
    pending (same.deposits h.state.deposits)
  have proposes : getBeaconProposerIndex w.abs = .ok (u64 p) := by
    rw [← h.proposes]
    exact getBeaconProposerIndex_congr_fulu (by cases f <;> decide) same.slot same.lookahead
  obtain ⟨_, _, _, _, _, _, _, _, rfl⟩ := writes
  exact {
    state, proposes
    ready := ⟨caches, h.ready.ready.congr rfl rfl rfl rfl rfl, shaped⟩
    votes := h.votes.congr rfl rfl rfl rfl availability
    bits := ⟨h.bits.justification, availability h.bits.availability⟩
    known := h.known }

/-- The RANDAO reveal and the eth1 data keep `Midway`. -/
theorem Midway.votes_step {v w : View f} {p : U64} (h : Midway config v p) (caches : CachesOk w)
    (same : ∃ mixes data votes, w = { v with randao_mixes := mixes, eth1_data := data, eth1_data_votes := votes }) :
    Midway config w p := by
  obtain ⟨mixes, data, votes, rfl⟩ := same
  refine h.step caches ⟨_, _, _, _, _, _, _, _, rfl⟩ rfl ?_ ?_ ?_ ?_
  · intro shaped; cases f <;> exact shaped
  · have := h.state.queues
    cases f <;> exact this
  · have := h.state.partials
    cases f <;> exact this
  · have := h.state.pending
    cases f <;> exact this

theorem abs_committee {v w : View f} (same : w.current_sync_committee = v.current_sync_committee) :
    w.abs.currentSyncCommittee = v.abs.currentSyncCommittee := by
  cases v; cases w; cases same; cases f <;> rfl

theorem abs_lookahead {v w : View f} (same : w.proposer_lookahead = v.proposer_lookahead) :
    w.abs.proposerLookahead = v.abs.proposerLookahead := by
  cases v; cases w; cases same; cases f <;> rfl

/-- The fields that the sync aggregate reads, and the operations keep. -/
structure SyncSame (v w : View f) : Prop where
  slot : w.slot = v.slot
  lookahead : w.proposer_lookahead = v.proposer_lookahead
  committee : w.current_sync_committee = v.current_sync_committee
  justification : w.justification_bits = v.justification_bits
  availability : AvailabilityShaped v → AvailabilityShaped w

theorem OperationsKeep.midway {v w : View f} (keep : OperationsKeep v w) : SyncSame v w := by
  obtain ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, extra, rfl, payments⟩ := keep
  refine ⟨rfl, rfl, rfl, rfl, ?_⟩
  cases f with
  | fulu => exact id
  | gloas =>
    obtain ⟨_, rfl⟩ := payments
    exact id

/-- The statement of `process_operations_corr` of the area `Operations`. The block is proved from it, and `Block.lean` puts
the theorem in. -/
def OperationsCorr (spec : types.core.chain_spec.ChainSpec) (config : Config) : Prop :=
  ∀ {f : Live} (v : View f), BlockReady v → VotesReady config v → ∀ body : BodyOf f, OperationsFit config v body →
    ∀ (parent_slot : Option types.core.slot_epoch.Slot) (parentSlot : Consensus.Slot),
    (f = .gloas → parent_slot.map u64 = some parentSlot) →
    ∀ ctxt : state_processing.consensus_context.ConsensusContext, ContextOk v ctxt → IndexedOk v ctxt body.attestations →
    ctxt.indexed_payload_attestations.entries = [] →
    BlockStepCorr
      (state_processing.per_block_processing.process_operations.process_operations v.state body.ref .True parent_slot
        ctxt spec)
      (processOperations config .bls v.abs body.abs parentSlot)
      (fun _ w ctxt' => OperationsKeep v w ∧ v.validators.vals.length ≤ w.validators.vals.length ∧ BlockReady w ∧
        ContextOk w ctxt')

/-- The end of a block, from the RANDAO reveal on. -/
theorem codeTail_corr (setting : Setting spec config) (operations : OperationsCorr spec config)
    (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0)
    (v : View f) (p : U64) (h : Midway config v p) (block : MessageOf f) (shaped : BodyShaped block.body)
    (slot : block.abs.slot = v.abs.slot) (roots : RootsDiffer (block.body.attestations.map AttestationOf.abs))
    (payloadRoots : RootsDiffer (block.body.payloadVotes.map payloadAttestation))
    (parent_slot : Option types.core.slot_epoch.Slot) (parentSlot : Slot)
    (parent : f = .gloas → parent_slot.map u64 = some parentSlot)
    (ctxt : state_processing.consensus_context.ConsensusContext) (context : ContextOk v ctxt)
    (attestations : ctxt.indexed_attestations.entries = [])
    (payloadAttestations : ctxt.indexed_payload_attestations.entries = []) :
    BlockStepCorr (BlockCode.codeTail v.state block.ref block.body.ref p parent_slot .True .True ctxt spec)
      (do
        let t ← processRandao config .bls v.abs block.body.abs
        let t ← processEth1Data f.beforeHeze t block.body.abs
        let t ← processOperations config .bls t block.body.abs parentSlot
        processSyncAggregate config .bls t f.altair (block.body.abs.syncAggregate f.altair))
      (fun _ w _ => BlockKeep w) := by
  unfold BlockCode.codeTail
  rcases process_randao_corr setting v h.ready.caches block slot ctxt context with
    ⟨_, t, run, value, x, w, ctxt1, rfl, rfl, ⟨mixes, changed⟩, caches, ⟨i, moved⟩, context1⟩ |
      ⟨⟨r, s, c⟩, err, run, value, e, failed⟩
  swap
  · subst failed
    simp only [run, lh]
    exact .inr ⟨_, err, rfl, by rw [value]; rfl, e, rfl⟩
  have h1 : Midway config w p := h.votes_step caches ⟨mixes, _, _, changed⟩
  obtain ⟨data, read, voted⟩ := process_eth1_data_corr setting w caches block.body f.beforeHeze
  rcases voted with ⟨_, t, run2, value2, x2, w2, rfl, rfl, ⟨new, votes, changed2⟩, caches2⟩ | ⟨⟨r, s⟩, err, run2, value2, e, failed⟩
  swap
  · subst failed
    simp only [run, read, run2, Registry.fork_name_eq, Registry.heze_enabled_eq, Bool.false_eq_true, ↓reduceIte, lh]
    exact .inr ⟨_, err, rfl, by rw [value]; simp only [Bind.bind, Except.bind, value2], _, rfl⟩
  have h2 : Midway config w2 p := h1.votes_step caches2 ⟨_, new, votes, changed2⟩
  have context2 : ContextOk w2 ctxt1 := by
    subst changed2
    exact ⟨context1.slot, by have := context1.current; cases f <;> exact this,
      by have := context1.previous; cases f <;> exact this, by have := context1.proposer; cases f <;> exact this⟩
  have fit : OperationsFit config w2 block.body := {
    delay, shaped, roots, payloadRoots
    deposits := h2.state.deposits
    sums := getPendingBalanceToWithdraw_total h2.state.pending
    queues := h2.state.queues
    versions := h2.state.versions }
  rcases operations w2 h2.ready h2.votes block.body fit parent_slot parentSlot parent ctxt1 context2
      (.empty (by rw [moved]; exact attestations) _) (by rw [moved]; exact payloadAttestations) with
    ⟨_, t, run3, value3, x3, w3, ctxt3, rfl, rfl, keep, grows, ready3, -⟩ | ⟨⟨r, s, c⟩, err, run3, value3, e, failed⟩
  swap
  · subst failed
    simp only [run, read, run2, run3, Registry.fork_name_eq, Registry.heze_enabled_eq, Bool.false_eq_true,
      ↓reduceIte, lh]
    exact .inr ⟨_, err, rfl, by rw [value]; simp only [Bind.bind, Except.bind, value2, value3], e, rfl⟩
  simp only [run, read, run2, run3, Registry.fork_name_eq, Registry.heze_enabled_eq, Bool.false_eq_true,
      ↓reduceIte, lh]
  rw [value]
  simp only [Bind.bind, Except.bind, value2, value3]
  have kept := keep.midway
  exact codeSync_corr setting w3 ready3
    ⟨by rw [kept.justification]; exact h2.bits.justification, kept.availability h2.bits.availability⟩ block.body
    shaped.sync (by rw [abs_committee kept.committee]; exact h2.state.syncKeys) p
    (by rw [← h2.proposes]
        exact getBeaconProposerIndex_congr_fulu (by cases f <;> decide)
          (by rw [View.abs_slot, View.abs_slot, kept.slot]) (abs_lookahead kept.lookahead))
    (Nat.lt_of_lt_of_le h2.known grows) ctxt3

end LeanLh.Refines
