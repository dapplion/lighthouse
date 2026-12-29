module

public import LeanLh.Refines.Attestations.AttesterSlashingLoop
public import LeanLh.Refines.Attestations.Attestations
public import LeanLh.Refines.Attestations.PayloadProcess
public import LeanLh.Refines.Attestations.ProposerSlashings
public import LeanLh.Refines.Operations.ProcessDefs
public import LeanLh.Refines.Operations.ProcessSteps
public import LeanLh.Refines.Operations.SpecSteps
public import LeanLh.Refines.Operations.Deposits
public import LeanLh.Refines.Operations.BlsChanges
public import LeanLh.Refines.Operations.DepositRequests
public import LeanLh.Refines.Operations.WithdrawalRequests
public import LeanLh.Refines.Operations.Consolidations
public import LeanLh.Refines.Operations.SyncAggregate
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle

/-!
# `process_operations`

The slashings, the attestations, the exits and the changes of credentials, then the requests at Fulu or the payload
attestations at Gloas, against `processOperations`.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Operations

/-- The caches of the committees are for the epochs around the slot. -/
theorem committees_congr {v w : View f} (slot : w.slot = v.slot) (committees : w.committee_caches = v.committee_caches)
    {relative} (near : relative ≠ .Next) (built : CommitteesBuilt v relative) : CommitteesBuilt w relative := by
  have slots : w.abs.slot = v.abs.slot := by rw [View.abs_slot, View.abs_slot, slot]
  have now : getCurrentEpoch w.abs = getCurrentEpoch v.abs := by simp only [getCurrentEpoch, slots]
  have before : getPreviousEpoch w.abs = getPreviousEpoch v.abs := by simp only [getPreviousEpoch, now]
  obtain ⟨cache, place, key⟩ := built
  refine ⟨cache, by rw [committees]; exact place, ?_⟩
  rw [key]
  cases relative with
  | Previous => simp only [epochOf, before]
  | Current => simp only [epochOf, now]
  | Next => exact absurd rfl near

/-- What the steps of both forks give back. -/
structure SharedKeep (v w : View f) (ctxt ctxt' : state_processing.consensus_context.ConsensusContext) :
    Prop where
  keep : OperationsKeep v w
  ready : BlockReady w
  previous : CommitteesBuilt w .Previous
  current : CommitteesBuilt w .Current
  context : ContextOk w ctxt'
  partials : w.pending_partial_withdrawals = v.pending_partial_withdrawals
  consolidations : w.pending_consolidations = v.pending_consolidations
  payloadVotes : ctxt'.indexed_payload_attestations = ctxt.indexed_payload_attestations

/-- The steps of both forks. Either they all pass, and the code goes on with the last step. Or both sides reject the
block. Lighthouse checks the number of deposits in the middle of them. -/
theorem shared_corr (setting : Setting spec config) (v : View f) (ready : BlockReady v) (votes : VotesReady config v)
    (body : BodyOf f) (fit : OperationsFit config v body) (parent_slot : Option types.core.slot_epoch.Slot)
    (parentSlot : Consensus.Slot) (parent : f = .gloas → parent_slot.map u64 = some parentSlot)
    (ctxt : state_processing.consensus_context.ConsensusContext) (context : ContextOk v ctxt)
    (indexed : IndexedOk v ctxt body.attestations)
    (next : types.state.beacon_state.BeaconState → state_processing.consensus_context.ConsensusContext → Result Outcome) :
    (∃ w ctxt', sharedCode spec parent_slot body v.state ctxt next = next (View.state w) ctxt' ∧
      body.deposits.val = [] ∧ sharedSteps config v.abs body parentSlot = .ok w.abs ∧ SharedKeep v w ctxt ctxt') ∨
    (∃ e s ctxt', sharedCode spec parent_slot body v.state ctxt next = ok (.Err e, s, ctxt') ∧
      (body.deposits.val = [] → ∃ err, sharedSteps config v.abs body parentSlot = .error err)) := by
  have h64 := setting.h64
  unfold sharedCode sharedSteps
  /- The proposer slashings. -/
  rcases process_proposer_slashings_corr setting fit.delay v ready votes body ctxt context with
    ⟨_, _, run, run', _, a, ctxt1, rfl, rfl, keepA, readyA, votesA, contextA, proposerA, rfl⟩ |
    ⟨⟨_, s, c⟩, err, run, run', e, rfl⟩
  swap
  · exact .inr ⟨e, s, c, by simp only [run, lh], fun _ => ⟨err, by simp only [run', lh]⟩⟩
  have indexedA := keepA.indexedOk indexed proposerA
  simp only [run, run', lh]
  clear run run'
  /- The attester slashings. -/
  obtain ⟨slashings, list, corr⟩ := process_attester_slashings_corr setting fit.delay a readyA votesA body _ contextA
  simp only [list, lh]
  rcases corr with ⟨_, _, run, run', _, b, ctxt2, rfl, rfl, keepB, readyB, votesB, contextB, proposerB, rfl⟩ |
    ⟨⟨_, s, c⟩, err, run, run', e, rfl⟩
  swap
  · exact .inr ⟨e, s, c, by simp only [run, lh], fun _ => ⟨err, by simp only [run', lh]⟩⟩
  have indexedB := keepB.indexedOk indexedA proposerB
  simp only [run, run', lh]
  clear run run'
  /- The attestations. -/
  rcases process_attestations_corr setting b readyB votesB body fit.shaped.attestations fit.roots parent_slot parentSlot
      parent _ contextB indexedB with
    ⟨_, _, run, run', _, c, ctxt3, rfl, rfl, keepC, readyC, votesC, contextC, -, payloadC⟩ |
    ⟨⟨_, s, c⟩, err, run, run', e, rfl⟩
  swap
  · exact .inr ⟨e, s, c, by simp only [run, lh], fun _ => ⟨err, by simp only [run', lh]⟩⟩
  simp only [run, run', lh]
  clear run run'
  obtain ⟨partialsA, consolidationsA, indexA, startA⟩ := keepA.queues
  obtain ⟨partialsB, consolidationsB, indexB, startB⟩ := keepB.queues
  obtain ⟨partialsC, consolidationsC, indexC, startC⟩ := keepC.queues
  have partials := partialsC.trans (partialsB.trans partialsA)
  have consolidations := consolidationsC.trans (consolidationsB.trans consolidationsA)
  have ended := depositsEnded_congr (indexC.trans (indexB.trans indexA)) (startC.trans (startB.trans startA)) fit.deposits
  /- The deposits. -/
  have deposits := process_deposits_ok h64 spec c ended body.deposits
  by_cases none : body.deposits.val = []
  swap
  · rw [ite_eq_right none] at deposits
    obtain ⟨e, deposits⟩ := deposits
    exact .inr ⟨e, c.state, ctxt3, by simp only [Operations.depositsCode_eq, deposits, lh], fun h => absurd h none⟩
  rw [ite_eq_left none] at deposits
  simp only [Operations.depositsCode_eq, deposits, lh]
  /- The exits. -/
  rcases process_exits_corr setting fit.delay c readyC.registry (partialsSum_congr partials fit.sums) body.exits with
    ⟨_, _, run, run', _, d, rfl, rfl, ⟨_, _, _, _, shapeD⟩, readyD⟩ | ⟨⟨_, s⟩, err, run, run', e, rfl⟩
  swap
  · exact .inr ⟨e, s, ctxt3, by simp only [run, lh], fun _ => ⟨err, by simp only [run', lh]⟩⟩
  simp only [run, run', lh]
  clear run run'
  /- The changes of credentials. -/
  rcases process_bls_to_execution_changes_corr setting d readyD body.changes with
    ⟨_, _, run, run', _, w, rfl, rfl, ⟨_, shapeW⟩, readyW⟩ | ⟨⟨_, s⟩, err, run, run', e, rfl⟩
  swap
  · exact .inr ⟨e, s, ctxt3, by simp only [run, lh], fun _ => ⟨err, by simp only [run', lh]⟩⟩
  simp only [run, run', lh]
  clear run run'
  refine .inl ⟨w, ctxt3, rfl, none, rfl, ?_⟩
  have changed : OperationsKeep c w ∧ (w.slot = c.slot ∧ w.committee_caches = c.committee_caches ∧
      w.proposer_lookahead = c.proposer_lookahead) ∧ CachesReady w ∧
      w.pending_partial_withdrawals = c.pending_partial_withdrawals ∧
      w.pending_consolidations = c.pending_consolidations := by
    subst shapeD
    subst shapeW
    exact ⟨⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, rfl, PaymentsOnly.refl _⟩, ⟨rfl, rfl, rfl⟩,
      readyC.ready.congr rfl rfl rfl rfl rfl, rfl, rfl⟩
  obtain ⟨keepW, ⟨slot, committees, lookahead⟩, cachesW, partialsW, consolidationsW⟩ := changed
  exact {
    keep := (keepA.operations.trans (keepB.operations.trans keepC.operations)).trans keepW
    ready := .of_registry readyW cachesW
    previous := committees_congr slot committees (relative := .Previous) (by simp) votesC.previous
    current := committees_congr slot committees (relative := .Current) (by simp) votesC.current
    context := context_congr contextC slot lookahead
    partials := partialsW.trans partials
    consolidations := consolidationsW.trans consolidations
    payloadVotes := payloadC }

/-- The requests of the execution layer at Fulu. First the code fills the cache of the keys. -/
theorem requests_corr (setting : Setting spec config) (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0)
    (v : View .fulu) (ready : BlockReady v) (queues : ∀ electra, QueuesFit v.abs electra)
    (body : types.block.beacon_block_body.BeaconBlockBodyFulu)
    (ctxt : state_processing.consensus_context.ConsensusContext) (context : ContextOk v ctxt) :
    BlockStepCorr (requestsCode spec body.execution_requests v.state ctxt)
      (lastStep config (f := .fulu) body v.abs)
      (fun _ w ctxt' => OperationsKeep v w ∧ BlockReady w ∧ ContextOk w ctxt') := by
  obtain ⟨cache, filled, len, caches⟩ := update_pubkey_cache_ok setting v ready.caches ready.shaped.keys
  have readyA : RequestsReady { v with pubkey_cache := cache } :=
    ⟨ready_with_pubkey_cache ready.registry caches, len, fun electra =>
      queuesFit_congr (v := v) rfl rfl (queues electra)⟩
  have blockA : BlockReady { v with pubkey_cache := cache } :=
    .of_registry readyA.registry (ready.ready.congr rfl rfl rfl rfl rfl)
  have contextA : ContextOk { v with pubkey_cache := cache } ctxt := context_congr context rfl rfl
  have keepA : OperationsKeep v { v with pubkey_cache := cache } :=
    ⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _, rfl, PaymentsOnly.refl _⟩
  have same : View.abs { v with pubkey_cache := cache } = v.abs := rfl
  generalize ({ v with pubkey_cache := cache } : View .fulu) = a at filled readyA blockA contextA keepA same
  unfold requestsCode lastStep
  rw [← same]
  simp only [filled, lh]
  have values {T : Type} (xs : alloc.vec.Vec T) : xs.deref.val = xs.val := by simp [alloc.vec.Vec.deref]
  have one := process_deposit_requests_corr setting a readyA (Live.electra .fulu) body.execution_requests.deposits.vec.deref
    (fun gloas => by cases gloas)
  rw [values] at one
  rcases one with ⟨_, _, run, run', _, b, rfl, rfl, ⟨keepB, -⟩⟩ | ⟨⟨_, s⟩, err, run, run', e, rfl⟩
  swap
  · simp only [run, run', lh]
    exact .inr ⟨_, _, rfl, rfl, _, rfl⟩
  simp only [run, run', lh]
  clear run run'
  have two := process_withdrawal_requests_corr setting delay b keepB.ready (Live.electra .fulu)
    body.execution_requests.withdrawals.vec.deref
  rw [values] at two
  rcases two with ⟨_, _, run, run', _, c, rfl, rfl, ⟨keepC, -⟩⟩ | ⟨⟨_, s⟩, err, run, run', e, rfl⟩
  swap
  · simp only [run, run', lh]
    exact .inr ⟨_, _, rfl, rfl, _, rfl⟩
  simp only [run, run', lh]
  clear run run'
  have three := process_consolidation_requests_corr setting delay c keepC.ready (Live.electra .fulu)
    body.execution_requests.consolidations.vec.deref (fun gloas => by cases gloas)
  rw [values] at three
  rcases three with ⟨_, _, run, run', _, d, rfl, rfl, keepD⟩ | ⟨⟨_, s⟩, err, run, run', e, rfl⟩
  swap
  · simp only [run, run', lh]
    exact .inr ⟨_, _, rfl, rfl, _, rfl⟩
  simp only [run, run', lh]
  have keep := (keepB.trans keepC).trans keepD
  exact .inl ⟨_, _, rfl, rfl, (), d, ctxt, rfl, rfl, keepA.trans keep.operations, keep.blockReady blockA,
    keep.context contextA⟩

/-- The payload attestations at Gloas. -/
theorem payload_votes_corr (setting : Setting spec config) (v : View .gloas) (ready : BlockReady v)
    (versions : Signatures.VersionsOk config v.abs)
    (previous : CommitteesBuilt v .Previous) (current : CommitteesBuilt v .Current)
    (body : types.block.beacon_block_body.BeaconBlockBodyGloas)
    (sized : ∀ a ∈ body.payload_attestations.vec.val, a.aggregation_bits.bits.length = 512)
    (roots : RootsDiffer (body.payload_attestations.vec.val.map payloadAttestation))
    (ctxt : state_processing.consensus_context.ConsensusContext) (context : ContextOk v ctxt)
    (empty : ctxt.indexed_payload_attestations.entries = []) :
    BlockStepCorr (payloadVotesCode spec body.payload_attestations v.state ctxt)
      (lastStep config (f := .gloas) body v.abs)
      (fun _ w ctxt' => w = v ∧ ContextOk w ctxt') := by
  unfold payloadVotesCode lastStep
  rcases process_payload_attestations_corr setting v (by decide) versions ready.ready.total previous current body sized roots ctxt
      context (.empty empty _) with
    ⟨_, _, run, run', _, w, ctxt', rfl, rfl, rfl, contextW, -⟩ | ⟨⟨_, s, c⟩, err, run, run', e, rfl⟩
  · simp only [run, lh]
    exact .inl ⟨_, _, rfl, run', (), _, ctxt', rfl, rfl, rfl, contextW⟩
  · simp only [run, lh]
    exact .inr ⟨_, _, rfl, run', _, rfl⟩

end Operations

open Operations

/-- `process_operations` at Fulu and at Gloas is the spec's `processOperations`.

The context comes from the check of the block: it can know indexed attestations, but no payload attestation. -/
theorem process_operations_corr (setting : Setting spec config) (v : View f) (ready : BlockReady v)
    (votes : VotesReady config v) (body : BodyOf f) (fit : OperationsFit config v body)
    (parent_slot : Option types.core.slot_epoch.Slot) (parentSlot : Consensus.Slot)
    (parent : f = .gloas → parent_slot.map u64 = some parentSlot)
    (ctxt : state_processing.consensus_context.ConsensusContext) (context : ContextOk v ctxt)
    (indexed : IndexedOk v ctxt body.attestations) (empty : ctxt.indexed_payload_attestations.entries = []) :
    BlockStepCorr
      (state_processing.per_block_processing.process_operations.process_operations v.state body.ref .True parent_slot
        ctxt spec)
      (processOperations config .bls v.abs body.abs parentSlot)
      (fun _ w ctxt' => OperationsKeep v w ∧ v.validators.vals.length ≤ w.validators.vals.length ∧ BlockReady w ∧
        ContextOk w ctxt') := by
  have grows {w : View f} (ran : processOperations config .bls v.abs body.abs parentSlot = .ok w.abs) :
      v.validators.vals.length ≤ w.validators.vals.length := by
    have := (registryLifecycle_processOperations ran).size_le
    simpa using this
  have steps := processOperations_eq (config := config) v.abs body parentSlot
  have shared := shared_corr setting v ready votes body fit parent_slot parentSlot parent ctxt context indexed
    (lastCode spec body)
  cases f with
  | fulu =>
    have code : state_processing.per_block_processing.process_operations.process_operations v.state (BodyOf.ref body) .True
        parent_slot ctxt spec = sharedCode spec parent_slot body v.state ctxt (lastCode spec body) :=
      process_operations_fulu spec parent_slot body v ctxt
    rw [code]
    rcases shared with ⟨w, ctxt', run, none, run', keep⟩ | ⟨e, s, c, run, fails⟩
    · have last := requests_corr setting fit.delay w keep.ready
        (fun electra => queuesFit_congr keep.partials keep.consolidations (fit.queues electra)) body ctxt' keep.context
      have code : lastCode spec body w.state ctxt' = _ := lastCode_fulu spec body w ctxt'
      have accepted := steps.1 none
      rw [run', show (Except.ok w.abs >>= lastStep config body) = lastStep config body w.abs from rfl] at accepted
      rw [run, code]
      rcases last with ⟨_, _, one, two, _, x, ctxt'', rfl, rfl, keepX, readyX, contextX⟩ | ⟨r, err, one, two, failed⟩
      · exact .inl ⟨_, _, one, accepted.trans two, (), x, ctxt'', rfl, rfl, keep.keep.trans keepX,
          grows (accepted.trans two), readyX, contextX⟩
      · exact .inr ⟨r, err, one, accepted.trans two, failed⟩
    · have rejected : ∃ err, processOperations config .bls v.abs body.abs parentSlot = .error err := by
        by_cases none : body.deposits.val = []
        · obtain ⟨err, failed⟩ := fails none
          exact ⟨err, by rw [steps.1 none, failed]; rfl⟩
        · exact steps.2 none
      obtain ⟨err, rejected⟩ := rejected
      exact .inr ⟨_, err, run, rejected, e, rfl⟩
  | gloas =>
    rcases verify_operation_list_lengths_ok body with ⟨within, checked⟩ | ⟨long, e, checked⟩
    swap
    · obtain ⟨err, rejected⟩ := steps.2 long
      exact .inr ⟨_, err, process_operations_long spec parent_slot body v ctxt e checked, rejected, e, rfl⟩
    have code : state_processing.per_block_processing.process_operations.process_operations v.state (BodyOf.ref body) .True
        parent_slot ctxt spec = sharedCode spec parent_slot body v.state ctxt (lastCode spec body) :=
      process_operations_gloas spec parent_slot body v ctxt checked
    rw [code]
    have accepted := steps.1 within
    rcases shared with ⟨w, ctxt', run, -, run', keep⟩ | ⟨e, s, c, run, fails⟩
    · have last := payload_votes_corr setting w keep.ready (keep.keep.versions fit.versions) keep.previous keep.current body fit.shaped.payloadVotes
        fit.payloadRoots ctxt' keep.context (by rw [keep.payloadVotes]; exact empty)
      have code : lastCode spec body w.state ctxt' = _ := lastCode_gloas spec body w ctxt'
      rw [run', show (Except.ok w.abs >>= lastStep config body) = lastStep config body w.abs from rfl] at accepted
      rw [run, code]
      rcases last with ⟨_, _, one, two, _, x, ctxt'', rfl, rfl, rfl, contextX⟩ | ⟨r, err, one, two, failed⟩
      · exact .inl ⟨_, _, one, accepted.trans two, (), _, ctxt'', rfl, rfl, keep.keep, grows (accepted.trans two),
          keep.ready, contextX⟩
      · exact .inr ⟨r, err, one, accepted.trans two, failed⟩
    · obtain ⟨err, failed⟩ := fails (WithinLimits.deposits within)
      exact .inr ⟨_, err, run, by rw [accepted, failed]; rfl, e, rfl⟩

end LeanLh.Refines
