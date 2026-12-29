module

public import LeanLh.Refines.Bulk.UncheckedCode
public import LeanLh.Refines.Bulk.UncheckedKnown

/-!
# `process_operations` without checks

`process_operations_unchecked_corr`: with good signatures, `process_operations` with `.False` is the spec's `processOperations`.
The context can know the indexed attestations of the block, of both kinds.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry LeanLh.Refines.Operations
open state_processing.per_block_processing state_processing.per_block_processing.process_operations

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The steps of both forks -/

theorem sameSigners_array {α ε : Type} {step : BeaconState Preset.mainnet f.fork → α → Except ε (BeaconState Preset.mainnet f.fork)}
    (each : ∀ s x t, step s x = .ok t → SameSigners config s t) {items : _root_.Array α} {s t : BeaconState Preset.mainnet f.fork}
    (ran : items.foldlM step s = .ok t) : SameSigners config s t := by
  rw [← Array.foldlM_toList] at ran
  exact SameSigners.foldlM each ran

theorem sameSigners_sharedSteps {s t : BeaconState Preset.mainnet f.fork} {body : BodyOf f} {parentSlot : Slot}
    (ran : sharedSteps config s body parentSlot = .ok t) : SameSigners config s t := by
  simp only [sharedSteps, bind_ok_iff] at ran
  obtain ⟨_, one, _, two, _, three, _, four, five⟩ := ran
  exact (sameSigners_array (fun _ _ _ h => sameSigners_processProposerSlashing h) one).trans
    ((sameSigners_array (fun _ _ _ h => sameSigners_processAttesterSlashing h) two).trans
      ((sameSigners_array (fun _ _ _ h => sameSigners_processAttestation h) three).trans
        ((sameSigners_array (fun _ _ _ h => sameSigners_processVoluntaryExit h) four).trans
          (sameSigners_array (fun _ _ _ h => sameSigners_processBlsToExecutionChange h) five))))

/-- With good signatures, the steps of both forks do the same with and without checks. -/
theorem shared_skipped (setting : Setting spec config) (v : View f) (ready : BlockReady v) (votes : VotesReady config v)
    (block : BlockOf f) (signed : BodySigned config v.abs block.abs)
    (fit : OperationsFit config v block.message.body) (parent_slot : Option types.core.slot_epoch.Slot)
    (parentSlot : Consensus.Slot) (parent : f = .gloas → parent_slot.map u64 = some parentSlot)
    (ctxt : state_processing.consensus_context.ConsensusContext) (context : ContextOk v ctxt)
    (indexed : IndexedOk v ctxt block.message.body.attestations)
    (next : types.state.beacon_state.BeaconState → state_processing.consensus_context.ConsensusContext → Result Outcome) :
    sharedWith .False spec parent_slot block.message.body v.state ctxt next =
      sharedCode spec parent_slot block.message.body v.state ctxt next := by
  have h64 := setting.h64
  unfold sharedWith sharedCode
  /- The proposer slashings. -/
  rw [process_proposer_slashings_skipped setting fit.delay v ready votes block signed ctxt context]
  rcases process_proposer_slashings_corr setting fit.delay v ready votes block.message.body ctxt context with
    ⟨_, _, run, run', _, a, ctxt1, rfl, rfl, keepA, readyA, votesA, contextA, proposerA, rfl⟩ |
    ⟨⟨_, s, c⟩, err, run, run', e, rfl⟩
  swap
  · simp only [run, lh]
  have indexedA := keepA.indexedOk indexed proposerA
  have signedA := BodySigned.congr (sameSigners_array (fun _ _ _ h => sameSigners_processProposerSlashing h) run') signed
  simp only [run, lh]
  clear run run'
  /- The attester slashings. -/
  obtain ⟨slashings, list, corr⟩ := process_attester_slashings_corr setting fit.delay a readyA votesA block.message.body _ contextA
  simp only [list, lh]
  rw [process_attester_slashings_skipped setting fit.delay a readyA votesA block signedA _ contextA list]
  rcases corr with ⟨_, _, run, run', _, b, ctxt2, rfl, rfl, keepB, readyB, votesB, contextB, proposerB, rfl⟩ |
    ⟨⟨_, s, c⟩, err, run, run', e, rfl⟩
  swap
  · simp only [run, lh]
  have indexedB := keepB.indexedOk indexedA proposerB
  have signedB := BodySigned.congr (sameSigners_array (fun _ _ _ h => sameSigners_processAttesterSlashing h) run') signedA
  simp only [run, lh]
  clear run run'
  /- The attestations. -/
  rw [process_attestations_skipped setting b readyB votesB block signedB fit.shaped.attestations fit.roots parent_slot parentSlot
      parent _ contextB indexedB]
  rcases process_attestations_corr setting b readyB votesB block.message.body fit.shaped.attestations fit.roots parent_slot parentSlot
      parent _ contextB indexedB with
    ⟨_, _, run, run', _, c, ctxt3, rfl, rfl, keepC, readyC, votesC, contextC, -, payloadC⟩ |
    ⟨⟨_, s, c⟩, err, run, run', e, rfl⟩
  swap
  · simp only [run, lh]
  have signedC := BodySigned.congr (sameSigners_array (fun _ _ _ h => sameSigners_processAttestation h) run') signedB
  simp only [run, lh]
  clear run run'
  obtain ⟨partialsA, -, indexA, startA⟩ := keepA.queues
  obtain ⟨partialsB, -, indexB, startB⟩ := keepB.queues
  obtain ⟨partialsC, -, indexC, startC⟩ := keepC.queues
  have partials := partialsC.trans (partialsB.trans partialsA)
  have ended := depositsEnded_congr (indexC.trans (indexB.trans indexA)) (startC.trans (startB.trans startA)) fit.deposits
  /- The deposits. -/
  have deposits := process_deposits_ok h64 spec c ended block.message.body.deposits
  by_cases none : block.message.body.deposits.val = []
  swap
  · rw [ite_eq_right none] at deposits
    obtain ⟨e, deposits⟩ := deposits
    simp only [Operations.depositsCode_eq, deposits, lh]
  rw [ite_eq_left none] at deposits
  simp only [Operations.depositsCode_eq, deposits, lh]
  /- The exits. -/
  have sums := partialsSum_congr partials fit.sums
  rw [process_exits_skipped setting fit.delay c readyC.registry sums block signedC]
  rcases process_exits_corr setting fit.delay c readyC.registry sums block.message.body.exits with
    ⟨_, _, run, run', _, d, rfl, rfl, -, readyD⟩ | ⟨⟨_, s⟩, err, run, run', e, rfl⟩
  swap
  · simp only [run, lh]
  have signedD := BodySigned.congr (sameSigners_array (fun _ _ _ h => sameSigners_processVoluntaryExit h) run') signedC
  simp only [run, lh]
  /- The changes of credentials. -/
  rw [process_bls_to_execution_changes_skipped setting d readyD block signedD]
  rfl

/-! ## The payload attestations -/

/-- The payload attestations at Gloas. The context can know some of them. -/
theorem votes_unchecked_corr (setting : Setting spec config) (v : View .gloas) (ready : BlockReady v)
    (versions : Signatures.VersionsOk config v.abs)
    (previous : CommitteesBuilt v .Previous) (current : CommitteesBuilt v .Current)
    (block : BlockOf .gloas) (body : types.block.beacon_block_body.BeaconBlockBodyGloas) (its : block.message.body = body)
    (signed : BodySigned config v.abs block.abs)
    (sized : ∀ a ∈ body.payload_attestations.vec.val, a.aggregation_bits.bits.length = 512)
    (roots : RootsDiffer (body.payload_attestations.vec.val.map payloadAttestation))
    (ctxt : state_processing.consensus_context.ConsensusContext) (context : ContextOk v ctxt)
    (indexed : PayloadIndexedOk spec v ctxt body.payload_attestations.vec.val) :
    BlockStepCorr (votesWith .False spec body.payload_attestations v.state ctxt)
      (lastStep config (f := .gloas) body v.abs)
      (fun _ w ctxt' => w = v ∧ ContextOk w ctxt') := by
  unfold votesWith lastStep
  rw [process_payload_attestations_skipped setting v versions ready.ready.total previous current block body its signed sized roots
    ctxt context indexed]
  rcases process_payload_attestations_corr setting v (by decide) versions ready.ready.total previous current body sized roots ctxt
      context indexed with
    ⟨_, _, run, run', _, w, ctxt', rfl, rfl, rfl, contextW, -⟩ | ⟨⟨_, s, c⟩, err, run, run', e, rfl⟩
  · simp only [run, lh]
    exact .inl ⟨_, _, rfl, run', (), _, ctxt', rfl, rfl, rfl, contextW⟩
  · simp only [run, lh]
    exact .inr ⟨_, _, rfl, run', _, rfl⟩

/-! ## The whole function -/

/-- `process_operations` with `.False`, on a state where the signatures of the block are good. -/
theorem process_operations_unchecked_corr (setting : Setting spec config) (v : View f) (ready : BlockReady v)
    (votes : VotesReady config v) (block : BlockOf f) (signed : BodySigned config v.abs block.abs)
    (fit : OperationsFit config v block.message.body)
    (parent_slot : Option types.core.slot_epoch.Slot) (parentSlot : Consensus.Slot)
    (parent : f = .gloas → parent_slot.map u64 = some parentSlot)
    (ctxt : state_processing.consensus_context.ConsensusContext) (context : ContextOk v ctxt)
    (indexed : IndexedOk v ctxt block.message.body.attestations)
    (payloadIndexed : PayloadIndexedOk spec v ctxt block.message.body.payloadVotes) :
    BlockStepCorr
      (process_operations.process_operations v.state block.message.body.ref .False parent_slot ctxt spec)
      (processOperations config .bls v.abs block.message.body.abs parentSlot)
      (fun _ w ctxt' => OperationsKeep v w ∧ v.validators.vals.length ≤ w.validators.vals.length ∧ BlockReady w ∧
        ContextOk w ctxt') := by
  have grows {w : View f} (ran : processOperations config .bls v.abs block.message.body.abs parentSlot = .ok w.abs) :
      v.validators.vals.length ≤ w.validators.vals.length := by
    have := (registryLifecycle_processOperations ran).size_le
    simpa using this
  have steps := processOperations_eq (config := config) v.abs block.message.body parentSlot
  have shared := shared_corr setting v ready votes block.message.body fit parent_slot parentSlot parent ctxt context indexed
    (lastWith .False spec block.message.body)
  rw [← shared_skipped setting v ready votes block signed fit parent_slot parentSlot parent ctxt context indexed] at shared
  cases f with
  | fulu =>
    have code : process_operations.process_operations v.state (BodyOf.ref block.message.body) .False parent_slot ctxt spec =
        sharedWith .False spec parent_slot block.message.body v.state ctxt (lastWith .False spec block.message.body) :=
      process_operations_with_fulu .False spec parent_slot block.message.body v ctxt
    rw [code]
    rcases shared with ⟨w, ctxt', run, none, run', keep⟩ | ⟨e, s, c, run, fails⟩
    · have last := requests_corr setting fit.delay w keep.ready
        (fun electra => queuesFit_congr keep.partials keep.consolidations (fit.queues electra)) block.message.body ctxt' keep.context
      have code : lastWith .False spec block.message.body w.state ctxt' = _ := lastWith_fulu .False spec block.message.body w ctxt'
      have accepted := steps.1 none
      rw [run', show (Except.ok w.abs >>= lastStep config block.message.body) = lastStep config block.message.body w.abs from rfl] at accepted
      rw [run, code]
      rcases last with ⟨_, _, one, two, _, x, ctxt'', rfl, rfl, keepX, readyX, contextX⟩ | ⟨r, err, one, two, failed⟩
      · exact .inl ⟨_, _, one, accepted.trans two, (), x, ctxt'', rfl, rfl, keep.keep.trans keepX,
          grows (accepted.trans two), readyX, contextX⟩
      · exact .inr ⟨r, err, one, accepted.trans two, failed⟩
    · have rejected : ∃ err, processOperations config .bls v.abs block.message.body.abs parentSlot = .error err := by
        by_cases none : block.message.body.deposits.val = []
        · obtain ⟨err, failed⟩ := fails none
          exact ⟨err, by rw [steps.1 none, failed]; rfl⟩
        · exact steps.2 none
      obtain ⟨err, rejected⟩ := rejected
      exact .inr ⟨_, err, run, rejected, e, rfl⟩
  | gloas =>
    rcases verify_operation_list_lengths_ok block.message.body with ⟨within, checked⟩ | ⟨long, e, checked⟩
    swap
    · obtain ⟨err, rejected⟩ := steps.2 long
      exact .inr ⟨_, err, process_operations_with_long .False spec parent_slot block.message.body v ctxt e checked, rejected, e, rfl⟩
    have code : process_operations.process_operations v.state (BodyOf.ref block.message.body) .False parent_slot ctxt spec =
        sharedWith .False spec parent_slot block.message.body v.state ctxt (lastWith .False spec block.message.body) :=
      process_operations_with_gloas .False spec parent_slot block.message.body v ctxt checked
    rw [code]
    have accepted := steps.1 within
    rcases shared with ⟨w, ctxt', run, -, run', keep⟩ | ⟨e, s, c, run, fails⟩
    · have same := sameSigners_sharedSteps run'
      have last := votes_unchecked_corr setting w keep.ready (keep.keep.versions fit.versions) keep.previous keep.current block
        block.message.body rfl (signed.congr same) fit.shaped.payloadVotes fit.payloadRoots ctxt' keep.context
        (payloadIndexed.same setting rfl fit.shaped.payloadVotes same.payloadIndexed keep.payloadVotes)
      have code : lastWith .False spec block.message.body w.state ctxt' = _ := lastWith_gloas .False spec block.message.body w ctxt'
      rw [run', show (Except.ok w.abs >>= lastStep config block.message.body) = lastStep config block.message.body w.abs from rfl] at accepted
      rw [run, code]
      rcases last with ⟨_, _, one, two, _, x, ctxt'', rfl, rfl, rfl, contextX⟩ | ⟨r, err, one, two, failed⟩
      · exact .inl ⟨_, _, one, accepted.trans two, (), _, ctxt'', rfl, rfl, keep.keep, grows (accepted.trans two),
          keep.ready, contextX⟩
      · exact .inr ⟨r, err, one, accepted.trans two, failed⟩
    · obtain ⟨err, failed⟩ := fails (WithinLimits.deposits within)
      exact .inr ⟨_, err, run, by rw [accepted, failed]; rfl, e, rfl⟩

end LeanLh.Refines.Bulk
