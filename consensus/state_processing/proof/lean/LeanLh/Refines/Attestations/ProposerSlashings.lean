module

public import LeanLh.Refines.Attestations.Slashed
public import LeanLh.Refines.Attestations.Lists
public import LeanLh.Refines.Signatures.Sets
public import LeanLh.Refines.Signatures.IndexedAttestation
import all Aeneas.Std.Core.Cmp

/-!
# The proposer slashings of a block

`process_proposer_slashings_corr`: `process_proposer_slashings` against the fold of `processProposerSlashing`.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Withdrawals LeanLh.Refines.Operations
open types.state.beacon_state state_processing.consensus_context
open state_processing.per_block_processing

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Attestations

theorem headers_eq (a b : types.block.beacon_block_header.BeaconBlockHeader) :
    types.block.beacon_block_header.BeaconBlockHeader.Insts.CoreCmpPartialEqBeaconBlockHeader.eq a b =
      ok (decide (header a = header b)) := by
  simp only [types.block.beacon_block_header.BeaconBlockHeader.Insts.CoreCmpPartialEqBeaconBlockHeader.eq, lh, header,
    BeaconBlockHeader.mk.injEq, ← u64_eq_iff]
  by_cases index : u64 a.proposer_index = u64 b.proposer_index <;> by_cases slot : u64 a.slot = u64 b.slot <;>
    by_cases parent : root a.parent_root = root b.parent_root <;> by_cases state : root a.state_root = root b.state_root <;>
      simp [index, slot, parent, state]

theorem headers_ne (a b : types.block.beacon_block_header.BeaconBlockHeader) :
    core.cmp.impls.PartialEqShared.ne types.block.beacon_block_header.BeaconBlockHeader.Insts.CoreCmpPartialEqBeaconBlockHeader a b =
      ok (decide (header a ≠ header b)) := by
  simp only [core.cmp.impls.PartialEqShared.ne, core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default, headers_eq, lh, decide_not]

open verify_proposer_slashing in
/-- `verify_proposer_slashing`: the checks of the spec before the slashing. -/
theorem verify_proposer_slashing_corr (setting : Setting spec config) (v : View f) (s : types.slashing.proposer_slashing.ProposerSlashing) :
    (verify_proposer_slashing s v.state .True spec = ok (.Ok ()) ∧
        (∀ x, v.validators.vals[(UScalar.cast .Usize s.signed_header_1.message.proposer_index : Usize).val]? = some x → x.slashed = false) ∧
        processProposerSlashing config .bls v.abs (proposerSlashing s) =
          liftAccessor (slashValidator config v.abs (u64 s.signed_header_1.message.proposer_index) none)) ∨
      ((∃ e, verify_proposer_slashing s v.state .True spec = ok (.Err e)) ∧
        ∃ e, processProposerSlashing config .bls v.abs (proposerSlashing s) = .error e) := by
  have first : (proposerSlashing s).signedHeader1.message = header s.signed_header_1.message := rfl
  have second : (proposerSlashing s).signedHeader2.message = header s.signed_header_2.message := rfl
  have slot1 : (header s.signed_header_1.message).slot = u64 s.signed_header_1.message.slot := rfl
  have slot2 : (header s.signed_header_2.message).slot = u64 s.signed_header_2.message.slot := rfl
  have index1 : (header s.signed_header_1.message).proposerIndex = u64 s.signed_header_1.message.proposer_index := rfl
  have index2 : (header s.signed_header_2.message).proposerIndex = u64 s.signed_header_2.message.proposer_index := rfl
  unfold verify_proposer_slashing processProposerSlashing
  simp only [lh, first, second, slot1, slot2, index1, index2, headers_ne, ← u64_eq_iff, ensure, Signatures.verify_true, ne_eq, decide_not, Bool.not_eq_true',
    decide_eq_false_iff_not,
    errors.BlockOperationError.invalid]
  by_cases slot : u64 s.signed_header_1.message.slot = u64 s.signed_header_2.message.slot
  case neg => exact .inr ⟨⟨_, by simp only [slot, ↓reduceIte]; rfl⟩, _, by simp only [slot, ↓reduceIte, lh]; rfl⟩
  by_cases same : u64 s.signed_header_1.message.proposer_index = u64 s.signed_header_2.message.proposer_index
  case neg => exact .inr ⟨⟨_, by simp only [slot, same, ↓reduceIte]; rfl⟩, _, by simp only [slot, same, ↓reduceIte, lh]; rfl⟩
  by_cases equal : header s.signed_header_1.message = header s.signed_header_2.message
  case pos =>
    exact .inr ⟨⟨_, by simp only [slot, same, equal, not_true_eq_false, ↓reduceIte]; rfl⟩, _,
      by simp only [slot, same, equal, not_true_eq_false, ↓reduceIte, lh]; rfl⟩
  have found := getValidator_abs setting.h64 v (UScalar.cast .Usize s.signed_header_1.message.proposer_index)
  rw [index_cast setting.h64] at found
  simp only [if_pos slot, if_pos same, equal, not_false_eq_true, ↓reduceIte, lh]
  cases here : v.validators.vals[(UScalar.cast .Usize s.signed_header_1.message.proposer_index : Usize).val]? with
  | none =>
    simp only [here] at found
    refine .inr ⟨?_, ?_⟩
    · simp only [core.option.Option.ok_or_else, verify_proposer_slashing.closure.Insts.CoreOpsFunctionFnOnceTupleBlockOperationErrorProposerSlashingInvalid.call_once,
        verify_proposer_slashing.error, errors.BlockOperationError.invalid, lh]
      exact ⟨_, rfl⟩
    · simp only [found, liftAccessor, Except.mapError, lh]
      exact ⟨_, rfl⟩
  | some x =>
    simp only [here] at found
    simp only [core.option.Option.ok_or_else, found, liftAccessor, Except.mapError, lh]
    have known : getValidator v.abs (header s.signed_header_1.message).proposerIndex = .ok (validator x) := by
      rw [index1]; exact found
    cases slashable : isSlashableValidator (validator x) (getCurrentEpoch v.abs) with
    | false =>
      refine .inr ⟨?_, ?_⟩
      · simp only [Bool.false_eq_true, ↓reduceIte]
        exact ⟨_, rfl⟩
      · simp only [Bool.false_eq_true, ↓reduceIte, lh]
        exact ⟨_, rfl⟩
    | true =>
      have unslashed : x.slashed = false := by
        cases flag : x.slashed with
        | false => rfl
        | true => simp [isSlashableValidator, validator, flag] at slashable
      have fresh : ∀ y, some x = some y → y.slashed = false := by
        intro y e
        cases e
        exact unslashed
      obtain ⟨e1, e2, ⟨set1, set2, sets, one, two⟩ | ⟨e, sets, one, two⟩⟩ := Signatures.proposer_slashing_signature_set_corr setting v s known
      · have one' : checkHeaderSignature config .bls v.abs (validator x).pubkey (proposerSlashing s).signedHeader1 = _ := one
        have two' : checkHeaderSignature config .bls v.abs (validator x).pubkey (proposerSlashing s).signedHeader2 = _ := two
        simp only [sets, one', two', ↓reduceIte, lh]
        by_cases good1 : Signatures.valid set1 = true
        · by_cases good2 : Signatures.valid set2 = true
          · refine .inl ⟨?_, fresh, ?_⟩
            · simp only [good1, good2, ↓reduceIte]
            · simp only [good1, good2, ↓reduceIte, lh]
          · refine .inr ⟨?_, ?_⟩
            · simp only [good1, good2, ↓reduceIte]
              exact ⟨_, rfl⟩
            · simp only [good1, good2, ↓reduceIte, lh]
              exact ⟨_, rfl⟩
        · refine .inr ⟨?_, ?_⟩
          · simp only [good1, ↓reduceIte]
            exact ⟨_, rfl⟩
          · simp only [good1, ↓reduceIte, lh]
            exact ⟨_, rfl⟩
      · have one' : checkHeaderSignature config .bls v.abs (validator x).pubkey (proposerSlashing s).signedHeader1 = _ := one
        refine .inr ⟨?_, ?_⟩
        · simp only [sets, ↓reduceIte, lh,
            BlockOperationError.From_state_processing_per_block_processing_signature_sets_Error.BlockOperationError.From_state_processing_per_block_processing_signature_sets_Error.from]
          exact ⟨_, rfl⟩
        · simp only [one', ↓reduceIte, lh]
          exact ⟨_, rfl⟩

theorem proposer_slashing_with_index_ok (e : errors.BlockOperationError errors.ProposerSlashingInvalid) (n : Usize) :
    ∃ e', errors.BlockOperationErrorProposerSlashingInvalid.Insts.State_processingPer_block_processingErrorsIntoWithIndexBlockProcessingError.into_with_index
      e n = ok e' := by
  cases e <;> exact ⟨_, rfl⟩

/-- `build_slashings_cache` does nothing when the cache is there. -/
theorem build_slashings_cache_built (v : View f) (ready : BlockReady v) :
    BeaconState.build_slashings_cache v.state = ok (.Ok (), v.state) := by
  simp only [BeaconState.build_slashings_cache, types.state.slashings_cache.SlashingsCache.is_initialized, lh, ready.ready.slashings,
    ↓reduceIte]

open process_operations in
/-- One turn of the loop. -/
theorem proposer_slashing_turn (setting : Setting spec config) (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0) (v : View f)
    (ready : BlockReady v) (votes : VotesReady config v) (s : types.slashing.proposer_slashing.ProposerSlashing) (n : Nat)
    (ctxt : ConsensusContext) (context : ContextOk v ctxt)
    (iter iter' : core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter types.slashing.proposer_slashing.ProposerSlashing))
    (next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator
      types.slashing.proposer_slashing.ProposerSlashing) iter = ok (some (usizeOf n, s), iter')) :
    Corr (process_proposer_slashings_loop.body .True spec iter v.state ctxt) (processProposerSlashing config .bls v.abs (proposerSlashing s))
      (fun c t => ∃ w ctxt', c = .cont (iter', View.state w, ctxt') ∧ View.abs w = t ∧ SlashAfter config v w ctxt ctxt')
      (fun c => ∃ e state ctxt', c = .done (.Err e, state, ctxt')) := by
  simp only [process_proposer_slashings_loop.body, next, lh]
  rcases verify_proposer_slashing_corr setting v s with ⟨run, fresh, eth⟩ | ⟨⟨e, run⟩, e', eth⟩
  · rw [eth, ← index_cast setting.h64]
    simp only [run, lh]
    rcases slash_corr setting delay v ready votes _ ctxt context fresh with
      ⟨r, t, run, eth, ⟨⟩, w, ctxt', rfl, rfl, after, -⟩ | ⟨r, e, run, eth, err, stop⟩
    · simp only [run, eth, liftAccessor, Except.mapError, lh]
      exact .both ⟨w, ctxt', rfl, rfl, after⟩
    · obtain ⟨r, state, ctxt'⟩ := r
      simp only at stop
      subst stop
      simp only [run, eth, liftAccessor, Except.mapError, lh]
      exact .stop ⟨_, _, _, rfl⟩
  · obtain ⟨e'', made⟩ := proposer_slashing_with_index_ok e (usizeOf n)
    rw [eth]
    simp only [run, lh, made,
      process_proposer_slashings.closure.Insts.CoreOpsFunctionFnOnceTupleBlockOperationErrorProposerSlashingInvalidBlockProcessingError.call_once]
    exact .stop ⟨_, _, _, rfl⟩

end Attestations

open process_operations in
theorem process_proposer_slashings_corr (setting : Setting spec config)
    (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0) (v : View f) (ready : BlockReady v)
    (votes : VotesReady config v) (body : BodyOf f) (ctxt : state_processing.consensus_context.ConsensusContext)
    (context : ContextOk v ctxt) :
    BlockStepCorr (state_processing.per_block_processing.process_operations.process_proposer_slashings v.state
        body.proposerSlashings .True ctxt spec)
      (body.abs.proposerSlashings.data.foldlM (processProposerSlashing config .bls) v.abs)
      (fun _ w ctxt' => SlashingsKeep v w ∧ BlockReady w ∧ VotesReady config w ∧ ContextOk w ctxt' ∧
        ∃ proposer, ctxt' = { ctxt with proposer_index := proposer }) := by
  have list : body.abs.proposerSlashings.data.toList = body.proposerSlashings.val.map proposerSlashing := by
    cases f with
    | fulu =>
      have value : (BodyOf.proposerSlashings (f := .fulu) body).val = (types.block.beacon_block_body.BeaconBlockBodyFulu.proposer_slashings body).vec.val := by
        simp [BodyOf.proposerSlashings]
      rw [value]
      exact List.toList_toArray
    | gloas =>
      have value : (BodyOf.proposerSlashings (f := .gloas) body).val = (types.block.beacon_block_body.BeaconBlockBodyGloas.proposer_slashings body).vec.val := by
        simp [BodyOf.proposerSlashings]
      rw [value]
      exact List.toList_toArray
  rw [← Array.foldlM_toList, list, List.foldlM_map]
  unfold process_proposer_slashings process_proposer_slashings_loop
  simp only [Attestations.build_slashings_cache_built v ready, core.slice.Slice.iter, core.iter.traits.iterator.Iterator.enumerate.trait_default,
    core.iter.traits.iterator.Iterator.enumerate.default, lh]
  refine Corr.loop_foldlM (Rel := fun left s t => (∃ n, Yields (core.iter.traits.iterator.IteratorEnumerate
      (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator types.slashing.proposer_slashing.ProposerSlashing))
      (Attestations.numbered n left) s.1) ∧
      ∃ w, s.2.1 = View.state w ∧ View.abs w = t ∧ Attestations.SlashAfter config v w ctxt s.2.2) ?_ ?_ _ _ _
    ⟨⟨0, Attestations.enumerate_all_yields _ _ _ (slice_yields body.proposerSlashings) body.proposerSlashings.property⟩, v, rfl, rfl,
      .refl ready votes context⟩
  · rintro ⟨iter, state, ctxt'⟩ _ ⟨⟨n, iter', next⟩, w, rfl, rfl, held⟩
    have next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator
      types.slashing.proposer_slashing.ProposerSlashing) iter = ok (none, iter') := next
    exact ⟨_, by simp only [process_proposer_slashings_loop.body, next, lh]; rfl, _, _, _, rfl, rfl, held.keep, held.ready, held.votes,
      held.context, held.proposer⟩
  · rintro s left ⟨iter, state, ctxt'⟩ _ ⟨⟨n, iter', next, rest⟩, w, rfl, rfl, held⟩
    refine (Attestations.proposer_slashing_turn setting delay w held.ready held.votes s n ctxt' held.context iter iter' next).mono ?_ ?_
    · rintro _ _ ⟨w', ctxt'', rfl, rfl, after⟩
      exact ⟨_, rfl, ⟨n + 1, rest⟩, w', rfl, rfl, held.trans after⟩
    · rintro _ ⟨e, state, ctxt'', rfl⟩
      exact ⟨_, rfl, e, rfl⟩

end LeanLh.Refines
