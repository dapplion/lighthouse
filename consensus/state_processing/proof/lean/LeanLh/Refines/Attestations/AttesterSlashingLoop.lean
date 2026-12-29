module

public import LeanLh.Refines.Attestations.AttesterSlashings

/-!
# The attester slashings of a block: the state

`process_attester_slashings_corr`: `process_attester_slashings` against the fold of `processAttesterSlashing`.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Withdrawals LeanLh.Refines.Operations
open types.state.beacon_state state_processing.consensus_context
open state_processing.per_block_processing state_processing.per_block_processing.process_operations

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Attestations

/-! ## The validators of one slashing -/

theorem canSlash_fresh (setting : Setting spec config) {v w : View f} {i : U64}
    (same : getValidator w.abs (u64 i) = getValidator v.abs (u64 i)) (can : canSlash v.abs (u64 i) = true) :
    ∀ x, w.validators.vals[(UScalar.cast .Usize i : Usize).val]? = some x → x.slashed = false := by
  intro x here
  have found := getValidator_abs setting.h64 w (UScalar.cast .Usize i)
  rw [index_cast setting.h64, here] at found
  rw [same] at found
  simp only [canSlash, found] at can
  cases flag : x.slashed with
  | false => rfl
  | true => simp [isSlashableValidator, validator, flag] at can

/-- The state of the loop over the validators to slash. -/
structure Slashing (config : Config) (v : View f) (ctxt : ConsensusContext) (left : List U64) (iter : alloc.vec.into_iter.IntoIter U64)
    (w : View f) (ctxt' : ConsensusContext) : Prop where
  items : Yields (core.iter.traits.iterator.IteratorVecIntoIter U64) left iter
  after : SlashAfter config v w ctxt ctxt'
  distinct : (left.map u64).Nodup
  same : ∀ i ∈ left, getValidator w.abs (u64 i) = getValidator v.abs (u64 i)
  can : ∀ i ∈ left, canSlash v.abs (u64 i) = true

/-- The loop over the validators of one slashing. -/
theorem slash_all_corr (setting : Setting spec config) (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0) (v : View f)
    (ready : BlockReady v) (votes : VotesReady config v) (ctxt : ConsensusContext) (context : ContextOk v ctxt)
    (out : alloc.vec.Vec U64) (distinct : (out.val.map u64).Nodup) (can : ∀ i ∈ out.val, canSlash v.abs (u64 i) = true)
    (iter : alloc.vec.into_iter.IntoIter U64) (items : iter.val = out.val) :
    Corr (process_attester_slashings_loop0_loop0 iter v.state ctxt spec) (slashAll config v.abs (out.val.map u64))
      (fun r t => ∃ w ctxt', r = (View.state w, ctxt', none) ∧ View.abs w = t ∧ SlashAfter config v w ctxt ctxt')
      (fun r => ∃ e, r.2.2 = some (.Err e)) := by
  unfold process_attester_slashings_loop0_loop0 slashAll
  rw [List.foldlM_map]
  refine Corr.loop_foldlM (Rel := fun left s t => ∃ w, s.2.1 = View.state w ∧ View.abs w = t ∧ Slashing config v ctxt left s.1 w s.2.2)
    ?_ ?_ _ _ _ ⟨v, rfl, rfl, into_iter_yields _ iter items, .refl ready votes context, distinct, fun _ _ => rfl, can⟩
  · rintro ⟨iter, state, ctxt'⟩ _ ⟨w, rfl, rfl, held⟩
    obtain ⟨iter', next⟩ := held.items
    have next : alloc.vec.into_iter.IteratorIntoIter.next iter = ok (none, iter') := next
    exact ⟨_, by simp only [process_attester_slashings_loop0_loop0.body, next, lh], w, _, rfl, rfl, held.after⟩
  · rintro i left ⟨iter, state, ctxt'⟩ _ ⟨w, rfl, rfl, held⟩
    obtain ⟨iter', next, rest⟩ := held.items
    have next : alloc.vec.into_iter.IteratorIntoIter.next iter = ok (some i, iter') := next
    obtain ⟨new, distinct⟩ := List.nodup_cons.mp (List.map_cons ▸ held.distinct)
    have fresh := canSlash_fresh setting (held.same i List.mem_cons_self) (held.can i List.mem_cons_self)
    simp only [process_attester_slashings_loop0_loop0.body, next, lh]
    have step := slash_corr setting delay w held.after.ready held.after.votes _ ctxt' held.after.context fresh
    rw [index_cast setting.h64] at step
    rcases step with ⟨r, t, run, eth, ⟨⟩, w', ctxt'', rfl, rfl, after, others⟩ | ⟨r, e, run, eth, err, stop⟩
    · simp only [run, eth, liftAccessor, Except.mapError, lh]
      refine .both ⟨_, rfl, w', rfl, rfl, rest, held.after.trans after, distinct, ?_, fun j member => held.can j (List.mem_cons_of_mem _ member)⟩
      intro j member
      have other : u64 j ≠ u64 i := fun same => new (same ▸ List.mem_map_of_mem member)
      exact (others _ other).trans (held.same j (List.mem_cons_of_mem _ member))
    · obtain ⟨r, state, ctxt''⟩ := r
      simp only at stop
      subst stop
      simp only [run, eth, liftAccessor, Except.mapError, lh]
      exact .stop ⟨_, rfl, err, rfl⟩

/-! ## The slashings of the block -/

theorem attester_slashing_with_index_ok (e : errors.BlockOperationError errors.AttesterSlashingInvalid) (n : Usize) :
    ∃ e', errors.BlockOperationErrorAttesterSlashingInvalid.Insts.State_processingPer_block_processingErrorsIntoWithIndexBlockProcessingError.into_with_index
      e n = ok e' := by
  cases e <;> exact ⟨_, rfl⟩

theorem slashing_refs_ok {T : Type} (s : Slice T) (inst : core.convert.From types.slashing.attester_slashing.AttesterSlashingRef T)
    (made : T → types.slashing.attester_slashing.AttesterSlashingRef) (run : ∀ x, inst.from x = ok (made x)) :
    ∃ iter : alloc.vec.into_iter.IntoIter types.slashing.attester_slashing.AttesterSlashingRef,
      (do
        let i ← core.slice.Slice.iter s
        let m ← core.iter.traits.iterator.Iterator.map (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator T)
          (core.convert.into.as_FnMut inst) i (core.convert.IntoFrom.into inst)
        let slashings ← core.iter.traits.iterator.Iterator.collect.default (core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator
          (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator T) (core.convert.into.as_FnMut inst))
          (core.iter.traits.collect.FromIteratorVec types.slashing.attester_slashing.AttesterSlashingRef) m
        alloc.vec.IntoIteratorVec.into_iter slashings) = ok iter ∧ iter.val = s.val.map made := by
  obtain ⟨v, run, same⟩ := collect_vec_ok _ _ _
    (map_yields _ (core.convert.into.as_FnMut inst) (core.convert.IntoFrom.into inst) made
      (fun x => by simp [core.convert.into.as_FnMut.call_mut, core.convert.IntoFrom.into, run]) _ _ (slice_yields s))
    (by rw [List.length_map]; exact s.property)
  refine ⟨v, ?_, same⟩
  simp only [core.slice.Slice.iter, core.iter.traits.iterator.Iterator.map, bind_ok]
  rw [run, bind_ok]
  rfl

/-- The attester slashings of a body, as a vector of references. -/
theorem attester_slashings_ok (body : BodyOf f) :
    ∃ iter : alloc.vec.into_iter.IntoIter types.slashing.attester_slashing.AttesterSlashingRef,
      types.block.beacon_block_body.BeaconBlockBodyRef.attester_slashings body.ref = ok iter ∧
        iter.val = body.attesterSlashings.map AttesterSlashingOf.ref := by
  cases f with
  | fulu =>
    obtain ⟨iter, run, same⟩ := slashing_refs_ok (alloc.vec.Vec.deref (types.block.beacon_block_body.BeaconBlockBodyFulu.attester_slashings body).vec)
      types.slashing.attester_slashing.AttesterSlashingRef.Insts.CoreConvertFromAttesterSlashingElectra (AttesterSlashingOf.ref (f := .fulu)) (fun _ => rfl)
    refine ⟨iter, ?_, same.trans (by simp [BodyOf.attesterSlashings]; rfl)⟩
    simp only [types.block.beacon_block_body.BeaconBlockBodyRef.attester_slashings, BodyOf.ref, ssz_types.variable_list.Deref.deref.U1,
      bind_ok]
    exact run
  | gloas =>
    obtain ⟨iter, run, same⟩ := slashing_refs_ok (alloc.vec.Vec.deref (types.block.beacon_block_body.BeaconBlockBodyGloas.attester_slashings body).vec)
      types.slashing.attester_slashing.AttesterSlashingRef.Insts.CoreConvertFromAttesterSlashingGloas (AttesterSlashingOf.ref (f := .gloas)) (fun _ => rfl)
    refine ⟨iter, ?_, same.trans (by simp [BodyOf.attesterSlashings]; rfl)⟩
    simp only [types.block.beacon_block_body.BeaconBlockBodyRef.attester_slashings, BodyOf.ref,
      ssz_types.progressive_variable_list.Deref.deref.U1, bind_ok]
    exact run

/-- One turn of the loop. -/
theorem attester_slashing_turn (setting : Setting spec config) (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0) (v : View f)
    (ready : BlockReady v) (votes : VotesReady config v) (s : AttesterSlashingOf f) (n : Nat) (ctxt : ConsensusContext) (context : ContextOk v ctxt)
    (iter iter' : core.iter.adapters.enumerate.Enumerate (alloc.vec.into_iter.IntoIter types.slashing.attester_slashing.AttesterSlashingRef))
    (next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.iter.traits.iterator.IteratorVecIntoIter
      types.slashing.attester_slashing.AttesterSlashingRef) iter = ok (some (usizeOf n, s.ref), iter')) :
    Corr (process_attester_slashings_loop0.body alloc.alloc.Global (core.iter.traits.iterator.IteratorVecIntoIter
        types.slashing.attester_slashing.AttesterSlashingRef) .True spec iter v.state ctxt)
      (processAttesterSlashing config .bls v.abs s.abs)
      (fun c t => ∃ w ctxt', c = .cont (iter', View.state w, ctxt') ∧ View.abs w = t ∧ SlashAfter config v w ctxt ctxt')
      (fun c => ∃ e state ctxt', c = .done (state, ctxt', some (.Err e))) := by
  simp only [process_attester_slashings_loop0.body, next, lh]
  rcases verify_attester_slashing_corr setting v s with ⟨out, run, distinct, can, eth⟩ | ⟨⟨e, run⟩, e', eth⟩
  · rw [eth]
    simp only [run, core.result.Result.map_err, lh]
    refine (congrArg (Corr · _ _ _) (Committees.bind_eq (a := out) rfl rfl)).mpr ?_
    rcases slash_all_corr setting delay v ready votes ctxt context out distinct can _ rfl with
      ⟨r, t, run, eth, w, ctxt', rfl, rfl, after⟩ | ⟨r, e, run, eth, err, stop⟩
    · simp only [run, eth, lh]
      exact .both ⟨w, ctxt', rfl, rfl, after⟩
    · obtain ⟨state, ctxt', r⟩ := r
      simp only at stop
      subst stop
      simp only [run, eth, lh]
      exact .stop ⟨_, _, _, rfl⟩
  · obtain ⟨e'', made⟩ := attester_slashing_with_index_ok e (usizeOf n)
    rw [eth]
    simp only [run, core.result.Result.map_err, lh, made,
      process_attester_slashings.closure.Insts.CoreOpsFunctionFnOnceTupleBlockOperationErrorAttesterSlashingInvalidBlockProcessingError.call_once]
    exact .stop ⟨_, _, _, rfl⟩

end Attestations

theorem process_attester_slashings_corr (setting : Setting spec config)
    (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0) (v : View f) (ready : BlockReady v)
    (votes : VotesReady config v) (body : BodyOf f) (ctxt : state_processing.consensus_context.ConsensusContext)
    (context : ContextOk v ctxt) :
    ∃ slashings, types.block.beacon_block_body.BeaconBlockBodyRef.attester_slashings body.ref = ok slashings ∧
      BlockStepCorr (state_processing.per_block_processing.process_operations.process_attester_slashings alloc.alloc.Global
          (core.iter.traits.iterator.IteratorVecIntoIter types.slashing.attester_slashing.AttesterSlashingRef) v.state
          slashings .True ctxt spec)
        (body.abs.attesterSlashings.data.foldlM (processAttesterSlashing config .bls) v.abs)
        (fun _ w ctxt' => SlashingsKeep v w ∧ BlockReady w ∧ VotesReady config w ∧ ContextOk w ctxt' ∧
          ∃ proposer, ctxt' = { ctxt with proposer_index := proposer }) := by
  obtain ⟨slashings, read, items⟩ := Attestations.attester_slashings_ok body
  refine ⟨slashings, read, ?_⟩
  have list : body.abs.attesterSlashings.data.toList = body.attesterSlashings.map AttesterSlashingOf.abs := by
    cases f with
    | fulu => exact List.toList_toArray
    | gloas => exact List.toList_toArray
  rw [← Array.foldlM_toList, list, List.foldlM_map]
  have loop : Corr (process_attester_slashings_loop0 alloc.alloc.Global (core.iter.traits.iterator.IteratorVecIntoIter
        types.slashing.attester_slashing.AttesterSlashingRef) ⟨slashings, 0#usize⟩ v.state .True ctxt spec)
      (body.attesterSlashings.foldlM (fun state s => processAttesterSlashing config .bls state s.abs) v.abs)
      (fun r t => ∃ w ctxt', r = (View.state w, ctxt', none) ∧ View.abs w = t ∧ Attestations.SlashAfter config v w ctxt ctxt')
      (fun r => ∃ e, r.2.2 = some (.Err e)) := by
    unfold process_attester_slashings_loop0
    refine Corr.loop_foldlM (Rel := fun left s t => (∃ n, Yields (core.iter.traits.iterator.IteratorEnumerate
        (core.iter.traits.iterator.IteratorVecIntoIter types.slashing.attester_slashing.AttesterSlashingRef))
        (Attestations.numbered n (left.map AttesterSlashingOf.ref)) s.1) ∧
        ∃ w, s.2.1 = View.state w ∧ View.abs w = t ∧ Attestations.SlashAfter config v w ctxt s.2.2) ?_ ?_ _ _ _
      ⟨⟨0, Attestations.enumerate_all_yields _ _ _ (Attestations.into_iter_yields _ slashings items)
        (by rw [← items]; exact slashings.property)⟩, v, rfl, rfl, .refl ready votes context⟩
    · rintro ⟨iter, state, ctxt'⟩ _ ⟨⟨n, iter', next⟩, w, rfl, rfl, held⟩
      have next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.iter.traits.iterator.IteratorVecIntoIter
        types.slashing.attester_slashing.AttesterSlashingRef) iter = ok (none, iter') := next
      exact ⟨_, by simp only [process_attester_slashings_loop0.body, next, lh], w, _, rfl, rfl, held⟩
    · rintro s left ⟨iter, state, ctxt'⟩ _ ⟨⟨n, iter', next, rest⟩, w, rfl, rfl, held⟩
      refine (Attestations.attester_slashing_turn setting delay w held.ready held.votes s n ctxt' held.context iter iter' next).mono ?_ ?_
      · rintro _ _ ⟨w', ctxt'', rfl, rfl, after⟩
        exact ⟨_, rfl, ⟨n + 1, rest⟩, w', rfl, rfl, held.trans after⟩
      · rintro _ ⟨e, state, ctxt'', rfl⟩
        exact ⟨_, rfl, e, rfl⟩
  unfold process_attester_slashings
  simp only [Attestations.build_slashings_cache_built v ready, core.iter.traits.iterator.Iterator.enumerate.trait_default,
    core.iter.traits.iterator.Iterator.enumerate.default, lh]
  rcases loop with ⟨r, t, run, eth, w, ctxt', rfl, rfl, held⟩ | ⟨r, e, run, eth, err, stop⟩
  · simp only [run, eth, lh]
    exact .both ⟨_, w, ctxt', rfl, rfl, held.keep, held.ready, held.votes, held.context, held.proposer⟩
  · obtain ⟨state, ctxt', r⟩ := r
    simp only at stop
    subst stop
    simp only [run, eth, lh]
    exact .stop ⟨_, rfl⟩

end LeanLh.Refines
