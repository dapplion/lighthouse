module

public import LeanLh.Refines.Attestations.ProcessGloas
public import LeanLh.Refines.Withdrawals.BalanceAfter

/-!
# The attestations of a block

`process_attestations_corr`: `process_attestations` against the fold of `processAttestation`, at Fulu and at Gloas.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Withdrawals LeanLh.Refines.Operations
open types.state.beacon_state state_processing.consensus_context

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Attestations

theorem numbered_cons {T : Type} (n : Nat) (x : T) (xs : List T) : numbered n (x :: xs) = (usizeOf n, x) :: numbered (n + 1) xs := rfl

theorem After.refl {v : View f} {ctxt : ConsensusContext} {attestations : List (AttestationOf f)} (ready : BlockReady v)
    (votes : VotesReady config v) (context : ContextOk v ctxt) (indexed : IndexedOk v ctxt attestations) :
    After config v v ctxt ctxt attestations :=
  ⟨.refl v, ready, votes, context, indexed, rfl⟩

theorem After.trans {u v w : View f} {a b c : ConsensusContext} {attestations : List (AttestationOf f)}
    (one : After config u v a b attestations) (two : After config v w b c attestations) : After config u w a c attestations :=
  ⟨one.keep.trans two.keep, two.ready, two.votes, two.context, two.indexed, two.payload.trans one.payload⟩

/-- `iter().map(Into::into).collect().into_iter()`. -/
theorem refs_ok {T : Type} (s : Slice T) (inst : core.convert.From types.attestation.attestation.AttestationRef T)
    (made : T → types.attestation.attestation.AttestationRef) (run : ∀ x, inst.from x = ok (made x)) :
    ∃ iter : alloc.vec.into_iter.IntoIter types.attestation.attestation.AttestationRef,
      (do
        let i ← core.slice.Slice.iter s
        let m ← core.iter.traits.iterator.Iterator.map (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator T)
          (core.convert.into.as_FnMut inst) i (core.convert.IntoFrom.into inst)
        let attestations ← core.iter.traits.iterator.Iterator.collect.default (core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator
          (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator T) (core.convert.into.as_FnMut inst))
          (core.iter.traits.collect.FromIteratorVec types.attestation.attestation.AttestationRef) m
        alloc.vec.IntoIteratorVec.into_iter attestations) = ok iter ∧ iter.val = s.val.map made := by
  obtain ⟨v, run, same⟩ := collect_vec_ok _ _ _
    (map_yields _ (core.convert.into.as_FnMut inst) (core.convert.IntoFrom.into inst) made
      (fun x => by simp [core.convert.into.as_FnMut.call_mut, core.convert.IntoFrom.into, run]) _ _ (slice_yields s))
    (by rw [List.length_map]; exact s.property)
  refine ⟨v, ?_, same⟩
  simp only [core.slice.Slice.iter, core.iter.traits.iterator.Iterator.map, bind_ok]
  rw [run, bind_ok]
  rfl

/-- The attestations of a body, as a vector of references. -/
theorem attestations_ok (body : BodyOf f) :
    ∃ iter : alloc.vec.into_iter.IntoIter types.attestation.attestation.AttestationRef,
      types.block.beacon_block_body.BeaconBlockBodyRef.attestations body.ref = ok iter ∧ iter.val = body.attestations.map AttestationOf.ref := by
  cases f with
  | fulu =>
    obtain ⟨iter, run, same⟩ := refs_ok (alloc.vec.Vec.deref (types.block.beacon_block_body.BeaconBlockBodyFulu.attestations body).vec)
      types.attestation.attestation.AttestationRef.Insts.CoreConvertFromAttestationElectra (AttestationOf.ref (f := .fulu)) (fun _ => rfl)
    refine ⟨iter, ?_, same.trans (by simp [BodyOf.attestations]; rfl)⟩
    simp only [types.block.beacon_block_body.BeaconBlockBodyRef.attestations, BodyOf.ref, ssz_types.variable_list.Deref.deref.U8,
      bind_ok]
    exact run
  | gloas =>
    obtain ⟨iter, run, same⟩ := refs_ok (alloc.vec.Vec.deref (types.block.beacon_block_body.BeaconBlockBodyGloas.attestations body).vec)
      types.attestation.attestation.AttestationRef.Insts.CoreConvertFromAttestationGloas (AttestationOf.ref (f := .gloas)) (fun _ => rfl)
    refine ⟨iter, ?_, same.trans (by simp [BodyOf.attestations]; rfl)⟩
    simp only [types.block.beacon_block_body.BeaconBlockBodyRef.attestations, BodyOf.ref,
      ssz_types.progressive_variable_list.Deref.deref.U8, bind_ok]
    exact run

/-- The state of the loop over the attestations. -/
def Between (config : Config) (v : View f) (ctxt : ConsensusContext) (attestations : List (AttestationOf f)) (left : List (AttestationOf f))
    (iter : core.iter.adapters.enumerate.Enumerate (alloc.vec.into_iter.IntoIter types.attestation.attestation.AttestationRef))
    (state : types.state.beacon_state.BeaconState) (ctxt' : ConsensusContext) (t : BeaconState Preset.mainnet f.fork) : Prop :=
  (∃ n, Yields (core.iter.traits.iterator.IteratorEnumerate (core.iter.traits.iterator.IteratorVecIntoIter
      types.attestation.attestation.AttestationRef)) (numbered n (left.map AttestationOf.ref)) iter) ∧
    (∀ a ∈ left, a ∈ attestations) ∧ ∃ w, state = View.state w ∧ w.abs = t ∧ After config v w ctxt ctxt' attestations

open state_processing.per_block_processing.process_operations in
theorem fulu_attestations_loop (setting : Setting spec config) (v : View .fulu) (ready : BlockReady v)
    (votes : VotesReady config v) {attestations : List (AttestationOf .fulu)} (all : ∀ a ∈ attestations, a.Sized)
    (roots : RootsDiffer (attestations.map AttestationOf.abs)) (parentSlot : Slot)
    (ctxt : ConsensusContext) (context : ContextOk v ctxt) (indexed : IndexedOk v ctxt attestations)
    (iter : alloc.vec.into_iter.IntoIter types.attestation.attestation.AttestationRef) (items : iter.val = attestations.map AttestationOf.ref) :
    BlockStepCorr (altair_deneb.process_attestations alloc.alloc.Global (core.iter.traits.iterator.IteratorVecIntoIter
          types.attestation.attestation.AttestationRef) v.state iter .True ctxt spec)
      (attestations.foldlM (fun state a => processAttestation config .bls state parentSlot a.abs) v.abs)
      (fun _ w ctxt' => After config v w ctxt ctxt' attestations) := by
  unfold altair_deneb.process_attestations altair_deneb.process_attestations_loop
  simp only [core.iter.traits.iterator.Iterator.enumerate.trait_default, core.iter.traits.iterator.Iterator.enumerate.default, bind_ok]
  refine Corr.loop_foldlM (Rel := fun left s t => Between config v ctxt attestations left s.1 s.2.1 s.2.2 t) ?_ ?_ _ _ _
    ⟨⟨0, enumerate_all_yields _ _ _ (into_iter_yields _ iter items) (by rw [← items]; exact iter.property)⟩, fun _ h => h, v, rfl, rfl,
      .refl ready votes context indexed⟩
  · rintro ⟨iter, state, ctxt'⟩ t ⟨⟨n, iter', next⟩, _, w, rfl, rfl, held⟩
    have next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.iter.traits.iterator.IteratorVecIntoIter
      types.attestation.attestation.AttestationRef) iter = ok (none, iter') := next
    exact ⟨_, by simp only [altair_deneb.process_attestations_loop.body, next, lh]; rfl, _, _, _, rfl, rfl, held⟩
  · rintro a left ⟨iter, state, ctxt'⟩ t ⟨⟨n, iter', next, rest⟩, within, w, rfl, rfl, held⟩
    have next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.iter.traits.iterator.IteratorVecIntoIter
      types.attestation.attestation.AttestationRef) iter = ok (some (usizeOf n, a.ref), iter') := next
    simp only [altair_deneb.process_attestations_loop.body, next, lh]
    rcases fulu_process_attestation_corr setting w held.ready held.votes all roots a (within a List.mem_cons_self) (usizeOf n) ctxt'
      held.context held.indexed parentSlot with ⟨r, t', run, eth, ⟨⟩, w', ctxt'', rfl, rfl, after⟩ | ⟨r, e, run, eth, err, stop⟩
    · simp only [run, eth, lh]
      exact .both ⟨_, rfl, ⟨n + 1, rest⟩, fun a inside => within a (List.mem_cons_of_mem _ inside), w', rfl, rfl, held.trans after⟩
    · obtain ⟨r, state', ctxt''⟩ := r
      simp only at stop
      subst stop
      simp only [run, eth, lh]
      exact .stop ⟨_, rfl, _, rfl⟩

open state_processing.per_block_processing.process_operations in
theorem gloas_attestations_loop (setting : Setting spec config) (v : View .gloas) (ready : BlockReady v)
    (votes : VotesReady config v) {attestations : List (AttestationOf .gloas)} (all : ∀ a ∈ attestations, a.Sized)
    (roots : RootsDiffer (attestations.map AttestationOf.abs)) (parent_slot : Option types.core.slot_epoch.Slot)
    (parentSlot : Slot) (parent : parent_slot.map u64 = some parentSlot)
    (ctxt : ConsensusContext) (context : ContextOk v ctxt) (indexed : IndexedOk v ctxt attestations)
    (iter : alloc.vec.into_iter.IntoIter types.attestation.attestation.AttestationRef) (items : iter.val = attestations.map AttestationOf.ref) :
    BlockStepCorr (gloas.process_attestations alloc.alloc.Global (core.iter.traits.iterator.IteratorVecIntoIter
          types.attestation.attestation.AttestationRef) v.state iter .True parent_slot ctxt spec)
      (attestations.foldlM (fun state a => processAttestation config .bls state parentSlot a.abs) v.abs)
      (fun _ w ctxt' => After config v w ctxt ctxt' attestations) := by
  unfold gloas.process_attestations gloas.process_attestations_loop
  simp only [core.iter.traits.iterator.Iterator.enumerate.trait_default, core.iter.traits.iterator.Iterator.enumerate.default, bind_ok]
  refine Corr.loop_foldlM (Rel := fun left s t => Between config v ctxt attestations left s.1 s.2.1 s.2.2 t) ?_ ?_ _ _ _
    ⟨⟨0, enumerate_all_yields _ _ _ (into_iter_yields _ iter items) (by rw [← items]; exact iter.property)⟩, fun _ h => h, v, rfl, rfl,
      .refl ready votes context indexed⟩
  · rintro ⟨iter, state, ctxt'⟩ t ⟨⟨n, iter', next⟩, _, w, rfl, rfl, held⟩
    have next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.iter.traits.iterator.IteratorVecIntoIter
      types.attestation.attestation.AttestationRef) iter = ok (none, iter') := next
    exact ⟨_, by simp only [gloas.process_attestations_loop.body, next, lh]; rfl, _, _, _, rfl, rfl, held⟩
  · rintro a left ⟨iter, state, ctxt'⟩ t ⟨⟨n, iter', next, rest⟩, within, w, rfl, rfl, held⟩
    have next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.iter.traits.iterator.IteratorVecIntoIter
      types.attestation.attestation.AttestationRef) iter = ok (some (usizeOf n, a.ref), iter') := next
    simp only [gloas.process_attestations_loop.body, next, lh]
    rcases gloas_process_attestation_corr setting w held.ready held.votes all roots a (within a List.mem_cons_self) (usizeOf n) ctxt'
      held.context held.indexed parent_slot parentSlot parent with ⟨r, t', run, eth, ⟨⟩, w', ctxt'', rfl, rfl, after⟩ | ⟨r, e, run, eth, err, stop⟩
    · simp only [run, eth, lh]
      exact .both ⟨_, rfl, ⟨n + 1, rest⟩, fun a inside => within a (List.mem_cons_of_mem _ inside), w', rfl, rfl, held.trans after⟩
    · obtain ⟨r, state', ctxt''⟩ := r
      simp only at stop
      subst stop
      simp only [run, eth, lh]
      exact .stop ⟨_, rfl, _, rfl⟩

end Attestations

open state_processing.per_block_processing.process_operations in
/-- The attestations of a block. -/
theorem process_attestations_corr (setting : Setting spec config) (v : View f) (ready : BlockReady v)
    (votes : VotesReady config v) (body : BodyOf f) (sized : ∀ a ∈ body.attestations, a.Sized)
    (roots : RootsDiffer (body.attestations.map AttestationOf.abs)) (parent_slot : Option types.core.slot_epoch.Slot)
    (parentSlot : Slot) (parent : f = .gloas → parent_slot.map u64 = some parentSlot)
    (ctxt : state_processing.consensus_context.ConsensusContext) (context : ContextOk v ctxt)
    (indexed : IndexedOk v ctxt body.attestations) :
    BlockStepCorr (state_processing.per_block_processing.process_operations.process_attestations v.state body.ref
        .True parent_slot ctxt spec)
      (body.abs.attestations.data.foldlM (fun state a => processAttestation config .bls state parentSlot a) v.abs)
      (fun _ w ctxt' => AttestationsKeep v w ∧ BlockReady w ∧ VotesReady config w ∧ ContextOk w ctxt' ∧
        IndexedOk w ctxt' body.attestations ∧
        ctxt'.indexed_payload_attestations = ctxt.indexed_payload_attestations) := by
  have gloas_le_gloas : (Fork.glamsterdam ≤ Live.gloas.fork) = True := eq_true (by decide)
  have gloas_le_fulu : (Fork.glamsterdam ≤ Live.fulu.fork) = False := eq_false (by decide)
  obtain ⟨iter, read, items⟩ := Attestations.attestations_ok body
  have list : body.abs.attestations.data.toList = body.attestations.map AttestationOf.abs := by
    cases f with
    | fulu => exact List.toList_toArray
    | gloas => exact List.toList_toArray
  rw [← Array.foldlM_toList, list, List.foldlM_map]
  have loop : BlockStepCorr (if f = .gloas then gloas.process_attestations alloc.alloc.Global (core.iter.traits.iterator.IteratorVecIntoIter
        types.attestation.attestation.AttestationRef) v.state iter .True parent_slot ctxt spec
      else altair_deneb.process_attestations alloc.alloc.Global (core.iter.traits.iterator.IteratorVecIntoIter
        types.attestation.attestation.AttestationRef) v.state iter .True ctxt spec)
      (body.attestations.foldlM (fun state a => processAttestation config .bls state parentSlot a.abs) v.abs)
      (fun _ w ctxt' => Attestations.After config v w ctxt ctxt' body.attestations) := by
    cases f with
    | fulu =>
      rw [ite_eq_right (by simp)]
      exact Attestations.fulu_attestations_loop setting v ready votes sized roots parentSlot ctxt context indexed iter items
    | gloas =>
      rw [ite_eq_left rfl]
      exact Attestations.gloas_attestations_loop setting v ready votes sized roots parent_slot parentSlot (parent rfl) ctxt context
        indexed iter items
  unfold state_processing.per_block_processing.process_operations.process_attestations
  cases f <;> simp only [reduceCtorEq, ↓reduceIte] at loop
  all_goals
    simp only [read, lh, Attestations.gloas_enabled_eq (f := .fulu), Attestations.altair_enabled_eq (f := .fulu),
      Attestations.gloas_enabled_eq (f := .gloas), gloas_le_gloas, gloas_le_fulu, decide_true, decide_false, ↓reduceIte,
      Bool.false_eq_true]
    rcases loop with ⟨r, t, run, eth, ⟨⟩, w, ctxt', rfl, rfl, held⟩ | ⟨r, e, run, eth, err, stop⟩
    · simp only [run, eth, lh]
      exact .both ⟨_, _, _, rfl, rfl, held.keep, held.ready, held.votes, held.context, held.indexed, held.payload⟩
    · obtain ⟨r, state', ctxt'⟩ := r
      simp only at stop
      subst stop
      simp only [run, eth, lh]
      exact .stop ⟨_, rfl⟩

end LeanLh.Refines
