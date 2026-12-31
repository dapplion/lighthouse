module

public import LeanLh.Refines.Attestations.PayloadIndexed
public import LeanLh.Refines.Signatures.PayloadAttestation
public import LeanLh.Refines.Committees.BuildCaches

/-!
# The payload attestations of a block

`process_payload_attestations_corr`: `process_payload_attestations` against the fold of `processPayloadAttestation`. The state
does not change.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open lean_entry LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Withdrawals LeanLh.Refines.Operations
open types.state.beacon_state state_processing.consensus_context
open state_processing.common.get_payload_attesting_indices types.attestation.payload_attestation

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Attestations

/-! ## The caches -/

/-- `build_committee_cache` does nothing when the cache and the total are there. -/
theorem build_committee_cache_built {f : Live} (v : View f) (relative : types.core.relative_epoch.RelativeEpoch)
    (built : CommitteesBuilt v relative) (total : TotalBuilt v) :
    BeaconState.build_committee_cache v.state relative spec = ok (.Ok (), v.state) := by
  obtain ⟨i, at_, value⟩ := Committees.committee_cache_index_ok relative
  obtain ⟨cache, place, initialized⟩ := built
  obtain ⟨balance, total⟩ := total
  rw [← value] at place
  simp only [BeaconState.build_committee_cache, at_, Committees.committee_cache_at_index_ok v place, lh, Committees.into_epoch_eq,
    Committees.is_initialized_eq, initialized, ↓reduceIte, core.option.Option.is_none, total, Option.isNone_some, Bool.false_eq_true]

/-! ## The map of the context -/

theorem payload_root_ok (a : PayloadAttestation) : ∃ r, SszType.hashTreeRoot (payloadAttestation a) = .ok r :=
  SszType.hashTreeRoot_total (SszType.sized_of_countsBounded rfl _)

theorem context_payload_corr (setting : Setting spec config) (v : View .gloas) (gloas : .glamsterdam ≤ Live.gloas.fork)
    {attestations : List PayloadAttestation} (sized : ∀ a ∈ attestations, a.aggregation_bits.bits.length = 512)
    (roots : RootsDiffer (attestations.map payloadAttestation)) (a : PayloadAttestation) (member : a ∈ attestations)
    (ctxt : ConsensusContext) (indexed : PayloadIndexedOk spec v ctxt attestations) :
    (∃ i map, getIndexedPayloadAttestation config v.abs gloas (payloadAttestation a) = .ok (indexedPayloadAttestation i) ∧
        PayloadIndexedOk spec v { ctxt with indexed_payload_attestations := map } attestations ∧
        ConsensusContext.get_indexed_payload_attestation ctxt v.state a spec =
          ok (.Ok i, { ctxt with indexed_payload_attestations := map })) ∨
      ((∃ e, getIndexedPayloadAttestation config v.abs gloas (payloadAttestation a) = .error e) ∧
        ∃ e, ConsensusContext.get_indexed_payload_attestation ctxt v.state a spec = ok (.Err e, ctxt)) := by
  obtain ⟨r, rooted⟩ := payload_root_ok a
  have key : treeRoot (payloadAttestation a) = ok (toRoot r) := by simp only [treeRoot, rooted]
  have hashed : TreeHash.tree_hash_root a = ok (toRoot r) := by rw [← key]; rfl
  obtain ⟨e, back, run, ⟨occupied, rfl, entry, same⟩ | ⟨vacant, rfl, same, added⟩⟩ :=
    entry_eq ctxt.indexed_payload_attestations (toRoot r)
  · obtain ⟨b, inside, stored, computed⟩ := indexed.entries _ _ entry
    have equal : payloadAttestation a = payloadAttestation b := roots _ (List.mem_map_of_mem member) _ (List.mem_map_of_mem inside)
      (hashTreeRoot_of_treeRoot key stored)
    rcases get_indexed_payload_attestation_corr setting v gloas b (sized b inside) with
      ⟨_, _, made, eth, i, rfl, rfl⟩ | ⟨_, e, made, _, e', rfl⟩
    · rw [computed] at made
      simp only [Result.ok.injEq, core.result.Result.Ok.injEq] at made
      subst made
      refine .inl ⟨occupied.value, ctxt.indexed_payload_attestations, by rw [equal]; exact eth, indexed, ?_⟩
      simp only [ConsensusContext.get_indexed_payload_attestation, hashed, run, lh, std.collections.hash.map.OccupiedEntry.into_mut,
        same]
    · rw [computed] at made
      simp at made
  · rcases get_indexed_payload_attestation_corr setting v gloas a (sized a member) with
      ⟨_, _, made, eth, i, rfl, rfl⟩ | ⟨_, e, made, eth, e', rfl⟩
    · refine .inl ⟨i, ⟨ctxt.indexed_payload_attestations.entries ++ [(toRoot r, i)]⟩, eth, ⟨fun k j entry => ?_⟩, ?_⟩
      · rcases List.mem_append.mp entry with old | new
        · exact indexed.entries k j old
        · obtain ⟨rfl, rfl⟩ := Prod.mk.injEq .. ▸ List.mem_singleton.mp new
          exact ⟨a, member, key, made⟩
      · simp only [ConsensusContext.get_indexed_payload_attestation, hashed, run, lh, made,
          std.collections.hash.map.VacantEntry.insert, added]
    · refine .inr ⟨⟨e, eth⟩, ?_⟩
      simp only [ConsensusContext.get_indexed_payload_attestation, hashed, run, lh, made, same]
      exact ⟨_, rfl⟩

/-! ## One payload attestation -/

/-- The slot before the slot of the state is in the current or in the previous epoch. -/
theorem version_before {v : View .gloas} (versions : Signatures.VersionsOk config v.abs) {slot : Consensus.Slot}
    (before : slot.toNat + 1 = v.abs.slot.toNat) :
    v.abs.forkVersions.versionAt (computeEpochAtSlot Preset.mainnet slot) =
      config.computeForkVersion (computeEpochAtSlot Preset.mainnet slot) := by
  have thirtytwo : (Preset.mainnet.SLOTS_PER_EPOCH : UInt64).toNat = 32 := rfl
  refine versions _ ?_ ?_
  · rw [UInt64.le_iff_toNat_le, getPreviousEpoch_toNat]
    unfold getCurrentEpoch computeEpochAtSlot
    rw [UInt64.toNat_div, UInt64.toNat_div, thirtytwo]
    omega
  · rw [UInt64.le_iff_toNat_le]
    unfold getCurrentEpoch computeEpochAtSlot
    rw [UInt64.toNat_div, UInt64.toNat_div, thirtytwo]
    omega

open state_processing.per_block_processing.verify_payload_attestation in
/-- `verify_payload_attestation`. Only the map of the context changes. -/
theorem verify_payload_attestation_corr (setting : Setting spec config) (v : View .gloas) (gloas : .glamsterdam ≤ Live.gloas.fork)
    (versions : Signatures.VersionsOk config v.abs)
    {attestations : List PayloadAttestation} (sized : ∀ a ∈ attestations, a.aggregation_bits.bits.length = 512)
    (roots : RootsDiffer (attestations.map payloadAttestation)) (a : PayloadAttestation) (member : a ∈ attestations)
    (ctxt : ConsensusContext) (indexed : PayloadIndexedOk spec v ctxt attestations) :
    (∃ map, verify_payload_attestation v.state a ctxt .True spec =
          ok (.Ok (), { ctxt with indexed_payload_attestations := map }, v.state) ∧
        processPayloadAttestation config .bls v.abs gloas (payloadAttestation a) = .ok v.abs ∧
        PayloadIndexedOk spec v { ctxt with indexed_payload_attestations := map } attestations) ∨
      ((∃ e ctxt', verify_payload_attestation v.state a ctxt .True spec = ok (.Err e, ctxt', v.state)) ∧
        ∃ e, processPayloadAttestation config .bls v.abs gloas (payloadAttestation a) = .error e) := by
  have slot : (payloadAttestation a).data.slot = u64 a.data.slot := rfl
  have voted : (payloadAttestation a).data.beaconBlockRoot = root a.data.beacon_block_root := rfl
  have parentRoot : (header v.latest_block_header).parentRoot = root v.latest_block_header.parent_root := rfl
  unfold verify_payload_attestation processPayloadAttestation
  simp only [slot, voted, View.abs_latest_block_header, View.abs_slot, parentRoot, lh,
    state_processing.per_block_processing.errors.BlockOperationError.invalid]
  by_cases parent : root a.data.beacon_block_root = root v.latest_block_header.parent_root
  case neg =>
    refine .inr ⟨⟨_, _, by simp only [parent, ↓reduceIte]; rfl⟩, _, by simp only [ensure, parent, ↓reduceIte]; rfl⟩
  by_cases before : (u64 a.data.slot).toNat + 1 = (u64 v.slot).toNat
  case neg =>
    refine .inr ⟨?_, _, by simp only [ensure, parent, before, ↓reduceIte]; rfl⟩
    have early : ∃ s, types.core.slot_epoch.Slot.saturating_sub (core.convert.IntoFrom (core.convert.FromSame types.core.slot_epoch.Slot))
        v.slot 1#u64 = ok s := by
      simp only [types.core.slot_epoch.Slot.saturating_sub, types.core.slot_epoch.Slot.new, lh]
      exact ⟨_, rfl⟩
    obtain ⟨early, sub⟩ := early
    cases sum : addChecked (u64 a.data.slot) 1 with
    | error e =>
      obtain ⟨e', failed⟩ := checked_error e
      simp only [parent, ↓reduceIte, sum, lh, failed]
      exact ⟨_, _, rfl⟩
    | ok next =>
      have other : next ≠ u64 v.slot := by
        rintro rfl
        exact before (addChecked_ok_iff.mp sum).2.symm
      simp only [parent, ↓reduceIte, sum, lh, u64_toU64, other]
      exact ⟨_, _, Committees.bind_eq sub rfl⟩
  have next : addChecked (u64 a.data.slot) 1 = .ok (u64 v.slot) :=
    addChecked_ok_iff.mpr ⟨by rw [UInt64.toNat_one, before]; exact UInt64.toNat_lt _, by rw [UInt64.toNat_one, before]⟩
  have version := version_before versions (slot := u64 a.data.slot) (by rw [before, View.abs_slot])
  simp only [parent, before, next, ensure, ↓reduceIte, lh, u64_toU64]
  rcases context_payload_corr setting v gloas sized roots a member ctxt indexed with
    ⟨i, map, eth, indexed', run⟩ | ⟨⟨e, eth⟩, e', run⟩
  · have data : u64 i.data.slot = u64 a.data.slot := by
      obtain ⟨_, _, _, same, _⟩ := getIndexedPayloadAttestation_spec eth
      exact congrArg PayloadAttestationData.slot same
    rcases Signatures.is_valid_indexed_payload_attestation_corr setting v i (by rw [data]; exact version) with
      ⟨check, valid⟩ | ⟨e, check, invalid⟩
    · refine .inl ⟨map, ?_, ?_, indexed'⟩
      · simp only [run, check, lh]
      · simp only [eth, valid, liftAccessor, Except.mapError, lh, ↓reduceIte]
    · refine .inr ⟨?_, ?_⟩
      · simp only [run, check, lh]
        cases e <;> simp only [lh] <;> exact ⟨_, _, rfl⟩
      · refine exists_error_of_not_ok fun s done => invalid ?_
        simp only [eth, liftAccessor, Except.mapError, lh, bind_ok_iff] at done
        obtain ⟨valid, check, _, passed, _⟩ := done
        rw [check]
        by_cases isTrue : valid = true
        · rw [isTrue]
        · simp [isTrue] at passed
  · refine .inr ⟨⟨_, _, by simp only [run, lh]; rfl⟩, _, by simp only [eth, liftAccessor, Except.mapError, lh]; rfl⟩

theorem payload_with_index_ok (e : state_processing.per_block_processing.errors.BlockOperationError
      state_processing.per_block_processing.errors.PayloadAttestationInvalid) (n : Usize) :
    ∃ e', state_processing.per_block_processing.errors.BlockOperationErrorPayloadAttestationInvalid.Insts.State_processingPer_block_processingErrorsIntoWithIndexBlockProcessingError.into_with_index
      e n = ok e' := by
  cases e <;> exact ⟨_, rfl⟩

/-- What holds of the context after a payload attestation. -/
structure PayloadAfter (spec : types.core.chain_spec.ChainSpec) (v : View .gloas) (attestations : List PayloadAttestation)
    (ctxt' : ConsensusContext) : Prop where
  context : ContextOk v ctxt'
  indexed : PayloadIndexedOk spec v ctxt' attestations

open state_processing.per_block_processing.process_operations in
theorem process_payload_attestation_corr (setting : Setting spec config) (v : View .gloas) (gloas : .glamsterdam ≤ Live.gloas.fork)
    (versions : Signatures.VersionsOk config v.abs)
    {attestations : List PayloadAttestation} (sized : ∀ a ∈ attestations, a.aggregation_bits.bits.length = 512)
    (roots : RootsDiffer (attestations.map payloadAttestation)) (a : PayloadAttestation) (member : a ∈ attestations) (n : Usize)
    (ctxt : ConsensusContext) (good : PayloadAfter spec v attestations ctxt) :
    BlockStepCorr (process_payload_attestation v.state a n .True ctxt spec)
      (processPayloadAttestation config .bls v.abs gloas (payloadAttestation a))
      (fun _ w ctxt' => w = v ∧ PayloadAfter spec v attestations ctxt') := by
  unfold process_payload_attestation
  rcases verify_payload_attestation_corr setting v gloas versions sized roots a member ctxt good.indexed with
    ⟨map, run, eth, indexed⟩ | ⟨⟨e, ctxt', run⟩, e', eth⟩
  · rw [eth]
    simp only [run, lh]
    exact .both ⟨_, _, _, rfl, rfl, rfl, ⟨good.context.slot, good.context.current, good.context.previous, good.context.proposer⟩, indexed⟩
  · obtain ⟨e'', made⟩ := payload_with_index_ok e n
    rw [eth]
    simp only [run, lh, made,
      process_payload_attestation.closure.Insts.CoreOpsFunctionFnOnceTupleBlockOperationErrorPayloadAttestationInvalidBlockProcessingError.call_once]
    exact .stop ⟨_, rfl⟩

/-! ## The loop -/

open state_processing.per_block_processing.process_operations in
theorem payload_attestations_loop (setting : Setting spec config) (v : View .gloas) (gloas : .glamsterdam ≤ Live.gloas.fork)
    (versions : Signatures.VersionsOk config v.abs)
    {attestations : List PayloadAttestation} (sized : ∀ a ∈ attestations, a.aggregation_bits.bits.length = 512)
    (roots : RootsDiffer (attestations.map payloadAttestation))
    (iter : core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter PayloadAttestation))
    (items : Yields (core.iter.traits.iterator.IteratorEnumerate (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator
      PayloadAttestation)) (numbered 0 attestations) iter)
    (ctxt : ConsensusContext) (good : PayloadAfter spec v attestations ctxt) :
    BlockStepCorr (process_payload_attestations_loop (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator PayloadAttestation)
        iter v.state .True ctxt spec)
      (attestations.foldlM (fun state a => processPayloadAttestation config .bls state gloas (payloadAttestation a)) v.abs)
      (fun _ w ctxt' => w = v ∧ PayloadAfter spec v attestations ctxt') := by
  unfold process_payload_attestations_loop
  refine Corr.loop_foldlM (Rel := fun left s t => (∃ n, Yields (core.iter.traits.iterator.IteratorEnumerate
      (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator PayloadAttestation)) (numbered n left) s.1) ∧
      (∀ a ∈ left, a ∈ attestations) ∧ s.2.1 = v.state ∧ t = v.abs ∧ PayloadAfter spec v attestations s.2.2) ?_ ?_ _ _ _
    ⟨⟨0, items⟩, fun _ h => h, rfl, rfl, good⟩
  · rintro ⟨iter, _, ctxt'⟩ _ ⟨⟨n, iter', next⟩, _, rfl, rfl, held⟩
    have next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator
      PayloadAttestation) iter = ok (none, iter') := next
    exact ⟨_, by simp only [process_payload_attestations_loop.body, next, lh]; rfl, _, _, _, rfl, rfl, rfl, held⟩
  · rintro a left ⟨iter, _, ctxt'⟩ _ ⟨⟨n, iter', next, rest⟩, within, rfl, rfl, held⟩
    have next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator
      PayloadAttestation) iter = ok (some (usizeOf n, a), iter') := next
    simp only [process_payload_attestations_loop.body, next, lh]
    rcases process_payload_attestation_corr setting v gloas versions sized roots a (within a List.mem_cons_self) (usizeOf n) ctxt' held
      with ⟨r, t', run, eth, ⟨⟩, w', ctxt'', rfl, rfl, rfl, after⟩ | ⟨r, e, run, eth, err, stop⟩
    · simp only [run, eth, lh]
      exact .both ⟨_, rfl, ⟨n + 1, rest⟩, fun a inside => within a (List.mem_cons_of_mem _ inside), rfl, rfl, after⟩
    · obtain ⟨r, state', ctxt''⟩ := r
      simp only at stop
      subst stop
      simp only [run, eth, lh]
      exact .stop ⟨_, rfl, _, rfl⟩

end Attestations

/-- The payload attestations of a block do not change the state. -/
theorem process_payload_attestations_corr (setting : Setting spec config) (v : View .gloas)
    (gloas : .glamsterdam ≤ Live.gloas.fork) (versions : Signatures.VersionsOk config v.abs) (total : TotalBuilt v)
    (previous : CommitteesBuilt v .Previous) (current : CommitteesBuilt v .Current)
    (body : types.block.beacon_block_body.BeaconBlockBodyGloas)
    (sized : ∀ a ∈ body.payload_attestations.vec.val, a.aggregation_bits.bits.length = 512)
    (roots : RootsDiffer (body.payload_attestations.vec.val.map payloadAttestation))
    (ctxt : state_processing.consensus_context.ConsensusContext) (context : ContextOk v ctxt)
    (indexed : PayloadIndexedOk spec v ctxt body.payload_attestations.vec.val) :
    BlockStepCorr (state_processing.per_block_processing.process_operations.process_payload_attestations
        (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator
          types.attestation.payload_attestation.PayloadAttestation) v.state ⟨body.payload_attestations.vec.deref, 0⟩ .True ctxt
        spec)
      (((body.payload_attestations.vec.val.map payloadAttestation).toArray).foldlM
        (fun state a => processPayloadAttestation config .bls state gloas a) v.abs)
      (fun _ w ctxt' => w = v ∧ ContextOk v ctxt' ∧ PayloadIndexedOk spec v ctxt' body.payload_attestations.vec.val) := by
  have items := slice_yields body.payload_attestations.vec.deref
  have value : body.payload_attestations.vec.deref.val = body.payload_attestations.vec.val := by simp
  rw [value] at items
  have loop := Attestations.payload_attestations_loop setting v gloas versions sized roots
    ⟨⟨body.payload_attestations.vec.deref, 0⟩, 0#usize⟩ (Attestations.enumerate_all_yields _ _ _ items body.payload_attestations.vec.property)
    ctxt ⟨context, indexed⟩
  rw [List.foldlM_toArray, List.foldlM_map]
  unfold state_processing.per_block_processing.process_operations.process_payload_attestations
  simp only [Attestations.build_committee_cache_built v .Current current total, Attestations.build_committee_cache_built v .Previous previous total,
    core.iter.traits.iterator.Iterator.enumerate.trait_default, core.iter.traits.iterator.Iterator.enumerate.default, lh]
  exact loop.mono (fun _ _ ⟨h, w, c, r, a, same, held⟩ => ⟨h, w, c, r, a, same, held.context, held.indexed⟩) fun _ h => h

end LeanLh.Refines
