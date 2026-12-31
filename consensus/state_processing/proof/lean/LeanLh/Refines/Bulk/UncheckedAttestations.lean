module

public import LeanLh.Refines.Bulk.UncheckedSlashings

/-!
# The attestations without checks

`process_attestations_skipped`: with good signatures, the run with `.False` is the run with `.True`. `BodySigned` knows the
signature of an attestation only if the attestation is `Countable`. The code checks this before the signature, in both runs.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls
open LeanLh.StateAbs LeanLh.Spec lean_entry LeanLh.Refines.Signatures LeanLh.Refines.Operations LeanLh.Refines.Attestations
open LeanLh.Refines.Withdrawals
open state_processing.per_block_processing state_processing.per_block_processing.process_operations
open state_processing.consensus_context

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem list_attestations (body : BodyOf f) : body.abs.attestations.data.toList = body.attestations.map AttestationOf.abs := by
  cases f with
  | fulu => exact List.toList_toArray
  | gloas => exact List.toList_toArray

/-- The signature of a countable attestation is good. -/
def AttestationGood (config : Config) (t : BeaconState Preset.mainnet f.fork) (a : Attestation Preset.mainnet f.fork) : Prop :=
  Countable t a → ∃ indexed, getIndexedAttestation t a = .ok indexed ∧
    indexed.attestingIndices.data.toList.length ≤ maxAttesters Preset.mainnet f.fork ∧
    SignedBy config t DOMAIN_BEACON_ATTESTER (some indexed.data.target.epoch) indexed.attestingIndices.data.toList
      indexed.data indexed.signature

/-- The parts of `verify_attestation_for_state` that the signature needs. After the check of the index, the two runs go on in
the same way. -/
theorem indexed_skipped (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (votes : VotesReady config v) {attestations : List (AttestationOf f)} (all : ∀ a ∈ attestations, a.Sized)
    (roots : RootsDiffer (attestations.map AttestationOf.abs)) (a : AttestationOf f) (member : a ∈ attestations)
    (ctxt : ConsensusContext) (indexed : IndexedOk v ctxt attestations) (index : IndexOk f.fork (u64 a.data.index))
    (good : AttestationGood config v.abs a.abs) :
    (∃ e, verify_attestation.verify_casper_ffg_vote a.ref v.state = ok (.Err e)) ∨
      verify_attestation.verify_casper_ffg_vote a.ref v.state = ok (.Ok ()) ∧
        ((∃ e, ConsensusContext.get_indexed_attestation ctxt v.state a.ref = ok (.Err e, ctxt)) ∨
          ∃ i ctxt', ConsensusContext.get_indexed_attestation ctxt v.state a.ref = ok (.Ok i, ctxt') ∧
            is_valid_indexed_attestation.is_valid_indexed_attestation v.state i .False spec =
              is_valid_indexed_attestation.is_valid_indexed_attestation v.state i .True spec) := by
  have data := AttestationOf.data_eq a
  rcases verify_casper_ffg_vote_ok v a with ⟨run, vote⟩ | ⟨refused, -⟩
  case inr => exact .inl refused
  refine .inr ⟨run, ?_⟩
  have target : (attestationData a.data).target.epoch = computeEpochAtSlot Preset.mainnet (u64 a.data.slot) := by
    have := vote.epoch
    rw [data] at this
    exact this
  have near : computeEpochAtSlot Preset.mainnet (u64 a.data.slot) = getPreviousEpoch v.abs ∨
      computeEpochAtSlot Preset.mainnet (u64 a.data.slot) = getCurrentEpoch v.abs := by
    rw [← target, ← data]
    exact vote.recent
  rcases get_indexed_attestation_corr setting v caches votes all roots a member target near ctxt indexed with
    ⟨i, map, is, -, read⟩ | ⟨-, e, read⟩
  case inr => exact .inl ⟨e, read⟩
  obtain ⟨_, value, -, signed⟩ := good ⟨vote.recent, vote.epoch,
    (check_committees_iff v a).mpr ⟨by rw [data]; exact index, is.checked⟩⟩
  obtain rfl := Except.ok.inj (is.value.symm.trans value)
  exact .inr ⟨_, _, read, is_valid_indexed_attestation_skipped setting v i signed⟩

theorem verify_attestation_for_state_skipped (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (votes : VotesReady config v) {attestations : List (AttestationOf f)} (all : ∀ a ∈ attestations, a.Sized)
    (roots : RootsDiffer (attestations.map AttestationOf.abs)) (a : AttestationOf f) (member : a ∈ attestations)
    (ctxt : ConsensusContext) (indexed : IndexedOk v ctxt attestations) (past : u64 a.data.slot ≤ v.abs.slot)
    (good : AttestationGood config v.abs a.abs) :
    verify_attestation.verify_attestation_for_state v.state a.ref ctxt .False spec =
      verify_attestation.verify_attestation_for_state v.state a.ref ctxt .True spec := by
  have data := AttestationOf.ref_data a
  have parts := indexed_skipped setting v caches votes all roots a member ctxt indexed
  cases f with
  | fulu =>
    obtain ⟨called, run, enabled⟩ := fork_at_attestation setting v votes.fit rfl a.data.slot past
    have index : IndexOk Live.fulu.fork (u64 a.data.index) ↔ a.data.index = 0#u64 := by
      rw [IndexOk, ite_eq_right (by decide), ← u64_eq_iff]
      rfl
    simp only [AttestationOf.ref] at data parts ⊢
    simp only [verify_attestation.verify_attestation_for_state, data, lh, run, enabled, Bool.false_eq_true, ↓reduceIte]
    refine ite_same (fun inside => ?_) fun _ => rfl
    rcases parts (index.mpr inside) good with ⟨e, vote⟩ | ⟨vote, ⟨e, read⟩ | ⟨i, ctxt', read, same⟩⟩
    · simp only [vote, lh]
    · simp only [vote, read, lh]
    · simp only [vote, read, same, lh]
  | gloas =>
    have index : IndexOk Live.gloas.fork (u64 a.data.index) ↔ a.data.index < 2#u64 := by
      rw [IndexOk, ite_eq_left (by decide), index_two]
    simp only [AttestationOf.ref] at data parts ⊢
    simp only [verify_attestation.verify_attestation_for_state, data, lh]
    refine ite_same (fun inside => ?_) fun _ => rfl
    rcases parts (index.mpr inside) good with ⟨e, vote⟩ | ⟨vote, ⟨e, read⟩ | ⟨i, ctxt', read, same⟩⟩
    · simp only [vote, lh]
    · simp only [vote, read, lh]
    · simp only [vote, read, same, lh]

theorem verify_attestation_skipped (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (votes : VotesReady config v) {attestations : List (AttestationOf f)} (all : ∀ a ∈ attestations, a.Sized)
    (roots : RootsDiffer (attestations.map AttestationOf.abs)) (a : AttestationOf f) (member : a ∈ attestations)
    (ctxt : ConsensusContext) (indexed : IndexedOk v ctxt attestations) (good : AttestationGood config v.abs a.abs) :
    verify_attestation.verify_attestation_for_block_inclusion v.state a.ref ctxt .False spec =
      verify_attestation.verify_attestation_for_block_inclusion v.state a.ref ctxt .True spec := by
  have least : u64 spec.min_attestation_inclusion_delay = 1 := setting.fits.min_attestation_inclusion_delay
  simp only [verify_attestation.verify_attestation_for_block_inclusion, AttestationOf.ref_data, lh, least]
  cases sum : addChecked (u64 a.data.slot) 1 with
  | error e =>
    obtain ⟨e', failed⟩ := checked_error e
    simp only [failed, lh]
  | ok next =>
    simp only [checked_ok, lh, u64_toU64]
    refine ite_same (fun early => ?_) fun _ => rfl
    have past : u64 a.data.slot ≤ v.abs.slot := by
      have := (addChecked_ok_iff.mp sum).2
      rw [View.abs_slot]
      rw [UInt64.le_iff_toNat_le] at early ⊢
      omega
    simp only [verify_attestation_for_state_skipped setting v caches votes all roots a member ctxt indexed past good]

theorem fulu_attestations_skipped (setting : Setting spec config) (v : View .fulu) (ready : BlockReady v)
    (votes : VotesReady config v) (block : BlockOf .fulu) (signed : BodySigned config v.abs block.abs)
    (all : ∀ a ∈ block.message.body.attestations, a.Sized)
    (roots : RootsDiffer (block.message.body.attestations.map AttestationOf.abs))
    (ctxt : ConsensusContext) (context : ContextOk v ctxt) (indexed : IndexedOk v ctxt block.message.body.attestations)
    (iter : alloc.vec.into_iter.IntoIter types.attestation.attestation.AttestationRef)
    (items : iter.val = block.message.body.attestations.map AttestationOf.ref) :
    altair_deneb.process_attestations alloc.alloc.Global (core.iter.traits.iterator.IteratorVecIntoIter
          types.attestation.attestation.AttestationRef) v.state iter .False ctxt spec =
      altair_deneb.process_attestations alloc.alloc.Global (core.iter.traits.iterator.IteratorVecIntoIter
          types.attestation.attestation.AttestationRef) v.state iter .True ctxt spec := by
  unfold altair_deneb.process_attestations altair_deneb.process_attestations_loop
  simp only [core.iter.traits.iterator.Iterator.enumerate.trait_default, core.iter.traits.iterator.Iterator.enumerate.default, lh]
  refine loop_same (Rel := fun left s => ∃ t, Between config v ctxt block.message.body.attestations left s.1 s.2.1 s.2.2 t ∧
      SameSigners config v.abs t) ?_ ?_ _ _
    ⟨_, ⟨⟨0, enumerate_all_yields _ _ _ (into_iter_yields _ iter items) (by rw [← items]; exact iter.property)⟩, fun _ h => h, v,
      rfl, rfl, .refl ready votes context indexed⟩, .refl config _⟩
  · rintro ⟨iter, state, ctxt'⟩ ⟨t, ⟨⟨n, iter', next⟩, _, w, rfl, rfl, held⟩, -⟩
    have next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.iter.traits.iterator.IteratorVecIntoIter
      types.attestation.attestation.AttestationRef) iter = ok (none, iter') := next
    exact ⟨_, by simp only [altair_deneb.process_attestations_loop.body, next, lh]; rfl,
      by simp only [altair_deneb.process_attestations_loop.body, next, lh]⟩
  · rintro a left ⟨iter, state, ctxt'⟩ ⟨t, ⟨⟨n, iter', next, rest⟩, within, w, rfl, rfl, held⟩, same⟩
    have next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.iter.traits.iterator.IteratorVecIntoIter
      types.attestation.attestation.AttestationRef) iter = ok (some (usizeOf n, a.ref), iter') := next
    have member := within a List.mem_cons_self
    have good : AttestationGood config w.abs a.abs := (BodySigned.congr same signed).attestations a.abs (by
      rw [body_abs, list_attestations]
      exact List.mem_map_of_mem member)
    have equal : altair_deneb.process_attestation w.state a.ref (usizeOf n) ctxt' .False spec =
        altair_deneb.process_attestation w.state a.ref (usizeOf n) ctxt' .True spec := by
      obtain ⟨proposer, run, -, -⟩ := get_proposer_index_ok setting w ctxt' held.context
      have indexed1 : IndexedOk w { ctxt' with proposer_index := some proposer } block.message.body.attestations :=
        held.indexed.congr rfl rfl rfl
      simp only [altair_deneb.process_attestation, run, lh,
        verify_attestation_skipped setting w held.ready.caches held.votes all roots a member _ indexed1 good]
    refine ⟨by simp only [altair_deneb.process_attestations_loop.body, next, lh, equal], ?_⟩
    simp only [altair_deneb.process_attestations_loop.body, next, lh]
    rcases fulu_process_attestation_corr setting w held.ready held.votes all roots a member (usizeOf n) ctxt'
      held.context held.indexed 0 with ⟨r, t', run, eth, ⟨⟩, w', ctxt'', rfl, rfl, after⟩ | ⟨r, e, run, eth, err, stop⟩
    · simp only [run, lh]
      exact .inl ⟨_, rfl, _, ⟨⟨n + 1, rest⟩, fun a inside => within a (List.mem_cons_of_mem _ inside), w', rfl, rfl,
        held.trans after⟩, same.trans (sameSigners_processAttestation eth)⟩
    · obtain ⟨r, state', ctxt''⟩ := r
      simp only at stop
      subst stop
      simp only [run, lh]
      exact .inr ⟨_, rfl⟩

theorem gloas_attestations_skipped (setting : Setting spec config) (v : View .gloas) (ready : BlockReady v)
    (votes : VotesReady config v) (block : BlockOf .gloas) (signed : BodySigned config v.abs block.abs)
    (all : ∀ a ∈ block.message.body.attestations, a.Sized)
    (roots : RootsDiffer (block.message.body.attestations.map AttestationOf.abs)) (parent_slot : Option types.core.slot_epoch.Slot)
    (parentSlot : Slot) (parent : parent_slot.map u64 = some parentSlot)
    (ctxt : ConsensusContext) (context : ContextOk v ctxt) (indexed : IndexedOk v ctxt block.message.body.attestations)
    (iter : alloc.vec.into_iter.IntoIter types.attestation.attestation.AttestationRef)
    (items : iter.val = block.message.body.attestations.map AttestationOf.ref) :
    gloas.process_attestations alloc.alloc.Global (core.iter.traits.iterator.IteratorVecIntoIter
          types.attestation.attestation.AttestationRef) v.state iter .False parent_slot ctxt spec =
      gloas.process_attestations alloc.alloc.Global (core.iter.traits.iterator.IteratorVecIntoIter
          types.attestation.attestation.AttestationRef) v.state iter .True parent_slot ctxt spec := by
  unfold gloas.process_attestations gloas.process_attestations_loop
  simp only [core.iter.traits.iterator.Iterator.enumerate.trait_default, core.iter.traits.iterator.Iterator.enumerate.default, lh]
  refine loop_same (Rel := fun left s => ∃ t, Between config v ctxt block.message.body.attestations left s.1 s.2.1 s.2.2 t ∧
      SameSigners config v.abs t) ?_ ?_ _ _
    ⟨_, ⟨⟨0, enumerate_all_yields _ _ _ (into_iter_yields _ iter items) (by rw [← items]; exact iter.property)⟩, fun _ h => h, v,
      rfl, rfl, .refl ready votes context indexed⟩, .refl config _⟩
  · rintro ⟨iter, state, ctxt'⟩ ⟨t, ⟨⟨n, iter', next⟩, _, w, rfl, rfl, held⟩, -⟩
    have next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.iter.traits.iterator.IteratorVecIntoIter
      types.attestation.attestation.AttestationRef) iter = ok (none, iter') := next
    exact ⟨_, by simp only [gloas.process_attestations_loop.body, next, lh]; rfl,
      by simp only [gloas.process_attestations_loop.body, next, lh]⟩
  · rintro a left ⟨iter, state, ctxt'⟩ ⟨t, ⟨⟨n, iter', next, rest⟩, within, w, rfl, rfl, held⟩, same⟩
    have next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.iter.traits.iterator.IteratorVecIntoIter
      types.attestation.attestation.AttestationRef) iter = ok (some (usizeOf n, a.ref), iter') := next
    have member := within a List.mem_cons_self
    have good : AttestationGood config w.abs a.abs := (BodySigned.congr same signed).attestations a.abs (by
      rw [body_abs, list_attestations]
      exact List.mem_map_of_mem member)
    have equal : gloas.process_attestation w.state a.ref (usizeOf n) .False parent_slot ctxt' spec =
        gloas.process_attestation w.state a.ref (usizeOf n) .True parent_slot ctxt' spec := by
      obtain ⟨proposer, run, -, -⟩ := get_proposer_index_ok setting w ctxt' held.context
      have indexed1 : IndexedOk w { ctxt' with proposer_index := some proposer } block.message.body.attestations :=
        held.indexed.congr rfl rfl rfl
      simp only [gloas.process_attestation, run, lh,
        verify_attestation_skipped setting w held.ready.caches held.votes all roots a member _ indexed1 good]
    refine ⟨by simp only [gloas.process_attestations_loop.body, next, lh, equal], ?_⟩
    simp only [gloas.process_attestations_loop.body, next, lh]
    rcases gloas_process_attestation_corr setting w held.ready held.votes all roots a member (usizeOf n) ctxt'
      held.context held.indexed parent_slot parentSlot parent with
        ⟨r, t', run, eth, ⟨⟩, w', ctxt'', rfl, rfl, after⟩ | ⟨r, e, run, eth, err, stop⟩
    · simp only [run, lh]
      exact .inl ⟨_, rfl, _, ⟨⟨n + 1, rest⟩, fun a inside => within a (List.mem_cons_of_mem _ inside), w', rfl, rfl,
        held.trans after⟩, same.trans (sameSigners_processAttestation eth)⟩
    · obtain ⟨r, state', ctxt''⟩ := r
      simp only at stop
      subst stop
      simp only [run, lh]
      exact .inr ⟨_, rfl⟩

theorem process_attestations_skipped (setting : Setting spec config) (v : View f) (ready : BlockReady v)
    (votes : VotesReady config v) (block : BlockOf f) (signed : BodySigned config v.abs block.abs)
    (sized : ∀ a ∈ block.message.body.attestations, a.Sized)
    (roots : RootsDiffer (block.message.body.attestations.map AttestationOf.abs)) (parent_slot : Option types.core.slot_epoch.Slot)
    (parentSlot : Slot) (parent : f = .gloas → parent_slot.map u64 = some parentSlot)
    (ctxt : ConsensusContext) (context : ContextOk v ctxt) (indexed : IndexedOk v ctxt block.message.body.attestations) :
    process_operations.process_attestations v.state block.message.body.ref .False parent_slot ctxt spec =
      process_operations.process_attestations v.state block.message.body.ref .True parent_slot ctxt spec := by
  have gloas_le_gloas : (Fork.glamsterdam ≤ Live.gloas.fork) = True := eq_true (by decide)
  have gloas_le_fulu : (Fork.glamsterdam ≤ Live.fulu.fork) = False := eq_false (by decide)
  obtain ⟨iter, read, items⟩ := attestations_ok block.message.body
  unfold process_operations.process_attestations
  cases f with
  | fulu =>
    simp only [read, lh, gloas_enabled_eq (f := .fulu), altair_enabled_eq (f := .fulu), gloas_le_fulu, decide_true, decide_false,
      ↓reduceIte, Bool.false_eq_true, fulu_attestations_skipped setting v ready votes block signed sized roots ctxt context indexed iter items]
  | gloas =>
    simp only [read, lh, gloas_enabled_eq (f := .gloas), gloas_le_gloas, decide_true, ↓reduceIte,
      gloas_attestations_skipped setting v ready votes block signed sized roots parent_slot parentSlot (parent rfl) ctxt context
        indexed iter items]

end LeanLh.Refines.Bulk
