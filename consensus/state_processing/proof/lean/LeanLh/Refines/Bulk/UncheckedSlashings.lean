module

public import LeanLh.Refines.Bulk.UncheckedBasics

/-!
# The slashings of a block without checks

`process_proposer_slashings_skipped` and `process_attester_slashings_skipped`: with good signatures, the run with `.False` is
the run with `.True`. A slashing changes no signer, so the next slashing is good on the next state too.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls
open LeanLh.StateAbs LeanLh.Spec lean_entry LeanLh.Refines.Signatures LeanLh.Refines.Attestations LeanLh.Refines.Withdrawals LeanLh.Refines.Operations
open state_processing.per_block_processing state_processing.per_block_processing.process_operations
open state_processing.consensus_context

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## Proposer slashings -/

theorem list_proposerSlashings (body : BodyOf f) :
    body.abs.proposerSlashings.data.toList = body.proposerSlashings.val.map proposerSlashing := by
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

theorem verify_proposer_slashing_skipped (setting : Setting spec config) (v : View f)
    (s : types.slashing.proposer_slashing.ProposerSlashing)
    (good : ∃ proposer, getValidator v.abs (proposerSlashing s).signedHeader1.message.proposerIndex = .ok proposer ∧
      checkHeaderSignature config .bls v.abs proposer.pubkey (proposerSlashing s).signedHeader1 = .ok () ∧
      checkHeaderSignature config .bls v.abs proposer.pubkey (proposerSlashing s).signedHeader2 = .ok ()) :
    verify_proposer_slashing.verify_proposer_slashing s v.state .False spec =
      verify_proposer_slashing.verify_proposer_slashing s v.state .True spec := by
  obtain ⟨proposer, found, one, two⟩ := good
  unfold verify_proposer_slashing.verify_proposer_slashing
  refine Operations.bind_same fun _ => ite_same (fun _ => ite_same (fun _ => Operations.bind_same fun _ => ite_same (fun _ =>
    Operations.bind_same fun _ => Operations.bind_same fun _ => Operations.bind_same fun _ => Operations.bind_same fun _ =>
      Operations.bind_same fun cf => ?_) fun _ => rfl) fun _ => rfl) fun _ => rfl
  cases cf with
  | Break residual => rfl
  | Continue _ =>
    refine Operations.bind_same fun _ => Operations.bind_same fun _ => ite_same (fun _ => skipped ?_) fun _ => rfl
    obtain ⟨e1, e2, ⟨set1, set2, sets, one', two'⟩ | ⟨e, sets, one', two'⟩⟩ := proposer_slashing_signature_set_corr (config := config) setting v s found
    · have one : checkHeaderSignature config .bls v.abs proposer.pubkey (signedHeader s.signed_header_1) = .ok () := one
      have two : checkHeaderSignature config .bls v.abs proposer.pubkey (signedHeader s.signed_header_2) = .ok () := two
      have good1 : valid set1 = true := by
        by_contra bad
        rw [one, ite_eq_right bad] at one'; cases one'
      have good2 : valid set2 = true := by
        by_contra bad
        rw [two, ite_eq_right bad] at two'; cases two'
      simp only [sets, good1, good2, lh, ↓reduceIte]
    · have one : checkHeaderSignature config .bls v.abs proposer.pubkey (signedHeader s.signed_header_1) = .ok () := one
      rw [one] at one'; cases one'

theorem process_proposer_slashings_skipped (setting : Setting spec config)
    (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0) (v : View f) (ready : BlockReady v)
    (votes : VotesReady config v) (block : BlockOf f) (signed : BodySigned config v.abs block.abs) (ctxt : ConsensusContext)
    (context : ContextOk v ctxt) :
    process_proposer_slashings v.state block.message.body.proposerSlashings .False ctxt spec =
      process_proposer_slashings v.state block.message.body.proposerSlashings .True ctxt spec := by
  unfold process_proposer_slashings process_proposer_slashings_loop
  simp only [build_slashings_cache_built v ready, core.slice.Slice.iter, core.iter.traits.iterator.Iterator.enumerate.trait_default,
    core.iter.traits.iterator.Iterator.enumerate.default, lh]
  refine loop_same (Rel := fun left s => (∃ n, Yields (core.iter.traits.iterator.IteratorEnumerate
      (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator types.slashing.proposer_slashing.ProposerSlashing))
      (numbered n left) s.1) ∧ (∀ x ∈ left, x ∈ block.message.body.proposerSlashings.val) ∧
      ∃ w, s.2.1 = View.state w ∧ SameSigners config v.abs w.abs ∧ SlashAfter config v w ctxt s.2.2) ?_ ?_ _ _
    ⟨⟨0, enumerate_all_yields _ _ _ (slice_yields block.message.body.proposerSlashings)
      block.message.body.proposerSlashings.property⟩, fun _ h => h, v, rfl, .refl config _, .refl ready votes context⟩
  · rintro ⟨iter, state, ctxt'⟩ ⟨⟨n, iter', next⟩, -, w, rfl, -, held⟩
    have next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator
      types.slashing.proposer_slashing.ProposerSlashing) iter = ok (none, iter') := next
    exact ⟨_, by simp only [process_proposer_slashings_loop.body, next, lh]; rfl, by simp only [process_proposer_slashings_loop.body, next, lh]⟩
  · rintro s left ⟨iter, state, ctxt'⟩ ⟨⟨n, iter', next, rest⟩, within, w, rfl, same, held⟩
    have good := (BodySigned.congr same signed).proposerSlashings (proposerSlashing s) (by
      rw [body_abs, list_proposerSlashings]
      exact List.mem_map_of_mem (within s List.mem_cons_self))
    have equal : process_proposer_slashings_loop.body .False spec iter w.state ctxt' =
        process_proposer_slashings_loop.body .True spec iter w.state ctxt' := by
      have next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator
        types.slashing.proposer_slashing.ProposerSlashing) iter = ok (some (usizeOf n, s), iter') := next
      simp only [process_proposer_slashings_loop.body, next, lh, verify_proposer_slashing_skipped setting w s good]
    rcases proposer_slashing_turn setting delay w held.ready held.votes s n ctxt' held.context iter iter' next with
      ⟨_, t, run, eth, w', ctxt'', rfl, rfl, after⟩ | ⟨_, _, run, -, e, state, ctxt'', rfl⟩
    · exact ⟨equal, .inl ⟨_, run, ⟨n + 1, rest⟩, fun x inside => within x (List.mem_cons_of_mem _ inside), w', rfl,
        same.trans (sameSigners_processProposerSlashing eth), held.trans after⟩⟩
    · exact ⟨equal, .inr ⟨_, run⟩⟩

/-! ## Attester slashings -/

theorem list_attesterSlashings (body : BodyOf f) :
    body.abs.attesterSlashings.data.toList = body.attesterSlashings.map AttesterSlashingOf.abs := by
  cases f with
  | fulu => exact List.toList_toArray
  | gloas => exact List.toList_toArray

theorem verify_attester_slashing_skipped (setting : Setting spec config) (v : View f) (s : AttesterSlashingOf f)
    (good : ∀ a ∈ [s.abs.attestation1, s.abs.attestation2],
      SignedBy config v.abs DOMAIN_BEACON_ATTESTER (some a.data.target.epoch) a.attestingIndices.data.toList a.data a.signature) :
    verify_attester_slashing.verify_attester_slashing v.state s.ref .False spec =
      verify_attester_slashing.verify_attester_slashing v.state s.ref .True spec := by
  have one := is_valid_indexed_attestation_skipped setting v s.first (by rw [← abs_first]; exact good _ (by simp))
  have two := is_valid_indexed_attestation_skipped setting v s.second (by rw [← abs_second]; exact good _ (by simp))
  simp only [verify_attester_slashing.verify_attester_slashing, first_ok, second_ok, lh, one, two]

theorem process_attester_slashings_skipped (setting : Setting spec config)
    (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0) (v : View f) (ready : BlockReady v)
    (votes : VotesReady config v) (block : BlockOf f) (signed : BodySigned config v.abs block.abs) (ctxt : ConsensusContext)
    (context : ContextOk v ctxt) {slashings : alloc.vec.into_iter.IntoIter types.slashing.attester_slashing.AttesterSlashingRef}
    (read : types.block.beacon_block_body.BeaconBlockBodyRef.attester_slashings block.message.body.ref = ok slashings) :
    process_attester_slashings alloc.alloc.Global
        (core.iter.traits.iterator.IteratorVecIntoIter types.slashing.attester_slashing.AttesterSlashingRef) v.state slashings .False ctxt spec =
      process_attester_slashings alloc.alloc.Global
        (core.iter.traits.iterator.IteratorVecIntoIter types.slashing.attester_slashing.AttesterSlashingRef) v.state slashings .True ctxt spec := by
  obtain ⟨_, read', items⟩ := attester_slashings_ok block.message.body
  rw [read, Result.ok.injEq] at read'
  subst read'
  unfold process_attester_slashings process_attester_slashings_loop0
  simp only [build_slashings_cache_built v ready, core.iter.traits.iterator.Iterator.enumerate.trait_default,
    core.iter.traits.iterator.Iterator.enumerate.default, lh]
  refine congrArg (fun run => Aeneas.Std.bind run _) ?_
  refine loop_same (Rel := fun left s => (∃ n, Yields (core.iter.traits.iterator.IteratorEnumerate
      (core.iter.traits.iterator.IteratorVecIntoIter types.slashing.attester_slashing.AttesterSlashingRef))
      (numbered n (left.map AttesterSlashingOf.ref)) s.1) ∧ (∀ x ∈ left, x ∈ block.message.body.attesterSlashings) ∧
      ∃ w, s.2.1 = View.state w ∧ SameSigners config v.abs w.abs ∧ SlashAfter config v w ctxt s.2.2) ?_ ?_ _ _
    ⟨⟨0, enumerate_all_yields _ _ _ (into_iter_yields _ slashings items)
      (by rw [← items]; exact slashings.property)⟩, fun _ h => h, v, rfl, .refl config _, .refl ready votes context⟩
  · rintro ⟨iter, state, ctxt'⟩ ⟨⟨n, iter', next⟩, -, w, rfl, -, held⟩
    have next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.iter.traits.iterator.IteratorVecIntoIter
      types.slashing.attester_slashing.AttesterSlashingRef) iter = ok (none, iter') := next
    exact ⟨_, by simp only [process_attester_slashings_loop0.body, next, lh]; rfl, by simp only [process_attester_slashings_loop0.body, next, lh]⟩
  · rintro s left ⟨iter, state, ctxt'⟩ ⟨⟨n, iter', next, rest⟩, within, w, rfl, same, held⟩
    have good := (BodySigned.congr same signed).attesterSlashings s.abs (by
      rw [body_abs, list_attesterSlashings]
      exact List.mem_map_of_mem (within s List.mem_cons_self))
    have next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.iter.traits.iterator.IteratorVecIntoIter
      types.slashing.attester_slashing.AttesterSlashingRef) iter = ok (some (usizeOf n, s.ref), iter') := next
    have equal : process_attester_slashings_loop0.body alloc.alloc.Global (core.iter.traits.iterator.IteratorVecIntoIter
          types.slashing.attester_slashing.AttesterSlashingRef) .False spec iter w.state ctxt' =
        process_attester_slashings_loop0.body alloc.alloc.Global (core.iter.traits.iterator.IteratorVecIntoIter
          types.slashing.attester_slashing.AttesterSlashingRef) .True spec iter w.state ctxt' := by
      simp only [process_attester_slashings_loop0.body, next, lh, verify_attester_slashing_skipped setting w s good]
    rcases attester_slashing_turn setting delay w held.ready held.votes s n ctxt' held.context iter iter' next with
      ⟨_, t, run, eth, w', ctxt'', rfl, rfl, after⟩ | ⟨_, _, run, -, e, state, ctxt'', rfl⟩
    · exact ⟨equal, .inl ⟨_, run, ⟨n + 1, rest⟩, fun x inside => within x (List.mem_cons_of_mem _ inside), w', rfl,
        same.trans (sameSigners_processAttesterSlashing eth), held.trans after⟩⟩
    · exact ⟨equal, .inr ⟨_, run⟩⟩

end LeanLh.Refines.Bulk
