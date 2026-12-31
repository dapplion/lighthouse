module

public import LeanLh.Refines.Bulk.UncheckedSlashings

/-!
# The exits and the changes of credentials without checks

`process_exits_skipped` and `process_bls_to_execution_changes_skipped`: with good signatures, the run with `.False` is the run
with `.True`.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls
open LeanLh.StateAbs LeanLh.Spec lean_entry LeanLh.Refines.Signatures LeanLh.Refines.Operations
open state_processing.per_block_processing state_processing.per_block_processing.process_operations

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- Two loops over a slice, on the state alone. -/
theorem enumerated_same {T E : Type}
    {body body' : core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter T) → types.state.beacon_state.BeaconState →
      Result (Round (core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter T)) E)}
    (Inv : List T → View f → Prop)
    (done : ∀ it s, core.iter.adapters.enumerate.IteratorEnumerate.next
      (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator T) it = ok (none, it) →
        body it s = ok (.done (.Ok (), s)) ∧ body' it s = ok (.done (.Ok (), s)))
    (one : ∀ it it' i x xs v, core.iter.adapters.enumerate.IteratorEnumerate.next
      (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator T) it = ok (some (i, x), it') → Inv (x :: xs) v →
        body it v.state = body' it v.state ∧
          ((∃ w, body' it v.state = ok (.cont (it', View.state w)) ∧ Inv xs w) ∨ ∃ b, body' it v.state = ok (.done b)))
    (s : Slice T) (v : View f) (start : Inv s.val v) :
    loop (fun (it, s) => body it s) (⟨⟨s, 0⟩, 0#usize⟩, v.state) = loop (fun (it, s) => body' it s) (⟨⟨s, 0⟩, 0#usize⟩, v.state) := by
  refine loop_same (Rel := fun xs (c : core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter T) × types.state.beacon_state.BeaconState) =>
      ∃ w : View f, c.2 = w.state ∧ rest c.1.iter = xs ∧ c.1.count.val = c.1.iter.i ∧ Inv xs w) ?_ ?_ s.val _
    ⟨v, rfl, rest_start s, rfl, start⟩
  · rintro ⟨it, _⟩ ⟨w, rfl, empty, -, -⟩
    obtain ⟨a, b⟩ := done it w.state (enumerate_next_nil empty)
    exact ⟨_, a, b⟩
  · rintro x xs ⟨it, _⟩ ⟨w, rfl, items, counted, inv⟩
    obtain ⟨it', next, items', counted'⟩ := enumerate_next_cons items counted
    obtain ⟨same, ⟨w', run, inv'⟩ | stop⟩ := one it it' _ x xs w next inv
    · exact ⟨same, .inl ⟨_, run, w', rfl, items', counted', inv'⟩⟩
    · exact ⟨same, .inr stop⟩

/-! ## Exits -/

theorem list_exits (body : BodyOf f) : body.abs.voluntaryExits.data.toList = body.exits.val.map signedVoluntaryExit := by
  cases f with
  | fulu =>
    have value : (BodyOf.exits (f := .fulu) body).val = (types.block.beacon_block_body.BeaconBlockBodyFulu.voluntary_exits body).vec.val := by
      simp [BodyOf.exits]
    rw [value]
    exact List.toList_toArray
  | gloas =>
    have value : (BodyOf.exits (f := .gloas) body).val = (types.block.beacon_block_body.BeaconBlockBodyGloas.voluntary_exits body).vec.val := by
      simp [BodyOf.exits]
    rw [value]
    exact List.toList_toArray

theorem verify_exit_skipped (setting : Setting spec config) (v : View f) (now : Option types.core.slot_epoch.Epoch)
    (signed : types.exit.signed_voluntary_exit.SignedVoluntaryExit)
    (good : ∃ x domain r, getValidator v.abs (signedVoluntaryExit signed).message.validatorIndex = .ok x ∧
      voluntaryExitDomain config v.abs (signedVoluntaryExit signed).message.epoch = .ok domain ∧
      computeSigningRoot (signedVoluntaryExit signed).message domain = .ok r ∧
      SignatureChecks.bls.verify x.pubkey (bytesOfVector r) (signedVoluntaryExit signed).signature = true) :
    verify_exit.verify_exit v.state now signed .False spec = verify_exit.verify_exit v.state now signed .True spec := by
  obtain ⟨x, domain, r, found, domained, signs, good⟩ := good
  obtain ⟨domain', r', domained', signs', sets⟩ := exit_signature_set_corr setting v signed found
  obtain rfl := Except.ok.inj (domained.symm.trans domained')
  obtain rfl := Except.ok.inj (signs.symm.trans signs')
  obtain ⟨set, built, holds⟩ := set_valid sets good
  unfold verify_exit.verify_exit
  refine bind_same fun _ => bind_same fun _ => bind_same fun _ => bind_same fun _ => bind_same fun _ => bind_same fun _ =>
    bind_same fun cf => ?_
  cases cf with
  | Break residual => rfl
  | Continue val =>
    refine bind_same fun _ => ite_same (fun _ => bind_same fun _ => ite_same (fun _ => bind_same fun _ => ite_same (fun _ =>
      bind_same fun _ => bind_same fun cf => ?_) fun _ => rfl) fun _ => rfl) fun _ => rfl
    cases cf with
    | Break residual => rfl
    | Continue val1 =>
      refine bind_same fun _ => ite_same (fun _ => bind_same fun _ => bind_same fun r2 => ?_) fun _ => rfl
      cases r2 with
      | Ok pending => exact ite_same (fun _ => skipped (by simp only [built, holds, lh, ↓reduceIte])) fun _ => rfl
      | Err e => exact skipped (by simp only [built, holds, lh, ↓reduceIte])

theorem process_exits_skipped (setting : Setting spec config) (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0)
    (v : View f) (ready : RegistryReady v) (sums : PartialsSum v.abs) (block : BlockOf f) (signed : BodySigned config v.abs block.abs) :
    process_exits v.state block.message.body.exits .False spec = process_exits v.state block.message.body.exits .True spec := by
  simp only [process_exits, process_exits_loop, core.slice.Slice.iter, core.iter.traits.iterator.Iterator.enumerate.trait_default,
    core.iter.traits.iterator.Iterator.enumerate.default, lh]
  refine enumerated_same (fun xs w => (∀ x ∈ xs, x ∈ block.message.body.exits.val) ∧ SameSigners config v.abs w.abs ∧ ExitKeep v w)
    ?_ ?_ _ v ⟨fun _ h => h, .refl config _, ⟨_, _, _, _, rfl⟩, ready⟩
  · intro it s stop
    exact ⟨by simp only [process_exits_loop.body, stop, lh], by simp only [process_exits_loop.body, stop, lh]⟩
  · rintro it it' i x xs w next ⟨within, same, keep⟩
    have good := (BodySigned.congr same signed).exits (signedVoluntaryExit x) (by
      rw [body_abs, list_exits]
      exact List.mem_map_of_mem (within x List.mem_cons_self))
    refine ⟨by
      simp only [process_exits_loop.body, next, lh, verify_exit_skipped setting w _ x good]
      rfl, ?_⟩
    rcases exit_round setting delay w keep.2 (keep.sums sums) it it' i x next with
      ⟨_, t, run, eth, w', rfl, rfl, keep'⟩ | ⟨_, _, run, -, e, state, rfl⟩
    · exact .inl ⟨w', run, fun y inside => within y (List.mem_cons_of_mem _ inside),
        same.trans (sameSigners_processVoluntaryExit eth), keep.trans keep'⟩
    · exact .inr ⟨_, run⟩

/-! ## Changes of credentials -/

theorem list_changes (body : BodyOf f) (capella : .shapella ≤ f.fork) :
    (body.abs.blsToExecutionChanges capella).data.toList = body.changes.val.map signedBlsChange := by
  cases f with
  | fulu =>
    have value : (BodyOf.changes (f := .fulu) body).val = (types.block.beacon_block_body.BeaconBlockBodyFulu.bls_to_execution_changes body).vec.val := by
      simp [BodyOf.changes]
    rw [value]
    exact List.toList_toArray
  | gloas =>
    have value : (BodyOf.changes (f := .gloas) body).val = (types.block.beacon_block_body.BeaconBlockBodyGloas.bls_to_execution_changes body).vec.val := by
      simp [BodyOf.changes]
    rw [value]
    exact List.toList_toArray

theorem verify_bls_change_skipped (setting : Setting spec config) (v : View f)
    (signed : types.execution.signed_bls_to_execution_change.SignedBlsToExecutionChange)
    (good : ∃ domain r, computeDomain config DOMAIN_BLS_TO_EXECUTION_CHANGE (genesisValidatorsRoot := v.abs.genesisValidatorsRoot) =
        .ok domain ∧
      computeSigningRoot (signedBlsChange signed).message domain = .ok r ∧
      SignatureChecks.bls.verify (signedBlsChange signed).message.fromBlsPubkey (bytesOfVector r)
        (signedBlsChange signed).signature = true) :
    verify_bls_to_execution_change.verify_bls_to_execution_change v.state signed .False spec =
      verify_bls_to_execution_change.verify_bls_to_execution_change v.state signed .True spec := by
  obtain ⟨domain, r, domained, signs, good⟩ := good
  obtain ⟨domain', r', domained', signs', sets⟩ := bls_execution_change_signature_set_corr (config := config) setting v signed
  obtain rfl := Except.ok.inj (domained.symm.trans domained')
  obtain rfl := Except.ok.inj (signs.symm.trans signs')
  obtain ⟨set, built, holds⟩ := set_valid sets good
  unfold verify_bls_to_execution_change.verify_bls_to_execution_change
  refine bind_same fun _ => bind_same fun _ => bind_same fun _ => bind_same fun _ => bind_same fun cf => ?_
  cases cf with
  | Break residual => rfl
  | Continue val =>
    exact bind_same fun _ => bind_same fun _ => bind_same fun _ => bind_same fun _ => ite_same (fun _ => bind_same fun _ =>
      bind_same fun _ => bind_same fun _ => bind_same fun _ => bind_same fun _ =>
        ite_same (fun _ => skipped (by simp only [built, holds, lh, ↓reduceIte])) fun _ => rfl) fun _ => rfl

theorem process_bls_to_execution_changes_skipped (setting : Setting spec config) (v : View f) (ready : RegistryReady v)
    (block : BlockOf f) (signed : BodySigned config v.abs block.abs) :
    process_bls_to_execution_changes v.state block.message.body.changes .False spec =
      process_bls_to_execution_changes v.state block.message.body.changes .True spec := by
  have capella : .shapella ≤ f.fork := by cases f <;> decide
  simp only [process_bls_to_execution_changes, process_bls_to_execution_changes_loop, core.slice.Slice.iter,
    core.iter.traits.iterator.Iterator.enumerate.trait_default, core.iter.traits.iterator.Iterator.enumerate.default, lh]
  refine enumerated_same (fun xs w => (∀ x ∈ xs, x ∈ block.message.body.changes.val) ∧ SameSigners config v.abs w.abs ∧ RegistryReady w)
    ?_ ?_ _ v ⟨fun _ h => h, .refl config _, ready⟩
  · intro it s stop
    exact ⟨by simp only [process_bls_to_execution_changes_loop.body, stop, lh],
      by simp only [process_bls_to_execution_changes_loop.body, stop, lh]⟩
  · rintro it it' i x xs w next ⟨within, same, ready⟩
    have good := (BodySigned.congr same signed).changes capella (signedBlsChange x) (by
      rw [body_abs, list_changes]
      exact List.mem_map_of_mem (within x List.mem_cons_self))
    refine ⟨by simp only [process_bls_to_execution_changes_loop.body, next, lh, verify_bls_change_skipped setting w x good], ?_⟩
    rcases bls_change_round setting w ready it it' i x next with
      ⟨_, t, run, eth, w', rfl, rfl, keep'⟩ | ⟨_, _, run, -, e, state, rfl⟩
    · exact .inl ⟨w', run, fun y inside => within y (List.mem_cons_of_mem _ inside),
        same.trans (sameSigners_processBlsToExecutionChange eth), keep'.2⟩
    · exact .inr ⟨_, run⟩

end LeanLh.Refines.Bulk
