module

public import LeanLh.Refines.Attestations.ProposerSlashings
public import LeanLh.Refines.Attestations.SlashingLists
import all Aeneas.Std.Core.Cmp

/-!
# The attester slashings of a block: the checks

* `slashable_data_ok`: `is_double_vote` and `is_surround_vote` are `isSlashableAttestationData`.
* `get_slashable_indices_corr`: the validators to slash.
* `verify_attester_slashing_corr`: after the checks of Lighthouse, the slashing of the spec is the slashing of each of these validators.
-/

@[expose] public section

namespace LeanLh.Refines.Attestations

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Withdrawals LeanLh.Refines.Operations
open types.state.beacon_state state_processing.consensus_context
open state_processing.per_block_processing state_processing.per_block_processing.verify_attester_slashing

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The two votes -/

@[lh] theorem data_eq_eq (a b : types.attestation.attestation_data.AttestationData) :
    types.attestation.attestation_data.AttestationData.Insts.CoreCmpPartialEqAttestationData.eq a b =
      ok (decide (attestationData a = attestationData b)) := by
  simp only [types.attestation.attestation_data.AttestationData.Insts.CoreCmpPartialEqAttestationData.eq, lh, attestationData,
    AttestationData.mk.injEq, ← u64_eq_iff]
  by_cases index : u64 a.index = u64 b.index <;> by_cases slot : u64 a.slot = u64 b.slot <;>
    by_cases head : root a.beacon_block_root = root b.beacon_block_root <;>
      by_cases source : checkpoint a.source = checkpoint b.source <;> simp [index, slot, head, source]

@[lh] theorem data_ne_eq (a b : types.attestation.attestation_data.AttestationData) :
    core.cmp.impls.PartialEqShared.ne types.attestation.attestation_data.AttestationData.Insts.CoreCmpPartialEqAttestationData a b =
      ok (decide (attestationData a ≠ attestationData b)) := by
  simp only [core.cmp.impls.PartialEqShared.ne, core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default, data_eq_eq, lh,
    decide_not]

section
open types.attestation.indexed_attestation.IndexedAttestationRef

/-- One of the two checks passes when the spec finds the data slashable. -/
theorem slashable_data_ok (a b : IndexedOf f) : ∃ double surround, is_double_vote a.ref b.ref = ok double ∧
    is_surround_vote a.ref b.ref = ok surround ∧ isSlashableAttestationData a.abs.data b.abs.data = (double || surround) := by
  have one : a.abs.data = attestationData a.data := Signatures.indexed_abs_data a
  have two : b.abs.data = attestationData b.data := Signatures.indexed_abs_data b
  refine ⟨decide (u64 a.data.target.epoch = u64 b.data.target.epoch ∧ attestationData a.data ≠ attestationData b.data),
    decide (u64 a.data.source.epoch < u64 b.data.source.epoch ∧ u64 b.data.target.epoch < u64 a.data.target.epoch), ?_, ?_, ?_⟩
  · simp only [is_double_vote, Signatures.indexed_data, lh]
    by_cases target : u64 a.data.target.epoch = u64 b.data.target.epoch <;> simp [target]
  · simp only [is_surround_vote, Signatures.indexed_data, lh]
    by_cases source : u64 a.data.source.epoch < u64 b.data.source.epoch <;> simp [source]
  · rw [one, two, isSlashableAttestationData]
    have parts : ∀ d : types.attestation.attestation_data.AttestationData,
        (attestationData d).target.epoch = u64 d.target.epoch ∧ (attestationData d).source.epoch = u64 d.source.epoch := fun _ => ⟨rfl, rfl⟩
    rw [(parts _).1, (parts _).1, (parts _).2, (parts _).2]
    by_cases target : u64 a.data.target.epoch = u64 b.data.target.epoch <;>
      by_cases same : attestationData a.data = attestationData b.data <;> simp [target, same]

end

/-! ## The validators -/

theorem first_ok (s : AttesterSlashingOf f) :
    types.slashing.attester_slashing.AttesterSlashingRef.attestation_1 s.ref = ok s.first.ref := by cases f <;> rfl

theorem second_ok (s : AttesterSlashingOf f) :
    types.slashing.attester_slashing.AttesterSlashingRef.attestation_2 s.ref = ok s.second.ref := by cases f <;> rfl

theorem abs_first (s : AttesterSlashingOf f) : s.abs.attestation1 = s.first.abs := by cases f <;> rfl

theorem abs_second (s : AttesterSlashingOf f) : s.abs.attestation2 = s.second.abs := by cases f <;> rfl

theorem loop_cont {α β : Type} {body : α → Result (ControlFlow α β)} {s s' : α} (turn : body s = ok (.cont s')) :
    loop body s = loop body s' := by
  rw [loop, turn, bind_ok]

theorem loop_done {α β : Type} {body : α → Result (ControlFlow α β)} {s : α} {r : β} (turn : body s = ok (.done r)) :
    loop body s = ok r := by
  rw [loop, turn, bind_ok]

/-- One turn of the loop. -/
theorem slashable_turn (setting : Setting spec config) (v : View f) (i : U64) (xs : List U64) (kept : alloc.vec.Vec U64)
    (small : kept.val.length < Usize.max) :
    ((∃ x, getValidator v.abs (u64 i) = .ok x) ∧ ∃ out : alloc.vec.Vec U64,
        get_slashable_indices_modular_loop.body get_slashable_indices.closure.Insts.CoreOpsFunctionFnPairU64ValidatorBool v.state v.state
          ⟨i :: xs⟩ kept = ok (.cont (⟨xs⟩, out)) ∧ out.val = kept.val ++ [i].filter fun i => canSlash v.abs (u64 i)) ∨
      ((∃ e, getValidator v.abs (u64 i) = .error e) ∧ ∃ e,
        get_slashable_indices_modular_loop.body get_slashable_indices.closure.Insts.CoreOpsFunctionFnPairU64ValidatorBool v.state v.state
          ⟨i :: xs⟩ kept = ok (.done (kept, some (.Err e)))) := by
  have found := getValidator_abs setting.h64 v (UScalar.cast .Usize i)
  rw [index_cast setting.h64] at found
  simp only [get_slashable_indices_modular_loop.body, alloc.collections.btree.set.IntoIter.Insts.CoreIterTraitsIteratorIterator.next, lh]
  cases here : v.validators.vals[(UScalar.cast .Usize i : Usize).val]? with
  | none =>
    simp only [here] at found
    refine .inr ⟨⟨_, found⟩, ?_⟩
    simp only [core.option.Option.ok_or_else, errors.BlockOperationError.invalid, verify_attester_slashing.error,
      get_slashable_indices_modular.closure.Insts.CoreOpsFunctionFnOnceTupleBlockOperationErrorAttesterSlashingInvalid.call_once, lh]
    exact ⟨_, rfl⟩
  | some x =>
    simp only [here] at found
    have asked : canSlash v.abs (u64 i) = isSlashableValidator (validator x) (getCurrentEpoch v.abs) := by simp only [canSlash, found]
    have run : get_slashable_indices.closure.Insts.CoreOpsFunctionFnPairU64ValidatorBool.call v.state (i, x) = ok (canSlash v.abs (u64 i)) := by
      simp only [get_slashable_indices.closure.Insts.CoreOpsFunctionFnPairU64ValidatorBool.call, lh, asked]
    simp only [core.option.Option.ok_or_else, run, lh]
    cases slashable : canSlash v.abs (u64 i) with
    | false => exact .inl ⟨⟨_, found⟩, kept, by simp only [Bool.false_eq_true, ↓reduceIte], by simp [slashable]⟩
    | true =>
      obtain ⟨kept', push, more⟩ := vec_push_ok kept i small
      exact .inl ⟨⟨_, found⟩, kept', by simp only [↓reduceIte, push, lh], by simp [slashable, more]⟩

/-- The loop: it keeps the validators that can be slashed, or stops at one that is not in the registry. -/
theorem slashable_loop (setting : Setting spec config) (v : View f) (xs : List U64) (kept : alloc.vec.Vec U64)
    (small : kept.val.length + xs.length ≤ Usize.max) :
    ((∀ i ∈ xs, ∃ x, getValidator v.abs (u64 i) = .ok x) ∧ ∃ out : alloc.vec.Vec U64,
        get_slashable_indices_modular_loop get_slashable_indices.closure.Insts.CoreOpsFunctionFnPairU64ValidatorBool ⟨xs⟩ v.state v.state kept =
          ok (out, none) ∧ out.val = kept.val ++ xs.filter fun i => canSlash v.abs (u64 i)) ∨
      ((∃ i ∈ xs, ∃ e, getValidator v.abs (u64 i) = .error e) ∧ ∃ out e,
        get_slashable_indices_modular_loop get_slashable_indices.closure.Insts.CoreOpsFunctionFnPairU64ValidatorBool ⟨xs⟩ v.state v.state kept =
          ok (out, some (.Err e))) := by
  induction xs generalizing kept with
  | nil =>
    refine .inl ⟨by simp, kept, loop_done ?_, by simp⟩
    simp only [get_slashable_indices_modular_loop.body, alloc.collections.btree.set.IntoIter.Insts.CoreIterTraitsIteratorIterator.next, lh]
  | cons i xs ih =>
    rw [List.length_cons] at small
    rcases slashable_turn setting v i xs kept (by omega) with ⟨found, kept', turn, more⟩ | ⟨⟨e, lost⟩, e', turn⟩
    · have few : kept'.val.length ≤ kept.val.length + 1 := by
        rw [more, List.length_append]
        exact Nat.add_le_add_left (List.length_filter_le _ [i]) _
      rcases ih kept' (by omega) with ⟨rest, out, run, same⟩ | ⟨⟨j, member, e, missing⟩, out, e', run⟩
      · refine .inl ⟨?_, out, (loop_cont turn).trans run, ?_⟩
        · intro j member
          rcases List.mem_cons.mp member with rfl | member
          · exact found
          · exact rest j member
        · rw [same, more, List.append_assoc, ← List.filter_append, List.singleton_append]
      · exact .inr ⟨⟨j, List.mem_cons_of_mem _ member, e, missing⟩, out, e', (loop_cont turn).trans run⟩
    · exact .inr ⟨⟨i, List.mem_cons_self, e, lost⟩, kept, e', loop_done turn⟩

/-- The validators that both attestations have, in increasing order. -/
def candidates (s : AttesterSlashingOf f) : List U64 := s.first.indices.val.filter (· ∈ s.second.indices.val)

theorem candidates_spec (s : AttesterSlashingOf f) (sorted : s.first.indices.val.Pairwise fun a b => a.val < b.val) :
    slashingIndices s.abs = (candidates s).map u64 :=
  candidates_eq s.abs _ _ (by rw [abs_first, Signatures.indexed_abs_indices]) (by rw [abs_second, Signatures.indexed_abs_indices]) sorted

/-- `get_slashable_indices`: the candidates that can be slashed, if there are some and if all candidates are in the registry. -/
theorem get_slashable_indices_corr (setting : Setting spec config) (v : View f) (s : AttesterSlashingOf f)
    (first : s.first.indices.val.Pairwise fun a b => a.val < b.val) (second : s.second.indices.val.Pairwise fun a b => a.val < b.val) :
    ((∀ i ∈ candidates s, ∃ x, getValidator v.abs (u64 i) = .ok x) ∧ ∃ out : alloc.vec.Vec U64,
        get_slashable_indices v.state s.ref = ok (.Ok out) ∧
          out.val = (candidates s).filter (fun i => canSlash v.abs (u64 i)) ∧ out.val ≠ []) ∨
      (((∃ i ∈ candidates s, ∃ e, getValidator v.abs (u64 i) = .error e) ∨
          (∀ i ∈ candidates s, ∃ x, getValidator v.abs (u64 i) = .ok x) ∧ (candidates s).filter (fun i => canSlash v.abs (u64 i)) = []) ∧
        ∃ e, get_slashable_indices v.state s.ref = ok (.Err e)) := by
  have iter : ∀ xs : alloc.vec.Vec U64, xs.val.Pairwise (fun a b => a.val < b.val) →
      core.iter.traits.iterator.Iterator.collect.default (core.iter.adapters.cloned.Cloned.Insts.CoreIterTraitsIteratorIterator
        (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator Std.U64) core.clone.CloneU64)
        (alloc.collections.btree.set.BTreeSetTGlobal.Insts.CoreIterTraitsCollectFromIterator core.cmp.OrdU64) ⟨⟨xs.deref, 0⟩⟩ = ok ⟨xs.val⟩ := by
    intro xs sorted
    have yields := slice_yields xs.deref
    rw [Signatures.deref_val] at yields
    exact collect_set_ok _ _ _ (cloned_yields (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator U64) _ _ yields) sorted
  have small : (candidates s).length ≤ Usize.max := (List.length_filter_le _ _).trans s.first.indices.property
  unfold get_slashable_indices get_slashable_indices_modular
  simp only [first_ok, second_ok, Signatures.indexed_iter, core.iter.traits.iterator.Iterator.cloned, iter _ first, iter _ second,
    intersection_ok, alloc.collections.btree.set.BTreeSet.Insts.CoreIterTraitsCollectIntoIteratorTIntoIter.into_iter, lh]
  rcases slashable_loop setting v (candidates s) (alloc.vec.Vec.new U64) (by simpa using small) with
    ⟨inside, out, run, same⟩ | ⟨missing, out, e, run⟩
  · have run' : get_slashable_indices_modular_loop get_slashable_indices.closure.Insts.CoreOpsFunctionFnPairU64ValidatorBool
        ⟨s.first.indices.val.filter (· ∈ s.second.indices.val)⟩ v.state v.state (alloc.vec.Vec.new U64) = ok (out, none) := run
    have same : out.val = (candidates s).filter fun i => canSlash v.abs (u64 i) := by simpa using same
    have asked : alloc.vec.Vec.is_empty out = ok (decide (out.val = [])) := by
      simp [alloc.vec.Vec.is_empty]
    simp only [run', lh, asked, errors.BlockOperationError.invalid]
    by_cases empty : out.val = []
    · refine .inr ⟨.inr ⟨inside, same ▸ empty⟩, ?_⟩
      simp only [empty]
      exact ⟨_, rfl⟩
    · refine .inl ⟨inside, out, ?_, same, empty⟩
      simp [empty]
  · have run' : get_slashable_indices_modular_loop get_slashable_indices.closure.Insts.CoreOpsFunctionFnPairU64ValidatorBool
        ⟨s.first.indices.val.filter (· ∈ s.second.indices.val)⟩ v.state v.state (alloc.vec.Vec.new U64) = ok (out, some (.Err e)) := run
    refine .inr ⟨.inl missing, e, ?_⟩
    simp only [run', lh]

/-! ## All checks -/

/-- A valid indexed attestation has its validators in increasing order. -/
theorem valid_sorted (v : View f) (a : IndexedOf f) (valid : isValidIndexedAttestation config .bls v.abs a.abs = .ok true) :
    a.indices.val.Pairwise fun a b => a.val < b.val := by
  rw [← List.isChain_iff_pairwise, ← Signatures.sorted_iff, ← Signatures.indexed_abs_indices]
  by_cases sorted : a.abs.attestingIndices.data.toList = sortedSet a.abs.attestingIndices.data.toList
  · exact sorted
  · unfold isValidIndexedAttestation at valid
    simp only [sorted, ne_eq, not_false_eq_true, true_or, or_true, ↓reduceIte] at valid
    cases valid

/-- The spec after its checks. -/
theorem processAttesterSlashing_eq {fork : Fork} {config : Config} {t : BeaconState Preset.mainnet fork} {s : AttesterSlashing Preset.mainnet fork}
    (slashable : isSlashableAttestationData s.attestation1.data s.attestation2.data = true)
    (first : isValidIndexedAttestation config .bls t s.attestation1 = .ok true)
    (second : isValidIndexedAttestation config .bls t s.attestation2 = .ok true) :
    processAttesterSlashing config .bls t s = ((slashingIndices s).foldlM (slashIfSlashable config) (t, false)).bind fun r =>
      if r.2 = true then .ok r.1 else .error (.noneSlashed (slashingIndices s).length) := by
  unfold processAttesterSlashing
  simp only [slashable, first, second, ensure, ↓reduceIte, lh]
  cases (slashingIndices s).foldlM (slashIfSlashable config) (t, false) with
  | error e => rfl
  | ok r =>
    obtain ⟨t', any⟩ := r
    cases any <;> rfl

section
open verify_attester_slashing.closure.Insts.CoreOpsFunctionFnOnceTupleBlockOperationErrorIndexedAttestationInvalidBlockOperationErrorAttesterSlashingInvalid
  renaming call_once → first_error
open verify_attester_slashing.closure_1.Insts.CoreOpsFunctionFnOnceTupleBlockOperationErrorIndexedAttestationInvalidBlockOperationErrorAttesterSlashingInvalid
  renaming call_once → second_error

/-- What `verify_attester_slashing` does with two votes that no validator may cast both. It is the same for the two kinds of votes. -/
theorem verify_of_slashable {s : AttesterSlashingOf f} {double surround : Bool} (v : View f)
    (runD : types.attestation.indexed_attestation.IndexedAttestationRef.is_double_vote s.first.ref s.second.ref = ok double)
    (runS : types.attestation.indexed_attestation.IndexedAttestationRef.is_surround_vote s.first.ref s.second.ref = ok surround)
    (any : (double || surround) = true) {r1 r2}
    (run1 : is_valid_indexed_attestation.is_valid_indexed_attestation v.state s.first.ref .True spec = ok r1)
    (run2 : is_valid_indexed_attestation.is_valid_indexed_attestation v.state s.second.ref .True spec = ok r2) :
    (r1 = .Ok () → r2 = .Ok () → verify_attester_slashing v.state s.ref .True spec = get_slashable_indices v.state s.ref) ∧
      (((∃ e, r1 = .Err e) ∨ ∃ e, r2 = .Err e) → ∃ e, verify_attester_slashing v.state s.ref .True spec = ok (.Err e)) := by
  have either : double = true ∨ (double = false ∧ surround = true) := by
    cases double with
    | true => exact .inl rfl
    | false => exact .inr ⟨rfl, any⟩
  unfold verify_attester_slashing
  refine ⟨?_, ?_⟩
  · rintro rfl rfl
    rcases either with rfl | ⟨rfl, rfl⟩ <;>
      simp only [first_ok, second_ok, runD, runS, run1, run2, core.result.Result.map_err, Bool.false_eq_true, ↓reduceIte, lh]
  · intro bad
    cases r1 with
    | Err e =>
      rcases either with rfl | ⟨rfl, rfl⟩ <;>
        simp only [first_ok, second_ok, runD, runS, run1, core.result.Result.map_err, first_error, verify_attester_slashing.error,
          errors.BlockOperationError.invalid, Bool.false_eq_true, ↓reduceIte, lh] <;> exact ⟨_, rfl⟩
    | Ok u =>
      obtain ⟨e, rfl⟩ : ∃ e, r2 = .Err e := by
        rcases bad with ⟨e, h⟩ | h
        · cases h
        · exact h
      rcases either with rfl | ⟨rfl, rfl⟩ <;>
        simp only [first_ok, second_ok, runD, runS, run1, run2, core.result.Result.map_err, second_error, verify_attester_slashing.error,
          errors.BlockOperationError.invalid, Bool.false_eq_true, ↓reduceIte, lh] <;> exact ⟨_, rfl⟩

end

/-- `verify_attester_slashing` gives the validators to slash. They differ, and each can be slashed. -/
theorem verify_attester_slashing_corr (setting : Setting spec config) (v : View f) (s : AttesterSlashingOf f) :
    (∃ out : alloc.vec.Vec U64, verify_attester_slashing v.state s.ref .True spec = ok (.Ok out) ∧ (out.val.map u64).Nodup ∧
        (∀ i ∈ out.val, canSlash v.abs (u64 i) = true) ∧
        processAttesterSlashing config .bls v.abs s.abs = slashAll config v.abs (out.val.map u64)) ∨
      ((∃ e, verify_attester_slashing v.state s.ref .True spec = ok (.Err e)) ∧
        ∃ e, processAttesterSlashing config .bls v.abs s.abs = .error e) := by
  obtain ⟨double, surround, runD, runS, slashable⟩ := slashable_data_ok s.first s.second
  rw [← abs_first, ← abs_second] at slashable
  have valid1 := Signatures.is_valid_indexed_attestation_corr setting v s.first
  have valid2 := Signatures.is_valid_indexed_attestation_corr setting v s.second
  rw [← abs_first] at valid1
  rw [← abs_second] at valid2
  cases any : double || surround with
  | false =>
    obtain ⟨rfl, rfl⟩ := Bool.or_eq_false_iff.mp any
    refine .inr ⟨?_, ?_⟩
    · unfold verify_attester_slashing
      simp only [first_ok, second_ok, runD, runS, Bool.false_eq_true, ↓reduceIte, errors.BlockOperationError.invalid, lh]
      exact ⟨_, rfl⟩
    · unfold processAttesterSlashing
      simp only [slashable, Bool.or_self, Bool.false_eq_true, ensure, ↓reduceIte, lh]
      exact ⟨_, rfl⟩
  | true =>
    rw [any] at slashable
    rcases valid1 with ⟨run1, eth1⟩ | ⟨e, run1, eth1⟩
    · rcases valid2 with ⟨run2, eth2⟩ | ⟨e, run2, eth2⟩
      · rw [(verify_of_slashable v runD runS any run1 run2).1 rfl rfl, processAttesterSlashing_eq slashable eth1 eth2]
        have sorted1 := valid_sorted v s.first (by rw [← abs_first]; exact eth1)
        have sorted2 := valid_sorted v s.second (by rw [← abs_second]; exact eth2)
        rw [candidates_spec s sorted1]
        have distinct : ((candidates s).map u64).Nodup := by
          rw [← candidates_spec s sorted1]
          exact (sortedSet_sorted _).imp fun less => UInt64.ne_of_lt less
        rcases get_slashable_indices_corr setting v s sorted1 sorted2 with ⟨inside, out, run, same, some⟩ | ⟨bad, e, run⟩
        · have kept : ((candidates s).map u64).filter (canSlash v.abs) = out.val.map u64 := by
            rw [same, List.filter_map]; rfl
          refine .inl ⟨out, run, ?_, ?_, ?_⟩
          · rw [← kept]
            exact distinct.filter _
          · intro i member
            rw [same] at member
            exact (List.mem_filter.mp member).2
          · rw [fold_slashable v.abs _ distinct v.abs false (fun _ _ => rfl) rfl (by simpa using inside), kept]
            have full : (out.val.map u64).isEmpty = false := by simpa using some
            rw [full]
            cases slashAll config v.abs (out.val.map u64) <;> rfl
        · refine .inr ⟨⟨e, run⟩, ?_⟩
          rcases bad with ⟨i, member, e, lost⟩ | ⟨inside, none⟩
          · obtain ⟨e, stop⟩ := fold_missing v.abs _ distinct v.abs false (config := config) (fun _ _ => rfl)
              ⟨u64 i, List.mem_map_of_mem member, e, lost⟩
            rw [stop]
            exact ⟨_, rfl⟩
          · have kept : ((candidates s).map u64).filter (canSlash v.abs) = [] := by
              rw [List.filter_map]
              exact congrArg _ none
            rw [fold_slashable v.abs _ distinct v.abs false (fun _ _ => rfl) rfl (by simpa using inside), kept]
            exact ⟨_, rfl⟩
      · refine .inr ⟨(verify_of_slashable v runD runS any run1 run2).2 (.inr ⟨_, rfl⟩), ?_⟩
        · unfold processAttesterSlashing
          simp only [slashable, eth1, ensure, ↓reduceIte, lh]
          cases got : isValidIndexedAttestation config .bls v.abs s.abs.attestation2 with
          | error e => exact ⟨_, rfl⟩
          | ok good =>
            cases good with
            | true => exact absurd got eth2
            | false => exact ⟨_, rfl⟩
    · obtain ⟨r2, run2⟩ : ∃ r2, is_valid_indexed_attestation.is_valid_indexed_attestation v.state s.second.ref .True spec = ok r2 := by
        rcases valid2 with ⟨run2, -⟩ | ⟨_, run2, -⟩ <;> exact ⟨_, run2⟩
      refine .inr ⟨(verify_of_slashable v runD runS any run1 run2).2 (.inl ⟨_, rfl⟩), ?_⟩
      · unfold processAttesterSlashing
        simp only [slashable, ensure, ↓reduceIte, lh]
        cases got : isValidIndexedAttestation config .bls v.abs s.abs.attestation1 with
        | error e => exact ⟨_, rfl⟩
        | ok good =>
          cases good with
          | true => exact absurd got eth1
          | false => exact ⟨_, rfl⟩

end LeanLh.Refines.Attestations
