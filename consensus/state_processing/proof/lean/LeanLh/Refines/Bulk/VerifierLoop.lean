module

public import LeanLh.Refines.Bulk.Defs
public import LeanLh.Refines.Bulk.VerifierClone
public import LeanLh.Refines.Signatures.SyncAggregate
public import LeanLh.Refines.Signatures.Sets
public import LeanLh.Refines.Signatures.PayloadAttestation
public import LeanLh.Refines.Signatures.Proposal
public import LeanLh.Refines.Attestations.Lists

/-!
# The bulk check: the list of sets

The verifier only collects signature sets, and checks them all at the end. `Adds` is what each part of it does to the list:
the new sets are all good exactly when a property `P` of the block and the state holds. One direction can need a condition
`C`, for the attestations that the code cannot count.

`sets_loop` is the loop over the operations of one kind.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Signatures
open state_processing.per_block_processing.block_signature_verifier

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The key lookup that `per_block_processing` gives to the verifier: the key of the validator in the state. -/
abbrev Keys := state_processing.per_block_processing.per_block_processing.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey

/-- The copy of the key lookup. -/
abbrev Copies := BuiltinClone state_processing.per_block_processing.per_block_processing.closure

/-- The decoder of the keys of the sync committee. -/
abbrev Decodes := state_processing.per_block_processing.per_block_processing.closure_1.Insts.CoreOpsFunctionFnTupleGenericPublicKeyBytesPublicKeyOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey

@[lh] theorem keys_call (v : View f) (i : Usize) :
    state_processing.per_block_processing.per_block_processing.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey.call v.state i = ok (v.validators.vals[i.val]?.bind fun w => decoded w.pubkey) := by
  simp only [state_processing.per_block_processing.per_block_processing.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey.call, lh]

/-- The verifier with some sets. -/
def verifier (v : View f) (spec : types.core.chain_spec.ChainSpec) (sets : alloc.vec.Vec SignatureSet) : BlockSignatureVerifier :=
  { get_pubkey := v.state, decompressor := (), state := v.state, spec, sets := { sets } }

theorem new_eq (v : View f) :
    BlockSignatureVerifier.new Keys Copies Decodes v.state v.state () spec = ok (verifier v spec (.new _)) := by
  simp only [BlockSignatureVerifier.new, ParallelSignatureSets.Insts.CoreDefaultDefault.default,
    alloc.vec.Vec.Insts.CoreDefaultDefault.default, lh]
  rfl

/-! ## What a part adds -/

/-- `out` has at most `n` more sets than `sets`, and they are all good exactly when `P` holds. If they are not good, `P` or
`C` is false. -/
def Adds (sets out : alloc.vec.Vec SignatureSet) (n : Nat) (P C : Prop) : Prop :=
  ∃ new, out.val = sets.val ++ new ∧ new.length ≤ n ∧ (new.all valid = true → P) ∧ (P → C → new.all valid = true)

namespace Adds

variable {a b c : alloc.vec.Vec SignatureSet} {n m : Nat} {P Q C D : Prop}

theorem none (holds : P) : Adds a a 0 P C := ⟨[], by simp, by simp, fun _ => holds, fun _ _ => rfl⟩

theorem trans (one : Adds a b n P C) (two : Adds b c m Q D) : Adds a c (n + m) (P ∧ Q) (C ∧ D) := by
  obtain ⟨xs, same, few, good, back⟩ := one
  obtain ⟨ys, same', few', good', back'⟩ := two
  refine ⟨xs ++ ys, by rw [same', same, List.append_assoc], by rw [List.length_append]; omega, fun all => ?_, fun ⟨p, q⟩ ⟨c, d⟩ => ?_⟩
  · rw [List.all_append, Bool.and_eq_true] at all
    exact ⟨good all.1, good' all.2⟩
  · rw [List.all_append, Bool.and_eq_true]
    exact ⟨back p c, back' q d⟩

theorem imp (h : Adds a b n P C) (more : n ≤ m) (fwd : P → Q) (back : Q → D → P ∧ C) : Adds a b m Q D := by
  obtain ⟨xs, same, few, good, back'⟩ := h
  exact ⟨xs, same, Nat.le_trans few more, fun all => fwd (good all), fun q d => back' (back q d).1 (back q d).2⟩

theorem length (h : Adds a b n P C) : b.val.length ≤ a.val.length + n := by
  obtain ⟨xs, same, few, -⟩ := h
  rw [same, List.length_append]
  omega

end Adds

/-- One more set. -/
theorem push_adds (sets : alloc.vec.Vec SignatureSet) (set : SignatureSet) {P : Prop} (good : valid set = true ↔ P)
    (room : sets.val.length + 1 ≤ Usize.max) :
    ∃ out, ParallelSignatureSets.push { sets } set = ok { sets := out } ∧ Adds sets out 1 P True := by
  obtain ⟨out, pushed, value⟩ := Hashing.spec_imp_exists (alloc.vec.Vec.push_spec sets set (by omega))
  refine ⟨out, by simp only [ParallelSignatureSets.push, pushed, lh], [set], by rw [value], by simp, ?_, ?_⟩
  · simpa using good.mp
  · intro p _
    simpa using good.mpr p

/-! ## The loop -/

/-- A loop that adds the sets of each item, or stops at an item with no set. `Inv` is what the loop keeps of the rest of its
state, `At` says which items the iterator still has. -/
theorem sets_loop {It St B T X : Type} {body : It × St → Result (ControlFlow (It × St) B)} (At : List T → It → Prop)
    (emb : alloc.vec.Vec SignatureSet → X → St) (Inv : X → Prop) (stop : alloc.vec.Vec SignatureSet → X → B) (bad : B → Prop)
    (P C : T → Prop) (n : Nat) (all : List T)
    (fin : ∀ it sets x, At [] it → body (it, emb sets x) = ok (done (stop sets x)))
    (step : ∀ it sets x a rest, a ∈ all → At (a :: rest) it → Inv x → sets.val.length + n ≤ Usize.max →
      (∃ it' out x', body (it, emb sets x) = ok (cont (it', emb out x')) ∧ At rest it' ∧ Inv x' ∧ Adds sets out n (P a) (C a)) ∨
        ∃ b, body (it, emb sets x) = ok (done b) ∧ bad b ∧ ¬ (P a ∧ C a))
    (xs : List T) (inside : ∀ a ∈ xs, a ∈ all) (it : It) (sets : alloc.vec.Vec SignatureSet) (x : X) (start : At xs it) (inv : Inv x)
    (room : sets.val.length + n * xs.length ≤ Usize.max) :
    (∃ out x', loop body (it, emb sets x) = ok (stop out x') ∧ Inv x' ∧
        Adds sets out (n * xs.length) (∀ a ∈ xs, P a) (∀ a ∈ xs, C a)) ∨
      ∃ b, loop body (it, emb sets x) = ok b ∧ bad b ∧ ¬ ((∀ a ∈ xs, P a) ∧ ∀ a ∈ xs, C a) := by
  induction xs generalizing it sets x with
  | nil =>
    refine .inl ⟨sets, x, ?_, inv, Adds.none (by simp)⟩
    rw [loop.eq_1, fin it sets x start]
    simp only [lh]
  | cons a rest ih =>
    rw [List.length_cons, Nat.mul_succ] at room
    rcases step it sets x a rest (inside a (List.mem_cons_self ..)) start inv (by omega) with
      ⟨it', out, x', run, start', inv', adds⟩ | ⟨b, run, stops, never⟩
    · have := adds.length
      rcases ih (fun b h => inside b (List.mem_cons_of_mem _ h)) it' out x' start' inv' (by omega) with
        ⟨out', x'', run', inv'', adds'⟩ | ⟨b, run', stops, never⟩
      · refine .inl ⟨out', x'', ?_, inv'', ?_⟩
        · rw [loop.eq_1, run]
          simp only [lh, run']
        · refine (adds.trans adds').imp (by rw [List.length_cons, Nat.mul_succ]; omega) ?_ ?_
          · exact fun ⟨one, others⟩ => List.forall_mem_cons.mpr ⟨one, others⟩
          · exact fun p c => ⟨List.forall_mem_cons.mp p, List.forall_mem_cons.mp c⟩
      · refine .inr ⟨b, ?_, stops, fun ⟨p, c⟩ => never ⟨(List.forall_mem_cons.mp p).2, (List.forall_mem_cons.mp c).2⟩⟩
        rw [loop.eq_1, run]
        simp only [lh, run']
    · refine .inr ⟨b, ?_, stops, fun ⟨p, c⟩ => never ⟨(List.forall_mem_cons.mp p).1, (List.forall_mem_cons.mp c).1⟩⟩
      rw [loop.eq_1, run]
      simp only [lh]

/-! ## The iterators -/

/-- The items that a slice iterator still has. -/
def SliceAt {T : Type} (xs : List T) (it : core.slice.iter.Iter T) : Prop := it.slice.val.drop it.i = xs

theorem SliceAt.start {T : Type} (s : Slice T) : SliceAt s.val ⟨s, 0⟩ := rfl

theorem SliceAt.done {T : Type} {it : core.slice.iter.Iter T} (h : SliceAt [] it) :
    core.slice.iter.IteratorSliceIter.next it = ok (none, it) := slice_end h

theorem SliceAt.next {T : Type} {x : T} {xs : List T} {it : core.slice.iter.Iter T} (h : SliceAt (x :: xs) it) :
    ∃ it', core.slice.iter.IteratorSliceIter.next it = ok (some x, it') ∧ SliceAt xs it' :=
  ⟨_, (slice_next h).1, (slice_next h).2⟩

/-! ## The end -/

theorem verify_eq (v : View f) (sets : alloc.vec.Vec SignatureSet) :
    BlockSignatureVerifier.verify Keys Copies Decodes (verifier v spec sets) =
      ok (if (!sets.val.isEmpty && sets.val.all valid) = true then .Ok () else .Err .SignatureInvalid) := by
  have collected : Model.collect (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator SignatureSet)
      ⟨sets.deref, 0⟩ = ok sets.val := by
    have := iterToList_yields (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator SignatureSet) _ _
      (Operations.slice_yields sets.deref) []
    rw [deref_val] at this
    exact this
  have run : ParallelSignatureSets.verify { sets } = ok (!sets.val.isEmpty && sets.val.all valid) := by
    simp only [ParallelSignatureSets.verify, core.slice.Slice.iter, lh, bls.impls.blst.verify_signature_sets]
    erw [collected]
    simp only [lh]
    rfl
  simp only [BlockSignatureVerifier.verify, verifier, run, lh]
  split <;> simp_all

end LeanLh.Refines.Bulk
