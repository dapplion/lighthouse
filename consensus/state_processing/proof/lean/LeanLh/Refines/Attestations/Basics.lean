module

public import LeanLh.Refines.Attestations.Defs
public import LeanLh.Refines.Registry.Ready
public import LeanLh.Refines.Hashing
public import EthLib.Base.Proofs.Uint64
import all Aeneas.Std.Core.Cmp

/-!
# Attestations: comparisons, forks and iterators
-/

@[expose] public section

namespace LeanLh.Refines.Attestations

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs

variable {f : Live}

/-! ## Comparisons -/

theorem root_eq_iff (a b : B256) : root a = root b ↔ a = b := ⟨fun h => Hashing.root_injective h, congrArg root⟩

@[lh] theorem root_eq_eq (a b : B256) :
    alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCmpPartialEqFixedBytes.eq a b = ok (decide (root a = root b)) := by
  simp only [alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCmpPartialEqFixedBytes.eq, root_eq_iff]
  exact congrArg ok (decide_eq_decide.mpr ⟨fun h => Aeneas.Std.Array.ext _ _ h, congrArg _⟩)

@[lh] theorem root_ne_eq (a b : B256) :
    core.cmp.PartialEq.ne.trait_default (alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCmpPartialEqFixedBytes 32#usize) a b =
      ok (decide (root a ≠ root b)) := by
  simp only [core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default, root_eq_eq, lh, decide_not]

@[lh] theorem checkpoint_eq_eq (a b : types.attestation.checkpoint.Checkpoint) :
    types.attestation.checkpoint.Checkpoint.Insts.CoreCmpPartialEqCheckpoint.eq a b =
      ok (decide (checkpoint a = checkpoint b)) := by
  simp only [types.attestation.checkpoint.Checkpoint.Insts.CoreCmpPartialEqCheckpoint.eq, checkpoint,
    Checkpoint.mk.injEq, lh]
  by_cases h : u64 a.epoch = u64 b.epoch <;> simp [h]

/-! ## Forks -/

@[lh] theorem fork_name_eq (v : View f) :
    types.state.beacon_state.BeaconState.fork_name_unchecked v.state = ok f.forkName := by cases f <;> rfl

macro "fork_enabled" : tactic => `(tactic| (
  simp only [types.fork.fork_name.ForkName.deneb_enabled, types.fork.fork_name.ForkName.altair_enabled,
    types.fork.fork_name.ForkName.gloas_enabled,
    core.cmp.PartialOrd.ge.trait_default, core.cmp.PartialOrd.ge.default, core.cmp.PartialOrd.ge_body,
    types.fork.fork_name.ForkName.Insts.CoreCmpPartialOrdForkName,
    types.fork.fork_name.ForkName.Insts.CoreCmpPartialOrdForkName.partial_cmp,
    types.fork.fork_name.ForkName.Insts.CoreCmpOrd.cmp, core.cmp.impls.OrdIsize.cmp, bind_ok, bind_tc_ok]
  simp [compare_gt_iff_gt, compare_eq_iff_eq, types.fork.fork_name.ForkName.read_discriminant]))

@[lh] theorem deneb_enabled_eq : types.fork.fork_name.ForkName.deneb_enabled f.forkName = ok true := by
  cases f <;> fork_enabled

@[lh] theorem altair_enabled_eq : types.fork.fork_name.ForkName.altair_enabled f.forkName = ok true := by
  cases f <;> fork_enabled

@[lh] theorem gloas_enabled_eq :
    types.fork.fork_name.ForkName.gloas_enabled f.forkName = ok (decide (Fork.glamsterdam ≤ f.fork)) := by
  cases f <;> fork_enabled <;> decide

/-! ## Clones -/

@[lh] theorem attestation_data_clone (d : types.attestation.attestation_data.AttestationData) :
    types.attestation.attestation_data.AttestationData.Insts.CoreCloneClone.clone d = ok d := by
  simp only [types.attestation.attestation_data.AttestationData.Insts.CoreCloneClone.clone, lh,
    types.attestation.checkpoint.Checkpoint.Insts.CoreCloneClone.clone, core.clone.impls.CloneU64.clone, lift,
    alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCloneClone.clone]

@[lh] theorem aggregate_signature_clone {Pub AggPub Sig AggSig : Type} (a : core.clone.Clone Pub) (b : core.clone.Clone AggPub)
    (c : core.clone.Clone Sig) (d : core.clone.Clone AggSig)
    (s : bls.generic_aggregate_signature.GenericAggregateSignature Pub AggPub Sig AggSig) :
    bls.generic_aggregate_signature.GenericAggregateSignature.Insts.CoreCloneClone.clone a b c d s = ok s := rfl

/-! ## Bits, vectors and square roots -/

theorem bitsOf_get {T : Type} (b : ssz.bitfield.Bitfield T) {k i : Nat} (inside : i < k) :
    (bitsOf b k)[i]? = some (b.bits.getD i false) := by
  rw [Vector.getElem?_eq_getElem inside]
  simp [bitsOf]

theorem vec_push_ok {T : Type} (xs : alloc.vec.Vec T) (x : T) (small : xs.val.length < Usize.max) :
    ∃ ys, alloc.vec.Vec.push xs x = ok ys ∧ ys.val = xs.val ++ [x] := by
  obtain ⟨ys, run, same⟩ := Hashing.spec_imp_exists (alloc.vec.Vec.push_spec xs x small)
  exact ⟨ys, run, by simpa using same⟩

theorem small_push_ok {A T : Type} (inst : smallvec.Array A T) (xs : smallvec.SmallVec A T) (x : T)
    (small : xs.vec.val.length < Usize.max) :
    ∃ ys, smallvec.SmallVec.push inst xs x = ok ys ∧ ys.vec.val = xs.vec.val ++ [x] := by
  obtain ⟨ys, run, same⟩ := vec_push_ok xs.vec x small
  exact ⟨⟨ys⟩, by simp only [smallvec.SmallVec.push, run, lh], same⟩

@[lh] theorem integer_sqrt_eq (x : U64) :
    integer_sqrt.IntegerSquareRoot.integer_sqrt x = ok (toU64 (integerSquareroot (u64 x))) := by
  simp only [integer_sqrt.IntegerSquareRoot.integer_sqrt, ↓reduceDIte, cast_eq]
  refine congrArg ok (u64_injective (UInt64.toNat_inj.mp ?_))
  rw [u64_toU64, toNat_integerSquareroot]
  rfl

/-! ## A step that the code skips -/

/-- The code does more with a value that the spec returns. -/
theorem corr_after {α γ : Type} {β ε : Type} {x : Result α} {y : Except ε β} {k : α → Result γ} {Rel : α → β → Prop}
    {Stop : α → Prop} {Rel' : γ → β → Prop} {Stop' : γ → Prop} (h : Corr x y Rel Stop)
    (next : ∀ a b, Rel a b → ∃ c, k a = ok c ∧ Rel' c b) (pass : ∀ a, Stop a → ∃ c, k a = ok c ∧ Stop' c) :
    Corr (x >>= k) y Rel' Stop' := by
  rcases h with ⟨a, b, rfl, rfl, rel⟩ | ⟨a, err, rfl, rfl, stopped⟩
  · obtain ⟨c, run, rel'⟩ := next a b rel
    exact .inl ⟨c, b, by rw [bind_tc_ok, run], rfl, rel'⟩
  · obtain ⟨c, run, stopped'⟩ := pass a stopped
    exact .inr ⟨c, err, by rw [bind_tc_ok, run], rfl, stopped'⟩

/-- The spec has a step `first` that the code does only under `P`. Without `P` the spec rejects at the end. -/
theorem corr_optional {α γ : Type} {β δ ε : Type} [Nonempty β] (P : Prop) {x : Result α} {first : Except ε β}
    {k : α → Result γ} {l : β → Except ε δ} {Rel : α → β → Prop} {Stop : α → Prop} {Rel' : γ → δ → Prop}
    {Stop' : γ → Prop} (yes : P → Corr x first Rel Stop) (no : ¬ P → ∃ a, x = ok a ∧ ∀ b, Rel a b)
    (never : ¬ P → ∀ b c, l b ≠ .ok c) (next : ∀ a b, Rel a b → Corr (k a) (l b) Rel' Stop')
    (pass : ∀ a, Stop a → ∃ c, k a = ok c ∧ Stop' c) : Corr (x >>= k) (first >>= l) Rel' Stop' := by
  by_cases p : P
  · exact (yes p).bind next pass
  · obtain ⟨a, rfl, rel⟩ := no p
    rw [bind_tc_ok]
    cases first with
    | ok b => exact next a b (rel b)
    | error e =>
      obtain ⟨b⟩ := ‹Nonempty β›
      rcases next a b (rel b) with ⟨_, c, _, same, _⟩ | ⟨c, _, run, _, stopped⟩
      · exact absurd same (never p b c)
      · exact .inr ⟨c, e, run, rfl, stopped⟩

end LeanLh.Refines.Attestations
