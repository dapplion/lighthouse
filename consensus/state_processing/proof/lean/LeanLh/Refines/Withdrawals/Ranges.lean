module

public import LeanLh.Refines.Withdrawals.Queue
public import LeanLh.Refines.Hashing

/-!
# Withdrawals: ranges and `min`
-/

@[expose] public section

namespace LeanLh.Refines.Withdrawals

open Aeneas Aeneas.Std Result WP core.ops.range core.iter.range
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Refines.Hashing lean_entry

theorem min_usize_ok (a b : Usize) :
    ∃ c, core.cmp.min core.cmp.OrdUsize a b = ok c ∧ c.val = min a.val b.val :=
  ⟨_, rfl, core.cmp.impls.OrdUsize.min_val a b⟩

theorem min_u64_ok (a b : U64) : ∃ c, core.cmp.min core.cmp.OrdU64 a b = ok c ∧ c.val = min a.val b.val :=
  ⟨_, rfl, core.cmp.impls.OrdU64.min_val a b⟩

theorem lt_u64 (a b : U64) : core.cmp.PartialOrdU64.lt a b = ok (decide (a.val < b.val)) := by
  simp [core.cmp.impls.PartialOrdU64.lt, liftFun2]

theorem next_lt_u64 (r : Range U64) (h : r.start.val < r.end.val) :
    ∃ r' : Range U64, r'.start.val = r.start.val + 1 ∧ r'.end = r.end ∧
      IteratorRange.next StepU64 r = ok (some r.start, r') := by
  obtain ⟨⟨o, r'⟩, hnext, ho, hs, he⟩ := spec_imp_exists
    (IteratorRange.next_UScalar_some_spec (ty := .U64) (cloneInst := core.clone.CloneU64)
      (partialOrdInst := core.cmp.PartialOrdU64) (fun _ => rfl) lt_u64 r h)
  exact ⟨r', hs, he, by rw [← ho]; exact hnext⟩

theorem next_ge_u64 (r : Range U64) (h : r.end.val ≤ r.start.val) :
    IteratorRange.next StepU64 r = ok (none, r) := by
  obtain ⟨⟨o, r'⟩, hnext, ho, hr⟩ := spec_imp_exists
    (IteratorRange.next_UScalar_none_spec (ty := .U64) (cloneInst := core.clone.CloneU64)
      (partialOrdInst := core.cmp.PartialOrdU64) lt_u64 r h)
  subst ho hr
  exact hnext

theorem deref_val {T : Type} (xs : alloc.vec.Vec T) : (alloc.vec.Vec.deref xs).val = xs.val := by
  simp [alloc.vec.Vec.deref]

theorem getValidator_u64 (h64 : System.Platform.numBits = 64) {f : Live} (v : View f) (i : U64) :
    getValidator v.abs (u64 i) = match v.validators.vals[i.val]? with
      | some x => .ok (validator x)
      | none => .error (.indexOutOfRange (u64 i)) := by
  rw [← index_cast h64, getValidator_abs h64, cast_usize_val h64]
  cases v.validators.vals[i.val]? <;> rfl

end LeanLh.Refines.Withdrawals
