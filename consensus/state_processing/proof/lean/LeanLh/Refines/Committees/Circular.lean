module

public import LeanLh.Refines.Committees.Basics

/-!
# The circular buffers of the state

The spec reads the mixes, the block roots and the state roots at a position modulo the length.
-/

@[expose] public section

namespace LeanLh.Refines.Committees

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open lean_entry LeanLh.StateAbs Hashing

/-- A read of the spec's circular buffer gives the entry at the position modulo the length. -/
theorem readCircular_eq {α : Type} {n : UInt64} (nonzero : n ≠ 0) (buffer : Vector α n.toNat) (i : UInt64) {x : α}
    (entry : buffer.toList[i.toNat % n.toNat]? = some x) : readCircular buffer i = .ok x := by
  have inside := toNat_mod_lt (i := i) nonzero
  simp only [readCircular, nonzero, ↓reduceDIte]
  refine congrArg Except.ok (Option.some.inj (Eq.trans ?_ entry))
  rw [← UInt64.toNat_mod]
  simp [inside]

/-- The entry of a vector of the state. -/
theorem fixed_entry {α : Type} {N : Nat} (xs : Model.FixedList N α) {i : Nat} (inside : i < N) :
    ∃ x, xs.vals[i]? = some x := ⟨_, List.getElem?_eq_getElem (by rw [xs.len_eq]; exact inside)⟩

theorem vec_toList {α β : Type} {N : Nat} (g : α → β) (xs : Model.FixedList N α) :
    (vec g xs).toList = xs.vals.map g := by simp [vec, Vector.toList]

/-- A `usize` made of a number that a machine word holds. -/
theorem usizeOf_u64 (h64 : System.Platform.numBits = 64) {n : Nat} (small : n < 2 ^ 64) : (usizeOf n).val = n :=
  usizeOf_val (by rw [h64]; exact small)

@[simp] theorem vec_deref_val {α : Type} (xs : alloc.vec.Vec α) : (alloc.vec.Vec.deref xs).val = xs.val := by
  simp [alloc.vec.Vec.deref]

end LeanLh.Refines.Committees
