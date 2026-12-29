module

public import EthLib.Consensus.Transition.StateTransition

/-!
# Small lemmas on `Except`, sums and machine integers

`except_ok_bind` is a simp lemma that many proofs here use.

Source: `Refines/Lemmas.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

theorem RootedVector.set_congr {α : Type} [SszType α] {n : Nat} (v : RootedVector α n) {i j : Nat}
    (h : i = j) (x : α) (hi : i < n) (hj : j < n) : v.set i x hi = v.set j x hj := by
  subst h
  rfl

theorem mapError_ok {ε ε' α : Type} (f : ε → ε') (a : α) : (Except.ok a : Except ε α).mapError f = .ok a := rfl

theorem mapError_error {ε ε' α : Type} (f : ε → ε') (e : ε) :
    (Except.error e : Except ε α).mapError f = .error (f e) := rfl

@[simp] theorem except_ok_bind {ε α β : Type} (a : α) (f : α → Except ε β) :
    (Except.ok a >>= f) = f a := rfl

@[simp] theorem mapError_eq_ok {ε ε' α : Type} (f : ε → ε') (x : Except ε α) (a : α) :
    x.mapError f = .ok a ↔ x = .ok a := by
  cases x <;> simp [Except.mapError]

theorem ensure_eq_ok {ε : Type} {c : Prop} [Decidable c] (e : ε) (a : Unit) :
    ensure c e = .ok a ↔ c := by
  unfold ensure; split <;> simp_all

theorem ensure_of {ε : Type} {c : Prop} [Decidable c] (e : ε) (h : c) : ensure c e = .ok () :=
  ite_eq_left_iff.2 fun h' => absurd h h'

theorem exists_error_of_not_ok {ε β : Type} {y : Except ε β} (h : ∀ b, y ≠ .ok b) :
    ∃ err, y = .error err := by
  cases y with
  | error e => exact ⟨e, rfl⟩
  | ok b => exact absurd rfl (h b)

theorem le_sum_of_mem {l : List Nat} {x : Nat} (h : x ∈ l) : x ≤ l.sum := by
  induction l with
  | nil => cases h
  | cons y l ih =>
    rw [List.sum_cons]
    rcases List.mem_cons.1 h with rfl | h
    · omega
    · have := ih h; omega

theorem UInt64.toNat_min' (a b : UInt64) : (min a b).toNat = min a.toNat b.toNat := by
  show (if a ≤ b then a else b).toNat = _
  split <;> rename_i h <;> rw [UInt64.le_iff_toNat_le] at h <;> omega

end LeanLh.Spec
