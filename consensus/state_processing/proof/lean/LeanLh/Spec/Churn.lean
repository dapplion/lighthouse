module

public import LeanLh.Spec.Lemmas
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Transition.StateTransition

/-!
# Arithmetic of the churn

`churn_cover` is the number of epochs that cover an amount.

Source: `Refines/Churn.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

theorem UInt64.toNat_max' (a b : UInt64) : (max a b).toNat = max a.toNat b.toNat := by
  show (if a ≤ b then b else a).toNat = max a.toNat b.toNat
  split <;> rename_i h <;> rw [UInt64.le_iff_toNat_le] at h <;> omega

theorem churn_cover (x c : Nat) (hx : 0 < x) (hc : 0 < c) : x ≤ ((x - 1) / c + 1) * c := by
  have := Nat.div_add_mod (x - 1) c
  have := Nat.mod_lt (x - 1) hc
  rw [Nat.add_mul, Nat.one_mul, Nat.mul_comm]
  omega

theorem map_modify_of_getElem? {α β : Type} (l : List α) (i : Nat) (f : α → α) (g : α → β) {v : α}
    (h : l[i]? = some v) : (l.modify i f).map g = (l.map g).set i (g (f v)) := by
  apply List.ext_getElem
  · simp
  · intro m h1 h2
    simp only [List.getElem_map, List.getElem_modify, List.getElem_set]
    split <;> rename_i hm
    · subst hm
      rw [List.getElem?_eq_getElem (by simpa using h1)] at h
      simp_all
    · rfl

end LeanLh.Spec
