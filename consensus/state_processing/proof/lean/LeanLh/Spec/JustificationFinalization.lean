module

public import LeanLh.Spec.Lemmas
public import EthLib.Consensus.Proofs.Transition.EpochJustification
public import EthLib.Consensus.Transition.StateTransition

/-!
# The target weighing on a raw sum

Source: `Refines/JustificationFinalization.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Base.Uint64

/-- EthLib's target weighing, on a sum raised to one increment, decides as Silver's on the raw sum. -/
theorem floored_target {B th : UInt64} {pt t inc : Nat} (hB : B.toNat = max inc pt)
    (hth : th.toNat = t * 2) (hquorum : 3 * inc < 2 * t) (hpt : pt * 3 < 2 ^ 64) (ht : t * 2 < 2 ^ 64) :
    ∃ w, mulChecked B 3 = .ok w ∧ (th ≤ w ↔ t * 2 ≤ pt * 3) := by
  have hB3 : B.toNat * 3 < 2 ^ 64 := by
    rw [hB]
    rcases Nat.le_total inc pt with h | h
    · rw [Nat.max_eq_right h]
      exact hpt
    · rw [Nat.max_eq_left h]
      omega
  refine ⟨(B.toNat * 3).toUInt64, ?_, ?_⟩
  · rw [mulChecked_ok_iff, UInt64.toNat_ofNat_of_lt' hB3]
    exact ⟨hB3, rfl⟩
  · rw [UInt64.le_iff_toNat_le, UInt64.toNat_ofNat_of_lt' hB3, hth, hB]
    rcases Nat.le_total inc pt with h | h
    · rw [Nat.max_eq_right h]
    · rw [Nat.max_eq_left h]
      omega

end LeanLh.Spec
