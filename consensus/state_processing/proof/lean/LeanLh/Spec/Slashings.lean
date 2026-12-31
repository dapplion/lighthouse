module

public import LeanLh.Spec.Lemmas
public import EthLib.Consensus.Transition.StateTransition
public import Mathlib.Tactic.Linarith

/-!
# The total active balance is one increment or more

Source: `Refines/Slashings.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

theorem getTotalBalance_ge {fork : Fork} {s : BeaconState Preset.mainnet fork} {l : List ValidatorIndex}
    {t : Gwei} (h : getTotalBalance s l = .ok t) : Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT ≤ t := by
  unfold getTotalBalance at h
  dsimp only at h
  split at h
  · cases h
  · split at h
    · cases h
    · cases h
      show _ ≤ (if _ ≤ _ then _ else _)
      split <;> simp_all [UInt64.le_iff_toNat_le]

theorem getTotalActiveBalance_ge {fork : Fork} {s : BeaconState Preset.mainnet fork} {t : Gwei}
    (h : getTotalActiveBalance s = .ok t) : Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT ≤ t := by
  unfold getTotalActiveBalance at h
  cases ha : getActiveValidatorIndicesChecked s (getCurrentEpoch s) with
  | error e => rw [ha] at h; cases h
  | ok a => rw [ha, except_ok_bind] at h; exact getTotalBalance_ge h

/-- With `I ≤ T`, the per-increment share `T / (T / I)` stays below `2 I`. -/
theorem div_div_lt (T I : Nat) (hI : 0 < I) (h : I ≤ T) : T / (T / I) < 2 * I := by
  have hq : 0 < T / I := Nat.div_pos h hI
  rw [Nat.div_lt_iff_lt_mul hq]
  have := Nat.lt_mul_div_succ T hI
  have : I ≤ I * (T / I) := Nat.le_mul_of_pos_right I hq
  nlinarith

end LeanLh.Spec
