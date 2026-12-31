module

public import LeanLh.Spec.Lemmas
public import EthLib.Consensus.Proofs.Transition.LookaheadActive
public import EthLib.Consensus.Transition.StateTransition

/-!
# The proposer of a state with `LookaheadActive` is in the registry

Source: `Refines/LookaheadBound.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

/-- From Fulu, the proposer of a state with `LookaheadActive` exists and is inside the registry. -/
theorem proposer_of_lookaheadActive {fork : Fork} (s : BeaconState Preset.mainnet fork) (fulu : .fusaka ≤ fork)
    (active : LookaheadActive s) : ∃ p, getBeaconProposerIndex s = .ok p ∧ p.toNat < s.validators.data.size := by
  have hk : (s.slot % Preset.mainnet.SLOTS_PER_EPOCH).toNat < 32 := by
    rw [UInt64.toNat_mod]
    exact Nat.mod_lt _ (by decide)
  have inside : (s.slot % Preset.mainnet.SLOTS_PER_EPOCH).toNat <
      (Preset.mainnet.MIN_SEED_LOOKAHEAD.toNat + 1) * Preset.mainnet.SLOTS_PER_EPOCH.toNat := by
    have : (Preset.mainnet.MIN_SEED_LOOKAHEAD.toNat + 1) * Preset.mainnet.SLOTS_PER_EPOCH.toNat = 64 := by decide
    omega
  have hact := active fulu _ inside (getCurrentEpoch s) (by
    have : Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 := by decide
    rw [this, Nat.div_eq_of_lt hk, Nat.add_zero])
  obtain ⟨validator, hval, -⟩ := isActiveAt_eq_true_iff.mp hact
  have hlt := (Array.getElem?_eq_some_iff.mp hval).1
  refine ⟨_, ?_, hlt⟩
  unfold getBeaconProposerIndex
  simp only [fulu, ↓reduceDIte]
  rfl

end LeanLh.Spec
