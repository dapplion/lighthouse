module

public import LeanLh.Spec.Lemmas
public import EthLib.Consensus.Proofs.Containers.Misc
public import EthLib.Consensus.Transition.StateTransition

/-!
# What an accepted block header satisfies

Source: `Refines/BlockHeader.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

theorem processBlockHeader_ok_inv {fork : Fork} {s s' : BeaconState Preset.mainnet fork}
    {block : BeaconBlock Preset.mainnet fork} (h : processBlockHeader s block = .ok s') :
    block.slot = s.slot ∧ s.latestBlockHeader.slot < block.slot ∧
      getBeaconProposerIndex s = .ok block.proposerIndex ∧
      SszType.hashTreeRoot s.latestBlockHeader = .ok block.parentRoot ∧
      ∃ v, getValidator s block.proposerIndex = .ok v ∧ v.slashed = false := by
  simp only [processBlockHeader, bind_ok_iff, ensure_eq_ok, liftAccessor, liftSsz, mapError_eq_ok] at h
  obtain ⟨_, h1, _, h2, p, hp, _, rfl, r, hr, _, rfl, _, _, v, hv, _, hs, _⟩ := h
  exact ⟨h1, h2, hp, hr, v, hv, hs⟩

end LeanLh.Spec
