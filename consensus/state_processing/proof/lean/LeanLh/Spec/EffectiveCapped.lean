module

public import LeanLh.Spec.SlotsWalk
public import EthLib.Consensus.Proofs.Transition.ValidatorCaps

/-!
# No effective balance is above 2048 ETH

EthLib keeps each effective balance at most the cap of its validator, which depends on its credentials. That
property moves from step to step, and the bound of 2048 ETH follows from it.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

variable {fork : Fork} {config : Config} {checks : SignatureChecks}

/-- With each effective balance at most the cap of its validator, no effective balance is above 2048 ETH. -/
theorem effective_le_of_capped {s : BeaconState Preset.mainnet fork} (held : EffectiveBalancesCapped s) :
    ∀ x ∈ s.validators.data, x.effectiveBalance.toNat ≤ 2048 * 10 ^ 9 := by
  intro x member
  have le := UInt64.le_iff_toNat_le.mp (held x member)
  have small : Preset.mainnet.MAX_EFFECTIVE_BALANCE.toNat ≤ 2048 * 10 ^ 9 := by decide
  have large : Preset.mainnet.MAX_EFFECTIVE_BALANCE_ELECTRA.toNat ≤ 2048 * 10 ^ 9 := by decide
  have least : Preset.mainnet.MIN_ACTIVATION_BALANCE.toNat ≤ 2048 * 10 ^ 9 := by decide
  unfold withdrawalMaxEffectiveBalance getMaxEffectiveBalance at le
  split at le
  · split at le <;> omega
  · omega

/-- The slots before a block keep each effective balance at most the cap of its validator. -/
theorem effectiveBalancesCapped_processSlotsAcross {s t : ForkedBeaconState Preset.mainnet} {slot : Slot}
    (fulu : .fusaka ≤ s.fork) (ok : processSlotsAcross config checks s slot = .ok t)
    (held : EffectiveBalancesCapped s.state) : EffectiveBalancesCapped t.state :=
  (processSlotsAcross_walk (property := fun st => EffectiveBalancesCapped st.state)
    (fun _ step held => advanceSlot_capped step held)
    (fun _ _ step held => upgradeNext_capped .mainnet step held) fulu ok held).2

/-- A block keeps each effective balance at most the cap of its validator. -/
theorem effectiveBalancesCapped_processBlock {s t : BeaconState Preset.mainnet fork}
    {engine : ExecutionEngine Preset.mainnet fork} {block : BeaconBlock Preset.mainnet fork}
    (ok : processBlock config checks engine s block = .ok t) (held : EffectiveBalancesCapped s) :
    EffectiveBalancesCapped t :=
  processBlock_capped (by decide) ok held

end LeanLh.Spec
