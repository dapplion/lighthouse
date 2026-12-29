module

public import LeanLh.Spec.SlotsWalk
public import EthLib.Consensus.Proofs.Transition.Totality.FlagsActive

/-!
# The slots before a block keep the flags at active validators

`FlagsActive` here is the property of EthLib: a validator with a participation flag is active in the epoch of the
flag. EthLib proves that a slot, an upgrade and a block keep it. This file adds the walk over the slots before a block.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

variable {config : Config} {checks : SignatureChecks}

/-- From Fulu, the slots before a block keep the property, across epochs and upgrades. -/
theorem ethFlagsActive_processSlotsAcross {s t : ForkedBeaconState Preset.mainnet} {slot : Slot}
    (fulu : .fusaka ≤ s.fork) (ok : processSlotsAcross config checks s slot = .ok t)
    (held : Consensus.FlagsActive s.state) : Consensus.FlagsActive t.state :=
  (processSlotsAcross_walk (property := fun st => Consensus.FlagsActive st.state)
    (fun _ step held => held.of_advanceSlot step)
    (fun fulu _ step held => held.of_upgradeNext (.of_altair (Nat.le_trans (by decide) fulu) _) step) fulu ok held).2

end LeanLh.Spec
