module

public import LeanLh.Refines.Step
public import LeanLh.Spec.FlagsWalk

/-!
# `FlagsActive` of the proof for Lighthouse is `FlagsActive` of EthLib

The first is the structure in `LeanLh/Refines/Step.lean`. EthLib proves the second along a chain. So the slots before a
block and the block keep the structure too.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

variable {fork : Fork} {config : Config} {checks : SignatureChecks}

/-- The structure of the proof for Lighthouse has the content of the property of EthLib. -/
theorem flagsActive_iff {t : BeaconState Preset.mainnet fork} (altair : .altair ≤ fork) :
    Refines.FlagsActive t altair ↔ Consensus.FlagsActive t := by
  constructor
  · intro held _ i flags v found nonzero
    exact ⟨fun set => held.previous i v flags found set nonzero, fun set => held.current i v flags found set nonzero⟩
  · intro held
    exact ⟨fun i v p found set nonzero => (held altair i p v found nonzero).2 set,
      fun i v p found set nonzero => (held altair i p v found nonzero).1 set⟩

/-- The slots before a block keep the structure, across epochs and upgrades. -/
theorem flagsActive_processSlotsAcross {s t : ForkedBeaconState Preset.mainnet} {slot : Slot}
    (fulu : .fusaka ≤ s.fork) (ok : processSlotsAcross config checks s slot = .ok t) {altair : .altair ≤ s.fork}
    (held : Refines.FlagsActive s.state altair) (after : .altair ≤ t.fork) : Refines.FlagsActive t.state after :=
  (flagsActive_iff after).mpr (ethFlagsActive_processSlotsAcross fulu ok ((flagsActive_iff altair).mp held))

/-- A block keeps the structure. -/
theorem flagsActive_processBlock {s t : BeaconState Preset.mainnet fork} {altair : .altair ≤ fork}
    {engine : ExecutionEngine Preset.mainnet fork} {block : BeaconBlock Preset.mainnet fork}
    (ok : processBlock config checks engine s block = .ok t) (held : Refines.FlagsActive s altair) :
    Refines.FlagsActive t altair :=
  (flagsActive_iff altair).mpr (((flagsActive_iff altair).mp held).of_processBlock ok)

end LeanLh.Spec
