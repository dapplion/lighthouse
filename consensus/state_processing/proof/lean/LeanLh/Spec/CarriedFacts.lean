module

public import LeanLh.Spec.ActivatedWereQueued
public import LeanLh.Spec.BalanceFloorWalk
public import LeanLh.Spec.BidOfLatestBlock
public import LeanLh.Spec.BuilderQueueBound
public import LeanLh.Spec.EffectiveCapped
public import LeanLh.Spec.FlagsWalk
public import LeanLh.Spec.ForkVersionsKept
public import LeanLh.Spec.SlashedWereActive
public import LeanLh.Spec.PartialsCompound
public import LeanLh.Spec.SyncKeysKept
import LeanLh.Spec.EffectiveFitsWalk

/-!
# More facts that one transition hands to the next

`Carried` holds the facts that the proof for Silver needs. `CarriedFacts` holds those that the steps of Lighthouse need
besides them. Each has its own file, with the theorem for the slots and the one for the block.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

variable {config : Config} {checks : SignatureChecks}

/-- The facts about a state, besides `Carried`, that one transition hands to the next.

`flags` is the property of EthLib. `flagsActive_iff` in `FlagsActive.lean` gives the structure of
`LeanLh/Refines/Step.lean` from it. -/
structure CarriedFacts (config : Config) (st : ForkedBeaconState Preset.mainnet) : Prop where
  flags : Consensus.FlagsActive st.state
  bid : BidAtHeader st.state
  versions : VersionsKept config st
  capped : EffectiveBalancesCapped st.state
  queue : BuilderQueueBound st.state
  partials : PartialsCompound st.state
  committees : SyncCommitteesOk st.state
  slashed : SlashedWereActive st.state
  queued : ActivatedWereQueued st.state
  floor : BalanceFloor config st.state

/-- The slots before a block keep the facts, from Fulu, across epochs and upgrades. -/
theorem CarriedFacts.processSlotsAcross {s t : ForkedBeaconState Preset.mainnet} {slot : Slot}
    (held : CarriedFacts config s) (fulu : .fusaka ≤ s.fork) (valid : Invariant s.state)
    (ok : Consensus.processSlotsAcross config checks s slot = .ok t) : CarriedFacts config t :=
  ⟨ethFlagsActive_processSlotsAcross fulu ok held.flags,
    bidAtHeader_processSlotsAcross fulu ok held.bid, versionsKept_processSlotsAcross fulu ok held.versions,
    effectiveBalancesCapped_processSlotsAcross fulu ok held.capped,
    builderQueueBound_processSlotsAcross fulu ok held.queue, partialsCompound_processSlotsAcross fulu ok held.partials,
    syncCommitteesOk_processSlotsAcross fulu ok held.committees,
    slashedWereActive_processSlotsAcross fulu ok held.slashed,
    activatedWereQueued_processSlotsAcross fulu valid ok held.queued, balanceFloor_processSlotsAcross fulu valid ok held.floor⟩

/-- A block keeps the facts, from Electra. -/
theorem CarriedFacts.processBlock {fork : Fork} {s t : BeaconState Preset.mainnet fork}
    {engine : ExecutionEngine Preset.mainnet fork} {block : BeaconBlock Preset.mainnet fork}
    (held : CarriedFacts config ⟨fork, s⟩) (electra : .pectra ≤ fork) (within : s.RegistryWithinLimit)
    (ok : Consensus.processBlock config checks engine s block = .ok t) : CarriedFacts config ⟨fork, t⟩ :=
  ⟨held.flags.of_processBlock ok, bidAtHeader_processBlock ok,
    versionsKept_processBlock ok held.versions, effectiveBalancesCapped_processBlock ok held.capped,
    builderQueueBound_processBlock ok held.queue, partialsCompound_processBlock electra ok held.partials,
    syncCommitteesOk_processBlock ok held.committees, slashedWereActive_processBlock ok held.slashed,
    activatedWereQueued_processBlock ok held.queued, balanceFloor_processBlock electra within ok held.floor⟩

/-- The slots and the block of one transition keep the facts, from Fulu. -/
theorem CarriedFacts.after_transition {fork : Fork} {forked : ForkedBeaconState Preset.mainnet}
    {st d : BeaconState Preset.mainnet fork} {engine : ExecutionEngine Preset.mainnet fork}
    {block : BeaconBlock Preset.mainnet fork} {slot : Slot} {slotChecks : SignatureChecks}
    (held : CarriedFacts config forked) (fulu : .fusaka ≤ forked.fork) (valid : Invariant forked.state)
    (within : st.RegistryWithinLimit)
    (slots : Consensus.processSlotsAcross config slotChecks forked slot = .ok ⟨fork, st⟩)
    (applied : Consensus.processBlock config checks engine st block = .ok d) : CarriedFacts config ⟨fork, d⟩ := by
  have later : .fusaka ≤ fork := by
    simp only [Consensus.processSlotsAcross, bind_ok_iff, ensure_ok_iff] at slots
    obtain ⟨_, _, advanced⟩ := slots
    exact Nat.le_trans fulu (advanceSlotsAcross_fork_le advanced)
  exact (held.processSlotsAcross fulu valid slots).processBlock (Nat.le_trans (by decide) later) within applied

end LeanLh.Spec
