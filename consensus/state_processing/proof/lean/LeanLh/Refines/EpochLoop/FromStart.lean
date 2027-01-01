module

public import LeanLh.Refines.EpochRest.Defs
public import EthLib.Consensus.Proofs.ForkSchedule

/-!
# The conditions of the single pass follow from those of the epoch transition

`EpochReady` is what the area `EpochRest` has when it calls the single pass. `Ready` and `DrawReady` follow from it.
`Ready` also needs that the finalized epoch is at most the previous one: justification and finalization give it.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs

variable {f : Live} {config : Config} {budget scoreBound bound : Nat}

theorem Ready.of_start {t : BeaconState Preset.mainnet f.fork} (start : Spec.EpochStart config budget scoreBound bound t)
    (registry : RegistryFits t) (flags : Consensus.FlagsActive t) (early : t.slot.toNat + 2 ^ 32 < 2 ^ 64)
    (finalized : FinalizedSettled t) (slashedStarted : SlashedStarted t) (queued : LeanLh.Spec.ActivatedWereQueued t)
    (payments : ∀ gloas : .glamsterdam ≤ f.fork, (t.builderPendingWithdrawals gloas).data.size + 32 < 2 ^ 64) :
    Ready config budget scoreBound t where
  registry
  load := start.load
  balances := start.shaped.balancesMatch
  participation := start.shaped.participationMatches
  scores := start.shaped.inactivityScoresMatch
  keys := start.keys
  flags := ⟨fun i v p found flag set => (flags (late_altair f) i p v found set).2 flag,
    fun i v p found flag set => (flags (late_altair f) i p v found set).1 flag⟩
  ordered := start.invariant.exitsOrdered
  finalized
  early
  capped := start.shaped.capped
  summed := start.summed
  funded := start.balances
  based := start.based
  scored := fun score member => Nat.le_trans (Nat.add_le_add_right (start.scored score member) _) start.room
  scoreBound := start.fits
  slashedStarted
  queued
  slashed := start.slashed
  consolidations := start.shaped.inside
  payments
  supplied := start.supplied

/-- The fork of the schedule at an epoch has started at that epoch. -/
theorem started_of_scheduled {epoch : Epoch} (scheduled : config.consensusForkAtEpoch epoch = f.fork) :
    f.start config ≤ epoch := by
  obtain ⟨first, activation, le⟩ := config.activationEpoch_consensusForkAtEpoch epoch
  rw [scheduled] at activation
  obtain rfl : f.start config = first := by cases f <;> exact Option.some.inj activation
  exact le

theorem DrawReady.of_epoch {v : View f} (ready : EpochReady config budget scoreBound v) (fresh : TotalFresh v) :
    DrawReady config v where
  fresh
  started := started_of_scheduled ready.scheduled
  lastSlot := by have := ready.lastSlot; unfold LastSlot at this; omega
  few := ready.ahead
  slashings := ready.slashings
  progressive := ready.progressive

end LeanLh.Refines.SinglePass
