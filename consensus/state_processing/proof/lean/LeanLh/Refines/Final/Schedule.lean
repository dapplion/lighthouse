module

public import LeanLh.Refines.Slots.Defs
public import LeanLh.Spec.NotGloasWalk

/-!
# The fork of every state of a chain is the one of the schedule

`ForkTracks` says that a state from Fulu has the fork Gloas exactly from the fork epoch of Gloas. With the start of
Fulu behind, the schedule gives the fork of the state.
-/

@[expose] public section

namespace LeanLh.Refines

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.Spec

variable {config : Config}

theorem forkAtEpoch_of_tracks {f : Live} {t : BeaconState Preset.mainnet f.fork} (tracks : ForkTracks config ⟨f.fork, t⟩)
    (started : config.FULU_FORK_EPOCH.toNat ≤ (getCurrentEpoch t).toNat) : config.consensusForkAtEpoch (getCurrentEpoch t) = f.fork := by
  have now : (getCurrentEpoch t).toNat = t.slot.toNat / 32 := getCurrentEpoch_toNat t
  have fulu : config.FULU_FORK_EPOCH ≤ getCurrentEpoch t := UInt64.le_iff_toNat_le.mpr started
  have gloas : config.GLOAS_FORK_EPOCH ≤ getCurrentEpoch t ↔ .glamsterdam ≤ f.fork := by
    rw [UInt64.le_iff_toNat_le, now]
    exact tracks.gloas_iff (by cases f <;> decide)
  unfold Config.consensusForkAtEpoch
  simp only [fulu, gloas, ↓reduceIte]
  cases f <;> rfl

theorem onSchedule_of_tracks {f : Live} {t : BeaconState Preset.mainnet f.fork} (ordered : config.ForkEpochsOrdered)
    (tracks : ForkTracks config ⟨f.fork, t⟩) (started : config.FULU_FORK_EPOCH.toNat ≤ (getCurrentEpoch t).toNat) :
    LeanLh.Refines.OnSchedule config t :=
  ⟨ordered, forkAtEpoch_of_tracks tracks started⟩

end LeanLh.Refines
