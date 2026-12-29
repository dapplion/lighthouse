module

public import LeanLh.Refines.Signatures.ForkAt
public import LeanLh.Refines.Signatures.SyncKeys
public import LeanLh.Spec.ForkVersionsKept
public import LeanLh.Spec.SyncKeysKept

/-!
# The hypotheses on the spec state hold along a chain

`VersionsOk` and `SyncKeysOk` are the two hypotheses of this area that are about the spec state. The area `SpecLemmas`
proves the invariants that give them.
-/

@[expose] public section

namespace LeanLh.Refines.Signatures

open EthLib EthLib.Base EthLib.Consensus LeanLh.Spec

variable {fork : Fork} {config : Config}

/-- A state of Fulu or of Gloas has the fork versions of the schedule in its current and its previous epoch. -/
theorem versionsOk_of_kept {s : BeaconState Preset.mainnet fork} (consensus : fork = .fusaka ∨ fork = .glamsterdam)
    (tracks : ForkTracks config ⟨fork, s⟩) (held : VersionsKept config ⟨fork, s⟩)
    (heze : getCurrentEpoch s < config.HEZE_FORK_EPOCH) (electra : config.ELECTRA_FORK_EPOCH < config.FULU_FORK_EPOCH)
    (apart : config.FULU_FORK_EPOCH < config.GLOAS_FORK_EPOCH) : VersionsOk config s :=
  fun _ from_ upTo => versionAt_schedule consensus tracks held heze electra apart from_ upTo

/-- The aggregate key of the current sync committee is the sum of its keys. -/
theorem syncKeysOk_current {s : BeaconState Preset.mainnet fork} (held : SyncCommitteesOk s)
    (altair : .altair ≤ fork) : SyncKeysOk (s.currentSyncCommittee altair).value :=
  (held altair).1

end LeanLh.Refines.Signatures
