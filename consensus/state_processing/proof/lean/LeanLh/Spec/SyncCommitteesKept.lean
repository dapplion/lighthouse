module

public import EthLib.Consensus.Proofs.Transition.Invariants
public import EthLib.Consensus.Proofs.Transition.SyncCommitteeProvenance
import all EthLib.Consensus.Proofs.Transition.SyncCommitteeProvenance

/-!
# The steps that keep both sync committees

A block keeps the current and the next sync committee. So does each stage of an epoch but the one that updates them.

EthLib proves both in `Proofs/Transition/SyncCommitteeProvenance.lean`, but its lemmas are private there, hence the
`import all`.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

variable {preset : Preset} {fork : Fork} {config : Config} {checks : SignatureChecks}

/-- A block keeps both sync committees. -/
theorem syncCommittees_processBlock {s t : BeaconState preset fork} {engine : ExecutionEngine preset fork}
    {block : BeaconBlock preset fork} (ok : processBlock config checks engine s block = .ok t) :
    t.currentSyncCommittee = s.currentSyncCommittee ∧ t.nextSyncCommittee = s.nextSyncCommittee :=
  (SameSyncCommittees.processBlock ok).keeps

/-- Every stage of an epoch but the update of the committees keeps both. -/
theorem syncCommittees_stage {s t : BeaconState preset fork} (altair : .altair ≤ fork) {stage : EpochStage}
    (other : stage ≠ .syncCommittees) (edge : EpochStage.Edge config checks stage s t) :
    t.currentSyncCommittee = s.currentSyncCommittee ∧ t.nextSyncCommittee = s.nextSyncCommittee :=
  SyncCommitteeKeys.stage_keeps altair other edge

end LeanLh.Spec
