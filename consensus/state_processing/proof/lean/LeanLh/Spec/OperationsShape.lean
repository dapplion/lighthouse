module

public import LeanLh.Spec.BodyFulu
public import LeanLh.Spec.OperationsNeedsGloas
public import LeanLh.Spec.Transition

/-!
# What the operations of a block read of the state before the block

The header, the payload, the reveal and the vote come before the operations. They keep the state well shaped, the
proposer in the registry, and the positions of the members of the sync committee. `KeptToOperations` says it for
Fulu, and `StageToOperations` for Gloas.

Source: the parts about the spec of `SlashNeeds` and `SyncNeeds` in `Refines/{Transition,SlashNeedsHeader,
OperationsNeedsGloas,BodyFulu,BodyGloasNeeds}.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

variable {fork : Fork}

/-- The slot has a proposer, and the registry has it. -/
def ProposerInside (s : BeaconState Preset.mainnet fork) : Prop :=
  ∃ p, getBeaconProposerIndex s = .ok p ∧ p.toNat < s.validators.data.size

/-- The header step reads the proposer, so the proposer is in the registry. -/
theorem proposerInside_of_header {s t : BeaconState Preset.mainnet fork} {block : BeaconBlock Preset.mainnet fork}
    (headed : processBlockHeader s block = .ok t) : ProposerInside s := by
  obtain ⟨-, -, proposer, -, validator, found, -⟩ := processBlockHeader_checks headed
  exact ⟨block.proposerIndex, proposer, (Array.getElem?_eq_some_iff.mp (getValidator_eq_ok_iff.mp found)).1⟩

/-- The positions of the members of the sync committee depend only on the committee and on the keys. -/
theorem syncMembers_congr {s t : BeaconState Preset.mainnet fork} (altair : .altair ≤ fork)
    (keys : validatorKeys t = validatorKeys s) (committee : t.currentSyncCommittee = s.currentSyncCommittee) :
    (t.currentSyncCommittee altair).value.pubkeys.toArray.mapM (validatorIndexOfPubkey t) =
      (s.currentSyncCommittee altair).value.pubkeys.toArray.mapM (validatorIndexOfPubkey s) := by
  rw [congrFun committee altair, validatorIndexOfPubkey_congr keys]

/-! ## Fulu -/

section Fulu

variable {s t0 t : BeaconState Preset.mainnet fork}

theorem KeptToOperations.keys (kept : KeptToOperations s t0 t) : validatorKeys t = validatorKeys s := by
  unfold validatorKeys
  rw [kept.validators]

/-- The steps before the operations keep the state well shaped. -/
theorem KeptToOperations.shaped (kept : KeptToOperations s t0 t)
    (size : t0.balances.data.size = s.balances.data.size) (shaped : Shaped s) : Shaped t := by
  refine ⟨?_, ?_, ?_, ?_, ?_⟩
  · rw [kept.validators]
    exact shaped.count
  · have := shaped.balances
    unfold BalancesMatch at this ⊢
    rw [kept.balances, size, kept.validators]
    exact this
  · intro altair
    rw [kept.previousEpochParticipation, kept.currentEpochParticipation, kept.validators]
    exact shaped.participation altair
  · intro altair
    rw [kept.inactivityScores, kept.validators]
    exact shaped.scores altair
  · rw [kept.keys]
    exact shaped.keys

/-- The steps before the operations keep the proposer in the registry. -/
theorem KeptToOperations.proposerInside (kept : KeptToOperations s t0 t) (fulu : .fusaka ≤ fork)
    (held : ProposerInside s) : ProposerInside t := by
  unfold ProposerInside
  rw [getBeaconProposerIndex_congr_fulu fulu kept.slot kept.proposerLookahead, kept.validators]
  exact held

end Fulu

/-! ## Gloas -/

section Gloas

variable {s t : BeaconState Preset.mainnet fork}

/-- The steps before the operations keep the state well shaped. -/
theorem StageToOperations.shaped (stage : StageToOperations s t) (shaped : Shaped s) : Shaped t := by
  refine ⟨?_, stage.kept.balancesMatch shaped.balances, ?_, ?_, ?_⟩
  · rw [stage.kept.size]
    exact shaped.count
  · intro altair
    rw [stage.participation.1, stage.participation.2, stage.kept.size]
    exact shaped.participation altair
  · intro altair
    rw [stage.scores.2, stage.kept.size]
    exact shaped.scores altair
  · rw [stage.kept.keys]
    exact shaped.keys

/-- The steps before the operations keep the proposer in the registry. -/
theorem StageToOperations.proposerInside (stage : StageToOperations s t) (fulu : .fusaka ≤ fork)
    (held : ProposerInside s) : ProposerInside t := by
  unfold ProposerInside
  rw [getBeaconProposerIndex_congr_fulu fulu stage.kept.slot stage.kept.proposerLookahead, stage.kept.size]
  exact held

end Gloas

end LeanLh.Spec
