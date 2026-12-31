module

public import LeanLh.Refines.EpochLoop.Passes
public import LeanLh.Refines.Registry.Written
public import LeanLh.Spec.EpochNeedsBefore
import EthLib.Consensus.Proofs.Transition.Requests
import EthLib.Consensus.Proofs.Transition.EpochPending
import EthLib.Consensus.Proofs.Transition.BuilderPayments
import EthLib.Consensus.Proofs.Transition.ActiveKept

/-!
# What the passes keep

No pass of the single pass changes who is active up to the current epoch plus four. So the committees that the code
builds before the passes are right after them, and the lookahead can read the epoch after the next one.

This file is about the spec only.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus

variable {fork : Base.Fork} {config : Config} {a b : BeaconState Preset.mainnet fork}

theorem activeStep_applyPendingDeposit {checks : SignatureChecks} {deposit : PendingDeposit}
    (ok : applyPendingDeposit config checks a deposit = .ok b) : ActiveStep a b := by
  rcases applyPendingDeposit_cases ok with rfl | ⟨_, raised⟩ | ⟨_, added⟩
  · exact .refl _
  · obtain ⟨_, _, rfl⟩ := increaseBalance_eq_ok_iff.mp raised
    exact .of_validators rfl rfl
  · exact activeStep_addValidatorToRegistry added

/-- One pass keeps who is active. -/
theorem activeStep_action {stage : EpochStage} (member : stage ∈ loopStages ++ queueStages)
    (ok : EpochStage.action config .bls stage a = .ok b) : ActiveStep a b := by
  have edge := EpochStage.action_cases.mp ok
  simp only [loopStages, queueStages, List.cons_append, List.nil_append, List.mem_cons, List.not_mem_nil, or_false] at member
  rcases member with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl <;> simp only [EpochStage.Edge] at edge
  · split at edge
    · rw [processInactivityUpdates_frame edge]; exact .of_validators rfl rfl
    · exact edge ▸ .refl _
  · exact activeStep_processRewardsAndPenalties edge
  · exact (stepKeeps_processRegistryUpdates edge).2
  · exact activeStep_processSlashings edge
  · split at edge
    · exact processPendingDeposits_of ActiveStep ActiveStep.refl ActiveStep.trans activeStep_applyPendingDeposit
        (fun _ _ _ => .of_validators rfl rfl) edge
    · exact edge ▸ .refl _
  · split at edge
    · exact .of_validators (by rw [(processPendingConsolidations_kept edge).1]) (frame_processPendingConsolidations edge).slot
    · exact edge ▸ .refl _
  · split at edge
    · rw [processBuilderPendingPayments_eq edge]; exact .of_validators rfl rfl
    · exact edge ▸ .refl _
  · exact activeStep_processEffectiveBalanceUpdates edge

/-- The passes up to the effective balances keep who is active, and the validators with the pending deposits do not get
more. -/
theorem stages_kept (ok : runStages config (loopStages ++ queueStages) a = .ok b) :
    ActiveStep a b ∧ registryLoad b ≤ registryLoad a := by
  have trace := EpochTrace.run_ok_iff.mp ok
  exact ⟨trace.transport ActiveStep ActiveStep.refl ActiveStep.trans fun _ member _ _ ok => activeStep_action member ok,
    trace.transport (fun a b => registryLoad b ≤ registryLoad a) (fun _ => Nat.le_refl _) (fun one two => Nat.le_trans two one)
      fun _ _ _ _ ok => LeanLh.Spec.registryLoad_edge (EpochStage.action_cases.mp ok)⟩

theorem step_epoch (step : ActiveStep a b) : getCurrentEpoch b = getCurrentEpoch a := by
  simp only [getCurrentEpoch, step.1]

/-- The number of active validators of the epoch after the next one. -/
theorem step_few (step : ActiveStep a b) (few : (getActiveValidatorIndices a (getCurrentEpoch a + 2)).length ≤ 2 ^ 24) :
    (getActiveValidatorIndices b (getCurrentEpoch b + 2)).length ≤ 2 ^ 24 := by
  have near : getCurrentEpoch a + 2 ≤ activityFixedEpoch a := by
    rw [UInt64.le_iff_toNat_le, activityFixedEpoch_toNat, show Preset.mainnet.MAX_SEED_LOOKAHEAD.toNat = 4 from rfl]
    have := getCurrentEpoch_lt a
    rw [UInt64.toNat_add, show (2 : UInt64).toNat = 2 from rfl]
    omega
  have same := step.2.getActiveValidatorIndices_eq near
  rw [step_epoch step, same]
  exact few

/-- A cache of the committees is right after the passes. -/
theorem step_committees (step : ActiveStep a b) (mixes : b.randaoMixes = a.randaoMixes)
    {cache : lean_entry.types.state.committee_cache.CommitteeCache} (good : CommitteesOk a cache) : CommitteesOk b cache := by
  refine Registry.committees_congr (step_epoch step) mixes (step.2.mono ?_) good
  rw [UInt64.le_iff_toNat_le, activityFixedEpoch_toNat, show Preset.mainnet.MAX_SEED_LOOKAHEAD.toNat = 4 from rfl, next_toNat]
  have := getCurrentEpoch_lt a
  omega

end LeanLh.Refines.SinglePass
