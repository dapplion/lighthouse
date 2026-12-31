module

public import EthLib.Consensus.Proofs.Transition.Requests

/-!
# The request queues stay within their limits

Before Gloas the pending partial withdrawals and the pending consolidations are bounded by their type.
From Gloas the lists have no limit by type, and each request tests the length against the limit.
`QueuesFit` states the two limits, and each request keeps it.

Source: `Refines/QueuesFit.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

variable {fork : Fork}

/-- The pending partial withdrawals and the pending consolidations are within their limits. -/
def QueuesFit (s : BeaconState Preset.mainnet fork) (electra : .pectra ≤ fork) : Prop :=
  (s.pendingPartialWithdrawals electra).data.size ≤ 2 ^ 27 ∧ (s.pendingConsolidations electra).data.size ≤ 2 ^ 18

theorem QueuesFit.of_pre (s : BeaconState Preset.mainnet fork) (electra : .pectra ≤ fork) (pre : fork < .glamsterdam) :
    QueuesFit s electra :=
  ⟨(s.pendingPartialWithdrawals electra).size_le pre, (s.pendingConsolidations electra).size_le pre⟩

theorem queuesFit_initiateValidatorExit {config : Config} {s t : BeaconState Preset.mainnet fork}
    {electra : .pectra ≤ fork} {index : ValidatorIndex} (ok : initiateValidatorExit config s index = .ok t)
    (fit : QueuesFit s electra) : QueuesFit t electra := by
  obtain ⟨_, _, ⟨_, rfl⟩ | ⟨_, _, _, _, queue, _, set⟩⟩ := initiateValidatorExit_ok ok
  · exact fit
  · obtain ⟨_, _, rfl⟩ := exitEpochAndUpdateChurnAtFork_eq queue
    obtain ⟨_, rfl⟩ := setValidator_ok set
    exact fit

theorem queuesFit_depositRequest {s t : BeaconState Preset.mainnet fork} {electra : .pectra ≤ fork}
    {request : DepositRequest} (ok : processDepositRequest s electra request = .ok t) (fit : QueuesFit s electra) :
    QueuesFit t electra := by
  unfold processDepositRequest liftAccessor addPendingDeposit at ok
  simp only [bind_ok_iff, mapError_ok_iff, pure, Except.pure, Except.ok.injEq] at ok
  obtain ⟨a, -, rfl⟩ := ok
  have h : QueuesFit (recordDepositRequestsStart s request.index) electra := by
    unfold recordDepositRequestsStart
    repeat' split
    all_goals exact fit
  exact h

theorem queuesFit_withdrawalRequest {config : Config} {s t : BeaconState Preset.mainnet fork}
    {electra : .pectra ≤ fork} {request : WithdrawalRequest}
    (ok : processWithdrawalRequest config s electra request = .ok t) (fit : QueuesFit s electra) :
    QueuesFit t electra := by
  unfold processWithdrawalRequest at ok
  simp only [bind, Except.bind, pure, Except.pure] at ok
  repeat' split at ok
  all_goals try first
    | (cases ok; exact fit)
    | (cases ok; done)
  · exact queuesFit_initiateValidatorExit (liftAccessor_ok.mp ok) fit
  · rename_i hfull _ _ _ _ _ _ _ _ _ _ _ _ _ _ hfe
    have hl : Preset.mainnet.PENDING_PARTIAL_WITHDRAWALS_LIMIT.toNat = 2 ^ 27 := rfl
    have hne : (s.pendingPartialWithdrawals electra).data.size ≠ 2 ^ 27 := by
      intro h
      apply hfull
      exact Bool.and_eq_true_iff.2 ⟨beq_iff_eq.2 (h.trans hl.symm), by simpa using hfe⟩
    have hpc := (requestPartialWithdrawal_kept ok).2.2.1
    simp only [requestPartialWithdrawal, bind_ok_iff, liftAccessor_ok, pure, Except.pure] at ok
    obtain ⟨_, _, _, _, ok⟩ := ok
    split at ok
    · simp only [bind_ok_iff, liftAccessor_ok, Except.ok.injEq] at ok
      obtain ⟨⟨_, _⟩, churned, _, _, pending, appended, rfl⟩ := ok
      obtain ⟨run, ⟨⟩⟩ := computeExitEpochAndUpdateChurn_steps churned
      have hdata := appendWithinLimit_data appended
      refine ⟨?_, by rw [hpc]; exact fit.2⟩
      show pending.data.size ≤ 2 ^ 27
      rw [hdata, Array.size_push]
      have := fit.1
      show (s.pendingPartialWithdrawals electra).data.size + 1 ≤ 2 ^ 27
      omega
    · cases ok
      exact fit

theorem queuesFit_consolidationRequest {config : Config} {s t : BeaconState Preset.mainnet fork}
    {electra : .pectra ≤ fork} {request : ConsolidationRequest}
    (ok : processConsolidationRequest config s electra request = .ok t) (fit : QueuesFit s electra) :
    QueuesFit t electra := by
  unfold processConsolidationRequest at ok
  simp only [bind, Except.bind, pure, Except.pure] at ok
  repeat' split at ok
  all_goals try first
    | (cases ok; exact fit)
    | (cases ok; done)
  · have ok := liftAccessor_ok.mp ok
    obtain ⟨run, rfl⟩ := switchToCompoundingValidator_steps ok
    obtain ⟨_, switched⟩ := setValidator_ok run.switchedOk
    obtain ⟨_, queued⟩ := queueExcessActiveBalance_writes run.queuedOk
    rw [SwitchToCompoundingValidatorRun.result, queued, switched]
    exact fit
  · have hfull := ‹¬((s.pendingConsolidations electra).data.size ==
      Preset.mainnet.PENDING_CONSOLIDATIONS_LIMIT.toNat) = true›
    have hl : Preset.mainnet.PENDING_CONSOLIDATIONS_LIMIT.toNat = 2 ^ 18 := rfl
    have hne : (s.pendingConsolidations electra).data.size ≠ 2 ^ 18 := fun h =>
      hfull (beq_iff_eq.2 (h.trans hl.symm))
    obtain ⟨run, rfl⟩ := queueConsolidation_steps ok
    obtain ⟨_, written⟩ := setValidator_ok run.writtenOk
    have hdata := appendWithinLimit_data run.pendingOk
    rw [written] at hdata
    refine ⟨?_, ?_⟩
    · show (run.written.pendingPartialWithdrawals electra).data.size ≤ 2 ^ 27
      rw [written]
      exact fit.1
    · show run.pending.data.size ≤ 2 ^ 18
      rw [hdata, Array.size_push]
      have := fit.2
      show (s.pendingConsolidations electra).data.size + 1 ≤ 2 ^ 18
      omega

end LeanLh.Spec
