module

public import LeanLh.Refines.Operations.Keep
public import EthLib.Consensus.Proofs.Transition.Requests
public import EthLib.Consensus.Proofs.Transition.PartialWithdrawalQueue

/-!
# The requests keep the addresses of the registry

A validator whose credentials name an address keeps such credentials through each request, no request adds a validator,
and a new partial withdrawal is one of a validator with an address. This is what `RequestsKeep` needs of the spec.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {fork : Fork} {f : Live} {config : Config}

namespace Operations

/-- The credentials of a validator name an address. -/
def Addressed (s : BeaconState Preset.mainnet fork) (i : Nat) : Prop :=
  ∃ x, s.validators.data[i]? = some x ∧ hasExecutionWithdrawalCredential x = true

/-- A step that keeps the size of the registry and the addresses, and queues withdrawals to addresses only. -/
structure AddressStep (s t : BeaconState Preset.mainnet fork) : Prop where
  size : t.validators.data.size = s.validators.data.size
  stays : ∀ i, Addressed s i → Addressed t i
  queue : ∀ electra : .pectra ≤ fork, ∀ entry ∈ (t.pendingPartialWithdrawals electra).data,
    entry ∈ (s.pendingPartialWithdrawals electra).data ∨ Addressed t entry.validatorIndex.toNat

namespace AddressStep

theorem refl (s : BeaconState Preset.mainnet fork) : AddressStep s s := ⟨rfl, fun _ => id, fun _ _ => .inl⟩

theorem of_validators {s t : BeaconState Preset.mainnet fork} (validators : t.validators = s.validators)
    (queue : t.pendingPartialWithdrawals = s.pendingPartialWithdrawals) : AddressStep s t where
  size := by rw [validators]
  stays i h := by unfold Addressed at h ⊢; rw [validators]; exact h
  queue _ _ member := .inl (queue ▸ member)

/-- A write of one validator whose new credentials still name an address. -/
theorem of_put {s t : BeaconState Preset.mainnet fork} {i : Nat} {x y : Validator}
    (found : s.validators.data[i]? = some x) (inside : i < s.validators.data.size)
    (written : t.validators.data = s.validators.data.set i y inside)
    (address : hasExecutionWithdrawalCredential x = true → hasExecutionWithdrawalCredential y = true)
    (queue : t.pendingPartialWithdrawals = s.pendingPartialWithdrawals) : AddressStep s t where
  size := by rw [written, Array.size_set]
  stays j := by
    rintro ⟨z, there, named⟩
    unfold Addressed
    rw [written, Array.getElem?_set]
    split
    · rename_i same
      subst same
      rw [found] at there
      cases there
      exact ⟨y, rfl, address named⟩
    · exact ⟨z, there, named⟩
  queue _ _ member := .inl (queue ▸ member)

theorem partials {s t : BeaconState Preset.mainnet fork} (step : AddressStep s t) (held : PartialsHaveAddress s) :
    PartialsHaveAddress t := by
  intro electra entry member x found
  have at_ : t.validators.data[entry.validatorIndex.toNat]? = some x := getValidator_eq_ok_iff.mp found
  have named : Addressed t entry.validatorIndex.toNat := by
    rcases step.queue electra entry member with old | new
    · have small : entry.validatorIndex.toNat < s.validators.data.size := by
        rw [← step.size]; exact (Array.getElem?_eq_some_iff.mp at_).1
      have before : s.validators.data[entry.validatorIndex.toNat]? = some s.validators.data[entry.validatorIndex.toNat] :=
        Array.getElem?_eq_getElem small
      exact step.stays _ ⟨_, before, held electra entry old _ (getValidator_eq_ok_iff.mpr before)⟩
    · exact new
  obtain ⟨y, there, named⟩ := named
  rw [at_] at there
  cases there
  exact named

theorem exit {s t : BeaconState Preset.mainnet fork} {index : ValidatorIndex}
    (ok : initiateValidatorExit config s index = .ok t) : AddressStep s t := by
  obtain ⟨x, found, ⟨-, rfl⟩ | ⟨-, _, _, _, queue, -, set⟩⟩ := initiateValidatorExit_ok ok
  · exact refl _
  · obtain ⟨_, _, rfl⟩ := exitEpochAndUpdateChurnAtFork_eq queue
    obtain ⟨inside, rfl⟩ := setValidator_ok set
    exact of_put (getValidator_eq_ok_iff.mp found) inside rfl (fun h => h) rfl

theorem withdrawalRequest {s t : BeaconState Preset.mainnet fork} {electra : .pectra ≤ fork} {request : WithdrawalRequest}
    (ok : processWithdrawalRequest config s electra request = .ok t) : AddressStep s t := by
  rcases withdrawalRequest_cases ok with rfl | ⟨_, _, _, exited⟩ | ⟨index, x, owed, accepted, withdrawn⟩
  · exact refl _
  · exact exit exited
  · have validators := (requestPartialWithdrawal_kept withdrawn).1
    refine ⟨by rw [validators], fun i h => by unfold Addressed at h ⊢; rw [validators]; exact h, fun _ entry member => ?_⟩
    simp only [requestPartialWithdrawal, bind_ok_iff, pure, Except.pure] at withdrawn
    obtain ⟨_, _, _, _, withdrawn⟩ := withdrawn
    split at withdrawn
    · simp only [bind_ok_iff, Except.ok.injEq] at withdrawn
      obtain ⟨⟨middle, _⟩, churned, _, _, pending, appended, rfl⟩ := withdrawn
      have queue : middle.pendingPartialWithdrawals = s.pendingPartialWithdrawals := by
        obtain ⟨_, ⟨⟩⟩ := computeExitEpochAndUpdateChurn_steps (EthLib.Consensus.liftAccessor_ok.mp churned)
        rfl
      change entry ∈ pending.data at member
      rw [appendWithinLimit_data (EthLib.Consensus.liftAccessor_ok.mp appended), Array.mem_push, queue] at member
      rcases member with old | rfl
      · exact .inl old
      · exact .inr ⟨x, by rw [validators]; exact accepted.found, accepted.execution⟩
    · cases withdrawn
      exact .inl member

theorem consolidationRequest {s t : BeaconState Preset.mainnet fork} {electra : .pectra ≤ fork}
    {request : ConsolidationRequest} (ok : processConsolidationRequest config s electra request = .ok t) :
    AddressStep s t := by
  rcases consolidationRequest_cases ok with rfl | ⟨_, _, _, switched⟩ | ⟨_, _, _, _, accepted, queued⟩
  · exact refl _
  · obtain ⟨run, rfl⟩ := switchToCompoundingValidator_steps switched
    obtain ⟨inside, written⟩ := setValidator_ok run.switchedOk
    obtain ⟨writes, moved⟩ := queueExcessActiveBalance_writes run.queuedOk
    have data : run.queued.validators.data = _ := congrArg (·.validators.data) (moved.trans (congrArg writes.apply written))
    have queue : run.queued.pendingPartialWithdrawals = _ :=
      congrArg (·.pendingPartialWithdrawals) (moved.trans (congrArg writes.apply written))
    exact of_put (getValidator_eq_ok_iff.mp run.validatorOk) inside data (fun _ => by
      simp [hasExecutionWithdrawalCredential, hasCompoundingWithdrawalCredential, isCompoundingWithdrawalCredential]) queue
  · obtain ⟨run, rfl⟩ := queueConsolidation_steps queued
    obtain ⟨inside, written⟩ := setValidator_ok run.writtenOk
    have data := congrArg (·.validators.data) written
    exact of_put accepted.sourceAt inside data (fun h => h) (congrArg (·.pendingPartialWithdrawals) written)

end AddressStep

end Operations

/-- A request that keeps the registry ready keeps the rest of what the next request needs. -/
theorem RequestsKeep.of_spec {v w : View f} (ready : RequestsReady v)
    (same : ∃ validators balances exitBalance exitEpoch consolidationBalance consolidationEpoch deposits partials
        consolidations exitCache,
      w = { v with
        validators := validators, balances := balances, exit_balance_to_consume := exitBalance,
        earliest_exit_epoch := exitEpoch, consolidation_balance_to_consume := consolidationBalance,
        earliest_consolidation_epoch := consolidationEpoch, pending_deposits := deposits,
        pending_partial_withdrawals := partials, pending_consolidations := consolidations,
        exit_cache := exitCache })
    (registry : RegistryReady w) (step : Operations.AddressStep v.abs w.abs) (queues : ∀ electra, QueuesFit w.abs electra) :
    RequestsKeep v w := by
  have size := step.size
  rw [View.abs_validators_data, View.abs_validators_data] at size
  simp only [List.size_toArray, List.length_map] at size
  obtain ⟨_, _, _, _, _, _, _, _, _, _, rfl⟩ := same
  exact ⟨⟨_, _, _, _, _, _, _, _, _, _, _, rfl⟩, .of_extra rfl, ⟨registry, ready.cached.trans size.symm, queues⟩,
    step.partials⟩

end LeanLh.Refines
