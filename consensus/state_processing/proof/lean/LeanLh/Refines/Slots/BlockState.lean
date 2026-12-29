module

public import LeanLh.Refines.Slots.BlockSign
public import LeanLh.Refines.Operations.Addresses
public import LeanLh.Refines.Operations.Exits
public import LeanLh.Spec.AttestationKept
public import LeanLh.Spec.PartialsCompound
public import LeanLh.Spec.QueuesFitWalk

/-!
# What the steps of a block need of the state, kept from step to step

`BlockState` is the part of `BlockNeeds` about the state of the spec. The payload of the parent, the header, the
withdrawals, the payload or bid, the RANDAO reveal and the eth1 data all keep it.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {f : Live} {config : Config}

structure BlockState (config : Config) (t : BeaconState Preset.mainnet f.fork) : Prop where
  votes : VotesFit config t
  registry : RegistryFits t
  shaped : RegistryShaped t f.altair
  versions : Signatures.VersionsOk config t
  blobs : BlobsFit config (getCurrentEpoch t)
  queues : ∀ electra, QueuesFit t electra
  partials : PartialsHaveAddress t
  pending : PendingFits t f.electra
  deposits : DepositsEnded t
  syncKeys : Signatures.SyncKeysOk (t.currentSyncCommittee f.altair).value

theorem BlockNeeds.state {v : View f} {block : BlockOf f} (needs : BlockNeeds config v block) : BlockState config v.abs :=
  ⟨needs.votes, needs.registry, needs.shaped, needs.versionsOk, needs.blobs, needs.queues, needs.partials, needs.pending,
    needs.deposits, needs.syncKeys⟩

/-- The version for the current epoch, as the payload and the bid need it. -/
theorem BlockState.current {t : BeaconState Preset.mainnet f.fork} (h : BlockState config t) : VersionsFit config t :=
  h.versions _ (getPreviousEpoch_le t) (UInt64.le_refl _)

theorem activeSum_kept {s t : BeaconState Preset.mainnet f.fork} (kept : ParentKept s t) :
    activeSum t.validators.data.toList (getCurrentEpoch s) = activeSum s.validators.data.toList (getCurrentEpoch s) := by
  unfold activeSum
  congr 1
  apply List.ext_getElem
  · simp [kept.request.size]
  · intro i one two
    simp only [List.length_map, Array.length_toList] at one two
    have effective := kept.request.effective i
    have active := kept.request.active _ (UInt64.le_refl _) i
    simp only [effectiveAt, isActiveAt, Array.getElem?_eq_getElem one, Array.getElem?_eq_getElem two, Option.map_some,
      Option.getD_some, Option.any_some] at effective active
    simp only [List.getElem_map, Array.getElem_toList, active, effective]

theorem next_le_fixed {s : BeaconState Preset.mainnet f.fork} (small : s.slot.toNat + 8192 < 2 ^ 64) :
    getCurrentEpoch s + 1 ≤ activityFixedEpoch s := by
  have now : (getCurrentEpoch s).toNat = s.slot.toNat / 32 := getCurrentEpoch_toNat s
  have ahead : Preset.mainnet.MAX_SEED_LOOKAHEAD.toNat = 4 := rfl
  have one : (1 : UInt64).toNat = 1 := rfl
  rw [UInt64.le_iff_toNat_le, activityFixedEpoch, UInt64.toNat_ofNat', UInt64.toNat_add, one, ahead]
  omega

theorem RegistryFits.kept {s t : BeaconState Preset.mainnet f.fork} (h : RegistryFits s) (kept : ParentKept s t)
    (small : s.slot.toNat + 8192 < 2 ^ 64) : RegistryFits t := by
  have now : getCurrentEpoch t = getCurrentEpoch s := kept.request.epoch_eq
  have before : getPreviousEpoch t = getPreviousEpoch s := by simp only [getPreviousEpoch, now]
  have epochs : ∀ relative, epochOf t relative = epochOf s relative := by
    intro relative; cases relative <;> simp only [epochOf, now, before]
  have fixed : ∀ relative, epochOf s relative ≤ activityFixedEpoch s := by
    intro relative
    cases relative with
    | Previous => exact UInt64.le_trans (getPreviousEpoch_le s) (getCurrentEpoch_le_fixed s)
    | Current => exact getCurrentEpoch_le_fixed s
    | Next => exact next_le_fixed small
  refine ⟨?_, fun relative => ?_, ?_⟩
  · have := h.registry
    unfold BeaconState.RegistryWithinLimit at this ⊢
    rw [kept.request.size]
    exact this
  · have same := kept.active.2.getActiveValidatorIndices_eq (fixed relative)
    rw [epochs]
    exact ⟨by rw [same]; exact (h.active relative).some, by rw [same]; exact (h.active relative).few⟩
  · rw [now, activeSum_kept kept]
    exact h.total

theorem VotesFit.kept {s t : BeaconState Preset.mainnet f.fork} (h : VotesFit config s) (kept : RequestStep s t) :
    VotesFit config t := by
  refine ⟨by rw [kept.slot]; exact h.slot, by rw [kept.epoch_eq]; exact h.schedule, fun x member => ?_, ?_⟩
  · obtain ⟨i, inside, rfl⟩ := Array.mem_iff_getElem.mp member
    have inside' : i < s.validators.data.size := by rw [← kept.size]; exact inside
    have effective := kept.effective i
    simp only [effectiveAt, Array.getElem?_eq_getElem inside, Array.getElem?_eq_getElem inside', Option.map_some,
      Option.getD_some] at effective
    rw [effective]
    exact h.capped _ (Array.getElem_mem inside')
  · rw [effectiveBalanceSum_step kept]
    exact h.total

/-- A step that keeps the registry as `ParentKept` says, with the other fields one by one. -/
theorem BlockState.step {s t : BeaconState Preset.mainnet f.fork} (h : BlockState config s) (kept : ParentKept s t)
    (forks : t.forkVersions = s.forkVersions) (committee : t.currentSyncCommittee = s.currentSyncCommittee)
    (shaped : RegistryShaped t f.altair) (queues : ∀ electra, QueuesFit t electra) (partials : PartialsHaveAddress t)
    (pending : PendingFits t f.electra) (deposits : DepositsEnded t) : BlockState config t where
  votes := h.votes.kept kept.request
  registry := h.registry.kept kept h.votes.slot
  shaped := shaped
  versions := by
    have := h.versions
    unfold Signatures.VersionsOk at this ⊢
    rw [getPreviousEpoch, kept.request.epoch_eq, forks]
    exact this
  blobs := by rw [kept.request.epoch_eq]; exact h.blobs
  queues := queues
  partials := partials
  pending := pending
  deposits := deposits
  syncKeys := by rw [committee]; exact h.syncKeys

/-- The payload of the parent keeps the addresses of the queued withdrawals. -/
theorem partials_parentPayload {s t : BeaconState Preset.mainnet f.fork} {gloas : .glamsterdam ≤ f.fork}
    {body : BeaconBlockBody Preset.mainnet f.fork}
    (ok : processParentExecutionPayload config .bls s gloas body = .ok t) (held : PartialsHaveAddress s) :
    PartialsHaveAddress t := by
  have step := CompoundStep.parentPayload ok
  have kept := parentKept ok
  have stays : ∀ i, Operations.Addressed s i → Operations.Addressed t i :=
    processParentExecutionPayload_step_of (fun a b => ∀ i, Operations.Addressed a i → Operations.Addressed b i)
      (fun _ _ => id) (fun one two i held => two i (one i held))
      (fun _ same i held => by unfold Operations.Addressed at held ⊢; rw [same]; exact held)
      (fun ok => (Operations.AddressStep.withdrawalRequest ok).stays)
      (fun ok => (Operations.AddressStep.consolidationRequest ok).stays) ok
  intro electra entry member x found
  have at_ : t.validators.data[entry.validatorIndex.toNat]? = some x := getValidator_eq_ok_iff.mp found
  rcases step.queue electra electra entry member with old | ⟨y, there, compounding⟩
  · have small : entry.validatorIndex.toNat < s.validators.data.size := by
      rw [← kept.request.size]; exact (Array.getElem?_eq_some_iff.mp at_).1
    have before : s.validators.data[entry.validatorIndex.toNat]? = some s.validators.data[entry.validatorIndex.toNat] :=
      Array.getElem?_eq_getElem small
    obtain ⟨y, there, named⟩ := stays _ ⟨_, before, held electra entry old _ (getValidator_eq_ok_iff.mpr before)⟩
    rw [at_] at there
    cases there
    exact named
  · rw [at_] at there
    cases there
    simp only [hasExecutionWithdrawalCredential, compounding, Bool.or_true]

end LeanLh.Refines
