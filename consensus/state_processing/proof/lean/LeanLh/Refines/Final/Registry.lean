module

public import LeanLh.Refines.Committees.Basics
public import LeanLh.Spec.LookaheadKept
public import LeanLh.Spec.EffectiveFitsWalk
public import LeanLh.Spec.TransitionFirst

/-!
# Every state of a chain has a registry that Lighthouse can shuffle

Lighthouse builds the committees of three epochs, and returns an error for an epoch with no active validator.
The proposer lookahead names an active validator of the current epoch and of the next one. For the previous
epoch `PreviousActive` says it: when an epoch ends, the current epoch becomes the previous one, and no later step
changes who was active in it.
-/

@[expose] public section

namespace LeanLh.Refines

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.Spec

variable {fork post : Base.Fork} {config : Config} {checks : SignatureChecks}

/-- Some validator is active in an epoch. -/
def SomeActive (t : BeaconState Preset.mainnet fork) (epoch : Epoch) : Prop :=
  ∃ index : ValidatorIndex, isActiveAt t epoch index.toNat = true

/-- Some validator was active in the previous epoch. -/
def PreviousActive (t : BeaconState Preset.mainnet fork) : Prop := SomeActive t (getPreviousEpoch t)

theorem SomeActive.of_kept {t : BeaconState Preset.mainnet fork} {t' : BeaconState Preset.mainnet post}
    {epoch bound : Epoch} (h : SomeActive t epoch) (kept : ActiveKept bound t t') (early : epoch ≤ bound) :
    SomeActive t' epoch := by
  obtain ⟨index, active⟩ := h
  exact ⟨index, by rw [kept epoch early]; exact active⟩

theorem getPreviousEpoch_le_fixed (t : BeaconState Preset.mainnet fork) : getPreviousEpoch t ≤ activityFixedEpoch t := by
  have := UInt64.le_iff_toNat_le.mp (getCurrentEpoch_le_activityFixedEpoch t)
  rw [UInt64.le_iff_toNat_le, EthLib.Consensus.getPreviousEpoch_toNat]
  omega

/-- The lookahead names an active validator of the current epoch, and of the next one. -/
theorem someActive_of_lookahead {t : BeaconState Preset.mainnet fork} (held : LookaheadActive t) (fulu : .fusaka ≤ fork)
    {epoch : Epoch} (near : epoch.toNat = (getCurrentEpoch t).toNat ∨ epoch.toNat = (getCurrentEpoch t).toNat + 1) :
    SomeActive t epoch := by
  rcases near with now | next
  · exact ⟨_, held fulu 0 (by decide) epoch (by rw [now]; rfl)⟩
  · exact ⟨_, held fulu 32 (by decide) epoch (by rw [next]; rfl)⟩

/-! ## The steps of a chain keep it -/

theorem PreviousActive.of_same {t : BeaconState Preset.mainnet fork} {t' : BeaconState Preset.mainnet post}
    (held : PreviousActive t) (slot : t'.slot = t.slot) (kept : ActiveKept (activityFixedEpoch t) t t') :
    PreviousActive t' := by
  have same : getPreviousEpoch t' = getPreviousEpoch t := by
    simp only [getPreviousEpoch, getCurrentEpoch, slot]
  unfold PreviousActive
  rw [same]
  exact SomeActive.of_kept held kept (getPreviousEpoch_le_fixed t)

theorem previousActive_processBlock {engine : ExecutionEngine Preset.mainnet fork} {t d : BeaconState Preset.mainnet fork}
    {block : BeaconBlock Preset.mainnet fork} (computed : processBlock config checks engine t block = .ok d)
    (held : PreviousActive t) : PreviousActive d :=
  held.of_same (frame_processBlock computed).slot (activeKept_processBlock computed)

/-- After a slot that ends an epoch, the lookahead gives it. -/
theorem previousActive_advanceSlot_of {t d : BeaconState Preset.mainnet fork} (fulu : .fusaka ≤ fork)
    (computed : advanceSlot config checks t = .ok d) (look : LookaheadActive t)
    (held : (getCurrentEpoch d).toNat = (getCurrentEpoch t).toNat → PreviousActive t) : PreviousActive d := by
  have kept := activeKept_advanceSlot computed
  have next := advanceSlot_slot computed
  have now : (getCurrentEpoch t).toNat = t.slot.toNat / 32 := getCurrentEpoch_toNat t
  have later : (getCurrentEpoch d).toNat = d.slot.toNat / 32 := getCurrentEpoch_toNat d
  have before := EthLib.Consensus.getPreviousEpoch_toNat t
  have after := EthLib.Consensus.getPreviousEpoch_toNat d
  by_cases inside : (getCurrentEpoch d).toNat = (getCurrentEpoch t).toNat
  · have same : getPreviousEpoch d = getPreviousEpoch t := UInt64.toNat_inj.mp (by omega)
    unfold PreviousActive
    rw [same]
    exact SomeActive.of_kept (held inside) kept (getPreviousEpoch_le_fixed t)
  · have same : getPreviousEpoch d = getCurrentEpoch t := UInt64.toNat_inj.mp (by omega)
    unfold PreviousActive
    rw [same]
    exact (someActive_of_lookahead look fulu (.inl rfl)).of_kept kept (getCurrentEpoch_le_activityFixedEpoch t)

theorem previousActive_advanceSlot {t d : BeaconState Preset.mainnet fork} (fulu : .fusaka ≤ fork)
    (computed : advanceSlot config checks t = .ok d) (look : LookaheadActive t) (held : PreviousActive t) :
    PreviousActive d :=
  previousActive_advanceSlot_of fulu computed look fun _ => held

theorem previousActive_processUpgrades {forked after : ForkedBeaconState Preset.mainnet}
    (computed : processUpgrades config checks forked = .ok after) (held : PreviousActive forked.state) :
    PreviousActive after.state := by
  refine processUpgrades_induction (property := fun x => PreviousActive x.state) ?_ held computed
  intro pre next held stepOk
  exact held.of_same (upgradeFrame_upgradeNext stepOk).slot (activeKept_upgradeNext stepOk)

theorem previousActive_advanceSlotsAcross :
    ∀ {count : Nat} {forked after : ForkedBeaconState Preset.mainnet},
      advanceSlotsAcross config checks count forked = .ok after → .fusaka ≤ forked.fork →
      LookaheadActive forked.state → PreviousActive forked.state → PreviousActive after.state
  | 0, forked, after, computed, _, _, held => by
    simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at computed
    exact computed ▸ held
  | count + 1, forked, after, computed, fulu, look, held => by
    simp only [advanceSlotsAcross, bind_ok_iff] at computed
    obtain ⟨next, nextOk, rest⟩ := computed
    have one : advanceSlotsAcross config checks 1 forked = .ok next := by
      simp only [advanceSlotsAcross, bind_ok_iff]
      exact ⟨next, nextOk, rfl⟩
    obtain ⟨advanced, advancedOk, upgraded⟩ := bind_ok_iff.mp nextOk
    exact previousActive_advanceSlotsAcross rest (Nat.le_trans fulu (advanceSlotsAcross_fork_le one))
      (advanceSlotsAcross_lookaheadActive one look)
      (previousActive_processUpgrades upgraded (previousActive_advanceSlot fulu advancedOk look held))

/-! ## What the caches need -/

theorem getActiveValidatorIndices_length_le (t : BeaconState Preset.mainnet fork) (epoch : Epoch) :
    (getActiveValidatorIndices t epoch).length ≤ t.validators.data.size := by
  unfold getActiveValidatorIndices
  refine Nat.le_trans (List.length_filterMap_le _ _) ?_
  simp

theorem activeSum_le (validators : List Validator) (epoch : Epoch) :
    activeSum validators epoch ≤ (validators.map (·.effectiveBalance.toNat)).sum := by
  unfold activeSum
  induction validators with
  | nil => simp
  | cons v rest ih =>
    simp only [List.map_cons, List.sum_cons]
    split <;> omega

/-- The caches can be built for every state of a chain with at most `2^24` validators. -/
theorem registryFits_of {t : BeaconState Preset.mainnet fork} (fulu : .fusaka ≤ fork) (look : LookaheadActive t)
    (previous : PreviousActive t) (effective : EffectiveFits t) (few : t.validators.data.size ≤ 2 ^ 24) :
    RegistryFits t where
  registry := Nat.le_trans few (by decide)
  active relative := by
    have counted := getActiveValidatorIndices_length_le t (epochOf t relative)
    refine ⟨?_, by omega⟩
    have some : SomeActive t (epochOf t relative) := by
      cases relative with
      | Previous => exact previous
      | Current => exact someActive_of_lookahead look fulu (.inl rfl)
      | Next =>
        refine someActive_of_lookahead look fulu (.inr ?_)
        have small : (getCurrentEpoch t).toNat = t.slot.toNat / 32 := getCurrentEpoch_toNat t
        have := t.slot.toNat_lt
        simp only [epochOf, UInt64.toNat_add, UInt64.toNat_one]
        omega
    obtain ⟨index, active⟩ := some
    exact List.length_pos_of_mem (mem_getActiveValidatorIndices_of_isActiveAt active)
  total := by
    refine Nat.lt_of_le_of_lt (activeSum_le _ _) ?_
    have := effective
    unfold EffectiveFits at this
    have same : effectiveBalanceSum t = (t.validators.data.toList.map (·.effectiveBalance.toNat)).sum := by
      simp [effectiveBalanceSum, ← Array.sum_toList]
    omega

end LeanLh.Refines
