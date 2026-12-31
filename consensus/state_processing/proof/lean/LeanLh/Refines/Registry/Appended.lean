module

public import LeanLh.Refines.Registry.Written

/-!
# A new validator at the end of the registry

It is not active, not slashed and has no exit. So no sum changes, and each cache stays right. `flags` adds that the
lists beside the validators get their entry too.
-/

@[expose] public section

namespace LeanLh.Refines.Registry

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs lean_entry

variable {fork : Fork} {t t' : BeaconState Preset.mainnet fork} {y : Validator}

/-- `t'` is `t` with a new validator that is not active. -/
structure Appended (t t' : BeaconState Preset.mainnet fork) (y : Validator) : Prop where
  validators : t'.validators.data.toList = t.validators.data.toList ++ [y]
  slot : t'.slot = t.slot
  mixes : t'.randaoMixes = t.randaoMixes
  activation : y.activationEpoch = FAR_FUTURE_EPOCH
  exit : y.exitEpoch = FAR_FUTURE_EPOCH
  slashed : y.slashed = false

namespace Appended

variable (h : Appended t t' y)
include h

theorem epoch : getCurrentEpoch t' = getCurrentEpoch t := by simp only [getCurrentEpoch, h.slot]

theorem previous : getPreviousEpoch t' = getPreviousEpoch t := by simp only [getPreviousEpoch, h.epoch]

theorem size : t'.validators.data.size = t.validators.data.size + 1 := by
  have := congrArg List.length h.validators
  simpa using this

theorem last : t'.validators.data[t.validators.data.size]? = some y := by
  rw [← Array.getElem?_toList, h.validators]
  simp

theorem old {j : Nat} (inside : j < t.validators.data.size) : t'.validators.data[j]? = t.validators.data[j]? := by
  rw [← Array.getElem?_toList, h.validators, List.getElem?_append_left (by simpa using inside), Array.getElem?_toList]

theorem before_far {epoch : Epoch} (near : epoch.toNat ≤ (getCurrentEpoch t).toNat + 1) : epoch < y.activationEpoch := by
  rw [h.activation, UInt64.lt_iff_toNat_lt]
  have := getCurrentEpoch_lt t
  show _ < 2 ^ 64 - 1
  omega

theorem inactive {epoch : Epoch} (near : epoch.toNat ≤ (getCurrentEpoch t).toNat + 1) :
    isActiveValidator y epoch = false := by
  have := h.before_far near
  show (decide (y.activationEpoch ≤ epoch) && decide (epoch < y.exitEpoch)) = false
  rw [decide_eq_false (UInt64.not_le.mpr this), Bool.false_and]

theorem activeSum_eq (epoch : Epoch) (near : epoch.toNat ≤ (getCurrentEpoch t).toNat + 1) :
    activeSum t'.validators.data.toList epoch = activeSum t.validators.data.toList epoch := by
  unfold activeSum
  rw [h.validators]
  simp [h.inactive near]

theorem flagSum_eq (flags : List ParticipationFlags) (last : ParticipationFlags) (size : flags.length = t.validators.data.size)
    (epoch : Epoch) (flag : UInt64) (near : epoch.toNat ≤ (getCurrentEpoch t).toNat + 1) :
    flagSum t'.validators.data.toList (flags ++ [last]) epoch flag = flagSum t.validators.data.toList flags epoch flag := by
  unfold flagSum
  rw [h.validators, List.zip_append (by simpa using size.symm)]
  simp [h.inactive near]

theorem kept : ActiveKept (getCurrentEpoch t + 1) t t' := by
  intro epoch near position
  have near : epoch.toNat ≤ (getCurrentEpoch t).toNat + 1 := by
    rw [← next_toNat]; exact UInt64.le_iff_toNat_le.mp near
  unfold isActiveAt
  by_cases inside : position < t.validators.data.size
  · rw [h.old inside]
  · by_cases at_ : position = t.validators.data.size
    · rw [at_, h.last, Array.getElem?_eq_none (Nat.le_refl _)]
      exact h.inactive near
    · rw [Array.getElem?_eq_none (by rw [h.size]; omega), Array.getElem?_eq_none (by omega)]

theorem notAhead {epoch : Epoch} : NotAhead t' epoch ↔ NotAhead t epoch := by simp only [NotAhead, h.epoch]

theorem cacheEpoch {epoch : Epoch} : CacheEpoch t' epoch ↔ CacheEpoch t epoch := by simp only [CacheEpoch, h.epoch]

theorem near_of_cacheEpoch {epoch : Epoch} (c : CacheEpoch t epoch) : epoch.toNat ≤ (getCurrentEpoch t).toNat + 1 := by
  rcases c with c | c <;> omega

theorem total {c} (good : TotalOk t c) : TotalOk t' c := by
  intro epoch balance cached
  obtain ⟨ahead, value⟩ := good epoch balance cached
  refine ⟨h.notAhead.mpr ahead, fun inUse => ?_⟩
  have inUse := h.cacheEpoch.mp inUse
  rw [h.activeSum_eq _ (h.near_of_cacheEpoch inUse)]
  exact value inUse

theorem committees {c} (good : CommitteesOk t c) : CommitteesOk t' c :=
  committees_congr h.epoch h.mixes h.kept good

theorem exits {c} (good : ExitsOk t c) : ExitsOk t' c := by
  intro built
  refine Nat.le_trans (good built) ?_
  rw [h.validators, List.filter_append, List.length_append]
  exact Nat.le_add_right _ _

theorem slashings {c} (good : SlashedOk t c) (header : t'.latestBlockHeader = t.latestBlockHeader) : SlashedOk t' c := by
  intro slot cached here index
  rw [good slot cached (by rw [here, header]) index]
  by_cases inside : index.val < t.validators.data.size
  · rw [h.old inside]
  · rw [Array.getElem?_eq_none (Nat.not_lt.mp inside)]
    by_cases at_ : index.val = t.validators.data.size
    · rw [at_, h.last]; simp [h.slashed]
    · rw [Array.getElem?_eq_none (by rw [h.size]; omega)]

theorem progressive {altair c} (good : ProgressiveOk t altair c)
    (previousSize : (t.previousEpochParticipation altair).data.size = t.validators.data.size)
    (currentSize : (t.currentEpochParticipation altair).data.size = t.validators.data.size)
    (previousFlags : (t'.previousEpochParticipation altair).data.toList = (t.previousEpochParticipation altair).data.toList ++ [0])
    (currentFlags : (t'.currentEpochParticipation altair).data.toList = (t.currentEpochParticipation altair).data.toList ++ [0]) :
    ProgressiveOk t' altair c := by
  intro inner cached
  obtain ⟨ahead, value⟩ := good inner cached
  refine ⟨h.notAhead.mpr ahead, fun inUse => ?_⟩
  have inUse := h.cacheEpoch.mp inUse
  have near := h.near_of_cacheEpoch inUse
  have before : (epochBefore (u64 inner.current_epoch)).toNat ≤ (getCurrentEpoch t).toNat + 1 := by
    unfold epochBefore
    split
    · simp
    · rename_i some
      have : 1 ≤ (u64 inner.current_epoch).toNat := Nat.pos_of_ne_zero fun zero => some (UInt64.toNat_inj.mp zero)
      rw [UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (by rw [UInt64.toNat_one]; exact this))]
      omega
  obtain ⟨one, two⟩ := value inUse
  rw [previousFlags, currentFlags]
  refine ⟨fun flag inside => ?_, fun flag inside => ?_⟩
  · rw [h.flagSum_eq _ _ (by simpa using previousSize) _ _ before]; exact one flag inside
  · rw [h.flagSum_eq _ _ (by simpa using currentSize) _ _ near]; exact two flag inside

theorem epochCache {c} (good : EpochCacheOk t c) : EpochCacheOk t' c := by
  intro inner cached
  obtain ⟨ahead, value⟩ := good inner cached
  refine ⟨h.notAhead.mpr ahead, fun inUse => ?_⟩
  have inUse := h.cacheEpoch.mp inUse
  obtain ⟨increment, short, balances, perIncrement, reward, rewards⟩ := value inUse
  refine ⟨increment, by rw [h.size]; omega, fun j v at_ => ?_, perIncrement, ?_, rewards⟩
  · by_cases inside : j < t.validators.data.size
    · rw [h.old inside] at at_; exact balances j v at_
    · have limit := (Array.getElem?_eq_some_iff.mp at_).1
      rw [h.size] at limit
      obtain rfl : j = t.validators.data.size := by omega
      rw [h.last, Option.some.injEq] at at_
      subst at_
      exact .inr ⟨short, h.before_far (h.near_of_cacheEpoch inUse)⟩
  · rw [h.activeSum_eq _ (h.near_of_cacheEpoch inUse)]; exact reward

/-- The lists beside the validators grow by one too. -/
theorem shaped {altair} (good : RegistryShaped t altair) (fresh : y.pubkey ∉ t.validators.data.toList.map (·.pubkey))
    (balances : t'.balances.data.size = t.balances.data.size + 1)
    (previousFlags : (t'.previousEpochParticipation altair).data.toList = (t.previousEpochParticipation altair).data.toList ++ [0])
    (currentFlags : (t'.currentEpochParticipation altair).data.toList = (t.currentEpochParticipation altair).data.toList ++ [0])
    (scores : (t'.inactivityScores altair).data.size = (t.inactivityScores altair).data.size + 1) :
    RegistryShaped t' altair := by
  have grown : ∀ {xs xs' : Array ParticipationFlags}, xs'.toList = xs.toList ++ [0] → xs'.size = xs.size + 1 := by
    intro xs xs' eq; simpa using congrArg List.length eq
  refine ⟨by rw [balances, h.size, good.balances], by rw [grown previousFlags, h.size, good.previous],
    by rw [grown currentFlags, h.size, good.current], by rw [scores, h.size, good.scores], ?_, ?_⟩
  · rw [h.validators, List.map_append, List.nodup_append]
    refine ⟨good.keys, by simp, fun a there b here => ?_⟩
    simp only [List.map_cons, List.map_nil, List.mem_singleton] at here
    rintro rfl
    exact fresh (here ▸ there)
  · have old : ∀ {xs xs' : Array ParticipationFlags}, xs.size = t.validators.data.size → xs'.toList = xs.toList ++ [0] →
        ∀ (j : Nat) v p, t'.validators.data[j]? = some v → xs'[j]? = some p → p ≠ 0 →
          t.validators.data[j]? = some v ∧ xs[j]? = some p := by
      intro xs xs' size eq j v p at_ flag some
      rw [← Array.getElem?_toList, eq] at flag
      by_cases inside : j < xs.size
      · rw [List.getElem?_append_left (by simpa using inside), Array.getElem?_toList] at flag
        exact ⟨by rw [← h.old (by omega)]; exact at_, flag⟩
      · rw [List.getElem?_append_right (by simpa using inside)] at flag
        rw [List.getElem?_singleton, Option.ite_none_right_eq_some] at flag
        exact absurd (Option.some.inj flag.2).symm some
    refine ⟨fun j v p at_ flag some => ?_, fun j v p at_ flag some => ?_⟩
    · obtain ⟨one, two⟩ := old good.current currentFlags j v p at_ flag some
      rw [h.epoch]; exact good.flags.current j v p one two some
    · obtain ⟨one, two⟩ := old good.previous previousFlags j v p at_ flag some
      rw [h.previous]; exact good.flags.previous j v p one two some

end Appended

end LeanLh.Refines.Registry
