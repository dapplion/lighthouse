module

public import LeanLh.Refines.Registry.Basics

/-!
# Registry: one validator written

`Written t t' i x y` says that `t'` is `t` with the validator `x` at `i` replaced by `y`, and that the caches do
not see the difference: `y` has the key, the effective balance and the activation epoch of `x`, and it is active
in the same epochs up to the next one. Then each cache that is right for `t` is right for `t'`.
-/

@[expose] public section

namespace LeanLh.Refines.Registry

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry

variable {f : Live} {fork : Base.Fork} {t t' : BeaconState Preset.mainnet fork} {i : Nat} {x y : Validator}

structure Written (t t' : BeaconState Preset.mainnet fork) (i : Nat) (x y : Validator) : Prop where
  found : t.validators.data.toList[i]? = some x
  validators : t'.validators.data.toList = t.validators.data.toList.set i y
  slot : t'.slot = t.slot
  mixes : t'.randaoMixes = t.randaoMixes
  pubkey : y.pubkey = x.pubkey
  balance : y.effectiveBalance = x.effectiveBalance
  activation : y.activationEpoch = x.activationEpoch
  active : ∀ epoch : Epoch, epoch.toNat ≤ (getCurrentEpoch t).toNat + 1 → isActiveValidator y epoch = isActiveValidator x epoch

theorem map_set_same {α β : Type} {xs : List α} {i : Nat} {x y : α} (g : α → β) (found : xs[i]? = some x)
    (same : g y = g x) : (xs.set i y).map g = xs.map g := by
  rw [List.map_set, same]
  refine List.ext_getElem? fun j => ?_
  rw [List.getElem?_set]
  split
  · rename_i e
    subst e
    split
    · simp [found]
    · rename_i out
      have := (List.getElem?_eq_some_iff.mp found).1
      simp at out; omega
  · rfl

/-- The shuffle of an epoch reads the mixes and the active validators only. -/
theorem committees_congr {t t' : BeaconState Preset.mainnet fork} (epochs : getCurrentEpoch t' = getCurrentEpoch t)
    (mixes : t'.randaoMixes = t.randaoMixes) (kept : ActiveKept (getCurrentEpoch t + 1) t t') {c}
    (good : CommitteesOk t c) : CommitteesOk t' c := by
  intro epoch cached
  obtain ⟨ahead, value⟩ := good epoch cached
  refine ⟨by simpa only [NotAhead, epochs] using ahead, fun recent => ?_⟩
  rw [show getPreviousEpoch t' = getPreviousEpoch t by simp only [getPreviousEpoch, epochs]] at recent
  have near : u64 epoch ≤ getCurrentEpoch t + 1 := by
    rw [UInt64.le_iff_toNat_le, next_toNat]; exact ahead
  have seed : getSeed t' (u64 epoch) DOMAIN_BEACON_ATTESTER = getSeed t (u64 epoch) DOMAIN_BEACON_ATTESTER :=
    getSeed_eq_of_mix _ fun shifted _ => by rw [mixes]
  have shuffle : attesterShuffle t' (u64 epoch) = attesterShuffle t (u64 epoch) := by
    unfold attesterShuffle
    rw [seed, kept.getActiveValidatorIndicesChecked_eq near]
  have count : getCommitteeCountPerSlot t' (u64 epoch) = getCommitteeCountPerSlot t (u64 epoch) := by
    unfold getCommitteeCountPerSlot
    rw [kept.getActiveValidatorIndices_eq near]
  rw [shuffle, count]
  exact value recent

namespace Written

variable (h : Written t t' i x y)
include h

theorem epoch : getCurrentEpoch t' = getCurrentEpoch t := by simp only [getCurrentEpoch, h.slot]

theorem previous : getPreviousEpoch t' = getPreviousEpoch t := by simp only [getPreviousEpoch, h.epoch]

theorem map_same {β : Type} (g : Validator → β) (same : g y = g x) :
    t'.validators.data.toList.map g = t.validators.data.toList.map g := by
  rw [h.validators]; exact map_set_same g h.found same

theorem size : t'.validators.data.size = t.validators.data.size := by
  have := congrArg List.length h.validators
  simpa using this

/-- A property that both validators share is the same at each index. -/
theorem read_same {β : Type} (g : Validator → β) (same : g y = g x) (j : Nat) :
    (t'.validators.data[j]?).map g = (t.validators.data[j]?).map g := by
  have := congrArg (fun l : List β => l[j]?) (h.map_same g same)
  simpa using this

theorem activeSum_eq (epoch : Epoch) (near : epoch.toNat ≤ (getCurrentEpoch t).toNat + 1) :
    activeSum t'.validators.data.toList epoch = activeSum t.validators.data.toList epoch := by
  unfold activeSum
  rw [h.map_same _ (by simp only [h.active epoch near, h.balance])]

theorem flagSum_eq (slashed : y.slashed = x.slashed) (flags : List ParticipationFlags) (epoch : Epoch) (flag : UInt64)
    (near : epoch.toNat ≤ (getCurrentEpoch t).toNat + 1) :
    flagSum t'.validators.data.toList flags epoch flag = flagSum t.validators.data.toList flags epoch flag := by
  have key : ∀ vs : List Validator, flagSum vs flags epoch flag =
      (((vs.map fun v => (isActiveValidator v epoch && !v.slashed, v.effectiveBalance.toNat)).zip flags).map
        fun (v, p) => if v.1 && hasFlag p flag then v.2 else 0).sum := by
    intro vs
    unfold flagSum
    rw [List.zip_map_left, List.map_map]
    rfl
  rw [key, key, h.map_same _ (by simp only [h.active epoch near, h.balance, slashed])]

theorem kept : ActiveKept (getCurrentEpoch t + 1) t t' := by
  intro epoch near position
  have near : epoch.toNat ≤ (getCurrentEpoch t).toNat + 1 := by
    rw [← next_toNat]; exact UInt64.le_iff_toNat_le.mp near
  have := h.read_same (fun v => isActiveValidator v epoch) (h.active epoch near) position
  unfold isActiveAt
  cases a : t'.validators.data[position]? <;> cases b : t.validators.data[position]? <;> simp_all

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

theorem pubkeys {c} (good : PubkeysOk t c) : PubkeysOk t' c := by
  refine ⟨by rw [h.size]; exact good.1, fun key index => ?_⟩
  rw [h.read_same (·.pubkey) h.pubkey]
  exact good.2 key index

theorem slashed {c} (good : SlashedOk t c) (header : t'.latestBlockHeader = t.latestBlockHeader)
    (same : y.slashed = x.slashed) : SlashedOk t' c := by
  intro slot cached here index
  rw [h.read_same (·.slashed) same]
  exact good slot cached (by rw [here, header]) index

theorem progressive {altair c} (good : ProgressiveOk t altair c)
    (previousFlags : t'.previousEpochParticipation altair = t.previousEpochParticipation altair)
    (currentFlags : t'.currentEpochParticipation altair = t.currentEpochParticipation altair)
    (same : y.slashed = x.slashed) : ProgressiveOk t' altair c := by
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
  · rw [h.flagSum_eq same _ _ _ before]; exact one flag inside
  · rw [h.flagSum_eq same _ _ _ near]; exact two flag inside

theorem epochCache {c} (good : EpochCacheOk t c) : EpochCacheOk t' c := by
  intro inner cached
  obtain ⟨ahead, value⟩ := good inner cached
  refine ⟨h.notAhead.mpr ahead, fun inUse => ?_⟩
  have inUse := h.cacheEpoch.mp inUse
  obtain ⟨increment, short, balances, perIncrement, reward, rewards⟩ := value inUse
  refine ⟨increment, by rw [h.size]; exact short, fun j v' at_ => ?_, perIncrement, ?_, rewards⟩
  · have same := h.read_same (fun v => (v.effectiveBalance, v.activationEpoch)) (by simp only [h.balance, h.activation]) j
    rw [at_] at same
    cases old : t.validators.data[j]? with
    | none => rw [old] at same; cases same
    | some v =>
      rw [old] at same
      simp only [Option.map_some, Option.some.injEq, Prod.mk.injEq] at same
      rw [same.1, same.2]
      exact balances j v old
  · rw [h.activeSum_eq _ (h.near_of_cacheEpoch inUse)]; exact reward

/-- The shape of the registry stays, when the lists beside the validators stay. -/
theorem shaped {altair} (good : RegistryShaped t altair) (balances : t'.balances.data.size = t.balances.data.size)
    (previousFlags : t'.previousEpochParticipation altair = t.previousEpochParticipation altair)
    (currentFlags : t'.currentEpochParticipation altair = t.currentEpochParticipation altair)
    (scores : t'.inactivityScores altair = t.inactivityScores altair) : RegistryShaped t' altair := by
  have activeSame : ∀ (epoch : Epoch), epoch.toNat ≤ (getCurrentEpoch t).toNat + 1 → ∀ (j : Nat) v',
      t'.validators.data[j]? = some v' → ∃ v, t.validators.data[j]? = some v ∧
        isActiveValidator v' epoch = isActiveValidator v epoch := by
    intro epoch near j v' at_
    have same := h.read_same (fun v => isActiveValidator v epoch) (h.active epoch near) j
    rw [at_] at same
    cases old : t.validators.data[j]? with
    | none => rw [old] at same; cases same
    | some v => rw [old] at same; exact ⟨v, rfl, by simpa using same⟩
  refine ⟨by rw [balances, h.size, good.balances], by rw [previousFlags, h.size, good.previous],
    by rw [currentFlags, h.size, good.current], by rw [scores, h.size, good.scores],
    by rw [h.map_same (·.pubkey) h.pubkey]; exact good.keys, ⟨fun j v' p at_ flag some => ?_, fun j v' p at_ flag some => ?_⟩⟩
  · rw [currentFlags] at flag
    obtain ⟨v, old, same⟩ := activeSame (getCurrentEpoch t) (by omega) j v' at_
    rw [h.epoch, same]
    exact good.flags.current j v p old flag some
  · rw [previousFlags] at flag
    obtain ⟨v, old, same⟩ := activeSame (getPreviousEpoch t) (by have := getPreviousEpoch_toNat t; omega) j v' at_
    rw [h.previous, same]
    exact good.flags.previous j v p old flag some

end Written

end LeanLh.Refines.Registry
