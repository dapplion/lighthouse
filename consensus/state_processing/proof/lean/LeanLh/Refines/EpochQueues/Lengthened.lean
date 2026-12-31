module

public import LeanLh.Refines.EpochQueues.SwapEnd
public import LeanLh.Refines.Registry.Written

/-!
# What the caches keep after the loop

After the loop only effective balances change, and new validators come at the end of the registry. A new validator is not
active, not slashed and not on its way out. So the caches of the committees, of the exits and of the slashed validators hold.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry

variable {fork : Base.Fork}

/-- A validator without its effective balance. -/
def unstaked (x : Validator) : Validator := { x with effectiveBalance := 0 }

/-- The registry of `t'` is that of `t` with other effective balances and with new validators at the end. -/
structure Lengthened (t t' : BeaconState Preset.mainnet fork) : Prop where
  slot : t'.slot = t.slot
  mixes : t'.randaoMixes = t.randaoMixes
  header : t'.latestBlockHeader = t.latestBlockHeader
  validators : ∃ news : List Validator, t'.validators.data.toList.map unstaked = t.validators.data.toList.map unstaked ++ news ∧
    ∀ x ∈ news, x.slashed = false ∧ x.activationEpoch = FAR_FUTURE_EPOCH ∧ x.exitEpoch = FAR_FUTURE_EPOCH

theorem inactive {x : Validator} (exit : x.exitEpoch = FAR_FUTURE_EPOCH) (activation : x.activationEpoch = FAR_FUTURE_EPOCH)
    (epoch : Epoch) : isActiveValidator x epoch = false := by
  simp only [isActiveValidator, exit, activation]
  by_cases h : FAR_FUTURE_EPOCH ≤ epoch
  · have : ¬ epoch < FAR_FUTURE_EPOCH := by rw [UInt64.lt_iff_toNat_lt]; rw [UInt64.le_iff_toNat_le] at h; omega
    simp [this]
  · simp [h]

namespace Lengthened

variable {t t' : BeaconState Preset.mainnet fork} (h : Lengthened t t')
include h

theorem epoch : getCurrentEpoch t' = getCurrentEpoch t := by simp only [getCurrentEpoch, h.slot]

theorem previous : getPreviousEpoch t' = getPreviousEpoch t := by simp only [getPreviousEpoch, h.epoch]

theorem notAhead {epoch : Epoch} : NotAhead t' epoch ↔ NotAhead t epoch := by simp only [NotAhead, h.epoch]

/-- A property that no new validator has, and that does not read the effective balance, holds at the same places. -/
theorem at_place (p : Validator → Bool) (blind : ∀ x, p (unstaked x) = p x)
    (new : ∀ x : Validator, x.slashed = false → x.activationEpoch = FAR_FUTURE_EPOCH → x.exitEpoch = FAR_FUTURE_EPOCH → p x = false) (i : Nat) :
    ((t'.validators.data[i]?).map p).getD false = ((t.validators.data[i]?).map p).getD false := by
  obtain ⟨news, same, fresh⟩ := h.validators
  have read : ∀ xs : Array Validator, ((xs[i]?).map p) = ((xs.toList.map unstaked)[i]?).map p := fun xs => by
    rw [List.getElem?_map, Option.map_map, Array.getElem?_toList]
    congr 1
    funext x
    exact (blind x).symm
  rw [read, read, same]
  by_cases old : i < (t.validators.data.toList.map unstaked).length
  · rw [List.getElem?_append_left old]
  · rw [List.getElem?_append_right (by omega), List.getElem?_eq_none (l := t.validators.data.toList.map unstaked) (by omega)]
    cases found : news[i - (t.validators.data.toList.map unstaked).length]? with
    | none => rfl
    | some x =>
      obtain ⟨a, b, c⟩ := fresh x (List.mem_of_getElem? found)
      simp [new x a b c]

theorem kept (bound : Epoch) : ActiveKept bound t t' := fun epoch _ position =>
  h.at_place (isActiveValidator · epoch) (fun _ => rfl) (fun _ _ activation exit => inactive exit activation epoch) position

theorem committees {c} (good : CommitteesOk t c) : CommitteesOk t' c := by
  intro epoch cached
  obtain ⟨ahead, value⟩ := good epoch cached
  refine ⟨h.notAhead.mpr ahead, fun recent => ?_⟩
  rw [h.previous] at recent
  have near : StateAbs.u64 epoch ≤ StateAbs.u64 epoch := UInt64.le_refl _
  have seed : getSeed t' (StateAbs.u64 epoch) DOMAIN_BEACON_ATTESTER = getSeed t (StateAbs.u64 epoch) DOMAIN_BEACON_ATTESTER :=
    getSeed_eq_of_mix _ fun shifted _ => by rw [h.mixes]
  have shuffle : attesterShuffle t' (StateAbs.u64 epoch) = attesterShuffle t (StateAbs.u64 epoch) := by
    unfold attesterShuffle
    rw [seed, (h.kept _).getActiveValidatorIndicesChecked_eq near]
  have count : getCommitteeCountPerSlot t' (StateAbs.u64 epoch) = getCommitteeCountPerSlot t (StateAbs.u64 epoch) := by
    unfold getCommitteeCountPerSlot
    rw [(h.kept _).getActiveValidatorIndices_eq near]
  rw [shuffle, count]
  exact value recent

theorem slashed {c} (good : SlashedOk t c) : SlashedOk t' c := by
  intro slot cached here index
  rw [good slot cached (by rw [here, h.header]) index]
  have same := h.at_place (·.slashed) (fun _ => rfl) (fun _ slashed _ _ => slashed) index.val
  cases a : t'.validators.data[index.val]? <;> cases b : t.validators.data[index.val]? <;> simp_all

theorem exits {c} (good : ExitsOk t c) : ExitsOk t' c := by
  intro ready
  refine (good ready).trans (Nat.le_of_eq ?_)
  obtain ⟨news, same, fresh⟩ := h.validators
  have count : ∀ xs : List Validator, (xs.filter fun v => v.exitEpoch != FAR_FUTURE_EPOCH).length =
      ((xs.map unstaked).filter fun v => v.exitEpoch != FAR_FUTURE_EPOCH).length := fun xs => by
    rw [List.filter_map, List.length_map]; rfl
  rw [count t.validators.data.toList, count t'.validators.data.toList, same, List.filter_append, List.filter_eq_nil_iff (l := news).mpr fun x member => by simp [(fresh x member).2.2]]
  simp

end Lengthened

end LeanLh.Refines
