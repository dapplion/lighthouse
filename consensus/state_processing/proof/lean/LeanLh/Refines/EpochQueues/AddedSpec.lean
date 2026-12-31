module

public import LeanLh.Refines.EpochQueues.NewValidator

/-!
# A new validator in the spec

`addValidatorToRegistry` of the spec gives the state that `add_validator_to_registry` writes.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open lean_entry LeanLh.StateAbs View

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem abs_added (v : View f) (vs bs ps cs ss cache) :
    ({ v with
      validators := vs, balances := bs, previous_epoch_participation := ps, current_epoch_participation := cs,
      inactivity_scores := ss, pubkey_cache := cache } : View f).abs =
    { v.abs with
      validators := .ofForkList (vals validator vs), balances := vals u64 bs
      previousEpochParticipation := fun _ => vals participation ps
      currentEpochParticipation := fun _ => vals participation cs
      inactivityScores := fun _ => vals u64 ss } := by cases f <;> rfl

theorem setOrAppendList_end {fork switch : Base.Fork} {α : Type} {limit : Nat} (list ys : ForkList switch fork α limit none)
    {index : UInt64} (last : index.toNat = list.data.size) (value : α) (grown : ys.data = list.data.push value) :
    setOrAppendList list index value = .ok ys := by
  have fits : fork < switch → list.data.size + 1 ≤ limit := fun before => by
    have := ys.size_le before; rwa [grown, Array.size_push] at this
  rw [setOrAppendList, ite_eq_left last, appendWithinLimit, dite_eq_left (withinBound_forkLimit_none fits)]
  exact congrArg _ (forkList_ext grown.symm)

theorem setOrAppendRooted_end {fork switch : Base.Fork} {α : Type} [SszType α] {limit : Nat}
    (list ys : RootedForkList switch fork α limit none) {index : UInt64} (last : index.toNat = list.data.size) (value : α)
    (grown : ys.data = list.data.push value) : setOrAppendRooted list index value = .ok ys := by
  have fits : fork < switch → list.data.size + 1 ≤ limit := fun before => by
    have := ys.size_le before; rwa [grown, Array.size_push] at this
  rw [setOrAppendRooted, ite_eq_left last, dite_eq_left (withinBound_forkLimit_none fits)]
  exact congrArg _ (RootedForkList.ext grown.symm)

theorem addValidatorToRegistry_added {v w : View f} {x : types.validator.validator.Validator} {amount : U64}
    (aligned : Aligned v) (room : v.validators.vals.length < 1099511627776) (added : Added v w x amount) {key : Key}
    {credentials : alloy_primitives.bits.fixed.FixedBytes 32#usize}
    (value : validator x = validatorOfDeposit Preset.mainnet f.fork (pubkey key) (root credentials) (u64 amount)) :
    addValidatorToRegistry v.abs (pubkey key) (root credentials) (u64 amount) = .ok w.abs := by
  obtain ⟨⟨vs, bs, ps, cs, ss, cache, rfl⟩, e1, e2, e3, e4, e5⟩ := added
  dsimp only at e1 e2 e3 e4 e5
  have small : v.validators.vals.length < 2 ^ 64 := by omega
  have size : v.abs.validators.data.size = v.validators.vals.length := by simp
  have index : getIndexForNewValidator v.abs = .ok v.validators.vals.length.toUInt64 := by
    exact getIndexForNewValidator_ok_iff.mpr ⟨by rw [size]; exact small, by rw [size]; exact toNat_toUInt64 small⟩
  have value64 : v.validators.vals.length.toUInt64.toNat = v.validators.vals.length := toNat_toUInt64 small
  refine Eq.trans ?_ (congrArg Except.ok (abs_added v vs bs ps cs ss cache).symm)
  simp only [addValidatorToRegistry, LeanLh.Spec.getValidatorFromDeposit_eq LeanLh.Spec.increment_ne_zero, f.altair', ↓reduceDIte,
    addValidatorToRegistryAltair, index, liftAccessor, liftArith, Except.mapError,
    Bind.bind, Except.bind]
  rw [setOrAppendRooted_end v.abs.validators (.ofForkList (vals validator vs)) (by simp [value64]) _
      (by rw [← value]; exact (vals_data validator vs).trans (by simp [e1])),
    setOrAppendList_end v.abs.balances (vals u64 bs) (by simp [value64, aligned.balances]) _ ((vals_data u64 bs).trans (by simp [e2]))]
  dsimp only
  rw [setOrAppendList_end (v.abs.previousEpochParticipation f.altair') (vals participation ps) (by simp [value64, aligned.previous]) _ ((vals_data participation ps).trans (by simp [e3]; rfl)),
    setOrAppendList_end (v.abs.currentEpochParticipation f.altair') (vals participation cs) (by simp [value64, aligned.current]) _ ((vals_data participation cs).trans (by simp [e4]; rfl)),
    setOrAppendList_end (v.abs.inactivityScores f.altair') (vals u64 ss) (by simp [value64, aligned.scores]) _ ((vals_data u64 ss).trans (by simp [e5]))]
  rfl

end LeanLh.Refines
