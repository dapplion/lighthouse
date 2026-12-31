module

public import LeanLh.Refines.Registry.Exit
public import LeanLh.Refines.Registry.Slashings
public import LeanLh.Refines.Registry.Progressive

/-!
# Registry: the caches after a validator is slashed

Two caches count the slashed validators: the totals of the attesting balances and the set of the slashed
validators. `slash_validator` updates both of them, and all the caches are right again.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Registry
open types.state.slashings_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Registry

/-- The set with one more slashed validator. -/
noncomputable def slashedToo (cache : SlashingsCache) (i : Usize) : SlashingsCache :=
  { cache with slashed_validators := ⟨Model.insertVal cache.slashed_validators.vals i⟩ }

theorem record_validator_slashing_ok {cache : SlashingsCache} {slot : types.core.slot_epoch.Slot} (i : Usize)
    (built : cache.latest_block_slot = some slot) :
    SlashingsCache.record_validator_slashing cache slot i = ok (.Ok (), slashedToo cache i) := by
  simp only [SlashingsCache.record_validator_slashing, SlashingsCache.check_initialized, SlashingsCache.is_initialized,
    built, lh, decide_true, ↓reduceIte, rpds.set.hash_trie_set.HashTrieSet.insert_mut, slashedToo]

/-- The validator after its slashing. -/
abbrev punished (x : types.validator.validator.Validator) (withdrawable : types.core.slot_epoch.Epoch) :
    types.validator.validator.Validator := { x with slashed := true, withdrawable_epoch := withdrawable }

/-- The view after the slashing, before the rewards. -/
noncomputable abbrev slashedView (v : View f) (i : Usize) (x : types.validator.validator.Validator)
    (withdrawable : types.core.slot_epoch.Epoch)
    (progressive : types.state.progressive_balances_cache.ProgressiveBalancesCache)
    (slashings : milhouse.vector.Vector.U8192 U64 (milhouse.update_map.MaxMap (vec_map.VecMap U64))) : View f :=
  { v with
    validators := setAt v.validators i.val (punished x withdrawable), slashings := slashings
    progressive_balances_cache := progressive, slashings_cache := slashedToo v.slashings_cache i }

theorem slashed_set {xs : List Validator} {i : Usize} {x y : Validator} (found : xs[i.val]? = some x)
    (after : y.slashed = true) {vals : List Usize}
    (good : ∀ j : Usize, j ∈ vals ↔ (xs[j.val]?).map (·.slashed) = some true) (j : Usize) :
    j ∈ Model.insertVal vals i ↔ ((xs.set i.val y)[j.val]?).map (·.slashed) = some true := by
  rw [mem_insertVal, good]
  by_cases same : j = i
  · subst same
    rw [List.getElem?_set_self (List.getElem?_eq_some_iff.mp found).1]
    simp [after]
  · rw [List.getElem?_set_ne (fun e => same (UScalar.eq_of_val_eq e.symm))]
    simp [same]

theorem exits_congr {xs ys : List types.validator.validator.Validator}
    (same : xs.map (·.exit_epoch) = ys.map (·.exit_epoch)) : exits xs = exits ys := by
  have count : ∀ zs : List types.validator.validator.Validator,
      exits zs = (zs.map (·.exit_epoch)).countP fun e => u64 e != FAR_FUTURE_EPOCH := by
    intro zs
    unfold exits
    rw [← List.countP_eq_length_filter, List.countP_map, List.countP_map]
    rfl
  rw [count, count, same]

/-- A balance inside the list goes down, without an error. -/
theorem decrease_balance_ok (h64 : System.Platform.numBits = 64) (v : View f) (i : Usize) (delta : U64)
    (inside : i.val < v.balances.vals.length) :
    ∃ balance, state_processing.common.decrease_balance v.state i delta = ok (.Ok (), (v.setBalance i.val balance).state) ∧
      decreaseBalance v.abs (index i) (u64 delta) = .ok (v.setBalance i.val balance).abs := by
  have entry := List.getElem?_eq_getElem inside
  refine ⟨_, by simp only [state_processing.common.decrease_balance, lh, entry,
    state_processing.common.decrease_balance_directly]; rfl, ?_⟩
  simp only [decreaseBalance, getBalance_abs h64, lh, entry]
  rw [← u64_saturating_sub, setBalance_abs h64 v i _ inside]

/-- A slashing leaves all the caches right. -/
theorem slashed_ready {v : View f} (ready : BlockReady v) {i : Usize} {x : types.validator.validator.Validator}
    (found : v.validators.vals[i.val]? = some x) (fresh : x.slashed = false) (withdrawable : types.core.slot_epoch.Epoch) :
    ∃ progressive p q, v.previous_epoch_participation.vals[i.val]? = some p ∧
      v.current_epoch_participation.vals[i.val]? = some q ∧
      types.state.progressive_balances_cache.ProgressiveBalancesCache.on_slashing v.progressive_balances_cache p q
        x.effective_balance = ok (.Ok (), progressive) ∧
      ∀ slashings, BlockReady (slashedView v i x withdrawable progressive slashings) := by
  have inside := (List.getElem?_eq_some_iff.mp found).1
  have sizeP := ready.shaped.previous
  have sizeQ := ready.shaped.current
  simp only [View.abs_previous_epoch_participation_data, View.abs_current_epoch_participation_data,
    View.abs_validators_data, List.size_toArray, List.length_map] at sizeP sizeQ
  obtain ⟨p, atP⟩ : ∃ p, v.previous_epoch_participation.vals[i.val]? = some p :=
    ⟨_, List.getElem?_eq_getElem (by rw [sizeP]; exact inside)⟩
  obtain ⟨q, atQ⟩ : ∃ q, v.current_epoch_participation.vals[i.val]? = some q :=
    ⟨_, List.getElem?_eq_getElem (by rw [sizeQ]; exact inside)⟩
  obtain ⟨inner, cached, now⟩ := ready.ready.progressive
  have foundAbs : v.abs.validators.data.toList[i.val]? = some (validator x) := by simp [found]
  have written : ∀ progressive slashings, Written v.abs (slashedView v i x withdrawable progressive slashings).abs i.val
      (validator x) (validator (punished x withdrawable)) := fun progressive slashings =>
    written_of_view found rfl rfl rfl rfl rfl rfl fun _ _ => rfl
  have none := written v.progressive_balances_cache v.slashings
  obtain ⟨inner', run, epoch, good⟩ := progressive_slash (t := v.abs)
    (t' := (slashedView v i x withdrawable v.progressive_balances_cache v.slashings).abs)
    (y := validator (punished x withdrawable)) ready.caches.progressive cached (by rw [now]; rfl) ready.shaped.flags
    x.effective_balance foundAbs (p := p) (q := q) (by simp [atP]) (by simp [atQ]) fresh rfl rfl none.validators none.slot
    (by cases f <;> rfl) (by cases f <;> rfl)
  refine ⟨_, p, q, atP, atQ, run, fun slashings => ?_⟩
  have written := written ⟨some inner'⟩ slashings
  have caches := ready.caches
  have header : (slashedView v i x withdrawable ⟨some inner'⟩ slashings).abs.latestBlockHeader = v.abs.latestBlockHeader := by
    cases f <;> rfl
  have slashedGood : SlashedOk (slashedView v i x withdrawable ⟨some inner'⟩ slashings).abs (slashedToo v.slashings_cache i) := by
    intro slot at_ here j
    have old := caches.slashed slot at_ (by rw [here, header])
    have new := slashed_set (y := validator (punished x withdrawable)) foundAbs rfl (vals := v.slashings_cache.slashed_validators.vals)
      (fun j => by rw [old j]; simp) j
    rw [← written.validators] at new
    rw [Array.getElem?_toList] at new
    exact new
  refine ⟨⟨written.total caches.total, fun c at_ => written.committees (caches.committees c at_), ?_,
    written.pubkeys caches.pubkeys, ?_, slashedGood, written.epochCache caches.epoch⟩,
    ⟨total_congr ready.ready.total rfl rfl, ⟨inner', rfl, by rw [epoch, now]; exact (View.currentEpoch_congr (v := v)
        (w := slashedView v i x withdrawable ⟨some inner'⟩ slashings) rfl).symm⟩,
      ready.ready.slashings⟩, ?_⟩
  · cases f <;> exact good
  · refine (exitsOk_iff _ _).mpr fun built => ?_
    have old := (exitsOk_iff v v.exit_cache).mp caches.exits built
    have same : exits (setAt v.validators i.val (punished x withdrawable)).vals = exits v.validators.vals :=
      exits_congr (map_set_same (y := punished x withdrawable) (·.exit_epoch) found rfl)
    rw [same]; exact old
  · refine written.shaped ready.shaped ?_ ?_ ?_ ?_ <;> cases f <;> rfl

end Registry

end LeanLh.Refines
