module

public import LeanLh.Refines.EpochQueues.Update

/-!
# One effective balance after another

The code updates some effective balances after its loop: those of the new validators, then those of the validators in
a consolidation. `Refreshing` is what holds in between, and `refresh_step` is one update.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open state_processing.per_epoch_processing.single_pass state_processing.epoch_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The registry, the balances and the flags that the updates start from. -/
structure RefreshFits (registry : Array Validator) (balances : Array Gwei) (flags : List ParticipationFlags) (epoch : Epoch) :
    Prop where
  sizes : balances.size = registry.size
  flagged : flags.length = registry.size
  active : ∀ (i : Nat) (x : Validator) (p : ParticipationFlags), registry[i]? = some x → flags[i]? = some p → p ≠ 0 →
    isActiveValidator x epoch = true
  room : registry.size < 2 ^ 63
  sum : (registry.toList.map (·.effectiveBalance.toNat)).sum + (balances.toList.map (·.toNat)).sum < 2 ^ 63

/-- The validators in `done` have their new effective balance, and the cache for the next epoch covers the first
`covered` validators. -/
structure Refreshing (registry : Array Validator) (balances : Array Gwei) (flags : List ParticipationFlags) (epoch : Epoch)
    (fork : Fork) (done : Nat → Bool) (covered : Nat) (vs : List types.validator.validator.Validator) (cache : PreEpochCache)
    (progressive : types.state.progressive_balances_cache.ProgressiveBalancesCache) : Prop where
  registry : vs.map validator = (refreshedList Preset.mainnet fork done registry balances).toList
  next : NextCacheOk ((vs.map validator).take covered) (epoch + 1) cache
  current : CurrentTotalsOk (vs.map validator) flags epoch progressive

theorem refreshedList_getElem? {preset : Preset} {fork : Fork} {done : Nat → Bool} {registry : Array Validator} {balances : Array Gwei} (i : Nat) :
    (refreshedList preset fork done registry balances)[i]? =
      registry[i]?.map fun x => if done i then refresh preset fork x (balances.getD i 0) else x := by
  simp [refreshedList]

theorem refreshedList_set {preset : Preset} {fork : Fork} {done : Nat → Bool} {registry : Array Validator} {balances : Array Gwei} {i : Nat}
    {x : Validator} (here : registry[i]? = some x) :
    (refreshedList preset fork done registry balances).toList.set i (refresh preset fork x (balances.getD i 0)) =
      (refreshedList preset fork (fun j => done j || j == i) registry balances).toList := by
  have inside := (Array.getElem?_eq_some_iff.mp here).1
  apply List.ext_getElem?
  intro j
  rw [List.getElem?_set, Array.getElem?_toList, Array.getElem?_toList, refreshedList_getElem?, refreshedList_getElem?]
  by_cases same : i = j
  · subst same
    have found : registry[i] = x := (Array.getElem?_eq_some_iff.mp here).2
    simp [refreshedList, inside, found]
  · have : (j == i) = false := by simp; omega
    simp [same, this]

theorem refresh_effective (preset : Preset) (fork : Fork) (x : Validator) (b : Gwei) :
    (refresh preset fork x b).effectiveBalance = newEffective preset fork x b := rfl

theorem newEffective_le_sum (fork : Fork) (x : Validator) (b : Gwei) (small : x.effectiveBalance.toNat + b.toNat < 2 ^ 63) :
    (newEffective Preset.mainnet fork x b).toNat ≤ x.effectiveBalance.toNat + b.toNat := by
  have low : b.toNat + 250000000 < 2 ^ 64 := by omega
  have high : x.effectiveBalance.toNat + 1250000000 < 2 ^ 64 := by omega
  exact (newEffective_le fork x b low high).trans (by omega)

theorem refreshed_sum_le (fork : Fork) : ∀ (xs : List Validator) (bs : List Gwei) (done : Nat → Bool), bs.length = xs.length →
    (xs.map (·.effectiveBalance.toNat)).sum + (bs.map (·.toNat)).sum < 2 ^ 63 →
    ((xs.mapIdx fun i x => if done i then refresh Preset.mainnet fork x (bs.getD i 0) else x).map (·.effectiveBalance.toNat)).sum ≤
      (xs.map (·.effectiveBalance.toNat)).sum + (bs.map (·.toNat)).sum := by
  intro xs
  induction xs with
  | nil => intro bs done _ _; simp
  | cons x xs ih =>
    intro bs done sizes sum
    cases bs with
    | nil => simp at sizes
    | cons b bs =>
      simp only [List.map_cons, List.sum_cons, List.length_cons, Nat.add_right_cancel_iff] at sizes sum ⊢
      have rest := ih bs (fun i => done (i + 1)) sizes (by omega)
      have first : (if done 0 then refresh Preset.mainnet fork x b else x).effectiveBalance.toNat ≤
          x.effectiveBalance.toNat + b.toNat := by
        cases done 0 with
        | true =>
          rw [ite_eq_left rfl, refresh_effective]
          exact newEffective_le_sum fork x b (by omega)
        | false => rw [ite_eq_right Bool.false_ne_true]; exact Nat.le_add_right _ _
      rw [List.mapIdx_cons, List.map_cons, List.sum_cons]
      simp only [List.getD_cons_zero, List.getD_cons_succ]
      omega

/-- The effective balances stay below the balances and the old effective balances together. -/
theorem refreshedList_sum_le {fork : Fork} (done : Nat → Bool) (registry : Array Validator) (balances : Array Gwei)
    (sizes : balances.size = registry.size)
    (sum : (registry.toList.map (·.effectiveBalance.toNat)).sum + (balances.toList.map (·.toNat)).sum < 2 ^ 63) :
    ((refreshedList Preset.mainnet fork done registry balances).toList.map (·.effectiveBalance.toNat)).sum ≤
      (registry.toList.map (·.effectiveBalance.toNat)).sum + (balances.toList.map (·.toNat)).sum := by
  have := refreshed_sum_le fork registry.toList balances.toList done (by simpa using sizes) sum
  simpa [refreshedList] using this

theorem refresh_step (setting : Setting spec config) (v : View f) {ctxt : StateContext} (context : StateContextOk v ctxt)
    {band : EffectiveBalancesContext} (banded : BandOk band) {registry : Array Validator} {balances : Array Gwei}
    {flags : List ParticipationFlags} (fits : RefreshFits registry balances flags (getCurrentEpoch v.abs)) {done : Nat → Bool}
    {covered : Nat} {vs : List types.validator.validator.Validator} {cache : PreEpochCache}
    {progressive : types.state.progressive_balances_cache.ProgressiveBalancesCache}
    (state : Refreshing registry balances flags (getCurrentEpoch v.abs) f.fork done covered vs cache progressive)
    (i : Usize) (inside : i.val < registry.size) (fresh : done i.val = false) (reached : i.val ≤ covered) {balance : U64}
    (funds : balances[i.val]? = some (u64 balance)) {p : types.attestation.participation_flags.ParticipationFlags}
    (flag : flags[i.val]? = some (participation p)) :
    ∃ x y cache' progressive', vs[i.val]? = some x ∧
      process_single_effective_balance_update i balance ⟨x⟩ p cache progressive band ctxt spec =
        ok (.Ok (), ⟨y⟩, cache', progressive') ∧
      Refreshing registry balances flags (getCurrentEpoch v.abs) f.fork (fun j => done j || j == i.val) (max covered (i.val + 1))
        (vs.set i.val y) cache' progressive' ∧
      cache'.epoch_key = cache.epoch_key := by
  obtain ⟨same, next, current⟩ := state
  have here := Array.getElem?_eq_getElem inside
  have length : vs.length = registry.size := by simpa [refreshedList] using congrArg List.length same
  have mapped : (vs.map validator)[i.val]? = some registry[i.val] := by
    rw [same, Array.getElem?_toList, refreshedList_getElem?, here]
    simp [fresh]
  obtain ⟨x, found, value⟩ : ∃ x, vs[i.val]? = some x ∧ validator x = registry[i.val] := by
    rw [List.getElem?_map, Option.map_eq_some_iff] at mapped; exact mapped
  have small : balance.val < 2 ^ 63 := by
    have : (u64 balance).toNat ≤ (balances.toList.map (·.toNat)).sum := le_sum (i := i.val) (by simp [funds])
    have := fits.sum
    rw [u64_toNat] at *
    omega
  have sum := refreshedList_sum_le (fork := f.fork) done registry balances fits.sizes fits.sum
  have all := fits.sum
  obtain ⟨y, cache', progressive', run, new, next', current', key⟩ := process_single_effective_balance_update_ok setting v context
    banded i x (by rw [mapped, value]) p flag
    (fun set => by rw [value]; exact fits.active i.val _ _ here flag set) balance reached
    (by rw [List.length_map, length]; exact fits.room) next current (by rw [same]; omega) small
  have write : (vs.set i.val y).map validator = (vs.map validator).set i.val (validator y) := by rw [List.map_set]
  refine ⟨x, y, cache', progressive', found, run, ⟨?_, ?_, ?_⟩, key⟩
  · have given : balances.getD i.val 0 = u64 balance := by simp [Array.getD_eq_getD_getElem?, funds]
    rw [write, same, new, value, ← given]
    exact refreshedList_set here
  · rw [write]; exact next'
  · rw [write]; exact current'

end LeanLh.Refines
