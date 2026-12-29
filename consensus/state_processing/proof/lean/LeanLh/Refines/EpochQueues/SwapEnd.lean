module

public import LeanLh.Refines.EpochQueues.Swap
public import LeanLh.Refines.EpochQueues.Payments

/-!
# The end of the passes of the queues in the spec

The payments of the builders and `processEffectiveBalanceUpdates`, as functions of the state.
-/

@[expose] public section

namespace LeanLh.Refines

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz

variable {fork : Base.Fork} {done : Nat → Bool} {state : BeaconState Preset.mainnet fork}

theorem settle_refreshed (gloas : .glamsterdam ≤ fork) (quorum : Gwei) :
    settle gloas quorum (refreshed done state) = refreshed done (settle gloas quorum state) := rfl

/-- Two rounds of updates of different validators are one. -/
theorem refreshed_twice {first second both : Nat → Bool} (apart : ∀ i, first i = true → second i = false)
    (all : ∀ i < state.validators.data.size, both i = (first i || second i)) :
    refreshed second (refreshed first state) = refreshed both state := by
  have list : (RootedForkList.ofForkList ⟨refreshedList Preset.mainnet fork second
        (refreshedList Preset.mainnet fork first state.validators.data state.balances.data) state.balances.data, fun before => by
        simpa [refreshedList] using state.validators.bound before⟩ : Validators Preset.mainnet fork) =
      .ofForkList ⟨refreshedList Preset.mainnet fork both state.validators.data state.balances.data, fun before => by
        simpa [refreshedList] using state.validators.bound before⟩ :=
    congrArg RootedForkList.ofForkList (View.forkList_ext ((refreshedList_twice apart).trans
      (refreshedList_congr (fun i inside => (all i inside).symm) fun _ _ _ => rfl)))
  exact congrArg (fun q => ({ state with validators := q } : BeaconState Preset.mainnet fork)) list

theorem refreshed_congr {done done' : Nat → Bool} (same : ∀ i < state.validators.data.size, done i = done' i) :
    refreshed done state = refreshed done' state := by
  have list : (RootedForkList.ofForkList ⟨refreshedList Preset.mainnet fork done state.validators.data state.balances.data,
        fun before => by simpa [refreshedList] using state.validators.bound before⟩ : Validators Preset.mainnet fork) =
      .ofForkList ⟨refreshedList Preset.mainnet fork done' state.validators.data state.balances.data, fun before => by
        simpa [refreshedList] using state.validators.bound before⟩ :=
    congrArg RootedForkList.ofForkList (View.forkList_ext (refreshedList_congr same fun _ _ _ => rfl))
  exact congrArg (fun q => ({ state with validators := q } : BeaconState Preset.mainnet fork)) list

/-- No update. -/
theorem refreshed_none (none_ : ∀ i < state.validators.data.size, done i = false) : refreshed done state = state := by
  have list : (refreshed done state).validators = state.validators := by
    apply RootedForkList.ext
    apply Array.ext_getElem?
    intro i
    rw [refreshed_getElem?]
    by_cases inside : i < state.validators.data.size
    · simp [none_ i inside]
    · rw [Array.getElem?_eq_none (by omega)]; rfl
  exact congrArg (fun q => ({ state with validators := q } : BeaconState Preset.mainnet fork)) list

/-- The write of one new effective balance. -/
theorem set_refreshed {preset : Preset} {state : BeaconState preset fork} {n : Nat} {x : Validator} {b : Gwei} (found : state.validators.data[n]? = some x)
    (owned : state.balances.data[n]? = some b) (inside : n < (refreshed (fun i => decide (i < n)) state).validators.data.size) :
    (refreshed (fun i => decide (i < n)) state).setValidatorAt n (refresh preset fork x b) =
      .ok (refreshed (fun i => decide (i < n + 1)) state) := by
  have given : state.balances.data.getD n 0 = b := by simp [Array.getD_eq_getD_getElem?, owned]
  have one := refreshedList_set (preset := preset) (fork := fork) (done := fun i => decide (i < n))
    (balances := state.balances.data) found
  rw [given] at one
  have next : refreshedList preset fork (fun i => decide (i < n) || i == n) state.validators.data state.balances.data =
      refreshedList preset fork (fun i => decide (i < n + 1)) state.validators.data state.balances.data :=
    refreshedList_congr (fun i _ => by rw [Bool.eq_iff_iff]; simp only [Bool.or_eq_true, decide_eq_true_eq, beq_iff_eq]; omega) fun _ _ _ => rfl
  rw [next] at one
  have list : (refreshed (fun i => decide (i < n)) state).validators.set n (refresh preset fork x b) inside =
      (refreshed (fun i => decide (i < n + 1)) state).validators := by
    apply RootedForkList.ext
    apply Array.toList_inj.mp
    exact (Array.toList_set (h := inside) ..).trans one
  rw [BeaconState.setValidatorAt, dite_eq_left inside, BeaconState.putValidator, list]
  rfl

/-- One update. -/
theorem updateEffectiveBalance_refreshed {preset : Preset} {state : BeaconState preset fork} {n : Nat} {x : Validator} {b : Gwei} (found : state.validators.data[n]? = some x)
    (owned : state.balances.data[n]? = some b)
    (value : updatedEffectiveBalance preset (withdrawalMaxEffectiveBalance preset fork x) b x.effectiveBalance =
      .ok (newEffective preset fork x b)) :
    updateEffectiveBalance (refreshed (fun i => decide (i < n)) state) n = .ok (refreshed (fun i => decide (i < n + 1)) state) := by
  have inside := (Array.getElem?_eq_some_iff.mp found).1
  have read : getValidatorAt (refreshed (fun i => decide (i < n)) state) n = .ok x := by
    rw [getValidatorAt, refreshed_getElem?, found]
    simp
  have read' : getBalanceAt (refreshed (fun i => decide (i < n)) state) n = .ok b := by
    have kept : (refreshed (fun i => decide (i < n)) state).balances = state.balances := rfl
    rw [getBalanceAt, kept, owned]
  have write := set_refreshed found owned (by rw [refreshed_size]; exact inside)
  rw [refresh] at write
  simp only [updateEffectiveBalance, read, read', value, liftAccessor, Except.mapError, bind, Except.bind, write]

/-- The spec updates every validator. -/
theorem processEffectiveBalanceUpdates_eq (matched : BalancesMatch state)
    (low : ∀ b ∈ state.balances.data, b.toNat + 250000000 < 2 ^ 64)
    (high : ∀ x ∈ state.validators.data, x.effectiveBalance.toNat + 1250000000 < 2 ^ 64) :
    processEffectiveBalanceUpdates state = .ok (refreshed (fun _ => true) state) := by
  have steps : ∀ n ≤ state.validators.data.size, (List.range n).foldlM updateEffectiveBalance state =
      .ok (refreshed (fun i => decide (i < n)) state) := by
    intro n
    induction n with
    | zero =>
      intro _
      rw [refreshed_none fun i _ => by simp]
      rfl
    | succ n ih =>
      intro le
      have found := Array.getElem?_eq_getElem (xs := state.validators.data) (i := n) (by omega)
      have owned := Array.getElem?_eq_getElem (xs := state.balances.data) (i := n) (by rw [matched]; omega)
      rw [List.range_succ, List.foldlM_append, ih (by omega)]
      simp only [List.foldlM_cons, List.foldlM_nil, bind, Except.bind]
      rw [updateEffectiveBalance_refreshed found owned (by
        rw [newEffective, updatedEffectiveBalance_eq _ _ _ (low _ (Array.getElem_mem _)) (high _ (Array.getElem_mem _))])]
      rfl
  rw [processEffectiveBalanceUpdates, steps _ (Nat.le_refl _)]
  exact congrArg Except.ok (refreshed_congr fun i inside => by simp [inside])

end LeanLh.Refines
