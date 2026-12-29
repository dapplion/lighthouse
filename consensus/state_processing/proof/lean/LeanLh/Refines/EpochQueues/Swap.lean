module

public import LeanLh.Refines.EpochQueues.PlanSpec
public import LeanLh.Refines.EpochQueues.RefreshStep

/-!
# Early updates of effective balances in the spec

Lighthouse updates most effective balances inside its loop, before the deposits to new keys, the consolidations and the
payments. The spec does it after them. Both give the same state, for the validators that none of these passes touches.
-/

@[expose] public section

namespace LeanLh.Refines

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open Cryptography.Bls

variable {preset : Preset} {fork : Base.Fork} {config : Config} {checks : SignatureChecks} {done : Nat → Bool}
  {state after : BeaconState preset fork}

/-! ## Lists -/

theorem refreshedList_size (preset : Preset) (fork : Base.Fork) (done : Nat → Bool) (registry : Array Validator) (balances : Array Gwei) :
    (refreshedList preset fork done registry balances).size = registry.size := by simp [refreshedList]

/-- Only the balances in `done` count. -/
theorem refreshedList_congr {done' : Nat → Bool} {registry : Array Validator} {balances balances' : Array Gwei}
    (same : ∀ i < registry.size, done i = done' i)
    (read : ∀ i < registry.size, done i = true → balances.getD i 0 = balances'.getD i 0) :
    refreshedList preset fork done registry balances = refreshedList preset fork done' registry balances' := by
  apply Array.ext_getElem?
  intro i
  rw [refreshedList_getElem?, refreshedList_getElem?]
  by_cases inside : i < registry.size
  · rw [same i inside]
    cases h : done' i with
    | false => rfl
    | true => rw [read i inside ((same i inside).trans h)]
  · rw [Array.getElem?_eq_none (by omega)]; rfl

theorem refreshedList_push {registry : Array Validator} {balances : Array Gwei} (sizes : balances.size = registry.size)
    (new : done registry.size = false) (v : Validator) (b : Gwei) :
    refreshedList preset fork done (registry.push v) (balances.push b) = (refreshedList preset fork done registry balances).push v := by
  apply Array.ext_getElem?
  intro i
  rw [refreshedList_getElem?, Array.getElem?_push, Array.getElem?_push, refreshedList_getElem?, refreshedList_size]
  by_cases last : i = registry.size
  · subst last; simp [new]
  · rw [ite_eq_right last, ite_eq_right last]
    by_cases inside : i < registry.size
    · have : (balances.push b).getD i 0 = balances.getD i 0 := by
        simp [Array.getElem?_push, sizes, last]
      rw [this]
    · rw [Array.getElem?_eq_none (by omega)]; rfl

/-- Two rounds of updates of different validators are one. -/
theorem refreshedList_twice {first second : Nat → Bool} {registry : Array Validator} {balances : Array Gwei}
    (apart : ∀ i, first i = true → second i = false) :
    refreshedList preset fork second (refreshedList preset fork first registry balances) balances =
      refreshedList preset fork (fun i => first i || second i) registry balances := by
  apply Array.ext_getElem?
  intro i
  rw [refreshedList_getElem?, refreshedList_getElem?, refreshedList_getElem?, Option.map_map]
  congr 1
  funext v
  cases one : first i with
  | false => simp [one]
  | true => simp [one, apart i one]

/-! ## States -/

theorem refreshed_validators (done : Nat → Bool) (state : BeaconState preset fork) :
    (refreshed done state).validators.data = refreshedList preset fork done state.validators.data state.balances.data := rfl

theorem refreshed_size (done : Nat → Bool) (state : BeaconState preset fork) :
    (refreshed done state).validators.data.size = state.validators.data.size := refreshedList_size ..

theorem refreshed_getElem? (done : Nat → Bool) (state : BeaconState preset fork) (i : Nat) :
    (refreshed done state).validators.data[i]? = state.validators.data[i]?.map fun x =>
      if done i then refresh preset fork x (state.balances.data.getD i 0) else x := refreshedList_getElem? i

/-- A change of the balances outside `done` commutes with the update. -/
theorem refreshed_putBalances {balances : Balances preset fork}
    (same : ∀ i, done i = true → balances.data.getD i 0 = state.balances.data.getD i 0) :
    refreshed done { state with balances } = { refreshed done state with balances } := by
  have list : (RootedForkList.ofForkList ⟨refreshedList preset fork done state.validators.data balances.data, fun before => by
        simpa [refreshedList] using state.validators.bound before⟩ : Validators preset fork) =
      .ofForkList ⟨refreshedList preset fork done state.validators.data state.balances.data, fun before => by
        simpa [refreshedList] using state.validators.bound before⟩ :=
    congrArg RootedForkList.ofForkList (View.forkList_ext (refreshedList_congr (fun _ _ => rfl) fun i _ set => same i set))
  exact congrArg (fun q => ({ state with validators := q, balances } : BeaconState preset fork)) list

/-- A write of one balance outside `done` commutes with the update. -/
theorem setBalance_refreshed {index : ValidatorIndex} (balance : Gwei) (other : done index.toNat = false) :
    (refreshed done state).setBalance index balance = (state.setBalance index balance).map (refreshed done) := by
  have kept : (refreshed done state).balances = state.balances := rfl
  simp only [BeaconState.setBalance, kept]
  by_cases inside : index.toNat < state.balances.data.size
  · simp only [inside, ↓reduceDIte, Except.map]
    refine congrArg Except.ok (Eq.symm (refreshed_putBalances fun i set => ?_))
    have apart : index.toNat ≠ i := fun same => by rw [same, set] at other; cases other
    simp [Array.getElem?_set, apart]
  · simp only [inside, ↓reduceDIte]
    rfl

theorem increaseBalance_refreshed {index : ValidatorIndex} (amount : Gwei) (other : done index.toNat = false) :
    increaseBalance (refreshed done state) index amount = (increaseBalance state index amount).map (refreshed done) := by
  have read : getBalance (refreshed done state) index = getBalance state index := rfl
  simp only [increaseBalance, read, setBalance_refreshed _ other]
  cases getBalance state index with
  | error _ => rfl
  | ok b =>
    simp only [bind, Except.bind]
    cases liftArith (addChecked b amount) <;> rfl

theorem decreaseBalance_refreshed {index : ValidatorIndex} (amount : Gwei) (other : done index.toNat = false) :
    decreaseBalance (refreshed done state) index amount = (decreaseBalance state index amount).map (refreshed done) := by
  have read : getBalance (refreshed done state) index = getBalance state index := rfl
  simp only [decreaseBalance, read, setBalance_refreshed _ other]
  cases getBalance state index <;> rfl

/-! ## The consolidations and the payments -/

/-- The consolidations read and change only their sources and targets. -/
theorem passPendingConsolidations_refreshed (next : Epoch) (cs : List PendingConsolidation) :
    ∀ state : BeaconState preset fork, (∀ c ∈ cs, done c.sourceIndex.toNat = false ∧ done c.targetIndex.toNat = false) →
      passPendingConsolidations next (refreshed done state) cs =
        (passPendingConsolidations next state cs).map fun result => (refreshed done result.1, result.2) := by
  induction cs with
  | nil => intro state _; rfl
  | cons c cs ih =>
    intro state apart
    obtain ⟨source, target⟩ := apart c List.mem_cons_self
    have ih := fun state => ih state fun c member => apart c (List.mem_cons_of_mem _ member)
    have read : getValidator (refreshed done state) c.sourceIndex = getValidator state c.sourceIndex := by
      unfold getValidator
      rw [refreshed_getElem?, source]
      cases state.validators.data[c.sourceIndex.toNat]? <;> rfl
    have read' : getBalance (refreshed done state) c.sourceIndex = getBalance state c.sourceIndex := rfl
    simp only [passPendingConsolidations, read, read']
    cases getValidator state c.sourceIndex with
    | error _ => rfl
    | ok x =>
      simp only [liftAccessor, Except.mapError, bind, Except.bind, pure, Except.pure]
      by_cases slashed : x.slashed = true
      · simp only [slashed, ↓reduceIte, ih state]
        cases passPendingConsolidations next state cs <;> rfl
      · simp only [slashed, ↓reduceIte]
        by_cases early : next < x.withdrawableEpoch
        · simp only [early, ↓reduceIte]; rfl
        · simp only [early, ↓reduceIte]
          cases getBalance state c.sourceIndex with
          | error _ => rfl
          | ok b =>
            simp only [decreaseBalance_refreshed (state := state) (min b x.effectiveBalance) source]
            cases decreaseBalance state c.sourceIndex (min b x.effectiveBalance) with
            | error _ => rfl
            | ok lower =>
              simp only [Except.map, increaseBalance_refreshed (state := lower) (min b x.effectiveBalance) target]
              cases increaseBalance lower c.targetIndex (min b x.effectiveBalance) with
              | error _ => rfl
              | ok raised =>
                simp only [Except.map, ih raised]
                cases passPendingConsolidations next raised cs <;> rfl

/-! ## The deposits to new keys -/

theorem addValidatorToRegistry_refreshed (altair : .altair ≤ fork) (matched : BalancesMatch state) (key : BLSPubkey)
    (credentials : Bytes32) (amount : Gwei) (new : done state.validators.data.size = false) :
    addValidatorToRegistry (refreshed done state) key credentials amount =
      (addValidatorToRegistry state key credentials amount).map (refreshed done) := by
  unfold addValidatorToRegistry
  simp only [altair, dite_eq_left]
  unfold addValidatorToRegistryAltair
  have count : getIndexForNewValidator (refreshed done state) = getIndexForNewValidator state := by
    unfold getIndexForNewValidator
    rw [refreshed_size]
  rw [count]
  cases found : getIndexForNewValidator state with
  | error _ => rfl
  | ok index =>
    have last := (getIndexForNewValidator_ok_iff.mp found).2
    have last' : index.toNat = (refreshed done state).validators.data.size := by rw [refreshed_size]; exact last
    have balances : (refreshed done state).balances = state.balances := rfl
    have previous : (refreshed done state).previousEpochParticipation = state.previousEpochParticipation := rfl
    have current : (refreshed done state).currentEpochParticipation = state.currentEpochParticipation := rfl
    have scores : (refreshed done state).inactivityScores = state.inactivityScores := rfl
    simp only [bind, Except.bind, balances, previous, current, scores]
    generalize getValidatorFromDeposit preset fork key credentials amount = x
    by_cases fits : fork < .glamsterdam → state.validators.data.size + 1 ≤ preset.VALIDATOR_REGISTRY_LIMIT.toNat
    · have old : setOrAppendRooted state.validators index x = .ok (state.validators.push x fun before => fits before) := by
        rw [setOrAppendRooted, ite_eq_left last, dite_eq_left fits]
      have fits' : fork < .glamsterdam → (refreshed done state).validators.data.size + 1 ≤ preset.VALIDATOR_REGISTRY_LIMIT.toNat := by
        rw [refreshed_size]; exact fits
      have new_ : setOrAppendRooted (refreshed done state).validators index x =
          .ok ((refreshed done state).validators.push x fun before => fits' before) := by
        rw [setOrAppendRooted, ite_eq_left last', dite_eq_left fits']
      rw [old, new_]
      cases raised : setOrAppendList state.balances index amount with
      | error _ => rfl
      | ok bs =>
        have value : bs.data = state.balances.data.push amount := by
          rw [setOrAppendList, ite_eq_left (last.trans matched.symm), appendWithinLimit] at raised
          split at raised
          · cases raised; rfl
          · cases raised
        dsimp only
        cases setOrAppendList (state.previousEpochParticipation altair) index 0 with
        | error _ => rfl
        | ok _ =>
          cases setOrAppendList (state.currentEpochParticipation altair) index 0 with
          | error _ => rfl
          | ok _ =>
            cases setOrAppendList (state.inactivityScores altair) index 0 with
            | error _ => rfl
            | ok _ =>
              have list : (RootedForkList.ofForkList ⟨refreshedList preset fork done
                    (state.validators.push x fun before => fits before).data bs.data, fun before => by
                    simpa [refreshedList] using (state.validators.push x fun before => fits before).bound before⟩ :
                  Validators preset fork) = (refreshed done state).validators.push x fun before => fits' before := by
                apply RootedForkList.ext
                show refreshedList preset fork done (state.validators.data.push x) bs.data = _
                rw [value, refreshedList_push matched new]
                rfl
              exact congrArg (fun q => Except.ok (({ state with
                validators := q, balances := bs
                previousEpochParticipation := fun _ => _
                currentEpochParticipation := fun _ => _
                inactivityScores := fun _ => _ } : BeaconState preset fork))) list.symm
    · have fits' : ¬ (fork < .glamsterdam → (refreshed done state).validators.data.size + 1 ≤ preset.VALIDATOR_REGISTRY_LIMIT.toNat) := by
        rw [refreshed_size]; exact fits
      rw [setOrAppendRooted, setOrAppendRooted, ite_eq_left last, ite_eq_left last', dite_eq_right fits, dite_eq_right fits']
      rfl

theorem refreshed_findIdx? (key : BLSPubkey) : (refreshed done state).validators.data.findIdx? (·.pubkey == key) =
    state.validators.data.findIdx? (·.pubkey == key) := by
  have keys : (refreshed done state).validators.data.map (·.pubkey) = state.validators.data.map (·.pubkey) := by
    apply Array.ext_getElem?
    intro i
    rw [Array.getElem?_map, Array.getElem?_map, refreshed_getElem?, Option.map_map]
    congr 1
    funext x
    cases h : done i <;> simp [h, refresh]
  have split_ : ∀ xs : Array Validator, xs.findIdx? (·.pubkey == key) = (xs.map (·.pubkey)).findIdx? (· == key) := fun xs => by
    rw [Array.findIdx?_map]; rfl
  rw [split_, split_, keys]

theorem applyPendingDeposit_refreshed (altair : .altair ≤ fork) (matched : BalancesMatch state) (deposit : PendingDeposit)
    (new : done state.validators.data.size = false)
    (later : ∀ i, state.validators.data.findIdx? (·.pubkey == deposit.pubkey) = some i → done i = false) :
    applyPendingDeposit config checks (refreshed done state) deposit =
      (applyPendingDeposit config checks state deposit).map (refreshed done) := by
  unfold applyPendingDeposit
  rw [refreshed_findIdx?]
  cases found : state.validators.data.findIdx? (·.pubkey == deposit.pubkey) with
  | none =>
    simp only
    split
    · rfl
    · cases isValidDepositSignature config checks deposit.pubkey deposit.withdrawalCredentials
        deposit.amount deposit.signature with
      | error _ => rfl
      | ok valid =>
        cases valid with
        | false => rfl
        | true => exact addValidatorToRegistry_refreshed altair matched _ _ _ new
  | some position =>
    simp only
    cases converted : ofNatChecked position with
    | error _ => rfl
    | ok index =>
      have value : index.toNat = position := (ofNatChecked_ok_iff.mp converted).2
      have commute := increaseBalance_refreshed (state := state) deposit.amount (value.symm ▸ later _ found)
      simp only [liftArith, Except.mapError, bind, Except.bind, commute]
      cases increaseBalance state index deposit.amount <;> rfl

/-- Deposits to new keys commute with the updates of the registry before them. -/
theorem foldlM_applyPendingDeposit_refreshed {target : BLSPubkey → Option DepositTarget} {size : Nat} {nextEpoch : Epoch}
    (altair : .altair ≤ fork) (outside : ∀ i, size ≤ i → done i = false) (deposits : List PendingDeposit) :
    ∀ state : BeaconState preset fork, Sees target size nextEpoch state → BalancesMatch state →
      (∀ d ∈ deposits, target d.pubkey = none) →
      deposits.foldlM (applyPendingDeposit config checks) (refreshed done state) =
        (deposits.foldlM (applyPendingDeposit config checks) state).map (refreshed done) := by
  induction deposits with
  | nil => intro _ _ _ _; rfl
  | cons d rest ih =>
    intro state sees matched new
    rw [List.foldlM_cons, List.foldlM_cons, applyPendingDeposit_refreshed altair matched d (outside _ sees.validators)
      fun i found => outside i (sees.fresh _ i (new d List.mem_cons_self) found)]
    cases ok : applyPendingDeposit config checks state d with
    | error _ => rfl
    | ok next =>
      exact ih next (sees.step ok) ((applyPendingDeposit_kept ok).1 matched) fun x member => new x (List.mem_cons_of_mem _ member)

end LeanLh.Refines
