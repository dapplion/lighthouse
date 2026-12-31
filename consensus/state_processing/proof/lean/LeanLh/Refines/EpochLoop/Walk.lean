module

public import LeanLh.Refines.EpochLoop.RegistryUpdate
public import LeanLh.Refines.Committees.Totals

/-!
# The registry pass of the spec, as a walk over the list of validators

`processRegistryUpdates` folds over the indices and rewrites the state at each one. The loop of the code goes through a
list. `processRegistryUpdates_walk` says that the pass is a fold over the list of validators, with the queue of exits as
its only shared state.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus

variable {fork : Base.Fork} {config : Config}

/-- The registry pass after some validators: their new values, and the queue of exits. -/
structure Walked where
  done : List Validator
  earliest : Epoch
  left : Gwei

/-- One validator of the registry pass. -/
def walkStep (config : Config) (fork : Base.Fork) (current finalized : Epoch) (total : Gwei) (w : Walked) (v : Validator) :
    Except ArithError Walked :=
  (registryRule config Preset.mainnet fork current finalized total ⟨v, w.earliest, w.left⟩).map fun e =>
    ⟨w.done ++ [e.validator], e.earliestExitEpoch, e.exitBalanceToConsume⟩

/-! ## What one step keeps -/

theorem addChecked_ok {a b c : UInt64} (h : addChecked a b = .ok c) : c.toNat = a.toNat + b.toNat := by
  unfold addChecked at h
  split at h
  · rename_i fits
    rw [← Except.ok.inj h, UInt64.toNat_add, Nat.mod_eq_of_lt fits]
  · cases h

theorem activation_ok {current first : Epoch} (h : computeActivationExitEpoch Preset.mainnet current = .ok first) :
    first.toNat = current.toNat + 5 := by
  unfold computeActivationExitEpoch at h
  cases one : addChecked current 1 with
  | error => rw [one] at h; cases h
  | ok next =>
    rw [one] at h
    have a := addChecked_ok one
    have b := addChecked_ok h
    rw [show ((1 : UInt64)).toNat = 1 from rfl] at a
    rw [show Preset.mainnet.MAX_SEED_LOOKAHEAD.toNat = 4 from rfl] at b
    omega

theorem churnQueue_ge {earliest first churn left amount epoch rest : UInt64}
    (h : placeInChurnQueue ⟨earliest, left⟩ first churn amount = .ok ⟨epoch, rest⟩) : first.toNat ≤ epoch.toNat := by
  have base : first.toNat ≤ (max earliest first).toNat := by
    rw [Committees.toNat_max]; exact Nat.le_max_right _ _
  unfold placeInChurnQueue at h
  dsimp only at h
  generalize max earliest first = start at h base
  generalize (if earliest < start then churn else left) = available at h
  split at h
  · obtain ⟨rfl, -⟩ := ChurnQueue.mk.inj (Except.ok.inj h); exact base
  · obtain ⟨more, -, h⟩ := bind_ok_iff.mp h
    obtain ⟨last, moved, h⟩ := bind_ok_iff.mp h
    obtain ⟨_, -, h⟩ := bind_ok_iff.mp h
    obtain ⟨_, -, h⟩ := bind_ok_iff.mp h
    obtain ⟨rfl, -⟩ := ChurnQueue.mk.inj (Except.ok.inj h)
    have := addChecked_ok moved
    omega

/-- A step of the registry pass keeps all that the other passes read, but for the withdrawal of an exit. -/
structure EntryKept (current : Epoch) (before after : Validator) : Prop where
  effective : after.effectiveBalance = before.effectiveBalance
  slashed : after.slashed = before.slashed
  pubkey : after.pubkey = before.pubkey
  credentials : after.withdrawalCredentials = before.withdrawalCredentials
  active : ∀ epoch : Epoch, epoch.toNat ≤ current.toNat + 4 → isActiveValidator after epoch = isActiveValidator before epoch

theorem EntryKept.refl (current : Epoch) (v : Validator) : EntryKept current v v := ⟨rfl, rfl, rfl, rfl, fun _ _ => rfl⟩

theorem exitRule_kept {current : Epoch} {total : Gwei} {e e' : RegistryEntry}
    (small : current.toNat + 4 < 2 ^ 64 - 1)
    (step : exitRule config Preset.mainnet fork current total e = .ok e') :
    EntryKept current e.validator e'.validator := by
  unfold exitRule at step
  split at step
  · rw [← Except.ok.inj step]; exact .refl _ _
  rename_i open'
  simp only [bne_iff_ne, ne_eq, Decidable.not_not] at open'
  simp only [Bind.bind, Except.bind] at step
  split at step
  · cases step
  rename_i first activation
  split at step
  · cases step
  split at step
  · cases step
  rename_i pair queued
  split at step
  · cases step
  rw [← Except.ok.inj step]
  refine ⟨rfl, rfl, rfl, rfl, fun epoch near => ?_⟩
  have low := churnQueue_ge (epoch := pair.1) (rest := pair.2) queued
  have at5 := activation_ok activation
  have far : epoch.toNat < e.validator.exitEpoch.toNat := by
    rw [open', show FAR_FUTURE_EPOCH.toNat = 2 ^ 64 - 1 from rfl]; omega
  have after : epoch.toNat < pair.1.toNat := by omega
  simp only [isActiveValidator, UInt64.lt_iff_toNat_lt, far, after]

theorem registryRule_kept {current finalized : Epoch} {total : Gwei} {e e' : RegistryEntry}
    (small : current.toNat + 4 < 2 ^ 64 - 1)
    (step : registryRule config Preset.mainnet fork current finalized total e = .ok e') :
    EntryKept current e.validator e'.validator := by
  unfold registryRule at step
  split at step
  · cases next : addChecked current 1 with
    | error => rw [next] at step; cases step
    | ok => rw [next] at step; rw [← Except.ok.inj step]; exact ⟨rfl, rfl, rfl, rfl, fun _ _ => rfl⟩
  split at step
  · exact exitRule_kept small step
  split at step
  · rename_i ready
    cases activation : computeActivationExitEpoch Preset.mainnet current with
    | error => rw [activation] at step; cases step
    | ok first =>
      rw [activation] at step
      rw [← Except.ok.inj step]
      refine ⟨rfl, rfl, rfl, rfl, fun epoch near => ?_⟩
      have at5 := activation_ok activation
      simp only [canActivate, Bool.and_eq_true, beq_iff_eq] at ready
      have far : ¬ e.validator.activationEpoch.toNat ≤ epoch.toNat := by
        rw [ready.2, show FAR_FUTURE_EPOCH.toNat = 2 ^ 64 - 1 from rfl]; omega
      have after : ¬ first.toNat ≤ epoch.toNat := by omega
      simp only [isActiveValidator, UInt64.le_iff_toNat_le, far, after]
  · rw [← Except.ok.inj step]; exact .refl _ _

/-- The walk keeps the length and each validator, as `EntryKept` says. -/
structure WalkKept (current : Epoch) (before after : List Validator) : Prop where
  size : after.length = before.length
  each : ∀ (j : Nat) (v : Validator), before[j]? = some v → ∃ w : Validator, after[j]? = some w ∧ EntryKept current v w

theorem WalkKept.activeSum {current : Epoch} {before after : List Validator} (kept : WalkKept current before after) {epoch : Epoch}
    (near : epoch.toNat ≤ current.toNat + 4) : activeSum after epoch = activeSum before epoch := by
  unfold LeanLh.Refines.activeSum
  refine congrArg List.sum (List.ext_getElem (by simp [kept.size]) fun j low high => ?_)
  simp only [List.length_map] at low high
  obtain ⟨w, at_, entry⟩ := kept.each j _ (List.getElem?_eq_getElem high)
  rw [List.getElem?_eq_getElem low] at at_
  obtain rfl := Option.some.inj at_
  simp only [List.getElem_map]
  rw [entry.active epoch near, entry.effective]

/-! ## The total active balance -/

theorem total_eq (t : BeaconState Preset.mainnet fork) (within : t.RegistryWithinLimit) :
    getTotalActiveBalance t =
      if activeSum t.validators.data.toList (getCurrentEpoch t) < 2 ^ 64 then
        .ok (max (10 ^ 9) (activeSum t.validators.data.toList (getCurrentEpoch t))).toUInt64
      else .error (.balanceOverflow (activeSum t.validators.data.toList (getCurrentEpoch t))) := by
  unfold getTotalActiveBalance
  rw [getActiveValidatorIndicesChecked_of_within within]
  exact getTotalBalance_active t within.indexable _

/-! ## The walk -/

variable {s : BeaconState Preset.mainnet fork}

/-- The state of the spec after some validators. -/
def walkedState (s : BeaconState Preset.mainnet fork) (validators : Validators Preset.mainnet fork) (earliest : Epoch)
    (left : Gwei) : BeaconState Preset.mainnet fork :=
  { s with validators, earliestExitEpoch := fun _ => earliest, exitBalanceToConsume := fun _ => left }

theorem walk_from (electra : .pectra ≤ fork) (within : s.RegistryWithinLimit) {total : Gwei}
    (sum : getTotalActiveBalance s = .ok total) {first : Epoch} (small : (getCurrentEpoch s).toNat + 4 < 2 ^ 64 - 1)
    (activation : computeActivationExitEpoch Preset.mainnet (getCurrentEpoch s) = .ok first) :
    ∀ (rest : List Validator) (w : Walked) (validators : Validators Preset.mainnet fork),
      validators.data.toList = w.done ++ rest →
      WalkKept (getCurrentEpoch s) s.validators.data.toList (w.done ++ rest) →
      match rest.foldlM (walkStep config fork (getCurrentEpoch s) s.finalizedCheckpoint.epoch total) w with
      | .ok w' => ∃ validators' : Validators Preset.mainnet fork, validators'.data.toList = w'.done ∧
          WalkKept (getCurrentEpoch s) s.validators.data.toList w'.done ∧
          (List.range' w.done.length rest.length).foldlM (updateRegistryEntryElectra config first)
            (walkedState s validators w.earliest w.left) = .ok (walkedState s validators' w'.earliest w'.left)
      | .error _ => ∃ failure, (List.range' w.done.length rest.length).foldlM (updateRegistryEntryElectra config first)
            (walkedState s validators w.earliest w.left) = .error failure := by
  intro rest
  induction rest with
  | nil =>
    intro w validators list kept
    simp only [List.append_nil] at list kept
    exact ⟨validators, list, kept, rfl⟩
  | cons v rest ih =>
    intro w validators list kept
    have size : validators.data.size = s.validators.data.size := by
      rw [← Array.length_toList, list, kept.size, Array.length_toList]
    have inside : w.done.length < validators.data.size := by
      rw [← Array.length_toList, list]; simp
    have found : getValidatorAt (walkedState s validators w.earliest w.left) w.done.length = .ok v := by
      refine getValidatorAt_eq_ok_iff.mpr ?_
      show validators.data[w.done.length]? = some v
      rw [← Array.getElem?_toList, list]
      simp
    have within' : (walkedState s validators w.earliest w.left).RegistryWithinLimit := by
      unfold BeaconState.RegistryWithinLimit at within ⊢
      show validators.data.size ≤ _
      rw [size]; exact within
    have small64 : w.done.length < 2 ^ 64 := by
      have := within'.indexable
      unfold BeaconState.RegistryIndexable at this
      change validators.data.size ≤ _ at this
      omega
    have sum' : getTotalActiveBalance (walkedState s validators w.earliest w.left) = .ok total := by
      rw [total_eq _ within', ← sum, total_eq _ within]
      have : activeSum validators.data.toList (getCurrentEpoch s) = activeSum s.validators.data.toList (getCurrentEpoch s) := by
        rw [list]; exact kept.activeSum (by omega)
      simp only [walkedState, getCurrentEpoch] at this ⊢
      simp only [this]
      rfl
    have step := updateRegistryEntryElectra_eq (config := config) electra found small64 sum' activation
    rw [List.length_cons, List.range'_succ, List.foldlM_cons, List.foldlM_cons, step]
    simp only [walkStep]
    have same : registryRule config Preset.mainnet fork (getCurrentEpoch (walkedState s validators w.earliest w.left))
        (walkedState s validators w.earliest w.left).finalizedCheckpoint.epoch total
        (readEntry (walkedState s validators w.earliest w.left) electra v) =
      registryRule config Preset.mainnet fork (getCurrentEpoch s) s.finalizedCheckpoint.epoch total
        ⟨v, w.earliest, w.left⟩ := rfl
    rw [same]
    cases ruled : registryRule config Preset.mainnet fork (getCurrentEpoch s) s.finalizedCheckpoint.epoch total
        ⟨v, w.earliest, w.left⟩ with
    | error e =>
      simp only [Except.map, bind, Except.bind, liftArith, liftAccessor, Except.mapError]
      exact ⟨_, rfl⟩
    | ok e =>
      have entry := registryRule_kept small ruled
      have write : writeEntry (walkedState s validators w.earliest w.left) w.done.length e =
          .ok (walkedState s (validators.set w.done.length e.validator inside) e.earliestExitEpoch e.exitBalanceToConsume) := by
        unfold writeEntry BeaconState.setValidatorAt
        rw [dif_pos (by exact inside)]
        rfl
      simp only [Except.map, bind, Except.bind, liftArith, liftAccessor, Except.mapError, write]
      have list' : (validators.set w.done.length e.validator inside).data.toList = (w.done ++ [e.validator]) ++ rest := by
        show (validators.data.set w.done.length e.validator inside).toList = _
        rw [Array.toList_set, list]
        simp
      have kept' : WalkKept (getCurrentEpoch s) s.validators.data.toList ((w.done ++ [e.validator]) ++ rest) := by
        refine ⟨by have := kept.size; simp at this ⊢; omega, fun j x at_ => ?_⟩
        obtain ⟨y, atY, before⟩ := kept.each j x at_
        by_cases here : j = w.done.length
        · subst here
          simp only [List.getElem?_append_right (Nat.le_refl _), Nat.sub_self, List.getElem?_cons_zero,
            Option.some.injEq] at atY
          subst atY
          refine ⟨e.validator, by simp, ?_⟩
          exact ⟨entry.effective.trans before.effective, entry.slashed.trans before.slashed, entry.pubkey.trans before.pubkey,
            entry.credentials.trans before.credentials, fun epoch near => (entry.active epoch near).trans (before.active epoch near)⟩
        · refine ⟨y, ?_, before⟩
          rw [← atY]
          have : (w.done ++ [e.validator]) ++ rest = (w.done ++ v :: rest).set w.done.length e.validator := by simp
          rw [this, List.getElem?_set_ne (Ne.symm here)]
      have := ih ⟨w.done ++ [e.validator], e.earliestExitEpoch, e.exitBalanceToConsume⟩ _ list' kept'
      simpa only [List.length_append, List.length_cons, List.length_nil, Nat.zero_add] using this

/-- The registry pass of the spec is the walk. -/
theorem processRegistryUpdates_walk (electra : .pectra ≤ fork) (within : s.RegistryWithinLimit) {total : Gwei}
    (sum : getTotalActiveBalance s = .ok total) (small : (getCurrentEpoch s).toNat + 5 < 2 ^ 64 - 1) :
    match s.validators.data.toList.foldlM (walkStep config fork (getCurrentEpoch s) s.finalizedCheckpoint.epoch total)
        ⟨[], s.earliestExitEpoch electra, s.exitBalanceToConsume electra⟩ with
    | .ok w => ∃ validators : Validators Preset.mainnet fork, validators.data.toList = w.done ∧
        WalkKept (getCurrentEpoch s) s.validators.data.toList w.done ∧
        processRegistryUpdates config s = .ok (walkedState s validators w.earliest w.left)
    | .error _ => ∃ failure, processRegistryUpdates config s = .error failure := by
  have one := addChecked_fits (a := getCurrentEpoch s) (b := 1) (by rw [show ((1 : UInt64)).toNat = 1 from rfl]; omega)
  have five := addChecked_fits (a := getCurrentEpoch s + 1) (b := Preset.mainnet.MAX_SEED_LOOKAHEAD) (by
    rw [addChecked_ok one, show ((1 : UInt64)).toNat = 1 from rfl, show Preset.mainnet.MAX_SEED_LOOKAHEAD.toNat = 4 from rfl]
    omega)
  have activation : computeActivationExitEpoch Preset.mainnet (getCurrentEpoch s) =
      .ok (getCurrentEpoch s + 1 + Preset.mainnet.MAX_SEED_LOOKAHEAD) := by
    unfold computeActivationExitEpoch
    rw [one]; exact five
  have pass : processRegistryUpdates config s =
      (List.range' 0 s.validators.data.toList.length).foldlM
        (updateRegistryEntryElectra config (getCurrentEpoch s + 1 + Preset.mainnet.MAX_SEED_LOOKAHEAD))
        (walkedState s s.validators (s.earliestExitEpoch electra) (s.exitBalanceToConsume electra)) := by
    unfold processRegistryUpdates
    rw [if_pos electra, activation, ← List.range_eq_range', Array.length_toList]
    rfl
  rw [pass]
  exact walk_from electra within sum (by omega) activation s.validators.data.toList
    ⟨[], s.earliestExitEpoch electra, s.exitBalanceToConsume electra⟩ s.validators rfl
    ⟨rfl, fun j v at_ => ⟨v, at_, .refl _ _⟩⟩

end LeanLh.Refines.SinglePass
