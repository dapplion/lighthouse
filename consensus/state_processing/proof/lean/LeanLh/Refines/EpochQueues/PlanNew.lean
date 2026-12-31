module

public import LeanLh.Refines.EpochQueues.PlanLoop

/-!
# `PendingDepositsContext::new`

The loop over the queue makes `depositPlan`. The state before the loop gives the churn and the finalized slot.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open state_processing.per_epoch_processing.single_pass

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The amounts of the deposits that are left. -/
theorem pendingAmount_cons (d : PendingDeposit) (rest : List PendingDeposit) :
    pendingAmount (d :: rest) = d.amount.toNat + pendingAmount rest := by simp [pendingAmount]

theorem new_loop_ok (setting : Setting spec config) (v : View f) (keys : PubkeysOk v.abs v.pubkey_cache)
    (whole : v.pubkey_cache.len.val = v.validators.vals.length) (distinct : PubkeysDistinct v.abs)
    (conf : SinglePassConfig) (registry : conf.registry_updates = true)
    (available : U64) (current next : types.core.slot_epoch.Epoch) (currentEq : u64 current = getCurrentEpoch v.abs)
    (nextEq : u64 next = getCurrentEpoch v.abs + 1) (finalized : types.core.slot_epoch.Slot)
    (rest : List types.deposit.pending_deposit.PendingDeposit) :
    ∀ (p : U64) (n : Usize) (map : CreditMap) (post created : alloc.vec.Vec types.deposit.pending_deposit.PendingDeposit),
      p.val + pendingAmount (rest.map pendingDeposit) < 2 ^ 64 →
      (∀ i, creditAt map i + pendingAmount (rest.map pendingDeposit) < 2 ^ 64) →
      post.val.length + rest.length ≤ Usize.max → created.val.length + rest.length ≤ Usize.max →
      ∃ (p' : U64) (n' : Usize) (map' : CreditMap)
        (post' created' : alloc.vec.Vec types.deposit.pending_deposit.PendingDeposit) (plan : DepositPlan),
        plan = depositPlan (earlyTarget config v.abs) (depositWaits v.abs (u64 finalized)) 16 available.val p.val n.val
          (rest.map pendingDeposit) ∧
        PendingDepositsContext.new_loop (View.iterOf f rest) v.state spec conf available current next p n map post
          created false finalized = ok (p', n', map', post', created', plan.churnReached, none) ∧
        p'.val = plan.processed ∧ n'.val = n.val + plan.next ∧
        (∀ i, creditAt map' i = creditAt map i + plan.credits i) ∧
        post'.val.map pendingDeposit = post.val.map pendingDeposit ++ plan.postponed ∧
        created'.val.map pendingDeposit = created.val.map pendingDeposit ++ plan.created := by
  have late : ∀ d, depositWaits v.abs (u64 finalized) d = decide (u64 finalized < d.slot) :=
    depositWaits_of_fulu (by cases f <;> decide) _
  unfold PendingDepositsContext.new_loop
  induction rest with
  | nil =>
    intro p n map post created _ _ _ _
    refine ⟨p, n, map, post, created, _, rfl, ?_, by simp [depositPlan, DepositPlan.stop]⟩
    rw [loop.eq_1]
    simp only [new_loop_body_nil, bind_ok]
    rfl
  | cons d rest ih =>
    intro p n map post created fits fits' few few'
    rw [List.map_cons, pendingAmount_cons] at fits fits'
    simp only [List.length_cons] at few few'
    have amount : (pendingDeposit d).amount.toNat = (u64 d.amount).toNat := rfl
    have slot : (pendingDeposit d).slot = u64 d.slot := rfl
    rw [loop.eq_1]
    simp only [List.map_cons]
    unfold depositPlan
    by_cases waits : u64 finalized < u64 d.slot ∨ 16 ≤ n.val
    · rw [ite_eq_left (by simpa [late, slot] using waits)]
      refine ⟨p, n, map, post, created, _, rfl, ?_, by simp [DepositPlan.stop]⟩
      simp only [new_loop_body_waits (waits := waits), bind_ok]
      rfl
    rw [ite_eq_right (by simpa [late, slot] using waits)]
    obtain ⟨early, small⟩ := not_or.mp waits
    dsimp only
    split
    · next i exits target =>
      obtain ⟨n', map', run, nEq, mapEq⟩ := new_loop_body_withdrawn setting v keys whole distinct conf registry
        available current next currentEq nextEq finalized rest p n map post created false target early small
        (by have := fits' i; omega)
      obtain ⟨q, m, map'', post', created', plan, is, run', a, b, c, e, g⟩ := ih p n' map' post created (by omega) (fun j => by
        have := fits' j; rw [mapEq]; split <;> omega) (by omega) (by omega)
      refine ⟨q, m, map'', post', created', _, rfl, ?_⟩
      rw [nEq] at is b
      rw [← is]
      simp only [run, bind_ok]
      refine ⟨run', a, by rw [b]; simp only [DepositPlan.credit]; omega, fun j => ?_, e, g⟩
      rw [c, mapEq]; simp only [DepositPlan.credit, amount]; omega
    · next i target =>
      obtain ⟨n', post₁, run, nEq, postEq⟩ := new_loop_body_postponed setting v keys whole distinct conf registry
        available current next currentEq nextEq finalized rest p n map post created false target early small
        (by omega)
      obtain ⟨q, m, map'', post', created', plan, is, run', a, b, c, e, g⟩ := ih p n' map post₁ created (by omega) (fun j => by
        have := fits' j; omega) (by rw [postEq]; simp; omega) (by omega)
      refine ⟨q, m, map'', post', created', _, rfl, ?_⟩
      rw [nEq] at is b
      rw [← is]
      simp only [run, bind_ok]
      refine ⟨run', a, by rw [b]; simp only [DepositPlan.postpone]; omega, c, ?_, g⟩
      rw [e, postEq]; simp [DepositPlan.postpone]
    · next i target =>
      by_cases full : available.val < p.val + (pendingDeposit d).amount.toNat
      · rw [ite_eq_left full]
        refine ⟨p, n, map, post, created, _, rfl, ?_, by simp [DepositPlan.stop]⟩
        simp only [new_loop_body_full setting v keys whole distinct conf registry
          available current next currentEq nextEq finalized rest p n map post created false (.inr ⟨i, target⟩) early small
          (by omega) full, bind_ok]
        rfl
      rw [ite_eq_right full]
      obtain ⟨p', n', map', run, pEq, nEq, mapEq⟩ := new_loop_body_credit setting v keys whole distinct conf registry
        available current next currentEq nextEq finalized rest p n map post created false target early small full
        (by have := fits' i; omega)
      obtain ⟨q, m, map'', post', created', plan, is, run', a, b, c, e, g⟩ := ih p' n' map' post created (by omega) (fun j => by
        have := fits' j; rw [mapEq]; split <;> omega) (by omega) (by omega)
      refine ⟨q, m, map'', post', created', _, rfl, ?_⟩
      rw [nEq, pEq] at is
      rw [amount, ← is]
      simp only [run, bind_ok]
      refine ⟨run', a, by rw [b, nEq]; simp only [DepositPlan.credit]; omega, fun j => ?_, e, g⟩
      rw [c, mapEq]; simp only [DepositPlan.credit]; omega
    · next target =>
      by_cases full : available.val < p.val + (pendingDeposit d).amount.toNat
      · rw [ite_eq_left full]
        refine ⟨p, n, map, post, created, _, rfl, ?_, by simp [DepositPlan.stop]⟩
        simp only [new_loop_body_full setting v keys whole distinct conf registry
          available current next currentEq nextEq finalized rest p n map post created false (.inl target) early small
          (by omega) full, bind_ok]
        rfl
      rw [ite_eq_right full]
      obtain ⟨p', n', created₁, run, pEq, nEq, createdEq⟩ := new_loop_body_created setting v keys whole distinct conf
        available current next finalized rest p n map post created false target early small full (by omega)
      obtain ⟨q, m, map'', post', created', plan, is, run', a, b, c, e, g⟩ := ih p' n' map post created₁ (by omega) (fun j => by
        have := fits' j; omega) (by omega) (by rw [createdEq]; simp; omega)
      refine ⟨q, m, map'', post', created', _, rfl, ?_⟩
      rw [nEq, pEq] at is
      rw [amount, ← is]
      simp only [run, bind_ok]
      refine ⟨run', a, by rw [b, nEq]; simp only [DepositPlan.create]; omega, c, e, ?_⟩
      rw [g, createdEq]; simp [DepositPlan.create]

theorem finalizedSlot_ok (v : View f) (finalized : v.finalized_checkpoint.epoch.val ≤ v.currentEpoch.val) :
    ∃ slot, computeStartSlotAtEpoch Preset.mainnet v.abs.finalizedCheckpoint.epoch = .ok slot := by
  have size : UInt64.toNat Preset.mainnet.SLOTS_PER_EPOCH = 32 := rfl
  have bound : v.currentEpoch.val * 32 ≤ (u64 v.slot).toNat := by
    show (getCurrentEpoch v.abs).toNat * 32 ≤ _
    rw [getCurrentEpoch, View.abs_slot, computeEpochAtSlot, UInt64.toNat_div, size]; omega
  have := (u64 v.slot).toNat_lt
  rw [View.abs_finalized_checkpoint]
  refine ⟨u64 v.finalized_checkpoint.epoch * Preset.mainnet.SLOTS_PER_EPOCH, ?_⟩
  show computeStartSlotAtEpoch Preset.mainnet (u64 v.finalized_checkpoint.epoch) = _
  rw [computeStartSlotAtEpoch, mulChecked, ite_eq_left]
  show v.finalized_checkpoint.epoch.val * UInt64.toNat Preset.mainnet.SLOTS_PER_EPOCH < 2 ^ 64
  rw [size]; omega

theorem nextEpoch_ok (v : View f) : addChecked (getCurrentEpoch v.abs) 1 = .ok (getCurrentEpoch v.abs + 1) := by
  have size : UInt64.toNat Preset.mainnet.SLOTS_PER_EPOCH = 32 := rfl
  have := (u64 v.slot).toNat_lt
  rw [addChecked, ite_eq_left]
  rw [getCurrentEpoch, View.abs_slot, computeEpochAtSlot, UInt64.toNat_div, size, UInt64.toNat_one]; omega

/-- The plan that Lighthouse makes from the state before the loop. Lighthouse rejects exactly when the churn
available overflows, and then the spec's `processPendingDeposits` rejects too. -/
theorem PendingDepositsContext.new_corr (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (total : TotalBuilt v)
    (keys : v.pubkey_cache.len.val = v.validators.vals.length) (distinct : PubkeysDistinct v.abs)
    (conf : SinglePassConfig) (registry : conf.registry_updates = true)
    (supply : pendingDepositSum v.abs < 2 ^ 64) (finalized : v.finalized_checkpoint.epoch.val ≤ v.currentEpoch.val) :
    ReadCorr (PendingDepositsContext.new v.state spec conf) (depositAvailable config v.abs f.electra')
      (fun ctxt available => ∃ churn finalizedSlot, depositChurnLimitAtFork config v.abs = .ok churn ∧
        computeStartSlotAtEpoch Preset.mainnet v.abs.finalizedCheckpoint.epoch = .ok finalizedSlot ∧
        available.toNat = (v.abs.depositBalanceToConsume f.electra').toNat + churn.toNat ∧
        ContextPlan (earlyPlan config v.abs f.electra' churn finalizedSlot) available.toNat ctxt) := by
  obtain ⟨finalizedSlot, startSlot⟩ := finalizedSlot_ok v finalized
  have start : computeStartSlotAtEpoch Preset.mainnet (u64 v.finalized_checkpoint.epoch) = .ok finalizedSlot := by
    rw [View.abs_finalized_checkpoint] at startSlot; exact startSlot
  have consume : v.abs.depositBalanceToConsume f.electra' = u64 v.deposit_balance_to_consume := by
    rw [View.abs_deposit_balance_to_consume]
  unfold PendingDepositsContext.new depositAvailable
  simp only [lh, start, nextEpoch_ok]
  rcases get_activation_exit_churn_limit_corr setting v caches total with
    ⟨r, churn, run, specRun, x, rfl, rfl⟩ | ⟨r, e, run, specRun, e', rfl⟩
  swap
  · simp only [run, specRun, lh]
    exact .stop ⟨_, rfl⟩
  simp only [run, specRun, lh, consume]
  by_cases fits : (u64 v.deposit_balance_to_consume).toNat + (u64 x).toNat < 2 ^ 64
  swap
  · have over : addChecked (u64 v.deposit_balance_to_consume) (u64 x) = .error .overflow := by
      rw [addChecked, ite_eq_right fits]
    simp only [over, lh, checked]
    exact .stop ⟨_, rfl⟩
  have add : addChecked (u64 v.deposit_balance_to_consume) (u64 x) = .ok (u64 v.deposit_balance_to_consume + u64 x) := by
    rw [addChecked, ite_eq_left fits]
  have sum : (u64 v.deposit_balance_to_consume + u64 x).toNat = (u64 v.deposit_balance_to_consume).toNat + (u64 x).toNat := by
    rw [UInt64.toNat_add]; exact Nat.mod_eq_of_lt fits
  simp only [add, lh, std.collections.hash.map.HashMapKVRandomStateGlobal.new]
  have none : ∀ i, creditAt ⟨[]⟩ i = 0 := fun i => rfl
  have amounts : pendingAmount (v.pending_deposits.vals.map pendingDeposit) < 2 ^ 64 := by
    rw [pendingDepositSum, dite_eq_left f.electra', View.abs_pending_deposits_data] at supply
    exact supply
  have small := v.pending_deposits.len_le_max
  obtain ⟨p, n, map, post, created, plan, is, run', a, b, c, e, g⟩ := new_loop_ok setting v caches.pubkeys keys distinct
    conf registry (toU64 (u64 v.deposit_balance_to_consume + u64 x)) v.currentEpoch (toU64 (getCurrentEpoch v.abs + 1)) rfl rfl
    (toU64 finalizedSlot) v.pending_deposits.vals 0#u64 0#usize ⟨[]⟩ (alloc.vec.Vec.new _) (alloc.vec.Vec.new _)
    (by simpa using amounts) (fun i => by rw [none]; simpa using amounts) (by simpa using small) (by simpa using small)
  have planEq : plan = earlyPlan config v.abs f.electra' (u64 x) finalizedSlot := by
    rw [is, earlyPlan, consume, ← sum, View.abs_pending_deposits_data]
    rfl
  simp only [run', lh]
  have within : plan.processed ≤ (u64 v.deposit_balance_to_consume + u64 x).toNat := by
    rw [is]; exact depositPlan_processed_le _ _ _ (Nat.zero_le _)
  have ready : ∀ left : U64, left.val = plan.carried (u64 v.deposit_balance_to_consume + u64 x).toNat →
      ContextPlan plan (u64 v.deposit_balance_to_consume + u64 x).toNat ⟨n, left, map, post, created⟩ := fun left h =>
    ⟨by simpa using b, h, fun i => by rw [c, none, Nat.zero_add], by simpa using e, by simpa using g⟩
  by_cases reached : plan.churnReached = true
  · have sub : subChecked (u64 v.deposit_balance_to_consume + u64 x) (u64 p) =
        .ok (u64 v.deposit_balance_to_consume + u64 x - u64 p) := by
      rw [subChecked, ite_eq_left]; rw [UInt64.le_iff_toNat_le, u64_toNat, a]; exact within
    simp only [reached, ↓reduceIte, u64_toU64, sub, lh]
    refine .both ⟨_, rfl, u64 x, finalizedSlot, rfl, startSlot, sum, planEq ▸ ready _ ?_⟩
    rw [toU64_val, UInt64.toNat_sub_of_le _ _ (by rw [UInt64.le_iff_toNat_le, u64_toNat, a]; exact within), u64_toNat, a,
      DepositPlan.carried, ite_eq_left reached]
  · simp only [reached, Bool.false_eq_true, ↓reduceIte, lh]
    refine .both ⟨_, rfl, u64 x, finalizedSlot, rfl, startSlot, sum, planEq ▸ ready _ ?_⟩
    rw [DepositPlan.carried, ite_eq_right reached]; rfl

end LeanLh.Refines
