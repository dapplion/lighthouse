module

public import LeanLh.Refines.EpochQueues.TailFits
public import LeanLh.Refines.EpochQueues.PlanNew

/-!
# After the loop, first part: the queue of the deposits and the new validators
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs View
open state_processing.per_epoch_processing.single_pass

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The view with the queue after the deposits is the spec state with that queue. -/
theorem abs_withQueue (v : View f) (q : Model.BoundedList (f.limit 134217728) Deposit) (c : U64)
    {queue : PendingDeposits Preset.mainnet f.fork} {carried : Gwei}
    (list : q.vals.map pendingDeposit = queue.data.toList) (amount : u64 c = carried) :
    ({ v with pending_deposits := q, deposit_balance_to_consume := c } : View f).abs =
      withQueue (fun _ => queue) (fun _ => carried) v.abs := by
  have same : vals (N := 134217728) pendingDeposit q = queue := forkList_ext (by rw [vals_data, list])
  subst same amount
  cases f <;> rfl

/-- What the deposits leave: the state `t` of the spec, with the early updates in `done`. -/
structure DepositsDone (config : Config) (s : BeaconState Preset.mainnet f.fork) (done : Nat → Bool) (v w : View f) (added : AddedList)
    (t : BeaconState Preset.mainnet f.fork) : Prop where
  spec : processPendingDeposits config .bls s f.electra' = .ok t
  state : w.abs = refreshed done t
  fields : ∃ validators balances previous current scores queue carried, t = { s with
    validators, balances, previousEpochParticipation := previous, currentEpochParticipation := current,
    inactivityScores := scores, pendingDeposits := queue, depositBalanceToConsume := carried }
  matched : BalancesMatch t
  validators : ∃ news : List Validator, t.validators.data.toList = s.validators.data.toList ++ news ∧ ∀ x ∈ news, New x
  grown : ∃ q c, Grown ({ v with pending_deposits := q, deposit_balance_to_consume := c } : View f) w (alloc.vec.Vec.new (Key × Usize)) added
  room : TailFits w 0 0

theorem deposits_phase (setting : Setting spec config) {v : View f} {s : BeaconState Preset.mainnet f.fork} {done : Nat → Bool}
    (ready : QueuesReady s f.altair' f.electra')
    {churn : Gwei} {finalizedSlot : Consensus.Slot} (churnLimit : depositChurnLimitAtFork config s = .ok churn)
    (finality : computeStartSlotAtEpoch Preset.mainnet s.finalizedCheckpoint.epoch = .ok finalizedSlot)
    (available : (s.depositBalanceToConsume f.electra').toNat + churn.toNat < 2 ^ 64)
    {ctxt : PendingDepositsContext}
    (planned : ContextPlan (specPlan s f.electra' churn finalizedSlot)
      ((s.depositBalanceToConsume f.electra').toNat + churn.toNat) ctxt)
    (outside : ∀ i, s.validators.data.size ≤ i → done i = false)
    (start : v.abs = refreshed done (creditAll (specPlan s f.electra' churn finalizedSlot).credits s))
    (pubkeys : PubkeysOk v.abs v.pubkey_cache) (whole : v.pubkey_cache.len.val = v.validators.vals.length) :
    ∃ (w : View f) (added : AddedList) (t : BeaconState Preset.mainnet f.fork),
      DepositsRun spec v w ctxt added ∧ DepositsDone config s done v w added t := by
  have fits := tail_fits ready start pubkeys whole planned.created
  have h64 := setting.h64
  -- The queue of the view is the queue of the spec state.
  have queue : v.pending_deposits.vals.map pendingDeposit = (s.pendingDeposits f.electra').data.toList := by
    have := congrArg (fun t => (t.pendingDeposits f.electra').data.toList) start
    simpa [refreshed, creditAll] using this
  have long : v.pending_deposits.vals.length = (s.pendingDeposits f.electra').data.toList.length := by
    rw [← queue, List.length_map]
  have inside : ctxt.next_deposit_index.val ≤ v.pending_deposits.vals.length := by
    rw [planned.next, long]
    exact depositPlan_next_le _ _ _
  have short := depositPlan_postponed_length_le (target := specTarget s) (waits := depositWaits s finalizedSlot)
    (limit := Preset.mainnet.MAX_PENDING_DEPOSITS_PER_EPOCH.toNat)
    (available := (s.depositBalanceToConsume f.electra').toNat + churn.toNat) (s.pendingDeposits f.electra').data.toList 0 0
  change ((s.pendingDeposits f.electra').data.toList.drop (specPlan s f.electra' churn finalizedSlot).next).length +
    (specPlan s f.electra' churn finalizedSlot).postponed.length ≤ _ at short
  have tail : ctxt.deposits_to_postpone.val.length = (specPlan s f.electra' churn finalizedSlot).postponed.length := by
    rw [← planned.postponed, List.length_map]
  have max := Hashing.usize_max h64
  have small : v.pending_deposits.vals.length < 2 ^ 40 := by have := ready.room; rw [long, Array.length_toList]; omega
  have cut : (v.pending_deposits.vals.drop ctxt.next_deposit_index.val).length + ctxt.deposits_to_postpone.val.length ≤
      v.pending_deposits.vals.length := by
    rw [← planned.next, ← tail, ← long, List.length_drop, ← long] at short
    rw [List.length_drop]
    exact short
  obtain ⟨copies, rest, clone, collect, restVal⟩ := queue_rest_ok (f := f) (U := Values Deposit)
    (v.pending_deposits.vals.drop ctxt.next_deposit_index.val) (by omega)
  obtain ⟨iter1, into1, items1⟩ : ∃ iter : alloc.vec.into_iter.IntoIter Deposit,
    alloc.vec.IntoIteratorVec.into_iter ctxt.deposits_to_postpone = ok iter ∧ iter.val = ctxt.deposits_to_postpone.val := ⟨_, rfl, rfl⟩
  obtain ⟨iter2, into2, items2⟩ : ∃ iter : alloc.vec.into_iter.IntoIter Deposit,
    alloc.vec.IntoIteratorVec.into_iter ctxt.new_validator_deposits = ok iter ∧ iter.val = ctxt.new_validator_deposits.val := ⟨_, rfl, rfl⟩
  obtain ⟨all, postponed, allVal⟩ := postponed_loop_ok ctxt.deposits_to_postpone.val iter1 rest items1 (by rw [restVal]; omega)
  rw [restVal] at allVal
  obtain ⟨q, qVal, written⟩ := set_pending_deposits_ok v all
    (by rw [allVal, List.length_append]; exact cut.trans v.pending_deposits.len_le)
    (by rw [allVal, List.length_append]; omega)
  have room := fits.queue q ctxt.deposit_balance_to_consume
  obtain ⟨w, added, created, folded, grown, left⟩ := deposits_loop setting ctxt.new_validator_deposits.val _
    (alloc.vec.Vec.new (Key × Usize)) iter2 items2 room (by have := fits.room; simp only [alloc.vec.Vec.new]; simpa using (by omega))
  -- The spec makes the same new validators from the state without the early updates.
  have carried : u64 ctxt.deposit_balance_to_consume = ((specPlan s f.electra' churn finalizedSlot).carried
      ((s.depositBalanceToConsume f.electra').toNat + churn.toNat)).toUInt64 := by
    rw [← planned.consume]
    exact UInt64.toNat_inj.mp (by rw [toNat_toUInt64 (by scalar_tac)]; rfl)
  rw [abs_withQueue v q _ (queue := (specPlan s f.electra' churn finalizedSlot).queueAfter (s.pendingDeposits f.electra')
      (depositPlan_postponed_length_le _ _ _)) (by
        rw [qVal, allVal, List.map_append, planned.postponed, List.map_drop, queue, planned.next]
        simp [DepositPlan.queueAfter]) carried, planned.created, start] at folded
  have amounts := depositPlan_amounts (target := specTarget s) (waits := depositWaits s finalizedSlot)
    (limit := Preset.mainnet.MAX_PENDING_DEPOSITS_PER_EPOCH.toNat)
    (available := (s.depositBalanceToConsume f.electra').toNat + churn.toNat) s.validators.data.size
    (s.pendingDeposits f.electra').data.toList 0 0
  change creditSum (specPlan s f.electra' churn finalizedSlot).credits _ +
    pendingAmount (specPlan s f.electra' churn finalizedSlot).created ≤ _ at amounts
  have supply := ready.supply
  rw [pendingDepositSum_of_electra f.electra'] at supply
  have epoch : getCurrentEpoch v.abs = getCurrentEpoch s := by rw [start]; rfl
  have next := nextEpoch_ok v
  rw [epoch] at next
  obtain ⟨t, ok, state, fields, matched, validators⟩ := deposits_early
    ⟨ready.balances, by have := ready.room; omega, (addChecked_ok_iff.mp next).1, churnLimit, finality, available, by omega⟩
    (fun i inside => by
      have one := creditSum_le (specPlan s f.electra' churn finalizedSlot).credits inside
      have here : i < s.balances.data.size := by rw [ready.balances]; exact inside
      have two := balance_le_balanceSum s here
      rw [Array.getD_eq_getD_getElem?, Array.getElem?_eq_getElem here, Option.getD_some]
      omega) outside folded
  exact ⟨w, added, t, ⟨inside, copies, rest, all, iter1, iter2, _, _, clone, collect, into1, postponed, written, rfl, into2, created⟩,
    ok, state, fields, matched, validators, ⟨q, _, grown⟩, left⟩

end LeanLh.Refines
