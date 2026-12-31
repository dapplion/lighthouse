module

public import LeanLh.Refines.EpochQueues.TailRun
public import LeanLh.Refines.EpochQueues.TailSums

/-!
# The state after the loop has room for the deposits
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs View
open state_processing.per_epoch_processing.single_pass

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- An update changes effective balances only. -/
theorem refreshed_unstaked {preset : Preset} {fork : Fork} (done : Nat → Bool) (t : BeaconState preset fork) :
    (refreshed done t).validators.data.toList.map unstaked = t.validators.data.toList.map unstaked := by
  apply List.ext_getElem?
  intro i
  rw [List.getElem?_map, List.getElem?_map, Array.getElem?_toList, Array.getElem?_toList, refreshed_getElem?]
  cases t.validators.data[i]? with
  | none => rfl
  | some x =>
    simp only [Option.map_some]
    split <;> rfl

theorem validatorKeys_unstaked {preset : Preset} {fork : Fork} (t : BeaconState preset fork) :
    validatorKeys t = (t.validators.data.toList.map unstaked).map (·.pubkey) := by
  rw [validatorKeys, List.map_map]; rfl

theorem funds_eq (v : View f) : v.funds = balanceSum v.abs := by
  simp only [View.funds, balanceSum, abs_balances_data, List.map_map]; rfl

theorem staked_eq (v : View f) : v.staked = effectiveBalanceSum v.abs := by
  simp only [View.staked, effectiveBalanceSum, abs_validators_data, List.map_map]; rfl

variable {v : View f} {s : BeaconState Preset.mainnet f.fork} {done : Nat → Bool} {credits : Nat → Nat}

theorem size_of_start (start : v.abs = refreshed done (creditAll credits s)) :
    v.validators.vals.length = s.validators.data.size := by
  have := congrArg (·.validators.data.size) start
  simpa [refreshed_size, creditAll] using this

/-- The lists of the state have one entry for each validator. -/
theorem aligned_of_start (start : v.abs = refreshed done (creditAll credits s)) (balances : BalancesMatch s)
    (participation : ParticipationMatches s) (scores : InactivityScoresMatch s) : Aligned v := by
  have size := size_of_start start
  have one := congrArg (·.balances.data.size) start
  have two := congrArg (fun t => (t.previousEpochParticipation f.altair').data.size) start
  have three := congrArg (fun t => (t.currentEpochParticipation f.altair').data.size) start
  have four := congrArg (fun t => (t.inactivityScores f.altair').data.size) start
  have five := creditAll_balances_size credits s
  have six := participation f.altair'
  have seven := scores f.altair'
  unfold BalancesMatch at balances
  dsimp only [refreshed] at one two three four
  simp only [abs_balances_data, abs_previous_epoch_participation_data, abs_current_epoch_participation_data,
    abs_inactivity_scores_data, List.size_toArray, List.length_map] at one two three four
  exact ⟨by omega, by rw [two]; exact six.1.trans size.symm, by rw [three]; exact six.2.trans size.symm,
    by rw [four]; exact seven.trans size.symm⟩

/-- The registry and the ether leave room for the deposits of the plan. -/
theorem tail_fits (ready : QueuesReady s f.altair' f.electra') {churn : Gwei} {finalizedSlot : Consensus.Slot}
    (start : v.abs = refreshed done (creditAll (specPlan s f.electra' churn finalizedSlot).credits s))
    (pubkeys : PubkeysOk v.abs v.pubkey_cache) (whole : v.pubkey_cache.len.val = v.validators.vals.length)
    {ds : List Deposit} (same : ds.map pendingDeposit = (specPlan s f.electra' churn finalizedSlot).created) :
    TailFits v ds.length (ds.map (·.amount.val)).sum := by
  have size := size_of_start start
  have amounts := depositPlan_amounts (target := specTarget s) (waits := depositWaits s finalizedSlot)
    (limit := Preset.mainnet.MAX_PENDING_DEPOSITS_PER_EPOCH.toNat)
    (available := (s.depositBalanceToConsume f.electra').toNat + churn.toNat) s.validators.data.size
    (s.pendingDeposits f.electra').data.toList 0 0
  change creditSum (specPlan s f.electra' churn finalizedSlot).credits _ +
    pendingAmount (specPlan s f.electra' churn finalizedSlot).created ≤ _ at amounts
  have supply := ready.supply
  rw [pendingDepositSum_of_electra f.electra'] at supply
  have ether : (ds.map (·.amount.val)).sum = pendingAmount (specPlan s f.electra' churn finalizedSlot).created := by
    rw [← same, pendingAmount, List.map_map]; rfl
  have credited := balanceSum_creditAll (specPlan s f.electra' churn finalizedSlot).credits s
  rw [ready.balances] at credited
  have funds : v.funds ≤ balanceSum s + creditSum (specPlan s f.electra' churn finalizedSlot).credits s.validators.data.size := by
    rw [funds_eq, start]; exact credited
  have staked : v.staked ≤ effectiveBalanceSum s +
      (balanceSum s + creditSum (specPlan s f.electra' churn finalizedSlot).credits s.validators.data.size) := by
    rw [staked_eq, start]
    refine Nat.le_trans (refreshedList_sum_le done _ _ ?_ ?_) (Nat.add_le_add_left credited _)
    · exact (creditAll_balances_size _ _).trans ready.balances
    · have : effectiveBalanceSum s + balanceSum (creditAll (specPlan s f.electra' churn finalizedSlot).credits s) < 2 ^ 63 := by omega
      exact this
  refine ⟨aligned_of_start start ready.balances ready.participation ready.scores, pubkeys, whole, ?_, ?_, ?_⟩
  · have := ready.distinct
    unfold PubkeysDistinct at this ⊢
    rw [validatorKeys_unstaked, start, refreshed_unstaked]
    rw [validatorKeys_unstaked] at this
    exact this
  · have count : ds.length ≤ (s.pendingDeposits f.electra').data.size := by
      rw [← List.length_map (f := pendingDeposit), same]
      unfold specPlan
      rw [depositPlan_created]
      refine (List.length_filter_le _ _).trans ?_
      rw [List.length_take, Array.length_toList]
      exact Nat.min_le_right _ _
    have := ready.room
    omega
  · omega

/-- The queue is not in what the deposits need. -/
theorem TailFits.queue {a b : Nat} (fits : TailFits v a b) (q c) :
    TailFits ({ v with pending_deposits := q, deposit_balance_to_consume := c } : View f) a b := by
  have sameKeys : PubkeysOk ({ v with pending_deposits := q, deposit_balance_to_consume := c } : View f).abs v.pubkey_cache := by
    have := fits.keys
    unfold PubkeysOk at this ⊢
    simpa only [abs_validators_data] using this
  have distinct : PubkeysDistinct ({ v with pending_deposits := q, deposit_balance_to_consume := c } : View f).abs := by
    have := fits.distinct
    unfold PubkeysDistinct validatorKeys at this ⊢
    simpa only [abs_validators_data] using this
  exact ⟨⟨fits.aligned.1, fits.aligned.2, fits.aligned.3, fits.aligned.4⟩, sameKeys, fits.whole, distinct, fits.room, fits.funds⟩

end LeanLh.Refines
