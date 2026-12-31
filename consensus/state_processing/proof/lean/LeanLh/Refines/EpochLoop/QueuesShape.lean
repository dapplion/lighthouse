module

public import LeanLh.Refines.EpochQueues.Tail
public import LeanLh.Refines.Slots.Defs

/-!
# The queues keep the lengths of two fields of Gloas

`QueuesKeep` of the area `EpochQueues` lets the fields of Gloas change. The next steps of the epoch need `GloasShaped`: the
lengths of the bits of the available payloads and of the withdrawals of the next payload.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs View
open lean_entry.state_processing.per_epoch_processing.single_pass lean_entry.state_processing.epoch_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The number of the availability bits of a state, and of the withdrawals of the next payload. -/
def gloasLengths : types.state.beacon_state.BeaconState → Nat × Nat
  | .Gloas s => (s.execution_payload_availability.bits.length, s.payload_expected_withdrawals.vals.length)
  | _ => (0, 0)

/-- The payments of the builders keep both lengths. -/
theorem payments_lengths (setting : Setting spec config) {y z : View .gloas} {context : StateContext}
    (room : y.extra.builder_pending_withdrawals.vals.length + 32 ≤ Usize.max) (run : PaymentsRun spec context y z) :
    gloasLengths z.state = gloasLengths y.state := by
  obtain ⟨queue, payments, run', -⟩ := process_builder_pending_payments_ok setting y context (by decide) room
  have same := run.symm.trans run'
  rw [Result.ok.injEq, Prod.mk.injEq] at same
  rw [same.2]
  rfl

/-- With the hypotheses of `afterLoop_ok`. -/
theorem afterLoop_shaped (setting : Setting spec config) {v : View f} {s : BeaconState Preset.mainnet f.fork}
    (ready : QueuesReady s f.altair' f.electra')
    {churn : Gwei} {finalizedSlot : Consensus.Slot} (churnLimit : depositChurnLimitAtFork config s = .ok churn)
    (finality : computeStartSlotAtEpoch Preset.mainnet s.finalizedCheckpoint.epoch = .ok finalizedSlot)
    (available : (s.depositBalanceToConsume f.electra').toNat + churn.toNat < 2 ^ 64)
    {ctxt : PendingDepositsContext}
    (planned : ContextPlan (specPlan s f.electra' churn finalizedSlot)
      ((s.depositBalanceToConsume f.electra').toNat + churn.toNat) ctxt)
    (start : v.abs = refreshed (fun i => decide (i < s.validators.data.size) && !inConsolidation s f.electra' i)
      (creditAll (specPlan s f.electra' churn finalizedSlot).credits s))
    (pubkeys : PubkeysOk v.abs v.pubkey_cache) (whole : v.pubkey_cache.len.val = v.validators.vals.length)
    {context : StateContext} (contextOk : StateContextOk v context)
    (total : getTotalActiveBalance s = .ok (u64 context.total_active_balance))
    {band : EffectiveBalancesContext} (banded : BandOk band)
    {set : alloc.collections.btree.set.BTreeSet Usize alloc.alloc.Global}
    (ordered : set.vals.Pairwise (fun i j => i.val < j.val))
    (members : ∀ i : Usize, i ∈ set.vals ↔ inConsolidation s f.electra' i.val = true)
    {cache : PreEpochCache} (next : NextCacheOk v.abs.validators.data.toList (getCurrentEpoch v.abs + 1) cache)
    (current : CurrentTotalsOk v.abs.validators.data.toList (v.abs.currentEpochParticipation f.altair').data.toList
      (getCurrentEpoch v.abs) v.progressive_balances_cache)
    {conf : SinglePassConfig} (effective : conf.effective_balance_updates = true)
    (consolidations : conf.pending_consolidations = true) (payments : conf.builder_pending_payments = true)
    {w : View f} {cache' : PreEpochCache}
    (runs : ∀ k, afterLoop k v.state spec conf ctxt context.fork_name context.current_epoch context.next_epoch
        context.finalized_checkpoint context.is_in_inactivity_leak context.total_active_balance context.churn_limit
        cache band set = k spec w.state cache') : GloasShaped v → GloasShaped w := by
  cases f with
  | fulu => exact fun _ => trivial
  | gloas =>
  intro shaped
  suffices same : gloasLengths w.state = gloasLengths v.state from
    ⟨(congrArg Prod.fst same).trans shaped.1, Nat.le_trans (Nat.le_of_eq (congrArg Prod.snd same)) shaped.2⟩
  have start : v.abs = refreshed (loopDone s) (creditAll (specPlan s Live.gloas.electra' churn finalizedSlot).credits s) := start
  have outside : ∀ i, s.validators.data.size ≤ i → loopDone s i = false := fun i past => by
    rw [loopDone, decide_eq_false (by omega), Bool.false_and]
  obtain ⟨w', added, t, run1, deposits⟩ := deposits_phase setting ready churnLimit finality available planned outside start pubkeys whole
  obtain ⟨vs, bs, ps, cs, ss, qs, carried, tFields⟩ := deposits.fields
  obtain ⟨news, grown, fresh⟩ := deposits.validators
  obtain ⟨_, _, ⟨_, _, _, _, _, _, wFields⟩, -⟩ := deposits.grown
  have wEpoch : getCurrentEpoch w'.abs = getCurrentEpoch v.abs := by simp only [getCurrentEpoch, abs_slot, wFields]
  have wContext : StateContextOk w' context :=
    ⟨by rw [wEpoch]; exact contextOk.current, by rw [wEpoch]; exact contextOk.next, contextOk.fork⟩
  obtain ⟨x, cache3, made, run2, xFields, madeEq, refreshing, key3⟩ :=
    created_phase setting ready start deposits wContext banded next current
  obtain ⟨y, cache4, balances, queue, run3, moved, yAbs, yFields, next4, current4, size4, funds, key4⟩ :=
    moved_phase setting ready start deposits wContext banded ordered members xFields madeEq refreshing
  have total' : getTotalActiveBalance { t with balances, pendingConsolidations := queue } = .ok (u64 context.total_active_balance) := by
    rw [← total]
    exact total_kept (by rw [tFields]) (by rw [tFields]) (by rw [tFields]) grown fresh
  have room : ∀ gloas : .glamsterdam ≤ Live.gloas.fork,
      (({ t with balances, pendingConsolidations := queue } : BeaconState Preset.mainnet Live.gloas.fork).builderPendingWithdrawals
        gloas).data.size + 32 < 2 ^ 64 := fun gloas => by
    have := ready.payments gloas
    rw [tFields]; exact this
  obtain ⟨z, t', run4, paid, zAbs, -, -, -⟩ := paid_phase setting yAbs total' room
  obtain ⟨a, b, c, d, scores, p, ec, ec1, back, borrow, updated⟩ := run2
  have runs' := fun k => afterLoop_run (cache := cache) effective consolidations payments contextOk.fork run1 borrow updated run3 run4 k
  have same : z.state = w.state := by
    have := (runs' fun _ s _ => ok (.Err .MissingEarliestExitEpoch, s)).symm.trans (runs fun _ s _ => ok (.Err .MissingEarliestExitEpoch, s))
    rw [Result.ok.injEq, Prod.mk.injEq] at this
    exact this.2
  have small : y.extra.builder_pending_withdrawals.vals.length + 32 ≤ Usize.max := by
    have here : (y.abs.builderPendingWithdrawals (by decide)).data.size = y.extra.builder_pending_withdrawals.vals.length := by
      simp [View.abs, StateAbs.gloas, View.toGloas]
    have fits := room (by decide)
    rw [← here, yAbs, Hashing.usize_max setting.h64]
    have : ((refreshed (fun _ => true) { t with balances, pendingConsolidations := queue }).builderPendingWithdrawals
      (by decide : .glamsterdam ≤ Live.gloas.fork)).data.size = (t.builderPendingWithdrawals (by decide)).data.size := rfl
    rw [this]
    have fits : (t.builderPendingWithdrawals (by decide)).data.size + 32 < 2 ^ 64 := fits
    omega
  rw [← same, payments_lengths setting small run4]
  obtain ⟨_, _, _, _, yEq⟩ := yFields
  rw [yEq, wFields]
  rfl

end LeanLh.Refines.SinglePass
