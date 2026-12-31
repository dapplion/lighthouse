module

public import LeanLh.Refines.EpochQueues.After
public import LeanLh.Refines.EpochQueues.Queue
public import LeanLh.Refines.EpochQueues.NewDeposits
public import LeanLh.Refines.EpochQueues.ConsolidationsRun
public import LeanLh.Refines.EpochQueues.Payments
public import LeanLh.Refines.EpochLoop.Fields

/-!
# The run of the code after the loop

The code after the loop as a chain of its steps, each with the state that it leaves.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs View LeanLh.Refines.Withdrawals
open state_processing.per_epoch_processing.single_pass state_processing.epoch_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The payments of the builders, that only Gloas has. -/
def PaymentsRun (spec : types.core.chain_spec.ChainSpec) (ctxt : StateContext) (v w : View f) : Prop :=
  match f with
  | .fulu => w = v
  | .gloas => process_builder_pending_payments v.state ctxt spec = ok (.Ok (), w.state)

/-- The run from the queue of the deposits to the new validators. -/
structure DepositsRun (spec : types.core.chain_spec.ChainSpec) (v w : View f) (ctxt : PendingDepositsContext) (added : AddedList) : Prop where
  inside : ctxt.next_deposit_index.val ≤ v.pending_deposits.vals.length
  steps : ∃ (copies : core.iter.adapters.cloned.Cloned (milhouse.any_list.AnyListIter Deposit (Values Deposit)))
      (rest queue : alloc.vec.Vec Deposit) (iter1 iter2 : alloc.vec.into_iter.IntoIter Deposit) (v0 v1 : View f),
    core.iter.traits.iterator.Iterator.cloned
        (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator Deposit (Values Deposit))
        types.deposit.pending_deposit.PendingDeposit.Insts.CoreCloneClone
        (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator Deposit (Values Deposit))
        (View.iterOf f (v.pending_deposits.vals.drop ctxt.next_deposit_index.val)) = ok copies ∧
    core.iter.traits.iterator.Iterator.collect.default
        (core.iter.adapters.cloned.Cloned.Insts.CoreIterTraitsIteratorIterator
          (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator Deposit (Values Deposit))
          types.deposit.pending_deposit.PendingDeposit.Insts.CoreCloneClone)
        (core.iter.traits.collect.FromIteratorVec Deposit) copies = ok rest ∧
    alloc.vec.IntoIteratorVec.into_iter ctxt.deposits_to_postpone = ok iter1 ∧
    process_epoch_single_pass_loop1 iter1 rest = ok queue ∧
    types.state.beacon_state.BeaconState.set_pending_deposits_from_iter alloc.alloc.Global
      (core.iter.traits.collect.IntoIteratorVec Deposit) v.state queue = ok (.Ok (), v0.state) ∧
    ({ v0 with deposit_balance_to_consume := ctxt.deposit_balance_to_consume } : View f) = v1 ∧
    alloc.vec.IntoIteratorVec.into_iter ctxt.new_validator_deposits = ok iter2 ∧
    process_epoch_single_pass_loop2 iter2 v1.state spec f.forkName (alloc.vec.Vec.new (Key × Usize)) = ok (w.state, spec, added, none)

theorem afterLoop_run {v v2 v3 v4 w : View f} {conf : SinglePassConfig} {ctxt : PendingDepositsContext} {context : StateContext}
    {cache cache3 cache4 : PreEpochCache} {band : EffectiveBalancesContext}
    {set : alloc.collections.btree.set.BTreeSet Usize alloc.alloc.Global} {added : AddedList}
    {a b c d s p ec ec1 back}
    (effective : conf.effective_balance_updates = true) (consolidations : conf.pending_consolidations = true)
    (payments : conf.builder_pending_payments = true) (named : context.fork_name = f.forkName)
    (deposits : DepositsRun spec v v2 ctxt added)
    (borrow : types.state.beacon_state.BeaconState.mutable_validator_fields v2.state = ok (.Ok (a, b, c, d, s, p, ec, ec1), back))
    (updated : process_epoch_single_pass_loop3 back c d s ec ec1 ⟨alloc.vec.Vec.deref added, 0⟩ spec context.current_epoch context.next_epoch
      context.finalized_checkpoint context.is_in_inactivity_leak context.total_active_balance context.churn_limit context.fork_name
      cache band a b d p = ok (v3.state, cache3, none))
    (moved : process_pending_consolidations v3.state set cache3 band true context spec = ok (.Ok (), v4.state, cache4))
    (paid : PaymentsRun spec context v4 w) (k) :
    afterLoop k v.state spec conf ctxt context.fork_name context.current_epoch context.next_epoch
        context.finalized_checkpoint context.is_in_inactivity_leak context.total_active_balance context.churn_limit
        cache band set = k spec w.state cache4 := by
  obtain ⟨inside, copies, rest, queue, iter1, iter2, v0, v1, clone, collect, into1, postponed, written, consumed, into2, created⟩ := deposits
  obtain ⟨current_epoch, next_epoch, finalized_checkpoint, leak, total, churn, fork_name⟩ := context
  dsimp only at named updated ⊢
  subst named
  have slice : core.slice.Slice.iter (alloc.vec.Vec.deref added) = ok ⟨alloc.vec.Vec.deref added, 0⟩ := rfl
  unfold afterLoop
  simp only [lh, iter_from_ok _ inside, clone, collect, into1, into2, postponed, written, okOr, consumed, created, borrow, slice, updated,
    effective, consolidations, payments, moved, ↓reduceIte]
  cases f with
  | fulu =>
    obtain rfl : w = v4 := paid
    have late : ¬ Fork.glamsterdam ≤ Live.fulu.fork := by decide
    simp only [late, lh, ↓reduceIte]
  | gloas =>
    have paid : process_builder_pending_payments v4.state _ spec = ok (.Ok (), w.state) := paid
    have late : Fork.glamsterdam ≤ Live.gloas.fork := by decide
    simp only [late, lh, paid, ↓reduceIte]

end LeanLh.Refines
