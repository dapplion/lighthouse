module

public import LeanLh.Refines.EpochQueues.Iterators
public import LeanLh.Refines.EpochQueues.PlanLoop

/-!
# The new queue of deposits

After the loop the code keeps the deposits that the plan did not reach, and puts the postponed ones behind them.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open lean_entry LeanLh.StateAbs LeanLh.Refines.Withdrawals
open state_processing.per_epoch_processing.single_pass

variable {f : Live}

abbrev Deposit := types.deposit.pending_deposit.PendingDeposit

theorem iter_from_ok {U : Type} (xs : Model.BoundedList (f.limit 134217728) Deposit) {n : Usize} (inside : n.val ≤ xs.vals.length) :
    milhouse.any_list.AnyListRef.iter_from.U134217728 (View.refOf134217728 (U := U) xs) n =
      ok (.Ok (View.iterOf f (xs.vals.drop n.val))) := by
  have rest : ∀ len, Model.iterFrom xs.vals len n = .Ok ⟨xs.vals.drop n.val⟩ := fun len => by simp [Model.iterFrom, inside]
  cases f <;> simp only [View.refOf134217728, milhouse.any_list.AnyListRef.iter_from.U134217728, rest] <;> rfl

/-- The loop that adds the postponed deposits. -/
theorem postponed_loop_ok (ds : List Deposit) :
    ∀ (iter : alloc.vec.into_iter.IntoIter Deposit) (queue : alloc.vec.Vec Deposit), iter.val = ds →
      queue.val.length + ds.length < Usize.max →
      ∃ queue', process_epoch_single_pass_loop1 iter queue = ok queue' ∧ queue'.val = queue.val ++ ds := by
  unfold process_epoch_single_pass_loop1
  induction ds with
  | nil =>
    intro iter queue same room
    refine ⟨queue, ?_, by simp⟩
    rw [loop.eq_1]
    simp only [process_epoch_single_pass_loop1.body, Attestations.into_iter_none same, lh]
  | cons d ds ih =>
    intro iter queue same room
    simp only [List.length_cons] at room
    obtain ⟨iter', next, same'⟩ := Attestations.into_iter_some same
    obtain ⟨longer, push, value⟩ := vec_push_ok queue d (by omega)
    obtain ⟨last, runs, value'⟩ := ih iter' longer same' (by rw [value]; simp; omega)
    refine ⟨last, ?_, by rw [value', value]; simp⟩
    rw [loop.eq_1]
    simp only [process_epoch_single_pass_loop1.body, next, push, lh]
    exact runs

theorem list_try_from_ok {I J T U : Type} (inst : core.iter.traits.collect.IntoIterator I T J) (i : I) (j : J) (xs : List T)
    (into : inst.into_iter i = ok j) (items : Model.collect inst.iteratorInst j = ok xs)
    (fits : xs.length ≤ 134217728 ∧ xs.length ≤ Usize.max) :
    milhouse.list.List.try_from_iter.U134217728 U inst i = ok (.Ok ⟨xs, fits.1, fits.2⟩) := by
  simp only [milhouse.list.List.try_from_iter.U134217728, into, items, bind_ok, Model.BoundedList.ofList?, fits, and_self,
    ↓reduceDIte]

theorem progressive_try_from_ok {I J T U : Type} (inst : core.iter.traits.collect.IntoIterator I T J) (i : I) (j : J)
    (xs : List T) (into : inst.into_iter i = ok j) (items : Model.collect inst.iteratorInst j = ok xs)
    (fits : xs.length ≤ Usize.max) :
    milhouse.progressive_list.ProgressiveList.try_from_iter U inst i = ok (.Ok ⟨xs, fits, fits⟩) := by
  simp only [milhouse.progressive_list.ProgressiveList.try_from_iter, into, items, bind_ok, Model.BoundedList.ofList?, fits,
    and_self, ↓reduceDIte]

theorem set_pending_deposits_ok (v : View f) (queue : alloc.vec.Vec Deposit) (room : queue.val.length ≤ f.limit 134217728)
    (fits : queue.val.length ≤ Usize.max) :
    ∃ q : Model.BoundedList (f.limit 134217728) Deposit, q.vals = queue.val ∧
      types.state.beacon_state.BeaconState.set_pending_deposits_from_iter alloc.alloc.Global
        (core.iter.traits.collect.IntoIteratorVec Deposit) v.state queue =
      ok (.Ok (), ({ v with pending_deposits := q } : View f).state) := by
  have collected : Model.collect (core.iter.traits.iterator.IteratorVecIntoIter Deposit) queue = ok queue.val :=
    Attestations.collect_eq _ _ _ (Attestations.into_iter_yields _ _ rfl)
  cases f with
  | fulu =>
    refine ⟨⟨queue.val, room, fits⟩, rfl, ?_⟩
    have made := list_try_from_ok (U := milhouse.update_map.MaxMap (vec_map.VecMap Deposit))
      (core.iter.traits.collect.IntoIteratorVec Deposit) queue queue _ rfl collected ⟨room, fits⟩
    simp only [types.state.beacon_state.BeaconState.set_pending_deposits_from_iter, View.state, View.toFulu, made, lh]
  | gloas =>
    refine ⟨⟨queue.val, fits, fits⟩, rfl, ?_⟩
    have made := progressive_try_from_ok (U := milhouse.update_map.MaxMap (vec_map.VecMap Deposit))
      (core.iter.traits.collect.IntoIteratorVec Deposit) queue queue _ rfl collected fits
    simp only [types.state.beacon_state.BeaconState.set_pending_deposits_from_iter, View.state, View.toGloas, made, lh]

/-- The deposits from the place where the plan stopped. -/
theorem queue_rest_ok {U : Type} (xs : List Deposit) (small : xs.length ≤ Usize.max) :
    ∃ (copies : core.iter.adapters.cloned.Cloned (milhouse.any_list.AnyListIter Deposit U)) (queue : alloc.vec.Vec Deposit),
      core.iter.traits.iterator.Iterator.cloned
        (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator Deposit U)
        types.deposit.pending_deposit.PendingDeposit.Insts.CoreCloneClone
        (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator Deposit U) (View.iterOf f xs) = ok copies ∧
      core.iter.traits.iterator.Iterator.collect.default
        (core.iter.adapters.cloned.Cloned.Insts.CoreIterTraitsIteratorIterator
          (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator Deposit U)
          types.deposit.pending_deposit.PendingDeposit.Insts.CoreCloneClone)
        (core.iter.traits.collect.FromIteratorVec Deposit) copies = ok queue ∧ queue.val = xs := by
  obtain ⟨queue, run, value⟩ := Attestations.collect_vec_ok _ xs _ (cloned_yields _
    types.deposit.pending_deposit.PendingDeposit.Insts.CoreCloneClone (fun d => by simp only [lh]) xs _
    (list_yields (f := f) (U := U) xs)) small
  exact ⟨_, queue, rfl, run, value⟩

end LeanLh.Refines
