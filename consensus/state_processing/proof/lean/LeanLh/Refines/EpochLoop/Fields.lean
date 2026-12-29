module

public import LeanLh.Refines.EpochLoop.Basics
public import LeanLh.Refines.Hashing

/-!
# The borrowed fields and the iterators of the loop

The loop borrows eight fields of the state at once, walks over three lists with a copy-on-write iterator, and over
the index and the two lists of flags with a zipped iterator.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open Aeneas Aeneas.Std Result
open EthLib EthLib.Consensus
open lean_entry LeanLh.StateAbs View
open lean_entry.state_processing.per_epoch_processing.single_pass

variable {f : Live} {T : Type} {U : Type}

/-! ## The copy-on-write iterator -/

/-- The iterator that has returned `done` and has `rest` to go. -/
structure CowAt (it : milhouse.any_list.AnyListIterCow T U) (done rest : List T) : Prop where
  done : it.done = done
  rest : it.rest = rest

/-- One step: the next value, and the iterator when the value comes back. -/
theorem CowAt.next {it : milhouse.any_list.AnyListIterCow T U} {done rest : List T} {x : T}
    (here : CowAt it done (x :: rest)) :
    ∃ i back, milhouse.any_list.AnyListIterCow.next_cow it = ok (some (i, ⟨x⟩), back) ∧
      ∀ y, CowAt (back (some (i, ⟨y⟩))) (done ++ [y]) rest := by
  obtain ⟨before, after, bound⟩ := it
  obtain ⟨h, h'⟩ := here
  dsimp only at h h'
  subst h h'
  exact ⟨_, _, rfl, fun y => ⟨rfl, rfl⟩⟩

@[simp] theorem mut_iter_cow (xs : Model.BoundedList (f.limit 1099511627776) T) :
    milhouse.any_list.AnyListMut.iter_cow.U1099511627776 (mutOf1099511627776 (U := U) xs) =
      ok (xs.iterCow.1, fun it => mutOf1099511627776 (xs.iterCow.2 it)) := by cases f <;> rfl

theorem iterCow_start (xs : Model.BoundedList (f.limit 1099511627776) T) :
    CowAt (U := U) xs.iterCow.1 [] xs.vals := ⟨rfl, rfl⟩

/-- At the end the list holds the values that came back. -/
theorem iterCow_end (xs : Model.BoundedList (f.limit 1099511627776) T) {it : milhouse.any_list.AnyListIterCow T U}
    {values : List T} (here : CowAt it values []) (size : values.length = xs.vals.length) :
    (xs.iterCow.2 it).vals = values := by
  have same : it.done ++ it.rest = values := by rw [here.done, here.rest, List.append_nil]
  show (xs.setVals (it.done ++ it.rest)).vals = values
  rw [same]
  exact setVals_vals (Nat.le_of_eq size)

@[simp] theorem mut_len (xs : Model.BoundedList (f.limit 1099511627776) T) :
    milhouse.any_list.AnyListMut.len.U1099511627776 (mutOf1099511627776 (U := U) xs) = ok xs.len := by
  cases f <;> rfl

theorem mut_as_ref (xs : Model.BoundedList (f.limit 1099511627776) T) :
    ∃ r, milhouse.any_list.AnyListMut.as_ref.U1099511627776 (mutOf1099511627776 (U := U) xs) = ok r := by
  cases f <;> exact ⟨_, rfl⟩

theorem ref_to_owned (xs : milhouse.any_list.AnyListRef.U1099511627776 T U) :
    ∃ r, milhouse.any_list.AnyListRef.to_owned_list.U1099511627776 xs = ok r := by
  cases xs <;> exact ⟨_, rfl⟩

/-! ## The index and the flags -/

abbrev Flags := types.attestation.participation_flags.ParticipationFlags

/-- The iterator over the indices from `i` to `n` with the flags of the previous and the current epoch. -/
def itemsFrom (f : Live) (i n : Usize) (previous current : List Flags) :
    core.iter.adapters.map.Map (core.iter.adapters.zip.Zip (core.iter.adapters.zip.Zip (core.ops.range.Range Usize)
      (milhouse.any_list.AnyListIter Flags U)) (milhouse.any_list.AnyListIter Flags U))
      process_epoch_single_pass.closure_2 :=
  ⟨⟨⟨⟨i, n⟩, iterOf f previous⟩, iterOf f current⟩, ()⟩

local macro "items" : tactic => `(tactic|
  simp only [core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator.next, itemsFrom,
    core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair,
    core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair.next,
    milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator, core.iter.traits.iterator.IteratorRange])

abbrev itemsInst := core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair
  (core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair
    (core.iter.traits.iterator.IteratorRange core.iter.range.StepUsize)
    (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator Flags U))
  (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator Flags U)

theorem items_next {i n : Usize} (more : i.val < n.val) (p c : Flags) (ps cs : List Flags) :
    ∃ i' : Usize, i'.val = i.val + 1 ∧
      core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator.next (itemsInst (U := U))
        process_epoch_single_pass.closure_2.Insts.CoreOpsFunctionFnMutTuplePairPairUsizeParticipationFlagsParticipationFlagsTupleUsizeParticipationFlagsParticipationFlags
        (itemsFrom f i n (p :: ps) (c :: cs)) = ok (some (i, p, c), itemsFrom f i' n ps cs) := by
  obtain ⟨⟨i', n'⟩, step, rfl, run⟩ := Hashing.next_lt_usize ⟨i, n⟩ more
  refine ⟨i', step, ?_⟩
  items
  simp only [run, bind_ok, bind_tc_ok, uncurry_apply_pair, iterOf_next_cons,
    process_epoch_single_pass.closure_2.Insts.CoreOpsFunctionFnMutTuplePairPairUsizeParticipationFlagsParticipationFlagsTupleUsizeParticipationFlagsParticipationFlags.call_mut]

theorem items_end {i n : Usize} (last : n.val ≤ i.val) (ps cs : List Flags) :
    core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator.next (itemsInst (U := U))
        process_epoch_single_pass.closure_2.Insts.CoreOpsFunctionFnMutTuplePairPairUsizeParticipationFlagsParticipationFlagsTupleUsizeParticipationFlagsParticipationFlags
        (itemsFrom f i n ps cs) = ok (none, itemsFrom f i n ps cs) := by
  have run := Hashing.next_ge_usize ⟨i, n⟩ last
  items
  simp only [run, bind_ok, uncurry_apply_pair]

/-! ## The borrowed fields -/

/-- `mutable_validator_fields` borrows the fields, and writes them back at the end. -/
theorem mutable_validator_fields_state (v : View f) :
    ∃ back, types.state.beacon_state.BeaconState.mutable_validator_fields v.state =
        ok (.Ok (mutOf1099511627776 v.validators, mutOf1099511627776 v.balances,
          refOf1099511627776 v.previous_epoch_participation, refOf1099511627776 v.current_epoch_participation,
          mutOf1099511627776 v.inactivity_scores, v.progressive_balances_cache, v.exit_cache, v.epoch_cache), back) ∧
      ∀ validators balances scores previous current progressive exits epochs,
        back (.Ok (mutOf1099511627776 validators, mutOf1099511627776 balances, previous, current,
            mutOf1099511627776 scores, progressive, exits, epochs)) =
          View.state { v with
            validators, balances, inactivity_scores := scores, progressive_balances_cache := progressive,
            exit_cache := exits, epoch_cache := epochs } := by
  cases f <;>
  · simp only [types.state.beacon_state.BeaconState.mutable_validator_fields, state, toFulu, toGloas,
      milhouse.any_list.AnyListMut.Basic.U1099511627776, milhouse.any_list.AnyListMut.Progressive.U1099511627776,
      bind_ok, bind_tc_ok, uncurry_apply_pair]
    exact ⟨_, rfl, fun _ _ _ _ _ _ _ _ => rfl⟩

end LeanLh.Refines.SinglePass
