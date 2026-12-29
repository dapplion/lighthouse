module

public import LeanLh.Refines.Selection.ProposerIndices
public import LeanLh.Spec.ProposerLookahead

/-!
# The step of the proposer lookahead

The code moves the second half of the lookahead to the front, and writes the new proposers after it, one by one.
-/

@[expose] public section

namespace LeanLh.Refines.Selection

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Hashing
open state_processing.per_epoch_processing.single_pass

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

attribute [-lh] usize_safe_add_eq usize_safe_sub_eq

theorem into_iter_done (it : alloc.vec.into_iter.IntoIter Usize) (listed : it.val = []) :
    alloc.vec.into_iter.IteratorIntoIter.next it = ok (none, it) := by
  unfold alloc.vec.into_iter.IteratorIntoIter.next
  split
  · rfl
  · next h => rw [listed] at h; cases h

theorem into_iter_next (it : alloc.vec.into_iter.IntoIter Usize) (j : Usize) (rest : List Usize)
    (listed : it.val = j :: rest) :
    ∃ it' : alloc.vec.into_iter.IntoIter Usize, alloc.vec.into_iter.IteratorIntoIter.next it = ok (some j, it') ∧
      it'.val = rest := by
  unfold alloc.vec.into_iter.IteratorIntoIter.next
  split
  · next h => rw [listed] at h; cases h
  · next hd tl h => rw [listed] at h; cases h; exact ⟨_, rfl, by simp⟩

theorem set_opt_some {α : Type} (x : α) : ∀ (l : List α) (i : Nat), l.set_opt i (some x) = l.set i x
  | [], _ => by simp
  | a :: l, 0 => by simp
  | a :: l, i + 1 => by rw [List.set_opt_cons_nzero' _ _ _ _ (Nat.succ_pos i)]; exact congrArg _ (set_opt_some x l i)

theorem get_mut_run (s : Slice U64) (i : Usize) (inside : i.val < s.val.length) :
    ∃ back, core.slice.Slice.get_mut (core.slice.index.SliceIndexUsizeSlice U64) s i = ok (some s.val[i.val], back) ∧
      ∀ x, back (some x) = s.set i x := by
  refine ⟨s.set_opt i, ?_, fun x => ?_⟩
  · exact congrArg (fun o => ok (o, s.set_opt i)) (List.getElem?_eq_getElem inside)
  · apply Slice.eq_iff _ _ |>.mpr
    rw [Slice.set_opt_val_eq, set_opt_some, Slice.set_val_eq]

/-- The loop that writes the proposers at the end of the lookahead. -/
theorem lookahead_loop (h64 : System.Platform.numBits = 64) (start : Usize) :
    ∀ (rest : List Usize) (it : alloc.vec.into_iter.IntoIter Usize) (count : Usize) (look : alloc.vec.Vec U64),
      it.val = rest → start.val + count.val + rest.length ≤ look.val.length →
      ∃ look', process_proposer_lookahead_loop ⟨it, count⟩ look start = ok (look', none) ∧
        look'.val = look.val.take (start.val + count.val) ++ rest.map (UScalar.cast .U64) ++
          look.val.drop (start.val + count.val + rest.length) := by
  intro rest
  induction rest with
  | nil =>
    intro it count look listed _
    refine ⟨look, ?_, by simp⟩
    have body : process_proposer_lookahead_loop.body start ⟨it, count⟩ look = ok (.done (look, none)) := by
      simp only [process_proposer_lookahead_loop.body, core.iter.adapters.enumerate.IteratorEnumerate.next,
        into_iter_done it listed, lh]
    unfold process_proposer_lookahead_loop
    rw [loop.eq_1]
    simp only [body, bind_ok]
  | cons j rest ih =>
    intro it count look listed room
    rw [List.length_cons] at room
    have most := look.property
    have wide : Usize.max = 2 ^ 64 - 1 := by rw [Usize.max, Usize.numBits, UScalarTy.numBits, h64]
    obtain ⟨it', next, listed'⟩ := into_iter_next it j rest listed
    obtain ⟨place, addRun, placeVal⟩ := add_run h64 start count (by omega)
    obtain ⟨count', countRun, countVal⟩ := usize_add_ok h64 count 1#usize (by show _ + 1 < _; omega)
    have inside : place.val < look.val.length := by omega
    obtain ⟨back, mutRun, write⟩ := get_mut_run look.slice place inside
    have body : process_proposer_lookahead_loop.body start ⟨it, count⟩ look =
        ok (.cont (⟨it', count'⟩, look.set place (UScalar.cast .U64 j))) := by
      simp only [process_proposer_lookahead_loop.body, core.iter.adapters.enumerate.IteratorEnumerate.next,
        next, countRun, addRun, lh, alloc.vec.Vec.deref_mut, mutRun, write]
      rfl
    have oneVal : (1#usize).val = 1 := rfl
    obtain ⟨look', run, value⟩ := ih it' count' (look.set place (UScalar.cast .U64 j)) listed' (by
      rw [alloc.vec.Vec.set_val_eq, List.length_set]; omega)
    refine ⟨look', ?_, ?_⟩
    · unfold process_proposer_lookahead_loop at run ⊢
      rw [loop.eq_1]
      simp only [body, bind_ok]
      exact run
    · rw [value, alloc.vec.Vec.set_val_eq, placeVal, countVal, oneVal]
      have shift : start.val + (count.val + 1) = start.val + count.val + 1 := by omega
      rw [shift, LeanLh.Spec.take_set_succ _ _ _ (by omega), List.drop_set_of_lt (by omega)]
      simp only [List.append_assoc, List.map_cons, List.cons_append, List.nil_append, List.length_cons]
      congr 4; omega

/-- The lookahead that drops its first `n` entries and gets `n` new ones at its end, as the spec writes it. -/
theorem moved_vector {α : Type} {N n : Nat} (old new : Vector α N) (last : Vector α n) (fits : n ≤ N)
    (inside : ∀ position : Fin N, ¬ position.val + n < old.size → position.val + n - old.size < n)
    (values : new.toList = old.toList.drop n ++ last.toList) :
    new = Vector.ofFn fun (position : Fin N) =>
      if kept : position.val + n < old.size then old[position.val + n]
      else last[position.val + n - old.size]'(inside position kept) := by
  refine Vector.ext fun i hi => ?_
  have at_i : new.toList[i]? = (old.toList.drop n ++ last.toList)[i]? := by rw [values]
  rw [Vector.getElem?_toList, Vector.getElem?_eq_getElem hi, List.getElem?_append, List.length_drop,
    Vector.length_toList] at at_i
  rw [Vector.getElem_ofFn]
  refine Option.some.inj (at_i.trans ?_)
  by_cases kept : i + n < N
  · rw [ite_eq_left (by omega), List.getElem?_drop, Nat.add_comm n i, Vector.getElem?_toList,
      Vector.getElem?_eq_getElem kept]
    exact congrArg some (dite_eq_left (c := i + n < old.size) kept).symm
  · have back : i + n - N < n := inside ⟨i, hi⟩ kept
    rw [ite_eq_right (by omega), show i - (N - n) = i + n - N by omega, Vector.getElem?_toList,
      Vector.getElem?_eq_getElem back]
    refine congrArg some ?_
    symm
    exact dite_eq_right kept

/-- The write to the front does not touch the second half. -/
theorem copy_ok (s : Slice U64) (size : s.val.length = 64) (i : Usize) (half : i.val = 32) :
    ∃ s', core.slice.Slice.copy_within (core.ops.range.RangeFrom.Insts.CoreOpsRangeRangeBounds Std.Usize)
        core.marker.CopyU64 s { start := i } 0#usize = ok s' ∧
      s'.val = s.val.drop 32 ++ s.val.drop 32 := by
  have whole : (s.val.take 0 ++ (s.val.take 64).drop 32 ++ s.val.drop (0 + (64 - 32))) = s.val.drop 32 ++ s.val.drop 32 := by
    rw [List.take_of_length_le (Nat.le_of_eq size)]; simp
  have small : (s.val.drop 32 ++ s.val.drop 32).length ≤ Usize.max := by simp [size]; scalar_tac
  refine ⟨.from _ small, ?_, by simp⟩
  simp only [core.slice.Slice.copy_within, core.ops.range.RangeFrom.Insts.CoreOpsRangeRangeBounds.start_bound,
    core.ops.range.RangeFrom.Insts.CoreOpsRangeRangeBounds.end_bound, bind_ok, half, size, show (0#usize).val = 0 from rfl, whole, Model.slice]
  rw [ite_eq_left (by omega), dite_eq_left small]

end LeanLh.Refines.Selection

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Hashing Selection
open state_processing.per_epoch_processing.single_pass

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

attribute [-lh] usize_safe_add_eq usize_safe_sub_eq

/-- The step of the proposer lookahead. It writes the lookahead only. -/
theorem process_proposer_lookahead_corr (setting : Setting spec config) (v : View f) (ready : LookaheadReady config v)
    (fulu : .fusaka ≤ f.fork) :
    StepCorr (process_proposer_lookahead v.state spec) (processProposerLookahead v.abs fulu)
      (fun _ w => ∃ lookahead, w = { v with proposer_lookahead := lookahead }) := by
  have h64 := setting.h64
  have low := getCurrentEpoch_lt v.abs
  have next := next_toNat v.abs
  have sum : addChecked (getCurrentEpoch v.abs) Preset.mainnet.MIN_SEED_LOOKAHEAD = .ok (getCurrentEpoch v.abs + 1) :=
    ite_eq_left (by show _ + 1 < 2 ^ 64; omega)
  have two : (getCurrentEpoch v.abs + 1 + 1).toNat = (getCurrentEpoch v.abs).toNat + 2 := by
    rw [UInt64.toNat_add, next]; show (_ + 1 + 1) % 2 ^ 64 = _; omega
  have sum' : addChecked (getCurrentEpoch v.abs + 1) 1 = .ok (getCurrentEpoch v.abs + 1 + 1) :=
    ite_eq_left (by rw [next]; show _ + 1 + 1 < 2 ^ 64; omega)
  have proposers := get_beacon_proposer_indices_corr setting v ready (toU64 (getCurrentEpoch v.abs + 1 + 1))
    (by rw [u64_toU64]; exact two)
  rw [u64_toU64] at proposers
  unfold process_proposer_lookahead processProposerLookahead
  have half : (UScalar.cast UScalarTy.Usize 32#u64).val = 32 := cast_usize_val h64 32#u64
  let old : alloc.vec.Vec U64 := .from v.proposer_lookahead.vals (by have := v.proposer_lookahead.len_eq; scalar_tac)
  have oldVal : old.val = v.proposer_lookahead.vals := by simp [old]
  have size : old.slice.val.length = 64 := (congrArg List.length oldVal).trans v.proposer_lookahead.len_eq
  obtain ⟨moved, copyRun, movedVal⟩ := copy_ok old.slice size (UScalar.cast UScalarTy.Usize 32#u64) half
  obtain ⟨place, subRun, placeVal⟩ : ∃ m, Usize.Insts.Safe_arithSafeArithUsize.safe_sub 64#usize
      (UScalar.cast UScalarTy.Usize 32#u64) = ok (.Ok m) ∧ m.val = 32 := by
    refine ⟨_, by rw [usize_safe_sub_eq, ite_eq_left (by rw [half]; decide)], ?_⟩
    rw [half]; exact Committees.usizeOf_u64 h64 (by decide)
  simp only [milhouse.vector.Clone.clone.U64, milhouse.vector.Vector.to_vec.U64, lh, alloc.vec.Vec.deref_mut,
    show alloc.vec.Vec.slice (.from v.proposer_lookahead.vals _) = old.slice from rfl, copyRun, subRun,
    setting.fits.min_seed_lookahead, sum, sum', liftArith, u64_toU64, Except.mapError]
  rcases proposers with ⟨_, p, run, value, l, rfl, same⟩ | ⟨_, err, run, value, e, rfl⟩
  · have count : l.val.length = 32 := by
      have := congrArg List.length same
      rw [List.length_map, Vector.length_toList] at this
      exact this
    obtain ⟨it, iterRun, listed⟩ : ∃ it : alloc.vec.into_iter.IntoIter Usize,
        alloc.vec.IntoIteratorVec.into_iter l = ok it ∧ it.val = l.val := ⟨l, rfl, rfl⟩
    obtain ⟨new, loopRun, newVal⟩ := lookahead_loop h64 place l.val it 0#usize { slice := moved } listed (by
      show place.val + 0 + l.val.length ≤ moved.val.length
      rw [movedVal, placeVal, count, List.length_append, List.length_drop, size])
    have written : new.val = v.proposer_lookahead.vals.drop 32 ++ l.val.map (UScalar.cast .U64) := by
      have front : moved.val.take (place.val + 0) = v.proposer_lookahead.vals.drop 32 := by
        rw [movedVal, placeVal, ← oldVal]
        exact List.take_left' (by rw [List.length_drop, size])
      have back : moved.val.drop (place.val + 0 + l.val.length) = [] :=
        List.drop_eq_nil_of_le (by rw [movedVal, placeVal, count, List.length_append, List.length_drop, size])
      refine newVal.trans ((congr (congrArg _ (congrArg (· ++ _) front)) back).trans (List.append_nil _))
    have full : new.val.length = 64 := by
      rw [written, List.length_append, List.length_drop, List.length_map, count, v.proposer_lookahead.len_eq]
    have values : new.val.map u64 = (v.proposer_lookahead.vals.map u64).drop 32 ++ p.toList := by
      rw [written, List.map_append, List.map_map, List.map_drop, ← same]
      refine congrArg _ (List.map_congr_left fun j _ => UInt64.toNat_inj.mp ?_)
      rw [Function.comp_apply, u64_toNat, cast_u64_val h64, index_toNat h64]
    simp only [run, value, lh, core.iter.traits.iterator.Iterator.enumerate.trait_default,
      core.iter.traits.iterator.Iterator.enumerate.default, iterRun, loopRun,
      milhouse.vector.Vector.new.U64, full, ↓reduceDIte, okOr]
    refine .inl ⟨_, _, rfl, rfl, (), { v with proposer_lookahead := ⟨new.val, full⟩ }, rfl, ?_, _, rfl⟩
    rw [View.abs_with_proposer_lookahead]
    refine congrArg (fun q => { v.abs with proposerLookahead := q }) (funext fun _ => ?_)
    refine moved_vector (v.abs.proposerLookahead fulu) (vec u64 ⟨new.val, full⟩) p (by decide)
      (fun position kept => by have := position.isLt; simp only [Vector.size] at kept ⊢; omega) ?_
    have oldList : (v.abs.proposerLookahead fulu).toList = v.proposer_lookahead.vals.map u64 := by
      rw [View.abs_proposer_lookahead]; exact Committees.vec_toList u64 v.proposer_lookahead
    rw [oldList]
    exact (Committees.vec_toList u64 _).trans values
  · simp only [run, value, lh]
    exact .err

end LeanLh.Refines
