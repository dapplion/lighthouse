module

public import LeanLh.Refines.Slots.OnboardStep
public import LeanLh.Refines.Attestations.Lists

/-!
# `onboard_builders_from_pending_deposits`

The loop over the pending deposits, then the two lists that it made go into the state.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry LeanLh.Refines.Operations

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Onboard

theorem vec_yields {T : Type} (xs : List T) : ∀ v : alloc.vec.Vec T, v.val = xs →
    LeanLh.Refines.Withdrawals.Yields (core.iter.traits.iterator.IteratorVecIntoIter T) xs v := by
  induction xs with
  | nil =>
    intro v same
    refine ⟨v, ?_⟩
    show alloc.vec.into_iter.IteratorIntoIter.next v = _
    unfold alloc.vec.into_iter.IteratorIntoIter.next
    split
    · rfl
    · rename_i h; rw [same] at h; cases h
  | cons x xs ih =>
    intro v same
    show ∃ it', alloc.vec.into_iter.IteratorIntoIter.next v = ok (some x, it') ∧ _
    unfold alloc.vec.into_iter.IteratorIntoIter.next
    split
    · rename_i h; rw [same] at h; cases h
    · rename_i y ys h
      rw [same, List.cons.injEq] at h
      obtain ⟨rfl, rfl⟩ := h
      exact ⟨_, rfl, ih _ (by simp)⟩

theorem collect_vec {T : Type} (v : alloc.vec.Vec T) :
    Model.collect (core.iter.traits.iterator.IteratorVecIntoIter T) v = ok v.val :=
  LeanLh.Refines.Attestations.collect_eq _ _ _ (vec_yields v.val v rfl)

theorem ofList_ok {T : Type} (xs : List T) (few : xs.length ≤ Usize.max) :
    ∃ l : Model.BoundedList Usize.max T, Model.BoundedList.ofList? Usize.max xs = some l ∧ l.vals = xs := by
  unfold Model.BoundedList.ofList?
  rw [dite_eq_left ⟨few, few⟩]
  exact ⟨_, rfl, rfl⟩

/-- A progressive list takes each vector. -/
theorem list_from_vec {T : Type} (U : Type) (v : alloc.vec.Vec T) :
    ∃ l, milhouse.progressive_list.ProgressiveList.try_from_iter U (core.iter.traits.collect.IntoIteratorVec T) v =
      ok (.Ok l) ∧ l.vals = v.val := by
  obtain ⟨l, made, content⟩ := ofList_ok v.val v.property
  refine ⟨l, ?_, content⟩
  show (ok v >>= fun it => Model.collect (core.iter.traits.iterator.IteratorVecIntoIter T) it >>= fun items =>
    ok (match Model.BoundedList.ofList? Usize.max items with
      | some l => core.result.Result.Ok l
      | none => core.result.Result.Err milhouse.error.Error.BuilderFull)) = _
  rw [bind_tc_ok, collect_vec, bind_tc_ok, made]

theorem set_pending_deposits_ok (w : View .gloas) (kept : alloc.vec.Vec Onboard.Deposit) :
    ∃ l, types.state.beacon_state.BeaconState.set_pending_deposits_from_iter alloc.alloc.Global
        (core.iter.traits.collect.IntoIteratorVec Onboard.Deposit) w.state kept =
          ok (.Ok (), View.state ({ w with pending_deposits := l } : View .gloas)) ∧ l.vals = kept.val := by
  obtain ⟨l, made, content⟩ :=
    list_from_vec (milhouse.update_map.MaxMap (vec_map.VecMap types.deposit.pending_deposit.PendingDeposit)) kept
  refine ⟨l, ?_, content⟩
  unfold types.state.beacon_state.BeaconState.set_pending_deposits_from_iter
  simp only [View.state, made, lh]
  rfl

/-- The loop, against the fold of the spec. -/
theorem onboard_loop (setting : Setting spec config) (v : View .gloas) (caches : CachesOk v)
    (keys : (v.abs.validators.data.toList.map (·.pubkey)).Nodup) (cache) (s : Slice Deposit) :
    Corr (state_processing.upgrade.gloas.onboard_builders_from_pending_deposits_loop ⟨s, 0⟩ v.state cache spec
        (alloc.vec.Vec.new Deposit) ⟨[]⟩ (alloc.vec.Vec.new LhBuilder) ⟨[]⟩)
      ((s.val.map pendingDeposit).foldlM (onboardDeposit config .bls (validatorKeys v)) (hold v.abs [], #[]))
      (fun r t => ∃ keyCache kept builders,
        r = (View.state ({ v with pubkey_cache := keyCache } : View .gloas), kept, builders, none) ∧
        CachesOk ({ v with pubkey_cache := keyCache } : View .gloas) ∧ t = (hold v.abs builders.val, queue kept.val))
      (fun r => ∃ s p b e, r = (s, p, b, some (.Err e))) := by
  rw [List.foldlM_map]
  unfold state_processing.upgrade.gloas.onboard_builders_from_pending_deposits_loop
  refine Corr.loop_foldlM (Rel := Rel spec config v) ?_ ?_ s.val _ _ ?_
  · rintro ⟨iter, state, kept, set, builders, map⟩ t ⟨keyCache, items, rfl, ok', rfl, held⟩
    exact ⟨_, by simp only [state_processing.upgrade.gloas.onboard_builders_from_pending_deposits_loop.body,
      slice_next_nil items, lh], keyCache, kept, builders, rfl, ok', rfl⟩
  · rintro d left ⟨iter, state, kept, set, builders, map⟩ t rel
    exact (onboard_step setting v keys cache d left _ t rel).mono (fun _ _ h => h)
      (fun _ ⟨s, p, b, e, h⟩ => ⟨_, h, s, p, b, e, rfl⟩)
  · refine ⟨v.pubkey_cache, rest_start s, rfl, caches, rfl, ?_, rfl, fun _ _ => rfl, ?_, ?_⟩
    · intro b mem; exact absurd mem (by simp [alloc.vec.Vec.new])
    · simp [alloc.vec.Vec.new]
    · simp [alloc.vec.Vec.new]

end Onboard

open Onboard

/-- `empty`: the caller makes the state with no builders. Lighthouse returns an error for others. -/
theorem onboard_builders_from_pending_deposits_corr (setting : Setting spec config) (v : View .gloas) (caches : CachesOk v)
    (empty : v.extra.builders.vals = []) (keys : (v.abs.validators.data.toList.map (·.pubkey)).Nodup) (cache) :
    StepCorr (state_processing.upgrade.gloas.onboard_builders_from_pending_deposits v.state cache spec)
      (onboardBuildersFromPendingDeposits config .bls v.abs)
      (fun _ w => CachesOk w ∧ ∃ keyCache deposits builders,
        w = { v with
          pubkey_cache := keyCache, pending_deposits := deposits, extra := { v.extra with builders := builders } }) := by
  have loop := onboard_loop setting v caches keys cache
    (alloc.vec.Vec.deref (.from v.pending_deposits.vals v.pending_deposits.len_le_max))
  have start : hold v.abs [] = v.abs := by
    refine Eq.trans ?_ (View.abs_with_builders v v.extra.builders).symm
    rw [empty]; rfl
  have items : (alloc.vec.Vec.deref (.from v.pending_deposits.vals v.pending_deposits.len_le_max)).val =
      v.pending_deposits.vals := by simp [alloc.vec.Vec.deref]
  have spec_eq : onboardBuildersFromPendingDeposits config .bls v.abs = (do
      let (state, kept) ← (v.pending_deposits.vals.map pendingDeposit).foldlM
        (onboardDeposit config .bls (validatorKeys v)) (hold v.abs [], #[])
      return { state with pendingDeposits := fun _ => ⟨kept,
          Serialization.Ssz.withinBound_forkLimit_none fun before => absurd before (by decide)⟩ }) := by
    rw [start]
    simp only [onboardBuildersFromPendingDeposits, ← Array.foldlM_toList]
    rfl
  rw [items] at loop
  rw [spec_eq]
  have new_set : std.collections.hash.set.HashSetTRandomStateGlobal.new Key = ok ⟨[]⟩ := rfl
  have new_map : std.collections.hash.map.HashMapKVRandomStateGlobal.new Key U64 = ok ⟨[]⟩ := rfl
  have iter : ∀ xs : alloc.vec.Vec Onboard.Deposit,
      alloc.vec.Vec.Insts.CoreIterTraitsCollectIntoIteratorTIter.into_iter alloc.alloc.Global xs =
        ok ⟨alloc.vec.Vec.deref xs, 0⟩ := fun _ => rfl
  have read : ∃ r, types.state.beacon_state.BeaconState.pending_deposits v.state = ok (.Ok r) ∧
      milhouse.any_list.AnyListRef.to_vec.U134217728 r =
        ok (.from v.pending_deposits.vals v.pending_deposits.len_le_max) := ⟨_, rfl, rfl⟩
  obtain ⟨r, read, vec⟩ := read
  simp only [state_processing.upgrade.gloas.onboard_builders_from_pending_deposits, lh, read, vec, new_set, new_map, iter,
    milhouse.progressive_list.ProgressiveList.is_empty, empty, List.isEmpty_nil, ↓reduceIte]
  rcases loop with ⟨_, _, run, folded, keyCache, kept, builders, rfl, ok', rfl⟩ | ⟨_, _, run, folded, s, p, b, e, rfl⟩
  · obtain ⟨newBuilders, made, content⟩ :=
      list_from_vec (milhouse.update_map.MaxMap (vec_map.VecMap types.builder.builder.Builder)) builders
    obtain ⟨newDeposits, set_pending, content'⟩ := set_pending_deposits_ok
      ({ v with pubkey_cache := keyCache, extra := { v.extra with builders := newBuilders } } : View .gloas) kept
    simp only [run, folded, lh, made, set_pending]
    refine .both ⟨_, _, rfl, ?_, ?_, keyCache, newDeposits, newBuilders, rfl⟩
    · rw [← content, ← content']; rfl
    · exact (ok'.with_extra _).with_pending_deposits _
  · simp only [run, folded, lh]
    exact .stop ⟨_, rfl⟩

end LeanLh.Refines
