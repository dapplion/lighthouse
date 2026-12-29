module

public import LeanLh.Refines.Slots.Onboard

/-!
# The upgrade to Gloas: how the fields move

`upgrade_state_to_gloas` copies a list of Fulu to a list without a limit, and takes the caches out of the old state.
Each of these steps succeeds.
-/

@[expose] public section

namespace LeanLh.Refines.Upgrade

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Withdrawals LeanLh.Refines.Onboard

/-- The same values in a list whose type has no limit. -/
def grown {n : Nat} {T : Type} (xs : Model.BoundedList n T) : Model.BoundedList Usize.max T :=
  ⟨xs.vals, xs.len_le_max, xs.len_le_max⟩

theorem from_iter_ok {I T : Type} (U : Type) (inst : core.iter.traits.iterator.Iterator I T) (it : I) {n : Nat}
    (xs : Model.BoundedList n T) (yields : Yields inst xs.vals it) :
    milhouse.progressive_list.ProgressiveList.try_from_iter U (core.iter.traits.collect.IntoIterator.Blanket inst) it =
      ok (.Ok (grown xs)) := by
  have made : Model.BoundedList.ofList? Usize.max xs.vals = some (grown xs) := by
    unfold Model.BoundedList.ofList?
    rw [dite_eq_left ⟨xs.len_le_max, xs.len_le_max⟩]; rfl
  show (ok it >>= fun it => Model.collect inst it >>= fun items =>
    ok (match Model.BoundedList.ofList? Usize.max items with
      | some l => core.result.Result.Ok l
      | none => core.result.Result.Err milhouse.error.Error.BuilderFull)) = _
  rw [bind_tc_ok, LeanLh.Refines.Attestations.collect_eq _ _ _ yields, bind_tc_ok, made]

/-- A clone that returns the value. -/
class CloneEq {T : Type} (inst : core.clone.Clone T) : Prop where
  same : ∀ x, inst.clone x = ok x

theorem cloned_yields {I T : Type} (inst : core.iter.traits.iterator.Iterator I T) (clone : core.clone.Clone T)
    [CloneEq clone] (xs : List T) (it : I) (h : Yields inst xs it) :
    Yields (core.iter.adapters.cloned.Cloned.Insts.CoreIterTraitsIteratorIterator inst clone) xs ⟨it⟩ := by
  have unfolded : ∀ it, (core.iter.adapters.cloned.Cloned.Insts.CoreIterTraitsIteratorIterator inst clone).next it =
    core.iter.adapters.cloned.Cloned.Insts.CoreIterTraitsIteratorIterator.next inst clone it := fun _ => rfl
  induction xs generalizing it with
  | nil =>
    obtain ⟨it', next⟩ := h
    exact ⟨⟨it'⟩, by simp only [unfolded, core.iter.adapters.cloned.Cloned.Insts.CoreIterTraitsIteratorIterator.next, next, lh]⟩
  | cons x xs ih =>
    obtain ⟨it', next, rest⟩ := h
    exact ⟨⟨it'⟩, by simp only [unfolded, core.iter.adapters.cloned.Cloned.Insts.CoreIterTraitsIteratorIterator.next, next, lh,
      CloneEq.same], ih it' rest⟩

theorem copied_yields {I T : Type} (inst : core.iter.traits.iterator.Iterator I T) (copy : core.marker.Copy T)
    (xs : List T) (it : I) (h : Yields inst xs it) :
    Yields (core.iter.adapters.copied.Copied.Insts.CoreIterTraitsIteratorIterator inst copy) xs ⟨it⟩ := by
  have unfolded : ∀ it, (core.iter.adapters.copied.Copied.Insts.CoreIterTraitsIteratorIterator inst copy).next it =
    core.iter.adapters.copied.Copied.Insts.CoreIterTraitsIteratorIterator.next inst copy it := fun _ => rfl
  induction xs generalizing it with
  | nil =>
    obtain ⟨it', next⟩ := h
    exact ⟨⟨it'⟩, by simp only [unfolded, core.iter.adapters.copied.Copied.Insts.CoreIterTraitsIteratorIterator.next, next, lh]⟩
  | cons x xs ih =>
    obtain ⟨it', next, rest⟩ := h
    exact ⟨⟨it'⟩, by simp only [unfolded, core.iter.adapters.copied.Copied.Insts.CoreIterTraitsIteratorIterator.next, next, lh],
      ih it' rest⟩

/-- `try_from_iter(xs.iter().cloned())`. -/
theorem cloned_list {n : Nat} {T U : Type} (V : Type) (clone : core.clone.Clone T) [CloneEq clone] (xs : Model.BoundedList n T) :
    milhouse.progressive_list.ProgressiveList.try_from_iter V (core.iter.traits.collect.IntoIterator.Blanket
      (core.iter.adapters.cloned.Cloned.Insts.CoreIterTraitsIteratorIterator
        (milhouse.interface_iter.InterfaceIter.Insts.CoreIterTraitsIteratorIterator T U) clone)) ⟨⟨xs.vals⟩⟩ =
      ok (.Ok (grown xs)) :=
  from_iter_ok V _ _ xs (cloned_yields _ clone _ _ (Operations.interface_yields xs.vals))

/-- `try_from_iter(xs.iter().copied())`. -/
theorem copied_list {n : Nat} {T U : Type} (V : Type) (copy : core.marker.Copy T) (xs : Model.BoundedList n T) :
    milhouse.progressive_list.ProgressiveList.try_from_iter V (core.iter.traits.collect.IntoIterator.Blanket
      (core.iter.adapters.copied.Copied.Insts.CoreIterTraitsIteratorIterator
        (milhouse.interface_iter.InterfaceIter.Insts.CoreIterTraitsIteratorIterator T U) copy)) ⟨⟨xs.vals⟩⟩ =
      ok (.Ok (grown xs)) :=
  from_iter_ok V _ _ xs (copied_yields _ copy _ _ (Operations.interface_yields xs.vals))

instance : CloneEq types.validator.validator.Validator.Insts.CoreCloneClone := ⟨fun x => by
  simp only [types.validator.validator.Validator.Insts.CoreCloneClone.clone, lh,
    bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreCloneClone.clone,
    alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCloneClone.clone, core.clone.impls.CloneU64.clone,
    core.clone.impls.CloneBool.clone, types.core.slot_epoch.Epoch.Insts.CoreCloneClone.clone]⟩

instance : CloneEq types.attestation.participation_flags.ParticipationFlags.Insts.CoreCloneClone := ⟨fun x => by
  simp only [types.attestation.participation_flags.ParticipationFlags.Insts.CoreCloneClone.clone, lh]⟩

instance : CloneEq types.deposit.pending_deposit.PendingDeposit.Insts.CoreCloneClone := ⟨clone_deposit⟩

instance : CloneEq types.withdrawal.pending_partial_withdrawal.PendingPartialWithdrawal.Insts.CoreCloneClone := ⟨fun x => by
  simp only [types.withdrawal.pending_partial_withdrawal.PendingPartialWithdrawal.Insts.CoreCloneClone.clone, lh,
    core.clone.impls.CloneU64.clone, types.core.slot_epoch.Epoch.Insts.CoreCloneClone.clone]⟩

instance : CloneEq types.consolidation.pending_consolidation.PendingConsolidation.Insts.CoreCloneClone := ⟨fun x => by
  simp only [types.consolidation.pending_consolidation.PendingConsolidation.Insts.CoreCloneClone.clone, lh,
    core.clone.impls.CloneU64.clone]⟩

/-! ## `mem::take` -/

/-- A type whose default exists. -/
class inductive HasDefault {T : Type} (inst : core.default.Default T) : Prop where
  | intro (d : T) (run : inst.default = ok d)

theorem HasDefault.some {T : Type} {inst : core.default.Default T} (h : HasDefault inst) : ∃ d, inst.default = ok d := by
  obtain ⟨d, run⟩ := h; exact ⟨d, run⟩

/-- What `mem::take` leaves behind. -/
noncomputable def left {T : Type} (inst : core.default.Default T) [h : HasDefault inst] : T := h.some.choose

theorem take_ok {T : Type} (inst : core.default.Default T) [h : HasDefault inst] (x : T) :
    core.mem.take inst x = ok (x, left inst) := by
  simp only [core.mem.take, show inst.default = ok (left inst) from h.some.choose_spec, lh]

instance {T U : Type} : HasDefault (milhouse.list.List.U16777216.Insts.CoreDefaultDefault T U) := ⟨_, rfl⟩
instance {T U : Type} : HasDefault (milhouse.list.List.U2048.Insts.CoreDefaultDefault T U) := ⟨_, rfl⟩
instance {U : Type} : HasDefault (milhouse.vector.Vector.U64.Insts.CoreDefaultDefault U64 U) :=
  ⟨(⟨List.replicate 64 0#u64, by simp⟩ : Model.FixedList 64 U64), by
    show milhouse.vector.Vector.U64.Insts.CoreDefaultDefault.default U64 U = _
    simp [milhouse.vector.Vector.U64.Insts.CoreDefaultDefault.default]⟩

theorem none_ok (T : Type) : core.option.Option.Insts.CoreDefaultDefault.default T = ok none := rfl

instance : HasDefault types.state.progressive_balances_cache.ProgressiveBalancesCache.Insts.CoreDefaultDefault := by
  refine ⟨?_, ?_⟩
  rotate_left
  · simp only [types.state.progressive_balances_cache.ProgressiveBalancesCache.Insts.CoreDefaultDefault.default, none_ok, lh]
    rfl
instance : HasDefault types.state.pubkey_cache.PubkeyCache.Insts.CoreDefaultDefault := by
  refine ⟨?_, ?_⟩
  rotate_left
  · simp only [types.state.pubkey_cache.PubkeyCache.Insts.CoreDefaultDefault.default,
      rpds.map.hash_trie_map.HashTrieMap.Insts.CoreDefaultDefault.default, lh]
    rfl
instance : HasDefault types.state.exit_cache.ExitCache.Insts.CoreDefaultDefault := by
  refine ⟨?_, ?_⟩
  rotate_left
  · simp only [types.state.exit_cache.ExitCache.Insts.CoreDefaultDefault.default, core.default.DefaultBool.default,
      types.core.slot_epoch.Epoch.Insts.CoreDefaultDefault.default, lh]
    rfl
instance : HasDefault types.state.slashings_cache.SlashingsCache.Insts.CoreDefaultDefault := by
  refine ⟨?_, ?_⟩
  rotate_left
  · simp only [types.state.slashings_cache.SlashingsCache.Insts.CoreDefaultDefault.default, none_ok,
      rpds.set.hash_trie_set.HashTrieSet.Insts.CoreDefaultDefault.default, lh]
    rfl
instance : HasDefault types.state.epoch_cache.EpochCache.Insts.CoreDefaultDefault := by
  refine ⟨?_, ?_⟩
  rotate_left
  · simp only [types.state.epoch_cache.EpochCache.Insts.CoreDefaultDefault.default, none_ok, lh]
    rfl
instance : HasDefault (core.default.DefaultArray 3#usize (alloc.rcs.arc.Arc.Insts.CoreDefaultDefault
    types.state.committee_cache.CommitteeCache.Insts.CoreDefaultDefault)) := by
  refine ⟨?_, ?_⟩
  rotate_left
  · simp only [core.default.DefaultArray.default, alloc.rcs.arc.Arc.Insts.CoreDefaultDefault.default,
      types.state.committee_cache.CommitteeCache.Insts.CoreDefaultDefault.default, none_ok,
      alloc.vec.Vec.Insts.CoreDefaultDefault.default, lh]
    rfl

end LeanLh.Refines.Upgrade
