module

public import LeanLh.Refines.EpochRest.Defs
public import LeanLh.Refines.Selection.Collect

/-!
# The rotation of the participation flags

The flags of the current epoch become those of the previous one, and each validator starts with no flag. The list of
the flags is a plain list at Fulu and a progressive list at Gloas.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open lean_entry.types.state.beacon_state

local notation "Flags" => types.attestation.participation_flags.ParticipationFlags

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace EpochRest

/-- `repeat_n` gives its value that many times. -/
theorem yields_repeat {T : Type} (inst : core.clone.Clone T) (x : T) (n : Nat) (i : Usize) (count : i.val = n) :
    Selection.Yields (core.iter.sources.repeat_n.RepeatN.Insts.CoreIterTraitsIteratorIterator inst) ⟨x, i⟩
      (List.replicate n x) := by
  induction n generalizing i with
  | zero =>
    refine .nil (i' := ⟨x, i⟩) ?_
    exact ite_eq_left count
  | succ n ih =>
    obtain ⟨j, run, value, -⟩ := Hashing.spec_imp_exists (UScalar.sub_spec (x := i) (y := 1#usize) (by scalar_tac))
    refine .cons (i' := ⟨x, j⟩) ?_ (ih j (by scalar_tac))
    show (if i.val = 0 then _ else _) = _
    rw [ite_eq_right (by omega)]
    show (i - 1#usize >>= fun count => ok (some x, (⟨x, count⟩ : core.iter.sources.repeat_n.RepeatN T))) = _
    rw [run, bind_tc_ok]

/-- A progressive list with one value, repeated. -/
theorem progressive_repeat {T U : Type} (inst : core.clone.Clone T) (x : T) (n : Usize)
    (short : (List.replicate n.val x).length ≤ Usize.max) :
    milhouse.progressive_list.ProgressiveList.try_from_iter U (core.iter.traits.collect.IntoIterator.Blanket
      (core.iter.sources.repeat_n.RepeatN.Insts.CoreIterTraitsIteratorIterator inst)) ⟨x, n⟩ =
      ok (.Ok ⟨List.replicate n.val x, short, short⟩) := by
  have into : (core.iter.traits.collect.IntoIterator.Blanket
      (core.iter.sources.repeat_n.RepeatN.Insts.CoreIterTraitsIteratorIterator inst)).into_iter ⟨x, n⟩ = ok ⟨x, n⟩ := rfl
  have items : Model.collect (core.iter.traits.collect.IntoIterator.Blanket
      (core.iter.sources.repeat_n.RepeatN.Insts.CoreIterTraitsIteratorIterator inst)).iteratorInst ⟨x, n⟩ =
      ok (List.replicate n.val x) := (yields_repeat inst x _ n rfl).toList []
  rw [milhouse.progressive_list.ProgressiveList.try_from_iter, into, bind_ok, items, bind_ok,
    Model.BoundedList.ofList?, dite_eq_left ⟨short, short⟩]

theorem take_list {T U : Type} (x : milhouse.list.List.U1099511627776 T U) :
    core.mem.take (milhouse.list.List.U1099511627776.Insts.CoreDefaultDefault T U) x = ok (x, .empty _ _) := by
  have start : milhouse.list.List.U1099511627776.Insts.CoreDefaultDefault.default T U = ok (.empty _ _) := rfl
  simp only [core.mem.take, start, lh]

theorem take_progressive {T U : Type} (x : milhouse.progressive_list.ProgressiveList T U) :
    core.mem.take (milhouse.progressive_list.ProgressiveList.Insts.CoreDefaultDefault T U) x = ok (x, .empty _ _) := by
  have start : milhouse.progressive_list.ProgressiveList.Insts.CoreDefaultDefault.default T U = ok (.empty _ _) := rfl
  simp only [core.mem.take, start, lh]

/-- As many flags as validators, all empty. -/
def fresh (v : View f) : Model.BoundedList (f.limit 1099511627776) Flags :=
  ⟨List.replicate v.validators.vals.length ⟨0#u8⟩, by simpa using v.validators.len_le, by simpa using v.validators.len_le_max⟩

def rotated (v : View f) : View f :=
  { v with previous_epoch_participation := v.current_epoch_participation, current_epoch_participation := fresh v }

theorem process_participation_flag_updates_eq (v : View f) :
    state_processing.per_epoch_processing.altair.participation_flag_updates.process_participation_flag_updates v.state =
      ok (.Ok (), (rotated v).state) := by
  have rotate : BeaconState.rotate_participation_flags v.state = ok (.Ok (), (rotated v).state) := by
    have short : (List.replicate v.validators.len.val (⟨0#u8⟩ : Flags)).length ≤ Usize.max := by
      simpa using v.validators.len_le_max
    have start : types.attestation.participation_flags.ParticipationFlags.Insts.CoreDefaultDefault.default =
      ok (⟨0#u8⟩ : Flags) := rfl
    cases f with
    | fulu =>
      have fits : (List.replicate v.validators.len.val (⟨0#u8⟩ : Flags)).length ≤ 1099511627776 := by
        simpa using v.validators.len_le
      have made : milhouse.list.List.repeat.U1099511627776
          (milhouse.update_map.MaxMap (vec_map.VecMap Flags)) (⟨0#u8⟩ : Flags) v.validators.len =
          ok (.Ok (fresh v)) := by
        rw [milhouse.list.List.repeat.U1099511627776, Model.BoundedList.ofList?, dite_eq_left ⟨fits, short⟩]
        simp only [fresh, len_val]
      simp only [BeaconState.rotate_participation_flags, lh, start]
      simp only [View.state, View.toFulu, take_list, made, lh]
      rfl
    | gloas =>
      have made : milhouse.progressive_list.ProgressiveList.try_from_iter
          (milhouse.update_map.MaxMap (vec_map.VecMap Flags))
          (core.iter.traits.collect.IntoIterator.Blanket
            (core.iter.sources.repeat_n.RepeatN.Insts.CoreIterTraitsIteratorIterator
              types.attestation.participation_flags.ParticipationFlags.Insts.CoreCloneClone))
          ⟨(⟨0#u8⟩ : Flags), v.validators.len⟩ = ok (.Ok (fresh v)) := by
        rw [progressive_repeat _ _ _ short]
        simp only [fresh, len_val]
      simp only [BeaconState.rotate_participation_flags, lh, start, core.iter.sources.repeat_n.repeat_n]
      simp only [View.state, View.toGloas, take_progressive, made, lh]
      rfl
  simp only [state_processing.per_epoch_processing.altair.participation_flag_updates.process_participation_flag_updates,
    rotate, lh]

theorem rotated_abs (v : View f) (altair : .altair ≤ f.fork) :
    processParticipationFlagUpdates v.abs altair = (rotated v).abs := by
  refine Eq.trans ?_ (View.with_current_epoch_participation_eq
    ({ v with previous_epoch_participation := v.current_epoch_participation } : View f) (x := fresh v)
    (B := fun _ => ⟨Array.replicate v.abs.validators.data.size 0, fun before => by
      simpa using v.abs.validators.bound before⟩) fun h => ?_)
  · cases f <;> rfl
  · simp only [fresh, List.map_replicate, View.abs_validators_data, List.size_toArray, List.length_map,
      ← List.toArray_replicate]
    rfl

end EpochRest

end LeanLh.Refines
