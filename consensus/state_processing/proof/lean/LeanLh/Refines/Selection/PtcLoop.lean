module

public import LeanLh.Refines.Selection.PtcRows
public import LeanLh.Refines.Selection.PtcRead

/-!
# The loop over the slots of one epoch

`rows_loop` is about any loop that adds one committee per slot. The step of the window and the Gloas upgrade use it.
-/

@[expose] public section

namespace LeanLh.Refines.Selection

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Hashing

/-- A committee as the window of the code holds it. -/
abbrev Row := ssz_types.fixed_vector.FixedVector.U512 U64

/-- The committee that a row stands for. -/
abbrev rowPtc (x : Row) : PayloadTimelinessCommittee Preset.mainnet := fixedVec u64 x

theorem into_iter_yields : ∀ (l : List Usize) (it : alloc.vec.into_iter.IntoIter Usize), it.val = l →
    Yields (core.iter.traits.iterator.IteratorVecIntoIter Usize) it l
  | [], it, listed => .nil (into_iter_done it listed)
  | j :: rest, it, listed => by
    obtain ⟨it', next, listed'⟩ := into_iter_next it j rest listed
    exact .cons next (into_iter_yields rest it' listed')

/-- The code turns a committee of indices into a committee of numbers. -/
theorem row_of_ptc (h64 : System.Platform.numBits = 64) {F : Type} (fn : core.ops.function.FnMut F Usize U64) (c : F)
    (calls : ∀ x, fn.call_mut c x = ok (UScalar.cast .U64 x, c)) (p : types.attestation.ptc.PTC) :
    ∃ it l x, types.attestation.ptc.IntoIterator.into_iter p = ok it ∧
      core.iter.traits.iterator.Iterator.collect.default
        (core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator (core.iter.traits.iterator.IteratorVecIntoIter Usize) fn)
        (core.iter.traits.collect.FromIteratorVec U64) ⟨it, c⟩ = ok l ∧
      ssz_types.fixed_vector.FixedVector.new.U512 l = ok (.Ok x) ∧ rowPtc x = ptcOf p := by
  obtain ⟨it, iterRun, listed⟩ : ∃ it : alloc.vec.into_iter.IntoIter Usize,
      types.attestation.ptc.IntoIterator.into_iter p = ok it ∧ it.val = p.vec.val := ⟨p.vec, rfl, rfl⟩
  have small : (p.vec.val.map (UScalar.cast .U64)).length ≤ Usize.max := by
    rw [List.length_map]; exact p.vec.property
  have full : (alloc.vec.Vec.from (p.vec.val.map (UScalar.cast .U64)) small).val.length = 512 := by
    rw [alloc.vec.Vec.from_val, List.length_map]; exact p.len_eq
  refine ⟨it, _, ⟨_, full⟩, iterRun, ((into_iter_yields _ it listed).map fn c _ fun x _ => calls x).collect small, ?_, ?_⟩
  · simp only [ssz_types.fixed_vector.FixedVector.new.U512, full, ↓reduceDIte]
  · refine Vector.toArray_inj.mp (congrArg List.toArray ?_)
    rw [alloc.vec.Vec.from_val, List.map_map]
    refine List.map_congr_left fun j _ => UInt64.toNat_inj.mp ?_
    rw [Function.comp_apply, u64_toNat, cast_u64_val h64, index_toNat h64]

/-- A loop over a range of slots, which adds a committee for each slot or stops at an error. -/
theorem rows_loop {W R : Type}
    (step : core.ops.range.Range Usize × W → Result (ControlFlow (core.ops.range.Range Usize × W) (W × Option R)))
    (items : W → List Row) (room count : Nat)
    (row : Nat → Except AccessorError (PayloadTimelinessCommittee Preset.mainnet)) (Failed : R → Prop)
    (last : ∀ r w, r.end.val ≤ r.start.val → step (r, w) = ok (.done (w, none)))
    (next : ∀ r w, r.start.val < count → r.end.val = count → (items w).length < room →
      Corr (step (r, w)) (row r.start.val)
        (fun c p => ∃ r' w' x, c = .cont (r', w') ∧ r'.start.val = r.start.val + 1 ∧ r'.end = r.end ∧
          items w' = items w ++ [x] ∧ rowPtc x = p)
        (fun c => ∃ w' e, c = .done (w', some e) ∧ Failed e)) :
    ∀ (left : Nat) r w, r.end.val = count → r.start.val + left = count → (items w).length + left ≤ room →
      Corr (loop step (r, w)) ((List.range' r.start.val left).mapM row)
        (fun out ps => ∃ w' xs, out = (w', none) ∧ items w' = items w ++ xs ∧ xs.map rowPtc = ps)
        (fun out => ∃ w' e, out = (w', some e) ∧ Failed e) := by
  intro left
  induction left with
  | zero =>
    intro r w stop size fits
    refine .inl ⟨_, [], by rw [loop.eq_1, last r w (by omega), bind_ok], rfl, w, [], rfl, (List.append_nil _).symm, rfl⟩
  | succ left ih =>
    intro r w stop size fits
    rw [List.range'_succ, List.mapM_cons]
    rcases next r w (by omega) stop (by omega) with
      ⟨_, p, run, value, r', w', x, rfl, start, stop', added, same⟩ | ⟨_, err, run, value, w', e, rfl, failed⟩
    · have more := ih r' w' (by rw [stop', stop]) (by omega) (by rw [added, List.length_append, List.length_singleton]; omega)
      rw [start] at more
      rcases more with ⟨_, ps, run', value', w'', xs, rfl, added', same'⟩ | ⟨_, err, run', value', w'', e, rfl, failed⟩
      · refine .inl ⟨_, p :: ps, by rw [loop.eq_1, run, bind_ok]; exact run', ?_, w'', x :: xs, rfl, ?_, ?_⟩
        · rw [value, value']; rfl
        · rw [added', added, List.append_assoc]; rfl
        · rw [List.map_cons, same, same']
      · refine .inr ⟨_, err, by rw [loop.eq_1, run, bind_ok]; exact run', ?_, w'', e, rfl, failed⟩
        rw [value, value']; rfl
    · refine .inr ⟨_, err, by rw [loop.eq_1, run, bind_ok], ?_, w', e, rfl, failed⟩
      rw [value]; rfl

/-- `rows_loop` for a loop over a whole range that other code follows. -/
theorem rows_bind {W R Q : Type}
    {step : core.ops.range.Range Usize × W → Result (ControlFlow (core.ops.range.Range Usize × W) (W × Option R))}
    {r : core.ops.range.Range Usize} {w : W} {k : W × Option R → Result Q} (Goal : Result Q → Prop)
    (items : W → List Row) (room count : Nat)
    (row : Nat → Except AccessorError (PayloadTimelinessCommittee Preset.mainnet)) (Failed : R → Prop)
    (last : ∀ r w, r.end.val ≤ r.start.val → step (r, w) = ok (.done (w, none)))
    (next : ∀ r w, r.start.val < count → r.end.val = count → (items w).length < room →
      Corr (step (r, w)) (row r.start.val)
        (fun c p => ∃ r' w' x, c = .cont (r', w') ∧ r'.start.val = r.start.val + 1 ∧ r'.end = r.end ∧
          items w' = items w ++ [x] ∧ rowPtc x = p)
        (fun c => ∃ w' e, c = .done (w', some e) ∧ Failed e))
    (start : r.start.val = 0) (stop : r.end.val = count) (fits : (items w).length + count ≤ room)
    (good : ∀ w' xs, items w' = items w ++ xs → (List.range' 0 count).mapM row = .ok (xs.map rowPtc) → Goal (k (w', none)))
    (bad : ∀ w' e err, Failed e → (List.range' 0 count).mapM row = .error err → Goal (k (w', some e))) :
    Goal (Std.bind (loop step (r, w)) k) := by
  have whole := rows_loop step items room count row Failed last next count r w stop (by omega) fits
  rw [start] at whole
  rcases whole with ⟨_, _, run, value, w', xs, rfl, added, rfl⟩ | ⟨_, err, run, value, w', e, rfl, failed⟩
  · rw [run, bind_ok]; exact good w' xs added value
  · rw [run, bind_ok]; exact bad w' e err failed value

/-- The spec computes the committees of an epoch from inputs that it computes once. -/
theorem shared_inputs {fork : Fork} (t : BeaconState Preset.mainnet fork) (epoch : Epoch) (offset : Nat) (inside : offset < 32) :
    (ptcWindowSlot Preset.mainnet epoch offset >>= fun slot =>
      (do return (← getSeed t epoch DOMAIN_PTC_ATTESTER, getCommitteeCountPerSlot t epoch, ← attesterShuffle t epoch) :
        Except AccessorError (Bytes32 × UInt64 × _root_.Array ValidatorIndex × _root_.Array UInt64)) >>= fun shared =>
      computePtcOf t slot shared.1 shared.2.1 shared.2.2.1 shared.2.2.2) = rowAt t epoch offset := by
  unfold rowAt
  cases named : ptcWindowSlot Preset.mainnet epoch offset with
  | error e => simp only [Bind.bind, Except.bind]
  | ok slot =>
    have here := computeEpochAtSlot_ptcWindowSlot (by rw [slots_per_epoch_toNat]; exact inside) named
    simp only [Bind.bind, Except.bind, computePtc, here]
    cases getSeed t epoch DOMAIN_PTC_ATTESTER with
    | error e => rfl
    | ok seed => cases attesterShuffle t epoch <;> rfl

theorem range_mapM {n : Nat} {β ε : Type} (g row : Nat → Except ε β) (agree : ∀ offset < n, g offset = row offset) :
    ((Vector.range n).mapM g).map Vector.toList = (List.range' 0 n).mapM row := by
  rw [vector_mapM_toList, Vector.toList_range, List.range_eq_range']
  exact mapM_same _ _ _ fun k mem => agree k (by simpa using (List.mem_range'_1.mp mem).2)

theorem range_mapM_ok {n : Nat} {β ε : Type} {g row : Nat → Except ε β} (agree : ∀ offset < n, g offset = row offset)
    {ps : List β} (value : (List.range' 0 n).mapM row = .ok ps) :
    ∃ fresh, (Vector.range n).mapM g = .ok fresh ∧ fresh.toList = ps := by
  have whole := (range_mapM g row agree).trans value
  cases made : (Vector.range n).mapM g with
  | error e => rw [made] at whole; cases whole
  | ok fresh => rw [made] at whole; exact ⟨fresh, rfl, Except.ok.inj whole⟩

theorem range_mapM_err {n : Nat} {β ε : Type} {g row : Nat → Except ε β} (agree : ∀ offset < n, g offset = row offset)
    {err : ε} (value : (List.range' 0 n).mapM row = .error err) : (Vector.range n).mapM g = .error err := by
  have whole := (range_mapM g row agree).trans value
  cases made : (Vector.range n).mapM g with
  | error e => rw [made] at whole; exact congrArg _ (Except.error.inj whole)
  | ok fresh => rw [made] at whole; cases whole

end LeanLh.Refines.Selection
