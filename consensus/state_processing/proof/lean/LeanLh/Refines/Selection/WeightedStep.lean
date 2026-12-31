module

public import LeanLh.Refines.Selection.Random
public import LeanLh.Refines.Run
public import LeanLh.Refines.Shuffle

/-!
# One draw of the balance-weighted selection

The translation has three copies of the loop of `compute_balance_weighted_selection`, one for each caller. They have
the same code. `WeightedBody` says what one pass of the loop does, and the tactic `weighted_body` proves it for each
copy.
-/

@[expose] public section

namespace LeanLh.Refines.Selection

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Hashing

abbrev StateError := types.state.beacon_state.BeaconStateError

/-- What the loop carries: the selected validators, the current hash and the number of the draw. -/
abbrev DrawState := alloc.vec.Vec Usize × alloc.vec.Vec U8 × Usize

/-- Whether a draw with a random value accepts an effective balance. An error when a product overflows. -/
def accepts (maxBalance balance value : UInt64) : Except ArithError Bool := do
  let scaled ← mulChecked balance 65535
  let bound ← mulChecked maxBalance value
  return decide (bound ≤ scaled)

/-- What one pass of a loop does. `order` gives the position of the candidate of a draw, and `state` gives what the
loop carries: one of the loops does not keep the hash. -/
structure WeightedBody {S : Type} (state : DrawState → S)
    (body : S → Result (ControlFlow S (core.result.Result (alloc.vec.Vec Usize) StateError)))
    (indices : List Usize) (balance : Usize → UInt64) (order : Nat → Nat) (seed : Bytes32) (maxBalance : UInt64)
    (size : Nat) : Prop where
  full : ∀ selected random i, size ≤ selected.val.length → body (state (selected, random, i)) = ok (.done (.Ok selected))
  step : ∀ selected random (i : Usize) j, selected.val.length < size →
    (i.val % 16 ≠ 0 → random = rootVec (seedHash seed (i.val / 16))) →
    indices[order (i.val % indices.length)]? = some j →
    Corr (body (state (selected, random, i)))
      (do
        let accepted ← accepts maxBalance (balance j) (drawValue (seedHash seed (i.val / 16)) i.val)
        if i.val + 1 < 2 ^ 64 then return accepted else throw .overflow)
      (fun c accepted => ∃ selected' i', c = .cont (state (selected', rootVec (seedHash seed (i.val / 16)), i')) ∧
        selected'.val = (if accepted then selected.val ++ [j] else selected.val) ∧ i'.val = i.val + 1)
      (fun c => ∃ e, c = .done (.Err e))

theorem get_usize_eq {α : Type} (s : Slice α) (i : Usize) :
    core.slice.Slice.get (core.slice.index.SliceIndexUsizeSlice α) s i = ok s.val[i.val]? := rfl

theorem max_random_value_eq : types.state.beacon_state.MAX_RANDOM_VALUE = ok 65535#u64 := by
  unfold types.state.beacon_state.MAX_RANDOM_VALUE
  refine (congrArg (fun r => r >>= fun i => i - 1#u64) (show (1#u64 <<< 16#i32 : Result U64) = ok 65536#u64 from rfl)).trans ?_
  refine (bind_tc_ok _ _).trans ?_
  obtain ⟨z, run, value⟩ := uscalar_sub_ok 65536#u64 1#u64 (by decide)
  exact run.trans (congrArg ok (UScalar.eq_of_val_eq value))

theorem push_eq {α : Type} (v : alloc.vec.Vec α) (x : α) (room : v.val.length < Usize.max) :
    ∃ w, v.push x = ok w ∧ w.val = v.val ++ [x] := by
  obtain ⟨w, run, same⟩ := spec_imp_exists (alloc.vec.Vec.push_spec v x room)
  exact ⟨w, run, by simpa using same⟩

section
set_option linter.unusedSectionVars false
variable (h64 : System.Platform.numBits = 64)
include h64

theorem rem_run (i n : Usize) (pos : n.val ≠ 0) :
    ∃ m, Usize.Insts.Safe_arithSafeArithUsize.safe_rem i n = ok (.Ok m) ∧ m.val = i.val % n.val := by
  refine ⟨_, by rw [usize_safe_rem_eq, ite_eq_right pos], usizeOf_val ?_⟩
  exact Nat.lt_of_le_of_lt (Nat.mod_le _ _) i.hBounds

theorem div_run (i n : Usize) (pos : n.val ≠ 0) :
    ∃ m, Usize.Insts.Safe_arithSafeArithUsize.safe_div i n = ok (.Ok m) ∧ m.val = i.val / n.val := by
  refine ⟨_, by rw [usize_safe_div_eq, ite_eq_right pos], usizeOf_val ?_⟩
  exact Nat.lt_of_le_of_lt (Nat.div_le_self _ _) i.hBounds

theorem mul_run (i n : Usize) (fits : i.val * n.val < 2 ^ 64) :
    ∃ m, Usize.Insts.Safe_arithSafeArithUsize.safe_mul i n = ok (.Ok m) ∧ m.val = i.val * n.val := by
  rw [← h64] at fits
  exact ⟨_, by rw [usize_safe_mul_eq, ite_eq_left fits], usizeOf_val fits⟩

theorem add_run (i n : Usize) (fits : i.val + n.val < 2 ^ 64) :
    ∃ m, Usize.Insts.Safe_arithSafeArithUsize.safe_add i n = ok (.Ok m) ∧ m.val = i.val + n.val := by
  rw [← h64] at fits
  exact ⟨_, by rw [usize_safe_add_eq, ite_eq_left fits], usizeOf_val fits⟩

theorem add_fail (i n : Usize) (big : ¬ i.val + n.val < 2 ^ 64) :
    Usize.Insts.Safe_arithSafeArithUsize.safe_add i n = ok (.Err .Overflow) := by
  rw [← h64] at big
  rw [usize_safe_add_eq, ite_eq_right big]

end

attribute [-lh] usize_safe_rem_eq usize_safe_div_eq usize_safe_mul_eq usize_safe_add_eq

/-- The arguments of `compute_balance_weighted_selection`, with a candidate and a balance for each draw. -/
structure WeightedArgs {C : Type} (inst : core.ops.function.Fn C Usize (core.result.Result U64 StateError)) (c : C)
    (indices : Slice Usize) (seed : Slice U8) (total : Usize) (shuffle : Bool)
    (spec : types.core.chain_spec.ChainSpec) (balance : Usize → UInt64) (order : Nat → Nat) : Prop where
  count : total.val = indices.val.length
  pos : 0 < indices.val.length
  reads : ∀ j ∈ indices.val, ∃ b, inst.call c j = ok (.Ok b) ∧ u64 b = balance j
  moved : ∀ p : Usize, p.val < total.val → shuffle = true → ∃ k,
    swap_or_not_shuffle.compute_shuffled_index.compute_shuffled_index p total seed spec.shuffle_round_count = ok (some k) ∧
      k.val = order p.val
  fixed : shuffle = false → order = id

set_option hygiene false in
/-- Runs one pass of the loop of a copy of `compute_balance_weighted_selection`. -/
macro "weighted_body" body:ident : tactic => `(tactic| (
  obtain ⟨count, pos, reads, moved, fixed⟩ := args
  constructor
  · intro selected random i done
    simp only [$body:ident, lh]
    rw [ite_eq_right (by scalar_tac)]
  · intro selected random i j more hash found
    obtain ⟨m, runM, valM⟩ := rem_run h64 i 16#usize (by decide)
    have smallM : m.val < 16 := by rw [valM]; exact Nat.mod_lt _ (by decide)
    obtain ⟨o, runO, valO⟩ := mul_run h64 m 2#usize (by scalar_tac)
    obtain ⟨q, runQ, valQ⟩ := div_run h64 i 16#usize (by decide)
    obtain ⟨p, runP, valP⟩ := rem_run h64 i total (by omega)
    obtain ⟨e, runE, valE⟩ := add_run h64 o 2#usize (by scalar_tac)
    simp only [$body:ident, lh,
      runM, runO, runQ, runP, runE,
      to_vec_eq, int_to_bytes8_eq, append_eq _ hseed, hash_eq _ hseed, get_usize_eq, max_random_value_eq]
    rw [ite_eq_left (by scalar_tac)]
    have two : (2#usize).val = 2 := rfl
    have sixteen : (16#usize).val = 16 := rfl
    have zero : (0#usize).val = 0 := rfl
    rw [two] at valO valE
    rw [sixteen] at valM valQ
    have pair : o.val = i.val % 16 * 2 := by rw [valO, valM]
    have inside : i.val % 16 * 2 + 2 ≤ 32 := by omega
    -- The candidate of the draw.
    have member : j ∈ indices.val := List.mem_of_getElem? found
    obtain ⟨b, read, valB⟩ := reads j member
    have place : ∃ k : Usize, indices.val[k.val]? = some j ∧
        (shuffle = true → swap_or_not_shuffle.compute_shuffled_index.compute_shuffled_index p total seed
          spec.shuffle_round_count = ok (some k)) ∧ (shuffle = false → k = p) := by
      by_cases mode : shuffle = true
      · obtain ⟨k, run, valK⟩ := moved p (by rw [valP]; exact Nat.mod_lt _ (by omega)) mode
        exact ⟨k, by rw [valK, valP, count]; exact found, fun _ => run, fun h => by rw [mode] at h; cases h⟩
      · refine ⟨p, ?_, fun h => absurd h mode, fun _ => rfl⟩
        rw [fixed (by simpa using mode)] at found
        rw [valP, count]; exact found
    obtain ⟨k, foundK, runK, sameK⟩ := place
    -- The hash of the block of the draw.
    have valQ' : (UScalar.cast UScalarTy.U64 q).val = i.val / 16 := (cast_u64_val h64 q).trans valQ
    have bytes := get_pair (seedHash (sliceBytes seed hseed) (i.val / 16)) o e (by omega) (by omega)
    simp only [pair] at bytes
    have value := pair_value (seedHash (sliceBytes seed hseed) (i.val / 16)) i.val inside
    have kept : ¬ o = 0#usize → random = rootVec (seedHash (sliceBytes seed hseed) (i.val / 16)) := by
      intro other
      exact hash fun h => other (usize_ext (by rw [zero]; omega))
    have most : u64 65535#u64 = 65535 := rfl
    by_cases first : o = 0#usize <;> by_cases mode : shuffle = true
    all_goals first
      | (rw [ite_eq_left first, ite_eq_left mode]; simp only [runK mode, lh])
      | rw [ite_eq_left first, ite_eq_right mode, ← sameK (by simpa using mode)]
      | (rw [ite_eq_right first, ite_eq_left mode, kept first]; simp only [runK mode, lh])
      | rw [ite_eq_right first, ite_eq_right mode, kept first, ← sameK (by simpa using mode)]
    all_goals
      simp only [valQ', foundK, bytes, try_from_pair, core.num.u16.from_le_bytes.as_FnOnce.call_once,
        core.convert.num.u64_u16.from.as_FnOnce.call_once, read, value, valB, most, lh]
      cases scaled : mulChecked (balance j) 65535 with
      | error err =>
        obtain ⟨e', failed⟩ := checked_error err
        simp only [failed, lh]
        exact .inr ⟨_, err, rfl, by rw [accepts, scaled]; rfl, _, rfl⟩
      | ok x =>
        cases bound : mulChecked (u64 maxBalance) (drawValue (seedHash (sliceBytes seed hseed) (i.val / 16)) i.val) with
        | error err =>
          obtain ⟨e', failed⟩ := checked_error err
          simp only [failed, lh]
          exact .inr ⟨_, err, rfl, by rw [accepts, scaled, bound]; rfl, _, rfl⟩
        | ok y =>
          have accepted : accepts (u64 maxBalance) (balance j)
              (drawValue (seedHash (sliceBytes seed hseed) (i.val / 16)) i.val) = .ok (decide (y ≤ x)) := by
            rw [accepts, scaled, bound]; rfl
          have compare : (toU64 x ≥ toU64 y) ↔ y ≤ x := Iff.rfl
          obtain ⟨w, push, valW⟩ := push_eq selected j (by scalar_tac)
          simp only [push, accepted, compare, lh]
          by_cases last : i.val + 1 < 2 ^ 64
          · obtain ⟨n, runN, valN⟩ := add_run h64 i 1#usize last
            by_cases yes : y ≤ x
            · simp only [yes, runN, ↓reduceIte, lh]
              exact .inl ⟨_, true, rfl, (ite_eq_left last).trans rfl, _, _, rfl, by simpa using valW, valN⟩
            · simp only [yes, runN, ↓reduceIte, lh]
              exact .inl ⟨_, false, rfl, (ite_eq_left last).trans rfl, _, _, rfl, by simp, valN⟩
          · have failed := add_fail h64 i 1#usize last
            by_cases yes : y ≤ x
            · simp only [yes, failed, ↓reduceIte, lh]
              exact .inr ⟨_, .overflow, rfl, (ite_eq_right last).trans rfl, _, rfl⟩
            · simp only [yes, failed, ↓reduceIte, lh]
              exact .inr ⟨_, .overflow, rfl, (ite_eq_right last).trans rfl, _, rfl⟩))

section
variable (h64 : System.Platform.numBits = 64) (indices : Slice Usize) (seed : Slice U8) (hseed : seed.val.length = 32)
  (size total : Usize) (shuffle : Bool) (spec : types.core.chain_spec.ChainSpec) (maxBalance : U64)
  (balance : Usize → UInt64) (order : Nat → Nat)
include h64

theorem weighted_body_sync
    (inst : core.ops.function.Fn types.state.beacon_state.BeaconState.get_next_sync_committee_indices.closure Usize (core.result.Result U64 StateError))
    (c : types.state.beacon_state.BeaconState.get_next_sync_committee_indices.closure)
    (args : WeightedArgs inst c indices seed total shuffle spec balance order) :
    WeightedBody (fun s => s) (fun s => types.state.beacon_state.BeaconState.compute_balance_weighted_selection.get_next_sync_committee_indices_loop.body
      inst indices seed size shuffle c spec total maxBalance s.1 s.2.1 s.2.2)
      indices.val balance order (sliceBytes seed hseed) (u64 maxBalance) size.val := by
  weighted_body types.state.beacon_state.BeaconState.compute_balance_weighted_selection.get_next_sync_committee_indices_loop.body

theorem weighted_body_ptc
    (inst : core.ops.function.Fn types.state.beacon_state.BeaconState.compute_ptc_with_cache.closure_1 Usize (core.result.Result U64 StateError))
    (c : types.state.beacon_state.BeaconState.compute_ptc_with_cache.closure_1)
    (args : WeightedArgs inst c indices seed total shuffle spec balance order) :
    WeightedBody (fun s => s) (fun s => types.state.beacon_state.BeaconState.compute_balance_weighted_selection.compute_ptc_with_cache_loop.body
      inst indices seed size shuffle c spec total maxBalance s.1 s.2.1 s.2.2)
      indices.val balance order (sliceBytes seed hseed) (u64 maxBalance) size.val := by
  weighted_body types.state.beacon_state.BeaconState.compute_balance_weighted_selection.compute_ptc_with_cache_loop.body

theorem weighted_body_proposers
    (inst : core.ops.function.Fn types.state.beacon_state.BeaconState.compute_proposer_indices.closure.closure Usize (core.result.Result U64 StateError))
    (c : types.state.beacon_state.BeaconState.compute_proposer_indices.closure.closure)
    (args : WeightedArgs inst c indices seed total shuffle spec balance order) :
    WeightedBody (fun s => s) (fun s => types.state.beacon_state.BeaconState.compute_balance_weighted_selection.compute_proposer_indices_loop.body
      inst indices seed size shuffle c spec total maxBalance s.1 s.2.1 s.2.2)
      indices.val balance order (sliceBytes seed hseed) (u64 maxBalance) size.val := by
  weighted_body types.state.beacon_state.BeaconState.compute_balance_weighted_selection.compute_proposer_indices_loop.body
end

end LeanLh.Refines.Selection
