module

public import LeanLh.Refines.Selection.ProposerIndices

/-!
# The indices of the next sync committee

At Fulu the code has its own loop, which hashes for each draw. From Gloas it calls the shared selection.
-/

@[expose] public section

namespace LeanLh.Refines.Selection

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Hashing
open types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

attribute [-lh] usize_safe_rem_eq usize_safe_div_eq usize_safe_mul_eq usize_safe_add_eq

theorem get_validator_ok (h64 : System.Platform.numBits = 64) (v : View f) (j : Usize)
    (known : j.val < v.abs.validators.data.size) :
    ∃ x, BeaconState.get_validator v.state j = ok (.Ok x) ∧ v.validators.vals[j.val]? = some x ∧
      u64 x.effective_balance = LeanLh.Spec.balanceAt v.abs.validators.data (index j) := by
  have inside : j.val < v.validators.vals.length := by simpa [View.abs_validators_data] using known
  refine ⟨v.validators.vals[j.val], ?_, List.getElem?_eq_getElem inside, ?_⟩
  · simp only [BeaconState.get_validator, lh, List.getElem?_eq_getElem inside]
  · simp [LeanLh.Spec.balanceAt, View.abs_validators_data, index_toNat h64, inside, validator]

/-- One draw of the loop at Fulu. -/
theorem sync_body (setting : Setting spec config) (v : View f) (active : alloc.vec.Vec Usize)
    (seed : alloy_primitives.bits.fixed.FixedBytes 32#usize) (size : Usize)
    (few : active.val.length ≤ 2 ^ 24) (pos : 0 < active.val.length)
    (known : ∀ j ∈ active.val, j.val < v.abs.validators.data.size) :
    WeightedBody (fun s => (s.2.2, s.1))
      (fun s => BeaconState.get_next_sync_committee_indices_loop.body size v.state spec active seed
        (alloc.vec.Vec.len active) spec.max_effective_balance_electra 65535#u64 s.1 s.2)
      active.val (fun j => LeanLh.Spec.balanceAt v.abs.validators.data (index j))
      (drawOrder true (root seed) active.val.length) (root seed) Preset.mainnet.MAX_EFFECTIVE_BALANCE_ELECTRA
      size.val := by
  have h64 := setting.h64
  have count : (alloc.vec.Vec.len active).val = active.val.length := by simp
  have hseed : (Array.to_slice seed).val.length = 32 := by simp
  have seedVal : sliceBytes (Array.to_slice seed) hseed = root seed := sliceBytes_root _ hseed seed (by simp)
  constructor
  · intro selected random i done
    simp only [BeaconState.get_next_sync_committee_indices_loop.body, lh]
    rw [ite_eq_right (by scalar_tac)]
  · intro selected random i j more _ found
    obtain ⟨p, runP, valP⟩ := rem_run h64 i (alloc.vec.Vec.len active) (by rw [count]; omega)
    have inside : p.val < (alloc.vec.Vec.len active).val := by rw [valP]; exact Nat.mod_lt _ (by omega)
    obtain ⟨k, runK, valK⟩ := compute_shuffled_index_some h64 p (alloc.vec.Vec.len active) (Array.to_slice seed) hseed
      spec.shuffle_round_count inside (by rw [count]; exact few)
    rw [setting.fits.shuffle_round_count, LeanLh.Spec.shuffle_round_count, count, valP, count, Shuffle.shuffledIndex,
      seedVal] at valK
    rw [drawOrder_shuffle] at found
    have foundK : active.val[k.val]? = some j := by rw [valK]; exact found
    obtain ⟨x, runX, valX⟩ := random_value_ok h64 v i (Array.to_slice seed) hseed
    rw [seedVal] at valX
    obtain ⟨b, runB, -, valB⟩ := get_validator_ok h64 v j (known j (List.mem_of_getElem? found))
    have most : u64 65535#u64 = 65535 := rfl
    have getK : core.slice.Slice.get (core.slice.index.SliceIndexUsizeSlice Usize) (alloc.vec.Vec.deref active) k =
        ok (some j) := (get_usize_eq _ _).trans (congrArg ok (by simpa [alloc.vec.Vec.deref] using foundK))
    simp only [BeaconState.get_next_sync_committee_indices_loop.body, lh, runP, runK, getK, runX, runB, valX, valB, most,
      setting.fits.max_effective_balance_electra, alloy_primitives.bits.fixed.FixedBytes.as_slice]
    rw [ite_eq_left (by scalar_tac)]
    generalize LeanLh.Spec.balanceAt v.abs.validators.data (index j) = balance
    generalize drawValue (seedHash (root seed) (i.val / 16)) i.val = value
    cases scaled : mulChecked balance 65535 with
    | error err =>
      obtain ⟨e', failed⟩ := checked_error err
      simp only [failed, lh]
      exact .inr ⟨_, err, rfl, by rw [accepts, scaled]; rfl, _, rfl⟩
    | ok x =>
      cases bound : mulChecked Preset.mainnet.MAX_EFFECTIVE_BALANCE_ELECTRA value with
      | error err =>
        obtain ⟨e', failed⟩ := checked_error err
        simp only [failed, lh]
        exact .inr ⟨_, err, rfl, by rw [accepts, scaled, bound]; rfl, _, rfl⟩
      | ok y =>
        have accepted : accepts Preset.mainnet.MAX_EFFECTIVE_BALANCE_ELECTRA balance value = .ok (decide (y ≤ x)) := by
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
            exact .inr ⟨_, .overflow, rfl, (ite_eq_right last).trans rfl, _, rfl⟩

theorem size_eq : typenum.uint.Unsigned.to_usize.U256_U0 = ok 512#usize := rfl

/-- The indices of the next sync committee, with possible repeats. -/
theorem get_next_sync_committee_indices_corr (setting : Setting spec config) (v : View f)
    (few : (getActiveValidatorIndices v.abs (getCurrentEpoch v.abs + 1)).length ≤ 2 ^ 24) :
    ReadCorr (BeaconState.get_next_sync_committee_indices v.state spec) (getNextSyncCommitteeIndices v.abs)
      (fun l s => l.val.map index = s.toList) := by
  have h64 := setting.h64
  have low := getCurrentEpoch_lt v.abs
  have next := next_toNat v.abs
  have sum : addChecked (getCurrentEpoch v.abs) 1 = .ok (getCurrentEpoch v.abs + 1) :=
    ite_eq_left (by show _ + 1 < 2 ^ 64; omega)
  obtain ⟨active, activeRun, same⟩ := get_active_validator_indices_ok setting v (toU64 (getCurrentEpoch v.abs + 1))
    (by rw [toU64_val, next]; omega)
  rw [u64_toU64] at same
  have checked := active_checked setting v (getCurrentEpoch v.abs + 1)
  have seedCorr := get_seed_corr setting v (toU64 (getCurrentEpoch v.abs + 1)) .SyncCommittee DOMAIN_SYNC_COMMITTEE
    spec.domain_sync_committee rfl setting.fits.domain_sync_committee
  rw [u64_toU64] at seedCorr
  unfold BeaconState.get_next_sync_committee_indices getNextSyncCommitteeIndices
  simp only [lh, sum, activeRun, liftArith, Except.mapError, size_eq]
  rcases seedCorr with ⟨_, seed', run, value, seed, rfl, rfl⟩ | ⟨_, err, run, value, e, rfl⟩
  · simp only [run, value, checked, lh, alloy_primitives.bits.fixed.FixedBytes.as_slice]
    have derefVal : (alloc.vec.Vec.deref active).val = active.val := by simp [alloc.vec.Vec.deref]
    have known := active_known setting v _ _ same
    have count : active.val.length ≤ 2 ^ 24 := by rw [← same, List.length_map] at few; exact few
    have hseed : (Array.to_slice seed).val.length = 32 := by simp
    have seedVal : sliceBytes (Array.to_slice seed) hseed = root seed := sliceBytes_root _ hseed seed (by simp)
    have maxRun := max_effective_balance_eq f (spec := spec)
    have given : Candidates BeaconState.get_next_sync_committee_indices.closure.Insts.CoreOpsFunctionFnTupleUsizeResultU64BeaconStateError
        v.state v.abs (alloc.vec.Vec.deref active) true := by
      refine ⟨by rw [derefVal]; exact known, fun j mem => ?_, fun _ => by rw [derefVal]; exact count⟩
      rw [derefVal] at mem
      obtain ⟨b, run, value⟩ := get_effective_balance_ok h64 v j (known j mem)
      refine ⟨b, ?_, value⟩
      simp only [BeaconState.get_next_sync_committee_indices.closure.Insts.CoreOpsFunctionFnTupleUsizeResultU64BeaconStateError.call,
        run]
    rw [← same]
    cases f with
    | gloas =>
      simp only [gloas_enabled_gloas, bind_ok, ↓reduceIte]
      have draws := weighted_selection_sync setting v given (Array.to_slice seed) hseed 512#usize
        Preset.mainnet.SYNC_COMMITTEE_SIZE rfl
      rw [derefVal, seedVal] at draws
      exact draws
    | fulu =>
      simp only [gloas_enabled_fulu, bind_ok, Bool.false_eq_true, ↓reduceIte, maxRun, max_random_value_eq]
      unfold BeaconState.get_next_sync_committee_indices_loop
      by_cases empty : active.val.length = 0
      · refine .inr ⟨.Err (.ArithError .DivisionByZero), .noCandidates, ?_, ?_, _, rfl⟩
        · have none : (alloc.vec.Vec.len active).val = 0 := by simpa using empty
          have zero : Usize.Insts.Safe_arithSafeArithUsize.safe_rem 0#usize (alloc.vec.Vec.len active) =
              ok (.Err .DivisionByZero) := by rw [usize_safe_rem_eq, ite_eq_left none]
          rw [loop.eq_1]
          simp only [BeaconState.get_next_sync_committee_indices_loop.body, zero, lh]
          have short : alloc.vec.Vec.len (alloc.vec.Vec.with_capacity Usize 512#usize) < 512#usize := by
            show (alloc.vec.Vec.len (alloc.vec.Vec.with_capacity Usize 512#usize)).val < 512
            decide
          rw [ite_eq_left short]
          simp only [bind_ok]
        · unfold computeBalanceWeightedSelection
          rw [ite_eq_left (by simpa using empty)]; rfl
      · have pos : 0 < active.val.length := Nat.pos_of_ne_zero empty
        have draws := weighted_selection h64 (pectra_le .fulu) given (by rw [derefVal]; exact pos)
          (by rw [derefVal]; exact sync_body setting v active seed 512#usize count pos known)
          Preset.mainnet.SYNC_COMMITTEE_SIZE rfl
        rw [derefVal] at draws
        exact draws
  · simp only [run, value, lh]
    exact .inr ⟨_, err, rfl, rfl, e, rfl⟩

end LeanLh.Refines.Selection
