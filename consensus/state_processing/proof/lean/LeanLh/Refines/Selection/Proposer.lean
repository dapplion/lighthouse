module

public import LeanLh.Refines.Selection.Weighted

/-!
# The proposer draw before Gloas

`compute_proposer_index` against `computeProposerIndex`. The code hashes for each draw. As for the balance-weighted
selection, the loop ends when the search of the spec ends, and no condition on the draws is needed.
-/

@[expose] public section

namespace LeanLh.Refines.Selection

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Hashing
open types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

attribute [-lh] usize_safe_rem_eq usize_safe_div_eq usize_safe_mul_eq usize_safe_add_eq

theorem get_effective_balance_ok (h64 : System.Platform.numBits = 64) (v : View f) (j : Usize)
    (known : j.val < v.abs.validators.data.size) :
    ∃ b, BeaconState.get_effective_balance v.state j = ok (.Ok b) ∧
      u64 b = LeanLh.Spec.balanceAt v.abs.validators.data (index j) := by
  have inside : j.val < v.validators.vals.length := by simpa [View.abs_validators_data] using known
  refine ⟨(v.validators.vals[j.val]).effective_balance, ?_, ?_⟩
  · simp only [BeaconState.get_effective_balance, BeaconState.get_validator, lh, List.getElem?_eq_getElem inside,
      BeaconState.get_effective_balance.closure.Insts.CoreOpsFunctionFnOnceTupleValidatorU64.call_once]
  · simp [LeanLh.Spec.balanceAt, View.abs_validators_data, index_toNat h64, inside, validator]

theorem random_value_ok (h64 : System.Platform.numBits = 64) (v : View f) (i : Usize) (seed : Slice U8)
    (hseed : seed.val.length = 32) :
    ∃ x, BeaconState.shuffling_random_value v.state i seed = ok (.Ok x) ∧
      u64 x = drawValue (seedHash (sliceBytes seed hseed) (i.val / 16)) i.val := by
  have two : (2#usize).val = 2 := rfl
  have sixteen : (16#usize).val = 16 := rfl
  obtain ⟨m, runM, valM⟩ := rem_run h64 i 16#usize (by decide)
  rw [sixteen] at valM
  have smallM : m.val < 16 := by rw [valM]; exact Nat.mod_lt _ (by decide)
  obtain ⟨o, runO, valO⟩ := mul_run h64 m 2#usize (by rw [two]; omega)
  obtain ⟨q, runQ, valQ⟩ := div_run h64 i 16#usize (by decide)
  rw [two] at valO
  rw [sixteen] at valQ
  obtain ⟨e, runE, valE⟩ := add_run h64 o 2#usize (by rw [two]; omega)
  rw [two] at valE
  have pair : o.val = i.val % 16 * 2 := by rw [valO, valM]
  have inside : i.val % 16 * 2 + 2 ≤ 32 := by omega
  have valQ' : (UScalar.cast UScalarTy.U64 q).val = i.val / 16 := (cast_u64_val h64 q).trans valQ
  have bytes := get_pair (seedHash (sliceBytes seed hseed) (i.val / 16)) o e (by omega) (by omega)
  simp only [pair] at bytes
  refine ⟨_, ?_, pair_value (seedHash (sliceBytes seed hseed) (i.val / 16)) i.val inside⟩
  simp only [BeaconState.shuffling_random_value, BeaconState.shuffling_random_u16_electra, lh, runM, runO, runQ, runE,
    to_vec_eq, int_to_bytes8_eq, append_eq _ hseed, hash_eq _ hseed, valQ', bytes, try_from_pair,
    core.num.u16.from_le_bytes.as_FnOnce.call_once, core.convert.num.u64_u16.from.as_FnOnce.call_once, ↓reduceIte]

/-- One draw: the code returns the candidate, moves to the next one, or returns an error. -/
theorem proposer_pass (setting : Setting spec config) (v : View f) (indices : Slice Usize) (seed : Slice U8)
    (hseed : seed.val.length = 32) (few : indices.val.length ≤ 2 ^ 24)
    (known : ∀ j ∈ indices.val, j.val < v.abs.validators.data.size) (i j : Usize)
    (found : indices.val[LeanLh.Spec.shuffleOrder (sliceBytes seed hseed) indices.val.length
      (i.val % indices.val.length)]? = some j) :
    Corr (BeaconState.compute_proposer_index_loop.body v.state indices seed spec
        spec.max_effective_balance_electra 65535#u64 i)
      (do
        let accepted ← accepts Preset.mainnet.MAX_EFFECTIVE_BALANCE_ELECTRA
          (LeanLh.Spec.balanceAt v.abs.validators.data (index j))
          (drawValue (seedHash (sliceBytes seed hseed) (i.val / 16)) i.val)
        if accepted then return true
        if i.val + 1 < 2 ^ 64 then return false else throw .overflow)
      (fun c accepted => if accepted then c = .done (.Ok j) else ∃ i', c = .cont i' ∧ i'.val = i.val + 1)
      (fun c => ∃ e, c = .done (.Err e)) := by
  have h64 := setting.h64
  have count : (Slice.len indices).val = indices.val.length := by simp [Slice.len]
  have pos : 0 < indices.val.length := by
    have := (List.getElem?_eq_some_iff.mp found).1
    omega
  obtain ⟨p, runP, valP⟩ := rem_run h64 i (Slice.len indices) (by rw [count]; omega)
  have inside : p.val < (Slice.len indices).val := by rw [valP]; exact Nat.mod_lt _ (by omega)
  obtain ⟨k, runK, valK⟩ := compute_shuffled_index_some h64 p (Slice.len indices) seed hseed
    spec.shuffle_round_count inside (by rw [count]; exact few)
  rw [setting.fits.shuffle_round_count, LeanLh.Spec.shuffle_round_count, count, valP, count, Shuffle.shuffledIndex] at valK
  have foundK : indices.val[k.val]? = some j := by rw [valK]; exact found
  obtain ⟨x, runX, valX⟩ := random_value_ok h64 v i seed hseed
  obtain ⟨b, runB, valB⟩ := get_effective_balance_ok h64 v j (known j (List.mem_of_getElem? found))
  have most : u64 65535#u64 = 65535 := rfl
  simp only [BeaconState.compute_proposer_index_loop.body, lh, runP, runK, get_usize_eq, foundK, runX, runB, valX, valB, most,
    setting.fits.max_effective_balance_electra]
  generalize LeanLh.Spec.balanceAt v.abs.validators.data (index j) = balance
  generalize drawValue (seedHash (sliceBytes seed hseed) (i.val / 16)) i.val = value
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
      simp only [accepted, compare, lh]
      by_cases yes : y ≤ x
      · simp only [yes, ↓reduceIte, lh]
        exact .inl ⟨_, true, rfl, rfl, rfl⟩
      · by_cases last : i.val + 1 < 2 ^ 64
        · obtain ⟨n, runN, valN⟩ := add_run h64 i 1#usize last
          simp only [yes, runN, ↓reduceIte, lh]
          exact .inl ⟨_, false, rfl, (ite_eq_left last).trans rfl, _, rfl, valN⟩
        · have failed := add_fail h64 i 1#usize last
          simp only [yes, failed, ↓reduceIte, lh]
          exact .inr ⟨_, .overflow, rfl, (ite_eq_right last).trans rfl, _, rfl⟩

theorem proposerDraw_of_ok {random : Bytes32} {fork : Fork} (pectra : .pectra ≤ fork) {i : Nat} {balance : UInt64}
    {accepted : Bool}
    (h : accepts Preset.mainnet.MAX_EFFECTIVE_BALANCE_ELECTRA balance (drawValue (seedHash random (i / 16)) i) =
      .ok accepted) : proposerDrawAccepts Preset.mainnet fork random i balance = .ok accepted := by
  rw [proposerDrawAccepts, drawHash_eq pectra]; exact drawAccepts_of_ok pectra h

theorem proposerDraw_of_error {random : Bytes32} {fork : Fork} (pectra : .pectra ≤ fork) {i : Nat} {balance : UInt64}
    {err : ArithError}
    (h : accepts Preset.mainnet.MAX_EFFECTIVE_BALANCE_ELECTRA balance (drawValue (seedHash random (i / 16)) i) =
      .error err) : ∃ err', proposerDrawAccepts Preset.mainnet fork random i balance = .error err' := by
  rw [proposerDrawAccepts, drawHash_eq pectra]; exact drawAccepts_of_error pectra h

theorem proposer_loop (setting : Setting spec config) (v : View f) (indices : Slice Usize) (seed : Slice U8)
    (hseed : seed.val.length = 32) (few : indices.val.length ≤ 2 ^ 24) (pos : 0 < indices.val.length)
    (known : ∀ j ∈ indices.val, j.val < v.abs.validators.data.size) (left n : Nat) (i : Usize) (at_ : i.val = n)
    (here : 2 ^ 64 - n = left) :
    Corr (loop (fun i => BeaconState.compute_proposer_index_loop.body v.state indices seed spec
        spec.max_effective_balance_electra 65535#u64 i) i)
      (proposerSearch Preset.mainnet f.fork v.abs.validators.data (indices.val.map index).toArray
        (LeanLh.Spec.shuffleOrder (sliceBytes seed hseed) indices.val.length) (sliceBytes seed hseed) n)
      (fun r s => ∃ j, r = .Ok j ∧ index j = s ∧ j ∈ indices.val) (fun r => ∃ e, r = .Err e) := by
  induction left using Nat.strongRecOn generalizing n i with
  | ind left ih =>
    have place := Shuffle.shuffledIndex_lt (rounds := 90) (seed := sliceBytes seed hseed)
      (Nat.mod_lt n pos)
    rw [Shuffle.shuffledIndex] at place
    obtain ⟨j, found⟩ : ∃ j, indices.val[LeanLh.Spec.shuffleOrder (sliceBytes seed hseed) indices.val.length
        (n % indices.val.length)]? = some j := ⟨_, List.getElem?_eq_getElem place⟩
    have takes : (indices.val.map index).toArray[LeanLh.Spec.shuffleOrder (sliceBytes seed hseed)
        indices.val.length (n % (indices.val.map index).toArray.size)]? = some (index j) := by
      simp [found]
    have member := List.mem_of_getElem? found
    have inside := known j member
    have entry : v.abs.validators.data[(index j).toNat]? = some v.abs.validators.data[j.val] := by
      rw [index_toNat setting.h64]; exact Array.getElem?_eq_getElem inside
    have balance : LeanLh.Spec.balanceAt v.abs.validators.data (index j) =
        v.abs.validators.data[j.val].effectiveBalance := by
      rw [LeanLh.Spec.balanceAt, entry]; rfl
    have pass := proposer_pass setting v indices seed hseed few known i j (by rw [at_]; exact found)
    rw [balance, at_] at pass
    rw [proposerSearch]
    simp only [takes, entry]
    cases draw : accepts Preset.mainnet.MAX_EFFECTIVE_BALANCE_ELECTRA v.abs.validators.data[j.val].effectiveBalance
        (drawValue (seedHash (sliceBytes seed hseed) (n / 16)) n) with
    | error err =>
      obtain ⟨err', spec⟩ := proposerDraw_of_error (pectra_le f) draw
      rw [draw] at pass
      obtain ⟨c, run, e, rfl⟩ := pass.of_spec_error rfl
      rw [spec]
      exact .inr ⟨_, err', by rw [loop.eq_1, run, bind_ok], rfl, e, rfl⟩
    | ok accepted =>
      rw [proposerDraw_of_ok (pectra_le f) draw]
      rw [draw] at pass
      cases accepted with
      | true =>
        obtain ⟨c, run, rfl⟩ := pass.of_spec_ok (show _ = Except.ok true from rfl)
        exact .inl ⟨_, index j, by rw [loop.eq_1, run, bind_ok], rfl, j, rfl, rfl, member⟩
      | false =>
        by_cases last : n + 1 < 2 ^ 64
        · obtain ⟨c, run, i', rfl, next⟩ := pass.of_spec_ok (show _ = Except.ok false from (ite_eq_left last).trans rfl)
          rw [loop.eq_1, run, bind_ok]
          refine Eq.mpr (congrArg (fun y => Corr _ y _ _) (ite_eq_left last)) ?_
          exact ih _ (by omega) (n + 1) i' next rfl
        · obtain ⟨c, run, e, rfl⟩ := pass.of_spec_error ((ite_eq_right last).trans rfl)
          refine .inr ⟨_, .arith .overflow, by rw [loop.eq_1, run, bind_ok], ?_, e, rfl⟩
          exact ite_eq_right last

/-- `compute_proposer_index` returns the proposer of the spec. -/
theorem compute_proposer_index_corr (setting : Setting spec config) (v : View f) (indices : Slice Usize)
    (seed : Slice U8) (hseed : seed.val.length = 32) (few : indices.val.length ≤ 2 ^ 24)
    (known : ∀ j ∈ indices.val, j.val < v.abs.validators.data.size) :
    Corr (BeaconState.compute_proposer_index v.state indices seed spec)
      (computeProposerIndex v.abs (indices.val.map index).toArray (sliceBytes seed hseed))
      (fun r s => ∃ j, r = .Ok j ∧ index j = s ∧ j ∈ indices.val) (fun r => ∃ e, r = .Err e) := by
  have count : (indices.val.map index).toArray.size = indices.val.length := by simp
  have small : indices.val.length < 2 ^ 64 := by omega
  unfold BeaconState.compute_proposer_index computeProposerIndex
  by_cases empty : indices.val.length = 0
  · refine .inr ⟨.Err .InsufficientValidators, .noCandidates, ?_, ?_, _, rfl⟩
    · simp [core.slice.Slice.is_empty, List.eq_nil_of_length_eq_zero empty]
    · rw [ite_eq_left (by rw [count]; exact empty)]; rfl
  · have pos : 0 < indices.val.length := Nat.pos_of_ne_zero empty
    have run := proposer_loop setting v indices seed hseed few pos known (2 ^ 64) 0 0#usize rfl rfl
    have filled : core.slice.Slice.is_empty indices = ok false := by
      simp [core.slice.Slice.is_empty, empty]
    simp only [filled, fork_name_state, max_effective_balance_eq, electra_enabled_eq, max_random_value_eq, bind_ok,
      Bool.false_eq_true, ↓reduceIte, count, empty, small, show ¬ 2 ^ 40 < indices.val.length by omega,
      and_false, LeanLh.Spec.shuffle_round_count, show ¬ 256 < 90 by decide]
    exact run

end LeanLh.Refines.Selection
