module

public import LeanLh.Refines.EpochQueues.Moves
public import LeanLh.Refines.Registry.Churn
public import LeanLh.Refines.Withdrawals.BalanceAfter

/-!
# The pending consolidations

The first loop of `process_pending_consolidations` moves the balances. The code then drops the consolidations that it read
from the front of the queue.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs View
open state_processing.per_epoch_processing.single_pass
open Withdrawals (index_cast)

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

abbrev Consolidation := types.consolidation.pending_consolidation.PendingConsolidation

/-- Only balances differ, those of sources and targets in `cs`, and their sum is the same. -/
structure Moved (cs : List Consolidation) (v w : View f) : Prop where
  fields : ∃ balances, w = { v with balances }
  length : w.balances.vals.length = v.balances.vals.length
  funds : w.funds = v.funds
  others : ∀ i : Nat, (∀ c ∈ cs, c.source_index.val ≠ i ∧ c.target_index.val ≠ i) →
    w.balances.vals[i]? = v.balances.vals[i]?

theorem Moved.refl (cs : List Consolidation) (v : View f) : Moved cs v v := ⟨⟨v.balances, rfl⟩, rfl, rfl, fun _ _ => rfl⟩

theorem Moved.more {c : Consolidation} {cs : List Consolidation} {v w : View f} (moved : Moved cs v w) : Moved (c :: cs) v w :=
  ⟨moved.fields, moved.length, moved.funds, fun i apart => moved.others i fun c member => apart c (List.mem_cons_of_mem _ member)⟩

/-- One consolidation. -/
theorem move_ok (setting : Setting spec config) (v : View f) (from_ to_ : Usize) {b e : U64}
    (here : v.balances.vals[from_.val]? = some b) (there : to_.val < v.balances.vals.length) (small : v.funds < 2 ^ 63) :
    ∃ x w : View f,
      state_processing.common.decrease_balance v.state from_ (toU64 (min (u64 b) (u64 e))) = ok (.Ok (), x.state) ∧
      state_processing.common.increase_balance x.state to_ (toU64 (min (u64 b) (u64 e))) = ok (.Ok (), w.state) ∧
      decreaseBalance v.abs (index from_) (min (u64 b) (u64 e)) = .ok x.abs ∧
      increaseBalance x.abs (index to_) (min (u64 b) (u64 e)) = .ok w.abs ∧
      (∃ balances, w = { v with balances }) ∧ w.balances.vals.length = v.balances.vals.length ∧ w.funds = v.funds ∧
      ∀ i : Nat, from_.val ≠ i → to_.val ≠ i → w.balances.vals[i]? = v.balances.vals[i]? := by
  set delta := toU64 (min (u64 b) (u64 e)) with delta_eq
  have back : u64 delta = min (u64 b) (u64 e) := by rw [delta_eq, u64_toU64]
  have le : delta.val ≤ b.val := by
    rw [← u64_toNat delta, back, Registry.toNat_min', u64_toNat]; exact Nat.min_le_left _ _
  obtain ⟨left, value, run, same⟩ := decrease_balance_ok setting v from_ here le
  obtain ⟨c, there'⟩ : ∃ c, (v.setBalance from_.val left).balances.vals[to_.val]? = some c :=
    ⟨_, List.getElem?_eq_getElem (by simpa [View.setBalance] using there)⟩
  have moved := funds_setBalance (new := left) here
  have le' := le_funds there'
  have le'' := le_funds here
  obtain ⟨total, value', run', same'⟩ := increase_balance_ok setting (v.setBalance from_.val left) to_ (delta := delta) there' (by omega)
  have moved' := funds_setBalance (new := total) there'
  refine ⟨_, _, run, run', back ▸ same, back ▸ same', ⟨_, rfl⟩, by simp [View.setBalance], by omega, fun i apart apart' => ?_⟩
  simp [View.setBalance, List.getElem?_set, apart, apart']

theorem consolidations_loop_ok (setting : Setting spec config) (next : types.core.slot_epoch.Epoch) (cs : List Consolidation) :
    ∀ (v : View f) (count : Usize), v.balances.vals.length = v.validators.vals.length →
      (∀ c ∈ cs, c.source_index.val < v.validators.vals.length ∧ c.target_index.val < v.validators.vals.length) →
      v.funds < 2 ^ 63 → count.val + cs.length < 2 ^ 64 →
      ∃ (w : View f) (read : Nat) (count' : Usize), count'.val = count.val + read ∧ read ≤ cs.length ∧
        process_pending_consolidations_loop0 (iterOf f cs) v.state count next = ok (w.state, count', none) ∧
        passPendingConsolidations (u64 next) v.abs (cs.map pendingConsolidation) = .ok (w.abs, read) ∧ Moved cs v w := by
  unfold process_pending_consolidations_loop0
  have h64 := setting.h64
  have max := Hashing.usize_max h64
  induction cs with
  | nil =>
    intro v count _ _ _ _
    refine ⟨v, 0, count, rfl, Nat.le_refl _, ?_, rfl, .refl _ _⟩
    rw [loop.eq_1]
    simp only [process_pending_consolidations_loop0.body, lh, iterOf_next_nil]
  | cons c cs ih =>
    intro v count sizes inside small room
    simp only [List.length_cons] at room
    obtain ⟨from_, to_⟩ := inside c List.mem_cons_self
    have source := Hashing.cast_usize_val h64 c.source_index
    have target := Hashing.cast_usize_val h64 c.target_index
    obtain ⟨x, found⟩ : ∃ x, v.validators.vals[(UScalar.cast .Usize c.source_index).val]? = some x :=
      ⟨_, List.getElem?_eq_getElem (by omega)⟩
    obtain ⟨b, here⟩ : ∃ b, v.balances.vals[(UScalar.cast .Usize c.source_index).val]? = some b :=
      ⟨_, List.getElem?_eq_getElem (by omega)⟩
    obtain ⟨count₁, plus, value⟩ : ∃ count₁, Usize.Insts.Safe_arithSafeArithUsize.safe_add count 1#usize = ok (.Ok count₁) ∧
        count₁.val = count.val + 1 := by
      have fits : count.val + (1#usize).val < 2 ^ System.Platform.numBits := by rw [h64]; simp; omega
      exact ⟨usizeOf (count.val + (1#usize).val), (usize_safe_add_eq _ _).trans (by rw [ite_eq_left fits]), usizeOf_val fits⟩
    have read_source : getValidator v.abs (u64 c.source_index) = .ok (validator x) := by
      rw [← index_cast h64, getValidator_abs h64, found]
    rw [loop.eq_1]
    cases slashed : x.slashed with
    | true =>
      obtain ⟨w, read, count', total, le, runs, passes, moved⟩ := ih v count₁ sizes
        (fun c member => inside c (List.mem_cons_of_mem _ member)) small (by omega)
      have step : process_pending_consolidations_loop0.body next (iterOf f (c :: cs)) v.state count =
          ok (.cont (iterOf f cs, v.state, count₁)) := by
        simp only [process_pending_consolidations_loop0.body, lh, iterOf_next_cons, found, slashed, ↓reduceIte, plus]
      refine ⟨w, read + 1, count', by omega, by simp only [List.length_cons]; omega, ?_, ?_, moved.more⟩
      · simp only [step, bind_ok]; exact runs
      · have slashed' : (validator x).slashed = true := slashed
        simp only [List.map_cons, passPendingConsolidations, pendingConsolidation, read_source, lh, slashed', ↓reduceIte, passes]
    | false =>
      have slashed' : (validator x).slashed = false := slashed
      have epochs : (validator x).withdrawableEpoch = u64 x.withdrawable_epoch := rfl
      by_cases early : u64 next < u64 x.withdrawable_epoch
      · refine ⟨v, 0, count, rfl, Nat.zero_le _, ?_, ?_, .refl _ _⟩
        · simp only [process_pending_consolidations_loop0.body, lh, iterOf_next_cons, found, slashed, Bool.false_eq_true, ↓reduceIte,
            early]
        · simp only [List.map_cons, passPendingConsolidations, pendingConsolidation, read_source, lh, slashed', epochs, early,
            Bool.false_eq_true, ↓reduceIte]
      · obtain ⟨y, z, less, more, less', more', ⟨balances, rfl⟩, length, funds, others⟩ :=
          move_ok setting v (UScalar.cast .Usize c.source_index) (UScalar.cast .Usize c.target_index) (e := x.effective_balance) here
            (by omega) small
        obtain ⟨w, read, count', total, le, runs, passes, moved⟩ := ih { v with balances } count₁ (length.trans sizes)
          (fun c member => inside c (List.mem_cons_of_mem _ member)) (by omega) (by omega)
        have step : process_pending_consolidations_loop0.body next (iterOf f (c :: cs)) v.state count =
            ok (.cont (iterOf f cs, ({ v with balances } : View f).state, count₁)) := by
          simp only [process_pending_consolidations_loop0.body, lh, iterOf_next_cons, found, slashed, Bool.false_eq_true, ↓reduceIte,
            early, here, less, more, plus]
        refine ⟨w, read + 1, count', by omega, by simp only [List.length_cons]; omega, ?_, ?_, ?_⟩
        · simp only [step, bind_ok]; exact runs
        · have read_balance : getBalance v.abs (u64 c.source_index) = .ok (u64 b) := by
            rw [← index_cast h64, getBalance_abs h64, here]
          rw [index_cast h64] at less' more'
          have staked : (validator x).effectiveBalance = u64 x.effective_balance := rfl
          simp only [List.map_cons, passPendingConsolidations, pendingConsolidation, read_source, lh, slashed', epochs, early,
            Bool.false_eq_true, ↓reduceIte, read_balance, staked, less', more', passes]
        · obtain ⟨balances', rfl⟩ := moved.fields
          refine ⟨⟨balances', rfl⟩, moved.length.trans length, moved.funds.trans funds, fun i apart => ?_⟩
          obtain ⟨no, no'⟩ := apart c List.mem_cons_self
          exact (moved.others i fun c member => apart c (List.mem_cons_of_mem _ member)).trans
            (others i (source ▸ no) (target ▸ no'))

end LeanLh.Refines
