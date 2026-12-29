module

public import LeanLh.Refines.EpochQueues.TailDeposits

/-!
# After the loop: the order of the updates, and the caches when the registry grows
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs View
open state_processing.per_epoch_processing.single_pass state_processing.epoch_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The new validators come one after the other. -/
theorem inTurn_range {size : Nat} (is : List Usize) : ∀ (done : Nat → Bool) (n : Nat), is.map (·.val) = List.range' n is.length →
    n + is.length ≤ size → (∀ j, n ≤ j → done j = false) →
    InTurn size done n is ∧ coveredAfter n is = n + is.length := by
  induction is with
  | nil => intro done n _ _ _; exact ⟨trivial, rfl⟩
  | cons i rest ih =>
    intro done n same room fresh
    simp only [List.map_cons, List.length_cons, List.range'_succ, List.cons.injEq] at same room ⊢
    obtain ⟨here, later⟩ := same
    have next : max n (i.val + 1) = n + 1 := by omega
    obtain ⟨turn, covered⟩ := ih (fun j => done j || j == i.val) (n + 1) later (by omega) (fun j past => by
      rw [fresh j (by omega), here]; simp; omega)
    refine ⟨⟨by omega, fresh _ (by omega), by omega, by rw [next]; exact turn⟩, ?_⟩
    have : coveredAfter n (i :: rest) = coveredAfter (max n (i.val + 1)) rest := rfl
    rw [this, next, covered]; omega

/-- The set of the consolidations is in order, and its validators are all in the cache. -/
theorem inTurn_sorted {size : Nat} (is : List Usize) : ∀ (done : Nat → Bool), is.Pairwise (fun i j => i.val < j.val) →
    (∀ i ∈ is, i.val < size ∧ done i.val = false) → InTurn size done size is ∧ coveredAfter size is = size := by
  induction is with
  | nil => intro done _ _; exact ⟨trivial, rfl⟩
  | cons i rest ih =>
    intro done ordered fresh
    obtain ⟨first, later⟩ := List.pairwise_cons.mp ordered
    obtain ⟨inside, new⟩ := fresh i (by simp)
    have same : max size (i.val + 1) = size := by omega
    obtain ⟨turn, covered⟩ := ih (fun j => done j || j == i.val) later (fun j member => by
      obtain ⟨a, b⟩ := fresh j (by simp [member])
      have := first j member
      exact ⟨a, by rw [b]; simp; omega⟩)
    refine ⟨⟨inside, new, by omega, by rw [same]; exact turn⟩, ?_⟩
    have : coveredAfter size (i :: rest) = coveredAfter (max size (i.val + 1)) rest := rfl
    rw [this, same, covered]

/-- New validators have no flags, so the totals of the flags stay. -/
theorem currentTotals_append {validators news : List Validator} {flags : List ParticipationFlags} {epoch : Epoch} {cache}
    (sizes : flags.length = validators.length) (old : CurrentTotalsOk validators flags epoch cache) :
    CurrentTotalsOk (validators ++ news) (flags ++ List.replicate news.length 0) epoch cache := by
  obtain ⟨inner, here, same, totals⟩ := old
  refine ⟨inner, here, same, fun flag inside => ?_⟩
  obtain ⟨balance, read, minimum, raw⟩ := totals flag inside
  refine ⟨balance, read, minimum, raw.trans ?_⟩
  have none : hasFlag (0 : ParticipationFlags) flag.toUInt64 = false := by
    obtain rfl | rfl | rfl : flag = 0 ∨ flag = 1 ∨ flag = 2 := by omega
    all_goals decide
  have zero : ∀ ns : List Validator, ((ns.zip (List.replicate ns.length (0 : ParticipationFlags))).map fun (v, p) =>
      if isActiveValidator v epoch && !v.slashed && hasFlag p flag.toUInt64 then v.effectiveBalance.toNat else 0).sum = 0 := by
    intro ns
    induction ns with
    | nil => rfl
    | cons x xs ih =>
      simp only [List.length_cons, List.replicate_succ, List.zip_cons_cons, List.map_cons, List.sum_cons, none, Bool.and_false,
        Bool.false_eq_true, ↓reduceIte, ih]
  rw [flagSum, flagSum, List.zip_append sizes.symm, List.map_append, List.sum_append, zero, Nat.add_zero]

/-- The cache for the next epoch covers the old validators. -/
theorem nextCache_congr {validators validators' : List Validator} {epoch epoch' : Epoch} {cache : PreEpochCache} (same : validators' = validators)
    (now : epoch' = epoch) (old : NextCacheOk validators epoch cache) : NextCacheOk validators' epoch' cache := by
  subst same now; exact old

end LeanLh.Refines
