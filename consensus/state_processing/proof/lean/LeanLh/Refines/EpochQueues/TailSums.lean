module

public import LeanLh.Refines.EpochQueues.TailSpec

/-!
# The ether in the plan of the deposits

The credits and the deposits to new keys come from different deposits of the queue, so together they are at most the queue.
-/

@[expose] public section

namespace LeanLh.Refines

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open Cryptography.Bls

variable {preset : Preset} {fork : Base.Fork} {config : Config}

/-- The credits to the first `size` validators. -/
def creditSum (credits : Nat → Nat) (size : Nat) : Nat := ((List.range size).map credits).sum

theorem creditSum_one (credits : Nat → Nat) (index amount : Nat) (size : Nat) :
    creditSum (fun i => (if i = index then amount else 0) + credits i) size ≤ creditSum credits size + amount ∧
      (size ≤ index → creditSum (fun i => (if i = index then amount else 0) + credits i) size = creditSum credits size) := by
  induction size with
  | zero => simp [creditSum]
  | succ n ih =>
    simp only [creditSum, List.range_succ, List.map_append, List.sum_append, List.map_cons, List.map_nil, List.sum_cons,
      List.sum_nil] at ih ⊢
    obtain ⟨le, eq⟩ := ih
    by_cases h : n = index
    · have := eq (by omega)
      simp only [h, ↓reduceIte] at this ⊢
      constructor <;> omega
    · simp only [h, ↓reduceIte]
      constructor
      · omega
      · intro past; have := eq (by omega); omega

theorem creditSum_le (credits : Nat → Nat) {size i : Nat} (inside : i < size) : credits i ≤ creditSum credits size := by
  unfold creditSum
  exact List.le_sum_of_mem (List.mem_map.mpr ⟨i, List.mem_range.mpr inside, rfl⟩)

theorem depositPlan_amounts {target : BLSPubkey → Option DepositTarget} {waits : PendingDeposit → Bool} {limit available : Nat}
    (size : Nat) (deposits : List PendingDeposit) : ∀ processed count,
    creditSum (depositPlan target waits limit available processed count deposits).credits size +
      pendingAmount (depositPlan target waits limit available processed count deposits).created ≤ pendingAmount deposits := by
  have nothing : ∀ processed reached rest, creditSum (DepositPlan.stop processed reached).credits size +
      pendingAmount (DepositPlan.stop processed reached).created ≤ rest := by
    intro processed reached rest
    simp [creditSum, DepositPlan.stop, pendingAmount]
  have more : ∀ (d : PendingDeposit) rest, pendingAmount (d :: rest) = d.amount.toNat + pendingAmount rest := fun d rest => by
    simp [pendingAmount]
  have credit : ∀ (plan : DepositPlan) (index amount : Nat), creditSum (plan.credit index amount).credits size ≤
      creditSum plan.credits size + amount := fun plan index amount => (creditSum_one plan.credits index amount size).1
  induction deposits with
  | nil => intro _ _; exact nothing _ _ _
  | cons d rest ih =>
    intro processed count
    unfold depositPlan
    split
    · exact nothing _ _ _
    · dsimp only
      split
      · refine Nat.le_trans (Nat.add_le_add_right (credit _ _ _) _) ?_
        have := ih processed (count + 1)
        rw [more]; simp only [DepositPlan.credit] at this ⊢; omega
      · have := ih processed (count + 1)
        rw [more]; simp only [DepositPlan.postpone] at this ⊢; omega
      · split
        · exact nothing _ _ _
        · refine Nat.le_trans (Nat.add_le_add_right (credit _ _ _) _) ?_
          have := ih (processed + d.amount.toNat) (count + 1)
          rw [more]; simp only [DepositPlan.credit] at this ⊢; omega
      · split
        · exact nothing _ _ _
        · have := ih (processed + d.amount.toNat) (count + 1)
          simp only [DepositPlan.create, more] at this ⊢; omega

theorem credited_sum_le : ∀ (xs : List Gwei) (credits : Nat → Nat),
    ((xs.mapIdx fun i b => b + (credits i).toUInt64).map (·.toNat)).sum ≤ (xs.map (·.toNat)).sum + creditSum credits xs.length := by
  intro xs
  induction xs with
  | nil => intro _; simp [creditSum]
  | cons b rest ih =>
    intro credits
    have := ih (fun i => credits (i + 1))
    have one : (b + (credits 0).toUInt64).toNat ≤ b.toNat + credits 0 := by
      rw [UInt64.toNat_add]
      refine Nat.le_trans (Nat.mod_le _ _) (Nat.add_le_add_left ?_ _)
      exact Nat.mod_le _ _
    simp only [creditSum, List.mapIdx_cons, List.map_cons, List.sum_cons, List.length_cons, List.range_succ_eq_map, List.map_map] at this ⊢
    have same : (List.map (credits ∘ Nat.succ) (List.range rest.length)).sum = (List.map (fun i => credits (i + 1)) (List.range rest.length)).sum := rfl
    omega

/-- The credits add at most their sum. -/
theorem balanceSum_creditAll (credits : Nat → Nat) (state : BeaconState preset fork) :
    balanceSum (creditAll credits state) ≤ balanceSum state + creditSum credits state.balances.data.size := by
  have := credited_sum_le state.balances.data.toList credits
  simpa [balanceSum, creditAll, creditList] using this

end LeanLh.Refines
