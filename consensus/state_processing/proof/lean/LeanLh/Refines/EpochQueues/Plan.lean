module

public import EthLib.Consensus.Proofs.Transition.EpochPending

/-!
# The pending deposits of an epoch, as a plain function

`depositPlan` decides what happens to each deposit of the queue before any balance changes.
Lighthouse's `PendingDepositsContext::new` computes the same record. This file is about EthLib only.
-/

@[expose] public section

namespace LeanLh.Refines

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open Cryptography.Bls

/-- What the registry says about a key: the index of the first validator that has it, whether that
validator exits, and whether it is withdrawn. -/
structure DepositTarget where
  index : Nat
  exits : Bool
  withdrawn : Bool

/-- The target of a key, for given tests on a validator. -/
def depositTarget (exits withdrawn : Validator → Bool) (registry : Array Validator)
    (key : BLSPubkey) : Option DepositTarget :=
  (registry.findIdx? (·.pubkey == key)).bind fun i =>
    registry[i]?.map fun v => ⟨i, exits v, withdrawn v⟩

/-- What an epoch does with the queue. -/
structure DepositPlan where
  /-- How many deposits it takes from the front of the queue. -/
  next : Nat
  /-- The amount that it adds to the balance of each validator of the registry. -/
  credits : Nat → Nat
  /-- The deposits that go back to the end of the queue. -/
  postponed : List PendingDeposit
  /-- The deposits to keys that are not in the registry. -/
  created : List PendingDeposit
  /-- The churn that is used. -/
  processed : Nat
  /-- Whether it stopped because the next deposit does not fit in the churn. -/
  churnReached : Bool

namespace DepositPlan

/-- The plan that takes nothing more. -/
def stop (processed : Nat) (churnReached : Bool) : DepositPlan :=
  ⟨0, fun _ => 0, [], [], processed, churnReached⟩

/-- One deposit to a validator of the registry, then the plan. -/
def credit (plan : DepositPlan) (index amount : Nat) : DepositPlan :=
  { plan with
    next := plan.next + 1
    credits := fun i => (if i = index then amount else 0) + plan.credits i }

/-- One postponed deposit, then the plan. -/
def postpone (plan : DepositPlan) (deposit : PendingDeposit) : DepositPlan :=
  { plan with next := plan.next + 1, postponed := deposit :: plan.postponed }

/-- One deposit to a new key, then the plan. -/
def create (plan : DepositPlan) (deposit : PendingDeposit) : DepositPlan :=
  { plan with next := plan.next + 1, created := deposit :: plan.created }

/-- The churn that carries over to the next epoch. -/
def carried (plan : DepositPlan) (available : Nat) : Nat :=
  if plan.churnReached then available - plan.processed else 0

end DepositPlan

/-- The plan for the rest of a queue, when `processed` churn is used and `count` deposits are read.

`waits` tells the deposits that must stay in the queue, and `limit` is the most per epoch. -/
def depositPlan (target : BLSPubkey → Option DepositTarget) (waits : PendingDeposit → Bool)
    (limit available : Nat) : Nat → Nat → List PendingDeposit → DepositPlan
  | processed, _, [] => .stop processed false
  | processed, count, deposit :: rest =>
    if waits deposit || limit ≤ count then .stop processed false
    else
      let amount := deposit.amount.toNat
      match target deposit.pubkey with
      | some ⟨index, _, true⟩ =>
        (depositPlan target waits limit available processed (count + 1) rest).credit index amount
      | some ⟨_, true, false⟩ =>
        (depositPlan target waits limit available processed (count + 1) rest).postpone deposit
      | some ⟨index, false, false⟩ =>
        if available < processed + amount then .stop processed true
        else (depositPlan target waits limit available (processed + amount) (count + 1)
          rest).credit index amount
      | none =>
        if available < processed + amount then .stop processed true
        else (depositPlan target waits limit available (processed + amount) (count + 1)
          rest).create deposit

section Plan

variable {target : BLSPubkey → Option DepositTarget} {waits : PendingDeposit → Bool}
  {limit available : Nat}

/-- The plan depends only on what the targets of the keys are. -/
theorem depositPlan_congr {target' : BLSPubkey → Option DepositTarget}
    (same : ∀ key, target key = target' key) :
    depositPlan target waits limit available = depositPlan target' waits limit available := by
  rw [funext same]

/-- The prefix that the plan takes. -/
theorem depositPlan_next_le (deposits : List PendingDeposit) : ∀ processed count,
    (depositPlan target waits limit available processed count deposits).next ≤ deposits.length := by
  induction deposits with
  | nil => intro _ _; simp [depositPlan, DepositPlan.stop]
  | cons d rest ih =>
    intro processed count
    unfold depositPlan
    split
    · simp [DepositPlan.stop]
    · dsimp only
      split
      · simpa [DepositPlan.credit] using ih _ _
      · simpa [DepositPlan.postpone] using ih _ _
      · split
        · simp [DepositPlan.stop]
        · simpa [DepositPlan.credit] using ih _ _
      · split
        · simp [DepositPlan.stop]
        · simpa [DepositPlan.create] using ih _ _

/-- A deposit is postponed exactly when it is read and its validator exits but is not withdrawn. -/
theorem depositPlan_postponed (deposits : List PendingDeposit) : ∀ processed count,
    let plan := depositPlan target waits limit available processed count deposits
    plan.postponed = (deposits.take plan.next).filter fun d =>
      (target d.pubkey).any fun t => t.exits && !t.withdrawn := by
  induction deposits with
  | nil => intro _ _; simp [depositPlan, DepositPlan.stop]
  | cons d rest ih =>
    intro processed count
    unfold depositPlan
    split
    · simp [DepositPlan.stop]
    · dsimp only
      split
      · next h => simpa [DepositPlan.credit, h] using ih _ _
      · next h => simpa [DepositPlan.postpone, h] using ih _ _
      · next h =>
        split
        · simp [DepositPlan.stop]
        · simpa [DepositPlan.credit, h] using ih _ _
      · next h =>
        split
        · simp [DepositPlan.stop]
        · simpa [DepositPlan.create, h] using ih _ _

/-- The deposits to new keys are those read whose key is not in the registry. -/
theorem depositPlan_created (deposits : List PendingDeposit) : ∀ processed count,
    let plan := depositPlan target waits limit available processed count deposits
    plan.created = (deposits.take plan.next).filter fun d => (target d.pubkey).isNone := by
  induction deposits with
  | nil => intro _ _; simp [depositPlan, DepositPlan.stop]
  | cons d rest ih =>
    intro processed count
    unfold depositPlan
    split
    · simp [DepositPlan.stop]
    · dsimp only
      split
      · next h => simpa [DepositPlan.credit, h] using ih _ _
      · next h => simpa [DepositPlan.postpone, h] using ih _ _
      · next h =>
        split
        · simp [DepositPlan.stop]
        · simpa [DepositPlan.credit, h] using ih _ _
      · next h =>
        split
        · simp [DepositPlan.stop]
        · simpa [DepositPlan.create, h] using ih _ _

/-- A validator gets the sum of the deposits read to its key that are not postponed. -/
theorem depositPlan_credits (i : Nat) (deposits : List PendingDeposit) : ∀ processed count,
    let plan := depositPlan target waits limit available processed count deposits
    plan.credits i = (((deposits.take plan.next).filter fun d =>
      (target d.pubkey).any fun t => t.index = i && (t.withdrawn || !t.exits)).map
        (·.amount.toNat)).sum := by
  induction deposits with
  | nil => intro _ _; simp [depositPlan, DepositPlan.stop]
  | cons d rest ih =>
    intro processed count
    unfold depositPlan
    split
    · simp [DepositPlan.stop]
    · dsimp only
      split
      · next index _ h =>
        by_cases hit : index = i
        · simpa [DepositPlan.credit, h, hit] using ih _ _
        · simpa [DepositPlan.credit, h, hit, Ne.symm hit] using ih _ _
      · next h => simpa [DepositPlan.postpone, h] using ih _ _
      · next index h =>
        split
        · simp [DepositPlan.stop]
        · by_cases hit : index = i
          · simpa [DepositPlan.credit, h, hit] using ih _ _
          · simpa [DepositPlan.credit, h, hit, Ne.symm hit] using ih _ _
      · next h =>
        split
        · simp [DepositPlan.stop]
        · simpa [DepositPlan.create, h] using ih _ _

/-- The churn used never passes the churn available. -/
theorem depositPlan_processed_le (deposits : List PendingDeposit) : ∀ processed count,
    processed ≤ available →
    (depositPlan target waits limit available processed count deposits).processed ≤ available := by
  induction deposits with
  | nil => intro _ _ h; simpa [depositPlan, DepositPlan.stop] using h
  | cons d rest ih =>
    intro processed count h
    unfold depositPlan
    split
    · simpa [DepositPlan.stop] using h
    · dsimp only
      split
      · simpa [DepositPlan.credit] using ih _ _ h
      · simpa [DepositPlan.postpone] using ih _ _ h
      · split
        · simpa [DepositPlan.stop] using h
        · simpa [DepositPlan.credit] using ih _ _ (by omega)
      · split
        · simpa [DepositPlan.stop] using h
        · simpa [DepositPlan.create] using ih _ _ (by omega)

/-- The plan credits only indices that some key has. -/
theorem depositPlan_credits_outside {size : Nat}
    (inside : ∀ key t, target key = some t → t.index < size) {i : Nat} (outside : size ≤ i)
    (deposits : List PendingDeposit) (processed count : Nat) :
    (depositPlan target waits limit available processed count deposits).credits i = 0 := by
  rw [depositPlan_credits, List.filter_eq_nil_iff.mpr]
  · rfl
  intro d _ hit
  cases read : target d.pubkey with
  | none => simp [read] at hit
  | some t =>
    have := inside _ _ read
    simp [read] at hit
    omega

/-- The plan never makes the queue longer. -/
theorem depositPlan_postponed_length_le (deposits : List PendingDeposit) (processed count : Nat) :
    let plan := depositPlan target waits limit available processed count deposits
    (deposits.drop plan.next).length + plan.postponed.length ≤ deposits.length := by
  intro plan
  have short : plan.postponed.length ≤ (deposits.take plan.next).length := by
    have := depositPlan_postponed (target := target) (waits := waits) (limit := limit)
      (available := available) deposits processed count
    rw [show plan.postponed = _ from this]
    exact List.length_filter_le _ _
  have := congrArg List.length (List.take_append_drop plan.next deposits)
  rw [List.length_append] at this
  omega

end Plan

end LeanLh.Refines
