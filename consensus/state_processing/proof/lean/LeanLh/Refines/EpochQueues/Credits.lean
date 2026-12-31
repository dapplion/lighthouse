module

public import LeanLh.Refines.EpochQueues.Defs

/-!
# The map of the credits

`PendingDepositsContext` keeps the credit of each validator in a `HashMap`. The loop reads it for each validator.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open state_processing.per_epoch_processing.single_pass

/-- The map of the credits. -/
abbrev CreditMap := std.collections.hash.map.HashMap Usize U64 std.hash.random.RandomState alloc.alloc.Global

theorem eq_usize (a b : Usize) : core.cmp.EqUsize.partialEqInst.eq a b = ok (decide (a.val = b.val)) := by
  simp only [liftFun2, core.cmp.impls.PartialEqUsize.eq, Result.ok.injEq, decide_eq_decide]
  exact ⟨fun h => h ▸ rfl, usize_ext⟩

/-- The search of the model for a key: the entries before the first one with the key, the entry, and the rest. -/
theorem splitAt_usize {test : Usize → Result Bool} {key : Usize} (tests : ∀ k, test k = ok (decide (k.val = key.val)))
    (entries : List (Usize × U64)) : ∀ before,
    (Model.splitAt test before entries = ok none ∧ entries.find? (fun entry => entry.1.val == key.val) = none) ∨
    ∃ front value back, Model.splitAt test before entries = ok (some (before.reverse ++ front, key, value, back)) ∧
      entries = front ++ (key, value) :: back ∧ front.find? (fun entry => entry.1.val == key.val) = none := by
  induction entries with
  | nil => intro before; exact .inl ⟨rfl, rfl⟩
  | cons entry rest ih =>
    intro before
    obtain ⟨k, value⟩ := entry
    rw [Model.splitAt, tests, bind_ok]
    by_cases same : k.val = key.val
    · have : k = key := usize_ext same
      subst this
      exact .inr ⟨[], value, rest, by simp, rfl, rfl⟩
    · simp only [same, decide_false, Bool.false_eq_true, ↓reduceIte]
      rcases ih ((k, value) :: before) with ⟨run, missing⟩ | ⟨front, found, back, run, rfl, fresh⟩
      · exact .inl ⟨run, by simp [same, missing]⟩
      · exact .inr ⟨(k, value) :: front, found, back, by rw [run]; simp, rfl, by simp [same, fresh]⟩

/-- Another value for one key. -/
theorem creditAt_replace {front back : List (Usize × U64)} {key : Usize} {value : U64}
    (fresh : front.find? (fun entry => entry.1.val == key.val) = none) (j : Nat) :
    creditAt ⟨front ++ (key, value) :: back⟩ j =
      if j = key.val then value.val else ((front ++ back).find? (fun entry => entry.1.val == j) |>.map (·.2.val)).getD 0 := by
  unfold creditAt
  rw [List.find?_append, List.find?_cons, List.find?_append]
  by_cases same : j = key.val
  · subst same; simp [fresh]
  · have other : (key.val == j) = false := by simpa using Ne.symm same
    simp [same, other]

/-- The value of an index in the map, as the loop reads it. -/
theorem creditMap_get (map : CreditMap) (i : Usize) :
    ∃ found, std.collections.hash.map.HashMap.get core.cmp.EqUsize Usize.Insts.CoreHashHash
        std.hash.random.RandomState.Insts.CoreHashBuildHasherDefaultHasher (core.borrow.Borrow.Blanket Usize)
        Usize.Insts.CoreHashHash core.cmp.EqUsize map i = ok found ∧
      (found.map (·.val)).getD 0 = creditAt map i.val := by
  unfold std.collections.hash.map.HashMap.get
  rcases splitAt_usize (test := fun k => do
      let q ← (core.borrow.Borrow.Blanket Usize).borrow k
      core.cmp.EqUsize.partialEqInst.eq i q) (key := i) (fun k => by
        simp only [core.borrow.Borrow.Blanket, core.borrow.Borrow.Blanket.borrow, bind_ok, bind_tc_ok]
        exact (eq_usize i k).trans (by simp [eq_comm])) map.entries [] with
    ⟨run, missing⟩ | ⟨front, value, back, run, entries, fresh⟩
  · exact ⟨none, by rw [run, bind_ok]; rfl, by simp [creditAt, missing]⟩
  · refine ⟨some value, by rw [run, bind_ok]; rfl, ?_⟩
    have : map = ⟨front ++ (i, value) :: back⟩ := by cases map; cases entries; rfl
    rw [this, creditAt_replace fresh]
    simp

/-- The entry of an index, zero when there is none, and the map with another value for it. -/
theorem creditMap_entry (map : CreditMap) (i : Usize) :
    ∃ entry entry_back value insert_back,
      std.collections.hash.map.HashMap.entry core.cmp.EqUsize Usize.Insts.CoreHashHash
        std.hash.random.RandomState.Insts.CoreHashBuildHasherDefaultHasher map i = ok (entry, entry_back) ∧
      std.collections.hash.map.Entry.or_insert entry 0#u64 = ok (value, insert_back) ∧
      value.val = creditAt map i.val ∧
      ∀ x j, creditAt (entry_back (insert_back x)) j = if j = i.val then x.val else creditAt map j := by
  unfold std.collections.hash.map.HashMap.entry
  rcases splitAt_usize (test := core.cmp.EqUsize.partialEqInst.eq i) (key := i) (fun k =>
        (eq_usize i k).trans (by simp [eq_comm])) map.entries [] with
    ⟨run, missing⟩ | ⟨front, value, back, run, entries, fresh⟩
  · rw [run, bind_ok]
    refine ⟨_, _, 0#u64, _, rfl, rfl, by simp [creditAt, missing], fun x j => ?_⟩
    have := creditAt_replace (back := []) (value := x) missing j
    simp only [List.append_nil] at this
    exact this
  · rw [run, bind_ok]
    refine ⟨_, _, value, _, rfl, rfl, ?_, fun x j => ?_⟩
    all_goals have same : map = ⟨front ++ (i, value) :: back⟩ := by cases map; cases entries; rfl
    · rw [same, creditAt_replace fresh]; simp
    · have a := creditAt_replace (back := back) (value := x) fresh j
      have b := creditAt_replace (back := back) (value := value) fresh j
      rw [same]
      simp only [List.reverse_nil, List.nil_append]
      refine a.trans ?_
      by_cases here : j = i.val
      · simp [here]
      · rw [b]; simp [here]

/-- The loop adds the credit of the plan to the balance of each validator. -/
theorem process_pending_deposits_for_validator_ok {plan : DepositPlan} {available : Nat} {ctxt : PendingDepositsContext}
    (planned : ContextPlan plan available ctxt) (balance : U64) (info : ValidatorInfo)
    (fits : balance.val + plan.credits info.index.val < 2 ^ 64) :
    ∃ credited, process_pending_deposits_for_validator ⟨balance⟩ info ctxt = ok (.Ok (), ⟨credited⟩) ∧
      u64 credited = u64 balance + (plan.credits info.index.val).toUInt64 := by
  obtain ⟨found, run, value⟩ := creditMap_get ctxt.validator_deposits_to_process info.index
  rw [planned.credits] at value
  unfold process_pending_deposits_for_validator
  simp only [run, lh]
  cases found with
  | none =>
    refine ⟨balance, rfl, ?_⟩
    have : plan.credits info.index.val = 0 := by simpa using value.symm
    simp [this]
  | some amount =>
    have amountEq : amount.val = plan.credits info.index.val := by simpa using value
    have add : addChecked (u64 balance) (u64 amount) = .ok (u64 balance + u64 amount) := by
      simp only [addChecked, u64_toNat, amountEq, fits, ↓reduceIte]
    simp only [milhouse.cow.Cow.make_mut, lh, add]
    refine ⟨_, rfl, ?_⟩
    rw [u64_toU64, ← amountEq]
    congr 1
    exact (UInt64.ofNat_toNat (x := u64 amount)).symm

end LeanLh.Refines
