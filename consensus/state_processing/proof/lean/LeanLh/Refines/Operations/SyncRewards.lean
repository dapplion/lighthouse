module

public import LeanLh.Refines.Operations.Iterators
public import LeanLh.Refines.Operations.Basics
public import LeanLh.Refines.Balances
public import LeanLh.Refines.Corr
public import LeanLh.Refines.Step
public import LeanLh.Refines.Signatures.SyncCode
public import EthLib.Consensus.Transition.SyncAggregate

/-!
# The rewards of the sync committee

The code keeps the balance of the proposer in a variable, and writes it to the state after the loop. The state of the
spec is then the state of the code with that balance for the proposer: `v.setBalance p balance`.
-/

@[expose] public section

namespace LeanLh.Refines.Operations

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## Balances of a view -/

theorem setBalance_get_same (v : View f) (i : Nat) (b : U64) (inside : i < v.balances.vals.length) :
    (v.setBalance i b).balances.vals[i]? = some b := by
  simp [View.setBalance, inside]

theorem setBalance_get_other (v : View f) {i j : Nat} (b : U64) (other : i ≠ j) :
    (v.setBalance i b).balances.vals[j]? = v.balances.vals[j]? := by
  simp [View.setBalance, other]

theorem setBalance_length (v : View f) (i : Nat) (b : U64) :
    (v.setBalance i b).balances.vals.length = v.balances.vals.length := by
  simp [View.setBalance]

theorem setBalance_twice (v : View f) (i : Nat) (a b : U64) : (v.setBalance i a).setBalance i b = v.setBalance i b := by
  unfold View.setBalance
  congr 1
  exact Model.BoundedList.ext_vals (by simp)

theorem setBalance_swap (v : View f) {i j : Nat} (a b : U64) (other : i ≠ j) :
    (v.setBalance i a).setBalance j b = (v.setBalance j b).setBalance i a := by
  unfold View.setBalance
  congr 1
  exact Model.BoundedList.ext_vals (by simp [List.set_comm _ _ other])

/-- The spec adds to a balance that is in the list. -/
theorem increaseBalance_view (h64 : System.Platform.numBits = 64) (v : View f) (i : Usize) {b : U64}
    (entry : v.balances.vals[i.val]? = some b) (delta : UInt64) :
    (∃ sum : U64, addChecked (u64 b) delta = .ok (u64 sum) ∧
      increaseBalance v.abs (index i) delta = .ok (v.setBalance i.val sum).abs) ∨
    ∃ e, addChecked (u64 b) delta = .error e ∧ ∃ err, increaseBalance v.abs (index i) delta = .error err := by
  have inside : i.val < v.balances.vals.length := (List.getElem?_eq_some_iff.mp entry).1
  simp only [increaseBalance, getBalance_abs h64, entry, lh]
  cases sum : addChecked (u64 b) delta with
  | error e => exact .inr ⟨e, rfl, by simp only [lh]; exact ⟨_, rfl⟩⟩
  | ok total =>
    refine .inl ⟨toU64 total, by rw [u64_toU64], ?_⟩
    simp only [lh]
    rw [← setBalance_abs h64 v i _ inside, u64_toU64]

theorem decreaseBalance_view (h64 : System.Platform.numBits = 64) (v : View f) (i : Usize) {b : U64}
    (entry : v.balances.vals[i.val]? = some b) (delta : U64) :
    decreaseBalance v.abs (index i) (u64 delta) = .ok (v.setBalance i.val (core.num.U64.saturating_sub b delta)).abs := by
  have inside : i.val < v.balances.vals.length := (List.getElem?_eq_some_iff.mp entry).1
  simp only [decreaseBalance, getBalance_abs h64, entry, lh]
  rw [← u64_saturating_sub, setBalance_abs h64 v i _ inside]

theorem increase_balance_view (v : View f) (i : Usize) {b : U64} (entry : v.balances.vals[i.val]? = some b)
    (delta : U64) :
    (∀ sum : U64, addChecked (u64 b) (u64 delta) = .ok (u64 sum) →
      state_processing.common.increase_balance v.state i delta = ok (.Ok (), (v.setBalance i.val sum).state)) ∧
    ∀ e, addChecked (u64 b) (u64 delta) = .error e →
      ∃ e' s, state_processing.common.increase_balance v.state i delta = ok (.Err e', s) := by
  constructor
  · intro sum total
    simp only [state_processing.common.increase_balance, state_processing.common.increase_balance_directly, entry, total,
      toU64_u64, lh]
  · intro e failed
    obtain ⟨e', failed'⟩ := checked_error e
    simp only [state_processing.common.increase_balance, state_processing.common.increase_balance_directly, entry, failed,
      failed', lh]
    exact ⟨_, _, rfl⟩

theorem decrease_balance_view (v : View f) (i : Usize) {b : U64} (entry : v.balances.vals[i.val]? = some b)
    (delta : U64) :
    state_processing.common.decrease_balance v.state i delta =
      ok (.Ok (), (v.setBalance i.val (core.num.U64.saturating_sub b delta)).state) := by
  simp only [state_processing.common.decrease_balance, state_processing.common.decrease_balance_directly, entry, lh]

/-! ## The loop -/

abbrev Members := core.iter.adapters.zip.Zip (alloc.vec.into_iter.IntoIter Usize) (ssz.bitfield.BitIter ssz.bitfield.Fixed.U512)

abbrev membersIter := core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair
  (core.iter.traits.iterator.IteratorVecIntoIter Usize)
  (ssz.bitfield.BitIter.Insts.CoreIterTraitsIteratorIteratorBool ssz.bitfield.Fixed.U512)

/-- The state of the loop: `xs` is still to visit, and the state of the spec is `t`. -/
def Rewarding (v : View f) (p : Usize) (xs : List (Usize × Bool))
    (s : Members × types.state.beacon_state.BeaconState × U64) (t : BeaconState Preset.mainnet f.fork) : Prop :=
  ∃ it w balance, s = (it, View.state w, balance) ∧ Withdrawals.Yields membersIter xs it ∧
    t = (w.setBalance p.val balance).abs ∧ (∃ balances, w = { v with balances := balances }) ∧
    w.balances.vals.length = v.balances.vals.length

theorem reward_step (setting : Setting spec config) (v : View f) (reward share : U64) (p : Usize)
    (inside : p.val < v.balances.vals.length) (x : Usize × Bool) (xs : List (Usize × Bool))
    (s : Members × types.state.beacon_state.BeaconState × U64) (t : BeaconState Preset.mainnet f.fork)
    (rel : Rewarding v p (x :: xs) s t) :
    Corr (state_processing.per_block_processing.altair.sync_committee.process_sync_aggregate_loop.body reward share p s.1 s.2.1 s.2.2)
      (applySyncReward (u64 reward) (u64 share) (.ok (index p)) t (index x.1, x.2))
      (fun c t' => ∃ s', c = .cont s' ∧ Rewarding v p xs s' t')
      (fun c => ∃ b, c = .done b ∧ ∃ s balance e, b = (s, balance, some (.Err e))) := by
  have h64 := setting.h64
  obtain ⟨it, w, balance, rfl, ⟨it', next, rest⟩, rfl, ⟨_, shape⟩, length⟩ := rel
  obtain ⟨i, bit⟩ := x
  have next' : core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair.next
      (core.iter.traits.iterator.IteratorVecIntoIter Usize)
      (ssz.bitfield.BitIter.Insts.CoreIterTraitsIteratorIteratorBool ssz.bitfield.Fixed.U512) it = ok (some (i, bit), it') := next
  have inside' : p.val < w.balances.vals.length := by rw [length]; exact inside
  have own : (w.setBalance p.val balance).balances.vals[p.val]? = some balance := setBalance_get_same _ _ _ inside'
  have shape' : ∀ j b, ∃ balances, w.setBalance j b = { v with balances := balances } := fun j b => ⟨_, by rw [View.setBalance, shape]⟩
  simp only [state_processing.per_block_processing.altair.sync_committee.process_sync_aggregate_loop.body, next', applySyncReward]
  have other_entry : ∀ (_ : ¬ i = p), (w.setBalance p.val balance).balances.vals[i.val]? = w.balances.vals[i.val]? :=
    fun other => setBalance_get_other _ _ fun h => other (usize_ext h.symm)
  have swap : ∀ (_ : ¬ i = p) (a b : U64), (w.setBalance p.val a).setBalance i.val b = (w.setBalance i.val b).setBalance p.val a :=
    fun other a b => setBalance_swap _ _ _ fun h => other (usize_ext h.symm)
  cases bit with
  | true =>
    simp only [lh, ↓reduceIte]
    by_cases same : i = p
    · subst same
      rcases increaseBalance_view h64 _ i own (u64 reward) with ⟨sum, total, run⟩ | ⟨e, total, err, run⟩
      swap
      · obtain ⟨e', failed⟩ := checked_error e
        simp only [run, total, failed, lh, ↓reduceIte]
        exact .stop ⟨_, rfl, _, _, _, rfl⟩
      rw [setBalance_twice] at run
      rcases increaseBalance_view h64 _ i (setBalance_get_same w i.val sum inside') (u64 share) with
        ⟨sum', total', run'⟩ | ⟨e, total', err, run'⟩
      swap
      · obtain ⟨e', failed⟩ := checked_error e
        simp only [run, total, toU64_u64, run', total', failed, lh, ↓reduceIte]
        exact .stop ⟨_, rfl, _, _, _, rfl⟩
      rw [setBalance_twice] at run'
      simp only [run, total, toU64_u64, run', total', lh, ↓reduceIte]
      exact .both ⟨_, rfl, it', w, sum', rfl, rest, rfl, ⟨_, shape⟩, length⟩
    · have entry := other_entry same
      cases found : w.balances.vals[i.val]? with
      | none =>
        rw [found] at entry
        simp only [same, ↓reduceIte, increaseBalance, getBalance_abs h64, entry, lh,
          state_processing.common.increase_balance, found]
        exact .stop ⟨_, rfl, _, _, _, rfl⟩
      | some b =>
        rw [found] at entry
        obtain ⟨good, bad⟩ := increase_balance_view w i found reward
        rcases increaseBalance_view h64 _ i entry (u64 reward) with ⟨sum, total, run⟩ | ⟨e, total, err, run⟩
        swap
        · obtain ⟨e', s', failed⟩ := bad e total
          simp only [same, run, failed, lh, ↓reduceIte]
          exact .stop ⟨_, rfl, _, _, _, rfl⟩
        have code := good sum total
        rw [swap same] at run
        have own' := setBalance_get_same (w.setBalance i.val sum) p.val balance (by rw [setBalance_length]; exact inside')
        rcases increaseBalance_view h64 _ p own' (u64 share) with ⟨sum', total', run'⟩ | ⟨e, total', err, run'⟩
        swap
        · obtain ⟨e', failed⟩ := checked_error e
          simp only [same, run, code, run', total', failed, lh, ↓reduceIte]
          exact .stop ⟨_, rfl, _, _, _, rfl⟩
        rw [setBalance_twice] at run'
        simp only [same, run, code, run', total', toU64_u64, lh, ↓reduceIte]
        exact .both ⟨_, rfl, it', w.setBalance i.val sum, sum', rfl, rest, rfl, shape' _ _, by rw [setBalance_length, length]⟩
  | false =>
    simp only [lh, ↓reduceIte, Bool.false_eq_true]
    by_cases same : i = p
    · subst same
      have run := decreaseBalance_view h64 _ i own reward
      rw [setBalance_twice] at run
      simp only [run, lh, ↓reduceIte]
      exact .both ⟨_, rfl, it', w, _, rfl, rest, rfl, ⟨_, shape⟩, length⟩
    · have entry := other_entry same
      cases found : w.balances.vals[i.val]? with
      | none =>
        rw [found] at entry
        simp only [same, ↓reduceIte, decreaseBalance, getBalance_abs h64, entry, lh,
          state_processing.common.decrease_balance, found]
        exact .stop ⟨_, rfl, _, _, _, rfl⟩
      | some b =>
        rw [found] at entry
        have run := decreaseBalance_view h64 _ i entry reward
        rw [swap same] at run
        simp only [same, run, decrease_balance_view w i found reward, lh, ↓reduceIte]
        exact .both ⟨_, rfl, it', w.setBalance i.val _, balance, rfl, rest, rfl, shape' _ _, by rw [setBalance_length, length]⟩

/-- The loop over the members, against the fold of the spec. -/
theorem reward_loop (setting : Setting spec config) (v : View f) (reward share : U64) (p : Usize)
    (inside : p.val < v.balances.vals.length) (balance : U64) (start : v.balances.vals[p.val]? = some balance)
    (xs : List (Usize × Bool)) (it : Members) (items : Withdrawals.Yields membersIter xs it) :
    Corr (state_processing.per_block_processing.altair.sync_committee.process_sync_aggregate_loop it v.state reward share p balance)
      ((xs.map fun x => (index x.1, x.2)).foldlM (applySyncReward (u64 reward) (u64 share) (.ok (index p))) v.abs)
      (fun b t => ∃ w total, b = (View.state w, total, none) ∧ t = (w.setBalance p.val total).abs ∧
        (∃ balances, w = { v with balances := balances }) ∧ w.balances.vals.length = v.balances.vals.length)
      (fun b => ∃ s balance e, b = (s, balance, some (.Err e))) := by
  unfold state_processing.per_block_processing.altair.sync_committee.process_sync_aggregate_loop
  rw [List.foldlM_map]
  refine Corr.loop_foldlM (Rel := Rewarding v p) (fun s t rel => ?_)
    (fun x xs s t rel => reward_step setting v reward share p inside x xs s t rel) xs _ _
    ⟨it, v, balance, rfl, items, ?_, ⟨_, rfl⟩, rfl⟩
  · obtain ⟨it, w, balance, rfl, ⟨it', next⟩, same, shape, length⟩ := rel
    have next' : core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair.next
        (core.iter.traits.iterator.IteratorVecIntoIter Usize)
        (ssz.bitfield.BitIter.Insts.CoreIterTraitsIteratorIteratorBool ssz.bitfield.Fixed.U512) it = ok (none, it') := next
    refine ⟨_, ?_, w, balance, rfl, same, shape, length⟩
    simp only [state_processing.per_block_processing.altair.sync_committee.process_sync_aggregate_loop.body, next', lh]
  · congr 1
    unfold View.setBalance
    rw [show setAt v.balances p.val balance = v.balances from Model.BoundedList.ext_vals (by
      obtain ⟨h, rfl⟩ := List.getElem?_eq_some_iff.mp start
      simp)]

end LeanLh.Refines.Operations
