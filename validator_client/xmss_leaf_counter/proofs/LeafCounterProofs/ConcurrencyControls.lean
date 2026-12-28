import LeafCounterProofs.Concurrency
import LeafCounterProofs.NonVacuity

/-!
# Controls for `Concurrency.lean`

- `two_threads_sign`: two threads that overlap sign leaves 1 and 2, so the steps can happen.
- `without_the_lock_a_leaf_signs_twice`: if SQLite let two threads into a transaction, both could
  sign at leaf 1.
-/

open Aeneas Aeneas.Std Result xmss_leaf_counter

namespace LeafCounterProofs.Concurrent

/-- A new key and two threads. -/
def newState : State Bool :=
  { counter := 1#u64, signed := [0], lock := none, phase := fun _ => .idle }

theorem new_state_starts : Start newState := by
  refine ⟨?_, rfl, fun _ => rfl⟩
  intro l hl
  simp [newState] at hl
  simp [newState, hl]

theorem two_threads_sign : ∃ s, Run True fullKey newState s ∧ s.signed = [1, 2, 0] := by
  obtain ⟨r1, h1, hl1, hc1⟩ := can_sign ⟨1#u64, [0]⟩ (by simp)
  obtain ⟨r2, h2, hl2, -⟩ := can_sign ⟨r1.counter, [0]⟩ (by simp at hc1 ⊢; omega)
  refine ⟨_, ((((((((Relation.ReflTransGen.single
    (Step.begin false rfl (fun _ => rfl))).tail
    (Step.reserve false (by simp) h1)).tail
    (Step.commit (r := r1) false (by simp))).tail
    (Step.begin true (by simp [newState]) (fun _ => rfl))).tail
    (Step.reserve true (by simp) h2)).tail
    (Step.commit (r := r2) true (by simp))).tail
    (Step.sign (r := r2) true (by simp))).tail
    (Step.sign (r := r1) false (by simp))), ?_⟩
  simp at hl1 hc1 hl2
  simp [newState, hl1, hl2, hc1]

theorem without_the_lock_a_leaf_signs_twice :
    ∃ (s : State Bool) (t : Bool) (r : Reservation),
      Run False fullKey newState s ∧ s.phase t = .committed r ∧ r.leaf.val ∈ s.signed := by
  obtain ⟨r, h, -, -⟩ := can_sign ⟨1#u64, [0]⟩ (by simp)
  refine ⟨_, true, r, (((((((Relation.ReflTransGen.single
    (Step.begin false rfl (fun h => h.elim))).tail
    (Step.reserve false (by simp) h)).tail
    (Step.begin true (by simp [newState]) (fun h => h.elim))).tail
    (Step.reserve true (by simp) h)).tail
    (Step.commit (r := r) false (by simp))).tail
    (Step.commit (r := r) true (by simp))).tail
    (Step.sign (r := r) false (by simp))), ?_, ?_⟩
  · simp
  · simp

end LeafCounterProofs.Concurrent
