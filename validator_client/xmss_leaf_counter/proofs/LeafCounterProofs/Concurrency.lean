import LeafCounterProofs.Functions
import LeafCounterProofs.Assumptions
import Mathlib.Logic.Relation
import Mathlib.Data.List.Basic

/-!
# Many threads sign with one key

`Model.lean` takes a signature as one step. Here it is the steps that `sign_with_xmss_key` makes,
and the steps of any number of threads mix in any order:

1. `begin`: open an exclusive transaction. It needs the database lock.
2. `reserve`: read the counter in the transaction and call `reserve_leaf`.
3. `commit`: write the new counter to disk and release the lock. Only now the thread has the leaf.
4. `sign`: sign at the leaf, outside the transaction.

A thread can fail between any two steps, a commit can fail before or after it is on disk, and the
process can crash at any moment.

What this takes on trust, besides `Assumptions.lean`:

- SQLite gives the exclusive transaction to one thread at a time (`begin` needs a free lock).
- A restore runs with no thread in the middle of a signature: the process is down.
- Another machine does not sign at a leaf that a thread here has reserved and not used yet. This
  holds if it starts from the counter that this machine had when it gave the key away.

`without_the_lock_a_leaf_signs_twice` drops the first one and gets a leaf that signs twice. So the
theorems do depend on it.
-/

open Aeneas Aeneas.Std Result xmss_leaf_counter

namespace LeafCounterProofs.Concurrent

/-- Where a thread is in `sign_with_xmss_key`. -/
inductive Phase
  | idle
  /-- In an exclusive transaction. -/
  | locked
  /-- Has called `reserve_leaf`, and has not committed. -/
  | reserved (r : Reservation)
  /-- Has committed, and has not signed. -/
  | committed (r : Reservation)

structure State (T : Type) where
  /-- The counter on disk. -/
  counter : U64
  /-- Every leaf the key has signed, on this machine or another. -/
  signed : List Nat
  /-- The thread in the exclusive transaction. Memory of the process, so a crash clears it. -/
  lock : Option T
  phase : T → Phase

/-- The process is up and no thread is signing. The counter is past every signed leaf. -/
def Start {T : Type} (s : State T) : Prop :=
  (∀ l ∈ s.signed, l < s.counter.val) ∧ s.lock = none ∧ ∀ t, s.phase t = .idle

variable {T : Type} [DecidableEq T]

/-- `exclusive` says whether SQLite keeps other threads out of an open transaction. -/
inductive Step (exclusive : Prop) (leaves : KeyLeaves) : State T → State T → Prop
  | begin {s : State T} (t : T)
      (hidle : s.phase t = .idle)
      (hlock : exclusive → s.lock = none) :
      Step exclusive leaves s
        { s with lock := some t, phase := Function.update s.phase t .locked }
  | reserve {s : State T} (t : T) {r : Reservation}
      (hphase : s.phase t = .locked)
      (h : reserve_leaf s.counter leaves = ok (some r)) :
      Step exclusive leaves s { s with phase := Function.update s.phase t (.reserved r) }
  | commit {s : State T} (t : T) {r : Reservation}
      (hphase : s.phase t = .reserved r) :
      Step exclusive leaves s
        { s with
          counter := r.counter
          lock := none
          phase := Function.update s.phase t (.committed r) }
  | sign {s : State T} (t : T) {r : Reservation}
      (hphase : s.phase t = .committed r) :
      Step exclusive leaves s
        { s with
          signed := r.leaf.val :: s.signed
          phase := Function.update s.phase t .idle }
  /-- An error in the transaction, such as a refused slashing check: nothing is written. -/
  | rollback {s : State T} (t : T)
      (hphase : s.phase t = .locked ∨ ∃ r, s.phase t = .reserved r) :
      Step exclusive leaves s
        { s with lock := none, phase := Function.update s.phase t .idle }
  /-- The commit is on disk, but the thread gets an error, so it does not sign. -/
  | commitLost {s : State T} (t : T) {r : Reservation}
      (hphase : s.phase t = .reserved r) :
      Step exclusive leaves s
        { s with
          counter := r.counter
          lock := none
          phase := Function.update s.phase t .idle }
  /-- The signing library fails. The leaf is wasted. -/
  | signFails {s : State T} (t : T) {r : Reservation}
      (hphase : s.phase t = .committed r) :
      Step exclusive leaves s { s with phase := Function.update s.phase t .idle }
  /-- The process dies and starts again. Only the disk is left. -/
  | crash {s : State T} :
      Step exclusive leaves s { s with lock := none, phase := fun _ => .idle }
  /-- With the process down, restore a backup with counter `backup` and raise it to `floor`. -/
  | restore {s : State T} {c : U64} (backup floor : U64)
      (hdown : ∀ t, s.phase t = .idle)
      (hf : FloorAboveSigned s.signed floor.val)
      (hc : raise_counter backup floor = ok c) :
      Step exclusive leaves s { s with counter := c, lock := none }
  /-- Import the key while threads run, after other machines signed at `others`. One transaction
  raises the counter to `floor`. -/
  | importKey {s : State T} {c : U64} (others : List Nat) (floor : U64)
      (hlock : exclusive → s.lock = none)
      (hothers : ∀ t r, s.phase t = .committed r → r.leaf.val ∉ others)
      (hf : FloorAboveSigned (others ++ s.signed) floor.val)
      (hc : raise_counter s.counter floor = ok c) :
      Step exclusive leaves s { s with counter := c, signed := others ++ s.signed }

/-- Any sequence of steps, of any threads. -/
def Run (exclusive : Prop) (leaves : KeyLeaves) : State T → State T → Prop :=
  Relation.ReflTransGen (Step exclusive leaves)

/-- What every step keeps. -/
structure Inv (s : State T) : Prop where
  signed_below : ∀ l ∈ s.signed, l < s.counter.val
  locked_has_lock : ∀ t, s.phase t = .locked → s.lock = some t
  reserved_has_lock : ∀ t r, s.phase t = .reserved r → s.lock = some t
  reserved_at_counter : ∀ t r, s.phase t = .reserved r →
    r.leaf.val = s.counter.val ∧ r.counter.val = s.counter.val + 1
  committed_below : ∀ t r, s.phase t = .committed r → r.leaf.val < s.counter.val
  committed_unsigned : ∀ t r, s.phase t = .committed r → r.leaf.val ∉ s.signed
  committed_distinct : ∀ t u r q, t ≠ u → s.phase t = .committed r → s.phase u = .committed q →
    r.leaf.val ≠ q.leaf.val

omit [DecidableEq T] in
theorem inv_start {s : State T} (h : Start s) : Inv s := by
  obtain ⟨hs, -, hidle⟩ := h
  constructor <;> simp_all

/-- `Function.update` at a phase: either it is the thread that moved, or nothing changed. -/
theorem update_cases {f : T → Phase} {t u : T} {p q : Phase}
    (h : Function.update f t p u = q) : (u = t ∧ p = q) ∨ (u ≠ t ∧ f u = q) := by
  by_cases hut : u = t
  · subst hut; left; simpa using h
  · right; exact ⟨hut, by simpa [Function.update, hut] using h⟩

theorem inv_step {leaves : KeyLeaves} {s s' : State T} (hinv : Inv s)
    (hstep : Step True leaves s s') : Inv s' := by
  obtain ⟨h1, h2, h3, h4, h5, h6, h7⟩ := hinv
  cases hstep with
  | begin t hidle hlock =>
    have hl := hlock trivial
    constructor <;> dsimp only
    · exact h1
    · intro u hu
      rcases update_cases hu with ⟨rfl, -⟩ | ⟨-, hu⟩
      · rfl
      · have := h2 u hu; simp_all
    · intro u r hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      · have := h3 u r hu; simp_all
    · intro u r hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      · exact h4 u r hu
    · intro u r hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      · exact h5 u r hu
    · intro u r hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      · exact h6 u r hu
    · intro u v r q huv hu hv
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      rcases update_cases hv with ⟨-, h⟩ | ⟨-, hv⟩
      · cases h
      exact h7 u v r q huv hu hv
  | @reserve t r hphase h =>
    obtain ⟨-, hleaf, hcounter⟩ := post_of_ok (reserve_leaf_spec _ _) h
    have hl := h2 t hphase
    constructor <;> dsimp only
    · exact h1
    · intro u hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      · exact h2 u hu
    · intro u r' hu
      rcases update_cases hu with ⟨rfl, -⟩ | ⟨-, hu⟩
      · exact hl
      · exact h3 u r' hu
    · intro u r' hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h; exact ⟨hleaf, hcounter⟩
      · exact h4 u r' hu
    · intro u r' hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      · exact h5 u r' hu
    · intro u r' hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      · exact h6 u r' hu
    · intro u v r' q huv hu hv
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      rcases update_cases hv with ⟨-, h⟩ | ⟨-, hv⟩
      · cases h
      exact h7 u v r' q huv hu hv
  | @commit t r hphase =>
    obtain ⟨hleaf, hcounter⟩ := h4 t r hphase
    have hl := h3 t r hphase
    constructor <;> dsimp only
    · intro l hmem; have := h1 l hmem; omega
    · intro u hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨hne, hu⟩
      · cases h
      · have := h2 u hu; simp_all
    · intro u r' hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨hne, hu⟩
      · cases h
      · have := h3 u r' hu; simp_all
    · intro u r' hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨hne, hu⟩
      · cases h
      · have := h3 u r' hu; simp_all
    · intro u r' hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h; omega
      · have := h5 u r' hu; omega
    · intro u r' hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h; intro hmem; have := h1 _ hmem; omega
      · exact h6 u r' hu
    · intro u v r' q huv hu hv
      rcases update_cases hu with ⟨hut, h⟩ | ⟨-, hu⟩ <;>
        rcases update_cases hv with ⟨hvt, h'⟩ | ⟨-, hv⟩
      · exact absurd (hut.trans hvt.symm) huv
      · cases h; have := h5 v q hv; omega
      · cases h'; have := h5 u r' hu; omega
      · exact h7 u v r' q huv hu hv
  | @sign t r hphase =>
    constructor <;> dsimp only
    · intro l hmem
      rcases List.mem_cons.mp hmem with rfl | hmem
      · exact h5 t r hphase
      · exact h1 l hmem
    · intro u hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      · exact h2 u hu
    · intro u r' hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      · exact h3 u r' hu
    · intro u r' hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      · exact h4 u r' hu
    · intro u r' hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      · exact h5 u r' hu
    · intro u r' hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨hne, hu⟩
      · cases h
      · intro hmem
        rcases List.mem_cons.mp hmem with heq | hmem
        · exact h7 u t r' r hne hu hphase heq
        · exact h6 u r' hu hmem
    · intro u v r' q huv hu hv
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      rcases update_cases hv with ⟨-, h⟩ | ⟨-, hv⟩
      · cases h
      exact h7 u v r' q huv hu hv
  | rollback t hphase =>
    have hl : s.lock = some t := by
      rcases hphase with h | ⟨r, h⟩
      · exact h2 t h
      · exact h3 t r h
    constructor <;> dsimp only
    · exact h1
    · intro u hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨hne, hu⟩
      · cases h
      · have := h2 u hu; simp_all
    · intro u r' hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨hne, hu⟩
      · cases h
      · have := h3 u r' hu; simp_all
    · intro u r' hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      · exact h4 u r' hu
    · intro u r' hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      · exact h5 u r' hu
    · intro u r' hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      · exact h6 u r' hu
    · intro u v r' q huv hu hv
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      rcases update_cases hv with ⟨-, h⟩ | ⟨-, hv⟩
      · cases h
      exact h7 u v r' q huv hu hv
  | @commitLost t r hphase =>
    obtain ⟨hleaf, hcounter⟩ := h4 t r hphase
    have hl := h3 t r hphase
    constructor <;> dsimp only
    · intro l hmem; have := h1 l hmem; omega
    · intro u hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨hne, hu⟩
      · cases h
      · have := h2 u hu; simp_all
    · intro u r' hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨hne, hu⟩
      · cases h
      · have := h3 u r' hu; simp_all
    · intro u r' hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨hne, hu⟩
      · cases h
      · have := h3 u r' hu; simp_all
    · intro u r' hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      · have := h5 u r' hu; omega
    · intro u r' hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      · exact h6 u r' hu
    · intro u v r' q huv hu hv
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      rcases update_cases hv with ⟨-, h⟩ | ⟨-, hv⟩
      · cases h
      exact h7 u v r' q huv hu hv
  | @signFails t r hphase =>
    constructor <;> dsimp only
    · exact h1
    · intro u hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      · exact h2 u hu
    · intro u r' hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      · exact h3 u r' hu
    · intro u r' hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      · exact h4 u r' hu
    · intro u r' hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      · exact h5 u r' hu
    · intro u r' hu
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      · exact h6 u r' hu
    · intro u v r' q huv hu hv
      rcases update_cases hu with ⟨-, h⟩ | ⟨-, hu⟩
      · cases h
      rcases update_cases hv with ⟨-, h⟩ | ⟨-, hv⟩
      · cases h
      exact h7 u v r' q huv hu hv
  | crash => constructor <;> simp_all
  | restore backup floor hdown hf hc =>
    have hmax := post_of_ok (raise_counter_spec _ _) hc
    constructor <;> dsimp only
    · intro l hmem; have := hf l hmem; omega
    all_goals simp_all
  | importKey others floor hlock hothers hf hc =>
    have hmax := post_of_ok (raise_counter_spec _ _) hc
    have hl := hlock trivial
    constructor <;> dsimp only
    · intro l hmem; have := hf l hmem; omega
    · exact h2
    · exact h3
    · intro u r hu; have := h3 u r hu; simp_all
    · intro u r hu; have := h5 u r hu; omega
    · intro u r hu hmem
      rcases List.mem_append.mp hmem with hmem | hmem
      · exact hothers u r hu hmem
      · exact h6 u r hu hmem
    · exact h7

theorem inv_run {leaves : KeyLeaves} {s₀ s : State T} (hstart : Start s₀)
    (hrun : Run True leaves s₀ s) : Inv s := by
  induction hrun with
  | refl => exact inv_start hstart
  | tail _ hstep ih => exact inv_step ih hstep

/-- A thread that is about to sign has a leaf that was never signed, here or elsewhere. -/
theorem no_leaf_signed_twice {leaves : KeyLeaves} {s₀ s : State T} {t : T} {r : Reservation}
    (hstart : Start s₀) (hrun : Run True leaves s₀ s) (hsign : s.phase t = .committed r) :
    r.leaf.val ∉ s.signed :=
  (inv_run hstart hrun).committed_unsigned t r hsign

/-- Two threads never have the same leaf. -/
theorem threads_have_different_leaves {leaves : KeyLeaves} {s₀ s : State T} {t u : T}
    {r q : Reservation} (hstart : Start s₀) (hrun : Run True leaves s₀ s) (htu : t ≠ u)
    (ht : s.phase t = .committed r) (hu : s.phase u = .committed q) :
    r.leaf.val ≠ q.leaf.val :=
  (inv_run hstart hrun).committed_distinct t u r q htu ht hu

/-- A leaf that signs is already on disk as used, so a crash cannot hand it out again. -/
theorem leaf_is_on_disk_before_it_signs {leaves : KeyLeaves} {s₀ s : State T} {t : T}
    {r : Reservation} (hstart : Start s₀) (hrun : Run True leaves s₀ s)
    (hsign : s.phase t = .committed r) : r.leaf.val < s.counter.val :=
  (inv_run hstart hrun).committed_below t r hsign

end LeafCounterProofs.Concurrent
