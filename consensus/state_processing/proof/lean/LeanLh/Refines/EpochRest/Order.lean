module

public import LeanLh.Refines.EpochRest.VotesFrame
public import EthLib.Consensus.Proofs.Transition.EpochDecomposition

/-!
# The order of the steps does not matter

The spec resets the votes on the deposit contract before the pending deposits, and does the other resets, the history,
the participation and the sync committees before the lookahead of the proposers and the window of the payload
committees. Lighthouse does all of these at the end. Both orders accept the same states and give the same result.
-/

@[expose] public section

namespace LeanLh.Refines.EpochRest

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.Spec

variable {f : Live} {config : Config} {σ β ε : Type}

/-! ## Moving one list of steps over another -/

/-- Two results that accept the same states. -/
def SameOk (x y : Except ε σ) : Prop := ∀ u, x = .ok u ↔ y = .ok u

theorem SameOk.refl (x : Except ε σ) : SameOk x x := fun _ => .rfl
theorem SameOk.trans {x y z : Except ε σ} (one : SameOk x y) (two : SameOk y z) : SameOk x z := fun u => (one u).trans (two u)

theorem bind_ok_iff' {x : Except ε σ} {k : σ → Except ε σ} {u : σ} : x >>= k = .ok u ↔ ∃ m, x = .ok m ∧ k m = .ok u := by
  cases x with
  | error e => exact ⟨fun h => (nomatch h), fun ⟨_, h, _⟩ => (nomatch h)⟩
  | ok m => exact ⟨fun h => ⟨m, rfl, h⟩, fun ⟨_, h, k⟩ => by obtain rfl := Except.ok.inj h; exact k⟩

theorem SameOk.bind {x y : Except ε σ} {k l : σ → Except ε σ} (first : SameOk x y) (rest : ∀ s, SameOk (k s) (l s)) :
    SameOk (x >>= k) (y >>= l) := fun u => by
  simp only [bind_ok_iff', first _, (rest _) _]

/-- The two steps can be exchanged. -/
def Swap (X R : σ → Except ε σ) : Prop := ∀ s, SameOk (X s >>= R) (R s >>= X)

/-- `R` writes one part of the state. If `X` commutes with a write of that part, and what `R` reads does not depend
on `X`, then the steps can be exchanged. -/
theorem Swap.of_frame {X R : σ → Except ε σ} (read : σ → Except ε β) (put : β → σ → σ)
    (form : ∀ s, R s = (read s).map fun b => put b s) (frame : ∀ b s, X (put b s) = (X s).map (put b))
    (reads : ∀ s m, X s = .ok m → (read m).map (fun b => put b m) = (read s).map fun b => put b m) : Swap X R := by
  intro s u
  rw [form s]
  cases first : X s with
  | error e =>
    cases read s with
    | error e' => exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩
    | ok b =>
      show Except.error e = .ok u ↔ X (put b s) = .ok u
      rw [frame, first]
      exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩
  | ok m =>
    show R m = .ok u ↔ _
    rw [form m, reads s m first]
    cases read s with
    | error e' => exact ⟨fun h => (nomatch h), fun h => (nomatch h)⟩
    | ok b =>
      show Except.ok (put b m) = .ok u ↔ X (put b s) = .ok u
      rw [frame, first]
      rfl

theorem Swap.symm {X R : σ → Except ε σ} (swap : Swap X R) : Swap R X := fun s u => (swap s u).symm

variable {action : EpochStage → σ → Except ε σ}

theorem run_append (xs ys : List EpochStage) (s : σ) :
    EpochTrace.run action (xs ++ ys) s = EpochTrace.run action xs s >>= EpochTrace.run action ys :=
  List.foldlM_append

theorem run_one (x : EpochStage) (s : σ) : EpochTrace.run action [x] s = action x s := by
  simp only [EpochTrace.run, List.foldlM_cons, List.foldlM_nil, bind_pure]

theorem run_cons (x : EpochStage) (xs : List EpochStage) (s : σ) :
    EpochTrace.run action (x :: xs) s = action x s >>= EpochTrace.run action xs :=
  List.foldlM_cons

/-- One step moves over a list. -/
theorem run_past (r : EpochStage) (xs : List EpochStage) (swaps : ∀ x ∈ xs, Swap (action x) (action r)) :
    ∀ s, SameOk (EpochTrace.run action (r :: xs) s) (EpochTrace.run action (xs ++ [r]) s) := by
  induction xs with
  | nil => exact fun s => .refl _
  | cons x xs ih =>
    intro s
    have here : SameOk (EpochTrace.run action (r :: x :: xs) s) (EpochTrace.run action (x :: r :: xs) s) := by
      have e (a b : EpochStage) : EpochTrace.run action (a :: b :: xs) s =
          (action a s >>= action b) >>= EpochTrace.run action xs := by
        rw [run_cons, bind_assoc]; exact congrArg _ (funext fun m => run_cons b xs m)
      rw [e, e]
      exact (swaps x List.mem_cons_self).symm s |>.bind fun _ => .refl _
    refine here.trans ?_
    rw [List.cons_append, run_cons, run_cons]
    exact (SameOk.refl _).bind (ih fun y member => swaps y (List.mem_cons_of_mem _ member))

/-- A list of steps moves over another list. -/
theorem run_over (rs xs : List EpochStage) (swaps : ∀ r ∈ rs, ∀ x ∈ xs, Swap (action x) (action r)) :
    ∀ s, SameOk (EpochTrace.run action (rs ++ xs) s) (EpochTrace.run action (xs ++ rs) s) := by
  induction rs with
  | nil => intro s; rw [List.nil_append, List.append_nil]; exact .refl _
  | cons r rs ih =>
    intro s
    have one : SameOk (EpochTrace.run action (r :: rs ++ xs) s) (EpochTrace.run action (r :: xs ++ rs) s) := by
      rw [List.cons_append, List.cons_append, run_cons, run_cons]
      exact (SameOk.refl _).bind (ih fun y member => swaps y (List.mem_cons_of_mem _ member))
    refine one.trans ?_
    rw [run_append, show xs ++ r :: rs = xs ++ [r] ++ rs by simp, run_append (xs ++ [r])]
    exact (run_past r xs (swaps r List.mem_cons_self) s).bind fun _ => .refl _

end LeanLh.Refines.EpochRest
