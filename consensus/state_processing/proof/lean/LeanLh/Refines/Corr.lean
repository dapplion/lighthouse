module

public import Aeneas

/-!
# How a step of Lighthouse corresponds to a step of the spec

`Corr x y Rel Stop` says that one of two things happens.

- Both sides succeed, and `Rel` relates the values.
- The spec returns an error, and Lighthouse returns a value of `Stop`. That is an `Err`, or a value
  that carries one.

In no case does the Lighthouse side fail. A failure of the model is a panic of the Rust code.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result

universe u v w

variable {α γ : Type u} {β δ : Type v} {ε ε' : Type w}

def Corr (x : Result α) (y : Except ε β) (Rel : α → β → Prop) (Stop : α → Prop) : Prop :=
  (∃ a b, x = ok a ∧ y = .ok b ∧ Rel a b) ∨ (∃ a err, x = ok a ∧ y = .error err ∧ Stop a)

namespace Corr

variable {x : Result α} {y : Except ε β} {Rel : α → β → Prop} {Stop : α → Prop}

theorem both {a : α} {b : β} (h : Rel a b) : Corr (ok a) (.ok b : Except ε β) Rel Stop :=
  .inl ⟨a, b, rfl, rfl, h⟩

theorem stop {a : α} {err : ε} (h : Stop a) : Corr (ok a) (.error err : Except ε β) Rel Stop :=
  .inr ⟨a, err, rfl, rfl, h⟩

/-- One step after another. After a stop, the rest of the code must only pass the error on. -/
theorem bind {Rel' : γ → δ → Prop} {Stop' : γ → Prop} {k : α → Result γ} {l : β → Except ε δ}
    (h : Corr x y Rel Stop) (next : ∀ a b, Rel a b → Corr (k a) (l b) Rel' Stop')
    (pass : ∀ a, Stop a → ∃ c, k a = ok c ∧ Stop' c) : Corr (x >>= k) (y >>= l) Rel' Stop' := by
  rcases h with ⟨a, b, rfl, rfl, rel⟩ | ⟨a, err, rfl, rfl, stopped⟩
  · rw [bind_tc_ok]; exact next a b rel
  · obtain ⟨c, run, stopped'⟩ := pass a stopped
    exact .inr ⟨c, err, by rw [bind_tc_ok, run], rfl, stopped'⟩

/-- A step of Lighthouse that the spec does not have. -/
theorem bind_left {k : α → Result γ} {y : Except ε δ} {Rel' : γ → δ → Prop} {Stop' : γ → Prop} {a : α}
    (h : x = ok a) (next : Corr (k a) y Rel' Stop') : Corr (x >>= k) y Rel' Stop' := by
  subst h; rw [bind_tc_ok]; exact next

/-- A step of the spec that Lighthouse does not have. -/
theorem bind_right {x : Result γ} {l : β → Except ε δ} {Rel' : γ → δ → Prop} {Stop' : γ → Prop} {b : β}
    (h : y = .ok b) (next : Corr x (l b) Rel' Stop') : Corr x (y >>= l) Rel' Stop' := by
  subst h; exact next

/-- Another name for the error of the spec. -/
theorem mapError (h : Corr x y Rel Stop) (g : ε → ε') : Corr x (y.mapError g) Rel Stop := by
  rcases h with ⟨a, b, rfl, rfl, rel⟩ | ⟨a, err, rfl, rfl, stopped⟩
  · exact .inl ⟨a, b, rfl, rfl, rel⟩
  · exact .inr ⟨a, g err, rfl, rfl, stopped⟩

theorem mono {Rel' : α → β → Prop} {Stop' : α → Prop} (h : Corr x y Rel Stop)
    (rel : ∀ a b, Rel a b → Rel' a b) (stopped : ∀ a, Stop a → Stop' a) : Corr x y Rel' Stop' := by
  rcases h with ⟨a, b, run, spec, r⟩ | ⟨a, err, run, spec, s⟩
  · exact .inl ⟨a, b, run, spec, rel a b r⟩
  · exact .inr ⟨a, err, run, spec, stopped a s⟩

/-- Lighthouse always returns a value: it does not panic. -/
theorem total (h : Corr x y Rel Stop) : ∃ a, x = ok a := by
  rcases h with ⟨a, _, run, _⟩ | ⟨a, _, run, _⟩ <;> exact ⟨a, run⟩

/-- What the spec accepts, Lighthouse accepts with a related result. -/
theorem of_spec_ok {b : β} (h : Corr x y Rel Stop) (spec : y = .ok b) : ∃ a, x = ok a ∧ Rel a b := by
  rcases h with ⟨a, b', run, spec', rel⟩ | ⟨a, err, run, spec', _⟩
  · rw [spec] at spec'; cases spec'; exact ⟨a, run, rel⟩
  · rw [spec] at spec'; cases spec'

/-- What the spec rejects, Lighthouse rejects. -/
theorem of_spec_error {err : ε} (h : Corr x y Rel Stop) (spec : y = .error err) :
    ∃ a, x = ok a ∧ Stop a := by
  rcases h with ⟨a, b', run, spec', rel⟩ | ⟨a, err, run, spec', s⟩
  · rw [spec] at spec'; cases spec'
  · exact ⟨a, run, s⟩

/-- What Lighthouse accepts, the spec accepts with a related result. -/
theorem of_accepted {a : α} (h : Corr x y Rel Stop) (run : x = ok a) (go : ¬ Stop a) :
    ∃ b, y = .ok b ∧ Rel a b := by
  rcases h with ⟨a', b, run', spec, rel⟩ | ⟨a', err, run', spec, s⟩
  · rw [run, Result.ok.injEq] at run'; subst run'; exact ⟨b, spec, rel⟩
  · rw [run, Result.ok.injEq] at run'; subst run'; exact absurd s go

/-- The kind of the spec error does not matter. -/
theorem map_error (f : ε → ε') (h : Corr x y Rel Stop) : Corr x (y.mapError f) Rel Stop := by
  rcases h with ⟨a, b, run, rfl, rel⟩ | ⟨a, err, run, rfl, s⟩
  · exact .inl ⟨a, b, run, rfl, rel⟩
  · exact .inr ⟨a, f err, run, rfl, s⟩

theorem ite {c : Prop} [Decidable c] {x' : Result α} {y' : Except ε β}
    (yes : c → Corr x y Rel Stop) (no : ¬ c → Corr x' y' Rel Stop) :
    Corr (if c then x else x') (if c then y else y') Rel Stop := by
  split
  · exact yes ‹_›
  · exact no ‹_›

/-- A loop of Lighthouse against a fold of the spec. `items` gives the items that the loop state has
still to visit. The state `s` of the loop holds the iterator too. -/
theorem loop_foldlM {S B : Type u} {T : Type w} {σ : Type v}
    {body : S → Result (ControlFlow S B)} {f : σ → T → Except ε σ}
    {Rel : List T → S → σ → Prop} {Fin : B → σ → Prop} {Stop : B → Prop}
    (done : ∀ s t, Rel [] s t → ∃ b, body s = ok (.done b) ∧ Fin b t)
    (step : ∀ x xs s t, Rel (x :: xs) s t →
      Corr (body s) (f t x) (fun c t' => ∃ s', c = .cont s' ∧ Rel xs s' t')
        (fun c => ∃ b, c = .done b ∧ Stop b))
    (xs : List T) (s : S) (t : σ) (start : Rel xs s t) :
    Corr (loop body s) (xs.foldlM f t) Fin Stop := by
  induction xs generalizing s t with
  | nil =>
    obtain ⟨b, run, fin⟩ := done s t start
    refine .inl ⟨b, t, ?_, rfl, fin⟩
    rw [loop.eq_1, run, bind_ok]
  | cons x xs ih =>
    rw [List.foldlM_cons]
    rcases step x xs s t start with ⟨_, t', run, spec, s', rfl, rel⟩ | ⟨_, err, run, spec, b, rfl, s⟩
    · rw [loop.eq_1, run, bind_ok, spec]
      exact ih s' t' rel
    · refine .inr ⟨b, err, ?_, ?_, s⟩
      · rw [loop.eq_1, run, bind_ok]
      · rw [spec]; rfl

end Corr

/-- A loop that never stops early, against a pure fold. -/
theorem loop_foldl {S B : Type u} {T : Type w} {σ : Type v}
    {body : S → Result (ControlFlow S B)} {f : σ → T → σ}
    {Rel : List T → S → σ → Prop} {Fin : B → σ → Prop}
    (done : ∀ s t, Rel [] s t → ∃ b, body s = ok (.done b) ∧ Fin b t)
    (step : ∀ x xs s t, Rel (x :: xs) s t → ∃ s', body s = ok (.cont s') ∧ Rel xs s' (f t x))
    (xs : List T) (s : S) (t : σ) (start : Rel xs s t) :
    ∃ b, loop body s = ok b ∧ Fin b (xs.foldl f t) := by
  induction xs generalizing s t with
  | nil =>
    obtain ⟨b, run, fin⟩ := done s t start
    exact ⟨b, by rw [loop.eq_1, run, bind_ok], fin⟩
  | cons x xs ih =>
    obtain ⟨s', run, rel⟩ := step x xs s t start
    obtain ⟨b, run', fin⟩ := ih s' (f t x) rel
    exact ⟨b, by rw [loop.eq_1, run, bind_ok]; exact run', fin⟩

end LeanLh.Refines
