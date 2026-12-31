module

public import LeanLh.Refines.Slots.Defs
public import LeanLh.Spec.HeaderFrame

/-!
# Two states that differ only in the state roots

A cheap advance of the state gives the root zero for each slot after the first one. So the state has wrong state roots, and
a historical summary made from them is wrong too. `SameButRoots` relates it to the right state.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.Spec

variable {fork : Base.Fork}

/-- Equal, but for the state roots and the historical summaries. There are as many summaries: the spec has a limit for their
number, so both sides pass it or both fail. -/
structure SameButRoots (s t : BeaconState Preset.mainnet fork) : Prop where
  rest : t = { s with stateRoots := t.stateRoots, historicalSummaries := t.historicalSummaries }
  summaries : ∀ capella, (t.historicalSummaries capella).data.size = (s.historicalSummaries capella).data.size

/-- The same for two states with their forks. -/
inductive SameButRootsAcross : ForkedBeaconState Preset.mainnet → ForkedBeaconState Preset.mainnet → Prop where
  | intro {fork : Base.Fork} {s t : BeaconState Preset.mainnet fork} (same : SameButRoots s t) :
    SameButRootsAcross ⟨fork, s⟩ ⟨fork, t⟩

/-- Both fail with the same error, or both succeed with related values. -/
def SameOutcome {ε α β : Type} (R : α → β → Prop) : Except ε α → Except ε β → Prop
  | .ok a, .ok b => R a b
  | .error e, .error e' => e = e'
  | .ok _, .error _ => False
  | .error _, .ok _ => False

section Outcome
variable {ε α β γ δ : Type} {R : α → β → Prop} {Q : γ → δ → Prop}

theorem SameOutcome.bind {x : Except ε α} {y : Except ε β} {k : α → Except ε γ} {l : β → Except ε δ}
    (first : SameOutcome R x y) (next : ∀ a b, R a b → SameOutcome Q (k a) (l b)) : SameOutcome Q (x >>= k) (y >>= l) := by
  cases x <;> cases y
  · exact first
  · exact first.elim
  · exact first.elim
  · exact next _ _ first

theorem SameOutcome.mono {R' : α → β → Prop} {x : Except ε α} {y : Except ε β} (h : SameOutcome R x y)
    (weaker : ∀ a b, R a b → R' a b) : SameOutcome R' x y := by
  cases x <;> cases y
  · exact h
  · exact h.elim
  · exact h.elim
  · exact weaker _ _ h

theorem SameOutcome.refl {R : α → α → Prop} (same : ∀ a, R a a) (x : Except ε α) : SameOutcome R x x := by
  cases x
  · exact rfl
  · exact same _

/-- The two cases. -/
theorem SameOutcome.cases {x : Except ε α} {y : Except ε β} (h : SameOutcome R x y) :
    (∃ a b, x = .ok a ∧ y = .ok b ∧ R a b) ∨ ∃ e, x = .error e ∧ y = .error e := by
  cases x <;> cases y
  · cases h; exact .inr ⟨_, rfl, rfl⟩
  · exact h.elim
  · exact h.elim
  · exact .inl ⟨_, _, rfl, rfl, h⟩

end Outcome

theorem SameButRoots.refl (s : BeaconState Preset.mainnet fork) : SameButRoots s s := ⟨rfl, fun _ => rfl⟩

theorem SameButRootsAcross.refl (s : ForkedBeaconState Preset.mainnet) : SameButRootsAcross s s := .intro (.refl s.state)

theorem SameButRoots.symm {s t : BeaconState Preset.mainnet fork} (h : SameButRoots s t) : SameButRoots t s := by
  obtain ⟨rest, summaries⟩ := h
  refine ⟨?_, fun capella => (summaries capella).symm⟩
  rw [rest]

theorem SameButRoots.trans {s t u : BeaconState Preset.mainnet fork} (one : SameButRoots s t) (two : SameButRoots t u) :
    SameButRoots s u := by
  obtain ⟨rest, summaries⟩ := one
  obtain ⟨rest', summaries'⟩ := two
  refine ⟨?_, fun capella => (summaries' capella).trans (summaries capella)⟩
  rw [rest', rest]

/-- The state with other state roots and other historical summaries. -/
def withRoots (roots : RootedVector Root Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT.toNat)
    (summaries : Since .shapella fork (SszList HistoricalSummary Preset.mainnet.HISTORICAL_ROOTS_LIMIT.toNat))
    (s : BeaconState Preset.mainnet fork) : BeaconState Preset.mainnet fork :=
  { s with stateRoots := roots, historicalSummaries := summaries }

/-- A step that does not read the state roots or the summaries, and does not write them. -/
def IgnoresRoots {ε : Type} (step : BeaconState Preset.mainnet fork → Except ε (BeaconState Preset.mainnet fork)) : Prop :=
  ∀ roots summaries s, step (withRoots roots summaries s) = (step s).map (withRoots roots summaries)

theorem IgnoresRoots.same {ε : Type} {step : BeaconState Preset.mainnet fork → Except ε (BeaconState Preset.mainnet fork)}
    (h : IgnoresRoots step) {s t : BeaconState Preset.mainnet fork} (same : SameButRoots s t) :
    SameOutcome SameButRoots (step s) (step t) := by
  -- With its own roots, the step says that it does not write them.
  have own : step s = (step s).map (withRoots s.stateRoots s.historicalSummaries) := h s.stateRoots s.historicalSummaries s
  have other : step t = (step s).map (withRoots t.stateRoots t.historicalSummaries) := by
    rw [← h]; exact congrArg step same.rest
  rw [other]
  cases ran : step s with
  | error e => exact rfl
  | ok u =>
    rw [ran] at own
    have kept : u.historicalSummaries = s.historicalSummaries := by
      have := congrArg BeaconState.historicalSummaries (Except.ok.inj own)
      exact this
    exact ⟨rfl, fun capella => by rw [kept]; exact same.summaries capella⟩

theorem IgnoresRoots.of_pure {g : BeaconState Preset.mainnet fork → BeaconState Preset.mainnet fork}
    (h : ∀ roots summaries s, g (withRoots roots summaries s) = withRoots roots summaries (g s)) :
    IgnoresRoots (ε := TransitionError) (fun s => pure (g s)) :=
  fun roots summaries s => congrArg Except.ok (h roots summaries s)

end LeanLh.Refines.Bulk
