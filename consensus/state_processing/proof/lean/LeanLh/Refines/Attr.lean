module

public meta import Lean.Meta.Tactic.Simp.RegisterCommand

/-!
# The simp set `lh`

`simp only [lh]` runs the mechanical steps of a translated function: binds, pairs, `?` and the conversions of
errors, the accessors of the state, and checked arithmetic.
-/

public meta section

/-- The mechanical steps of a translated function. -/
register_simp_attr lh
