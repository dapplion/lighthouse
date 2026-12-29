module

public import LeanLh.Refines.Run
import all Aeneas.Std.Core.Core

/-!
# The copy of a closure

Aeneas gives a closure the instance `BuiltinClone`. Its module does not expose the body, so only this file imports it in full.
-/

public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result

@[lh] theorem builtin_clone {T : Type} (x : T) : (BuiltinClone T).clone x = ok x := by
  unfold BuiltinClone
  rfl

end LeanLh.Refines.Bulk
