module

public import LeanLh.Spec.Lemmas
public import EthLib.Consensus.Transition.StateTransition

/-!
# The justification bits after a shift

Source: `Refines/Justification.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

/-- Silver's justification byte after the shift, with the two new votes. -/
def newBits (x : BitVec 8) (p c : Bool) : BitVec 8 :=
  ((x <<< 1) &&& 15#8) ||| (if p then 2#8 else 0#8) ||| (if c then 1#8 else 0#8)

theorem newBits_getLsbD : ∀ (x : BitVec 8) (p c : Bool),
    let n := newBits x p c
    n.getLsbD 0 = c ∧ n.getLsbD 1 = (p || x.getLsbD 0) ∧ n.getLsbD 2 = x.getLsbD 1 ∧
      n.getLsbD 3 = x.getLsbD 2 := by
  decide

end LeanLh.Spec
