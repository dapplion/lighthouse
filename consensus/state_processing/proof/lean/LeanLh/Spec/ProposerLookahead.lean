module

public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.Shuffling
public import EthLib.Consensus.Proofs.Transition.EpochJustification
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.StateTransition

/-!
# The proposers of an epoch can be drawn

`LookaheadDrawable` says that the draws have a candidate, and that none before Gloas is accepted at the last draw.

Source: `Refines/ProposerLookahead.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Base.Uint64

theorem take_set_succ {α : Type} (l : List α) (i : Nat) (a : α) (h : i < l.length) :
    (l.set i a).take (i + 1) = l.take i ++ [a] := by
  rw [List.take_add_one, List.getElem?_set_self h, List.take_set_of_le (Nat.le_refl _)]
  rfl

theorem zipIdx_map' {α β : Type} (f : α → β) : ∀ (l : List α) (k : Nat),
    (l.map f).zipIdx k = (l.zipIdx k).map fun (a, i) => (f a, i)
  | [], _ => rfl
  | a :: l, k => by simp [List.zipIdx_cons, zipIdx_map' f l (k + 1)]

theorem filter_map_eq {α β : Type} (f : α → Nat) (g : β → Nat) (p : α → Bool) (q : β → Bool)
    (hpq : ∀ a b, f a = g b → p a = q b) :
    ∀ (l1 : List α) (l2 : List β), l1.map f = l2.map g → (l1.filter p).map f = (l2.filter q).map g
  | [], [], _ => rfl
  | [], _ :: _, h => by simp at h
  | _ :: _, [], h => by simp at h
  | a :: l1, b :: l2, h => by
    simp only [List.map_cons, List.cons.injEq] at h
    rw [List.filter_cons, List.filter_cons, hpq a b h.1]
    split
    · simp [h.1, filter_map_eq f g p q hpq l1 l2 h.2]
    · exact filter_map_eq f g p q hpq l1 l2 h.2

/-- The proposer draws of epoch `E` have a candidate, and before Gloas none accepts at the last draw.

EthLib fails without a candidate, where Silver returns index 0. -/
def LookaheadDrawable {fork : Fork} (s : BeaconState Preset.mainnet fork) (E : UInt64) : Prop :=
  ∀ active seed, getActiveValidatorIndicesChecked s E = .ok active → getSeed s E DOMAIN_BEACON_PROPOSER = .ok seed →
    0 < (proposerCandidates s active.toArray).size ∧
      ∀ slot, LastDrawRejects fork s.validators.data (proposerCandidates s active.toArray) (proposerSlotSeed seed slot)

end LeanLh.Spec
