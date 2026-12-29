module

public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.Shuffling
public import EthLib.Base.Proofs.Bytes
public import EthLib.Consensus.Proofs.Transition.EpochDecomposition
public import EthLib.Consensus.Proofs.Transition.EpochJustification
public import EthLib.Consensus.Proofs.Transition.EpochPending
public import EthLib.Consensus.Proofs.Transition.EpochUpdates
public import EthLib.Consensus.Proofs.Transition.ForkBoundary
public import EthLib.Consensus.Proofs.Transition.Invariants
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures

/-!
# The keys of a list of validators

Source: `Refines/SyncCommittee.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Base.Uint64

/-- The key of the validator at an index, and the default key outside the registry. -/
def pubkeyAt (validators : Array Validator) (index : UInt64) : Cryptography.Bls.BLSPubkey :=
  (validators[index.toNat]?.map (·.pubkey)).getD default

theorem vector_mapM_ok {α β ε : Type} {n : Nat} (f : α → Except ε β) (g : α → β) (v : Vector α n)
    (h : ∀ x ∈ v.toList, f x = .ok (g x)) : v.mapM f = .ok (v.map g) := by
  have hmap := Vector.toArray_mapM (f := f) (xs := v)
  rw [_root_.Array.mapM_eq_mapM_toList, list_mapM_ok f g v.toArray.toList h] at hmap
  cases hv : v.mapM f with
  | error err => rw [hv] at hmap; cases hmap
  | ok w =>
    rw [hv] at hmap
    simp only [Functor.map, Except.map, Except.ok.injEq] at hmap
    congr 1
    apply Vector.toArray_inj.1
    rw [hmap, Vector.toArray_map]
    apply _root_.Array.ext'
    simp

end LeanLh.Spec
