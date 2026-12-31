module

public import LeanLh.Spec.Lemmas
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Transition.EpochJustification
public import EthLib.Consensus.Proofs.Transition.EpochPending
public import EthLib.Consensus.Transition.StateTransition

/-!
# A new validator at the end of the registry

Source: `Refines/PendingDeposits.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

theorem modify_append_last {α : Type} (l : List α) (a : α) (f : α → α) :
    (l ++ [a]).modify l.length f = l ++ [f a] := by
  induction l with
  | nil => rfl
  | cons x l ih => simp [ih]

theorem set_append_at {α : Type} (l : List α) (a b : α) (n : Nat) (h : l.length = n) :
    (l ++ [a]).set n b = l ++ [b] := by
  subst h
  simp

/-- EthLib's new validator at the end of the registry, with the four columns grown by one entry each. -/
theorem add_validator_ok {fork : Fork} (altair : .altair ≤ fork) (t : BeaconState Preset.mainnet fork)
    (pk : Cryptography.Bls.BLSPubkey) (creds : Bytes32) (amount : Gwei) (n : Nat) (hn : t.validators.data.size = n)
    (hb : t.balances.data.size = n) (hp : (t.previousEpochParticipation altair).data.size = n)
    (hc : (t.currentEpochParticipation altair).data.size = n) (hi : (t.inactivityScores altair).data.size = n)
    (hlim : n + 1 < 2 ^ 32) :
    ∃ V B P C I, addValidatorToRegistry t pk creds amount =
        .ok { t with
          validators := V
          balances := B
          previousEpochParticipation := fun _ => P
          currentEpochParticipation := fun _ => C
          inactivityScores := fun _ => I } ∧
      V.data = t.validators.data.push (validatorOfDeposit Preset.mainnet fork pk creds amount) ∧
      B.data = t.balances.data.push amount ∧ P.data = (t.previousEpochParticipation altair).data.push 0 ∧
      C.data = (t.currentEpochParticipation altair).data.push 0 ∧ I.data = (t.inactivityScores altair).data.push 0 := by
  have hidx : (n.toUInt64).toNat = n := by
    rw [Nat.toUInt64_eq, UInt64.toNat_ofNat_of_lt' (by unfold UInt64.size; omega)]
  have hlimit : Preset.mainnet.VALIDATOR_REGISTRY_LIMIT.toNat = 2 ^ 40 := rfl
  unfold addValidatorToRegistry
  rw [dite_eq_left_of_eq_true (eq_true altair)]
  unfold addValidatorToRegistryAltair getIndexForNewValidator
  rw [hn, ofNatChecked_of_lt (by omega)]
  simp only [getValidatorFromDeposit_eq increment_ne_zero, liftArith, liftAccessor, mapError_ok, except_ok_bind,
    setOrAppendRooted, setOrAppendList, appendWithinLimit, hidx, hn, hb, hp, hc, hi, ↓reduceIte, hlimit]
  have hfit : (withinBound (forkLimit Fork.glamsterdam fork (2 ^ 40) none) (n + 1) = true) = True :=
    eq_true (withinBound_forkLimit_none fun _ => by omega)
  simp only [hfit, ↓reduceDIte, except_ok_bind, pure, Except.pure, mapError_ok]
  exact ⟨_, _, _, _, _, rfl, rfl, rfl, rfl, rfl, rfl⟩

end LeanLh.Spec
