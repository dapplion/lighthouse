module

public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.Lemmas
public import EthLib.Base.Proofs.ByteOrder
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Containers.Misc
public import EthLib.Consensus.Proofs.Participation
public import EthLib.Consensus.Proofs.Shuffle
public import EthLib.Consensus.Proofs.ShufflePermutation
public import EthLib.Consensus.Proofs.Signing
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.AttesterSlashingEpoch
public import EthLib.Consensus.Proofs.Transition.Block
public import EthLib.Consensus.Proofs.Transition.BuilderPayments
public import EthLib.Consensus.Proofs.Transition.EffectiveKept
public import EthLib.Consensus.Proofs.Transition.EpochDecomposition
public import EthLib.Consensus.Proofs.Transition.EpochJustification
public import EthLib.Consensus.Proofs.Transition.EpochParticipation
public import EthLib.Consensus.Proofs.Transition.EpochPending
public import EthLib.Consensus.Proofs.Transition.EpochReads
public import EthLib.Consensus.Proofs.Transition.EpochUpdates
public import EthLib.Consensus.Proofs.Transition.FfgStake
public import EthLib.Consensus.Proofs.Transition.ForkBoundary
public import EthLib.Consensus.Proofs.Transition.InactivityLeakVoter
public import EthLib.Consensus.Proofs.Transition.Invariants
public import EthLib.Consensus.Proofs.Transition.Operations
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.Requests
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.SyncAggregate
public import EthLib.Consensus.Proofs.Transition.Totality.Bound
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.PotentialSteps
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proofs.Transition.Totality.SlashValidator
public import EthLib.Consensus.Proofs.Transition.Upgrade
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# What the withdrawals of a Gloas block change

Source: `Refines/GloasProcessWithdrawals.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

/-- EthLib's `applyWithdrawal` on a withdrawal that names a builder, over a registry given as a list. -/
theorem applyWithdrawal_builder {fork : Fork} (gloas : .glamsterdam ≤ fork) (t : BeaconState Preset.mainnet fork)
    (w : Withdrawal) (hib : isBuilderIndex w.validatorIndex = true) (bs : List Builder)
    (ht : t.builders = fun _ => ⟨bs.toArray⟩) :
    applyWithdrawal t w =
      match bs[(convertValidatorIndexToBuilderIndex w.validatorIndex).toNat]? with
      | some bb => .ok { t with builders := fun _ =>
          ⟨(bs.set (convertValidatorIndexToBuilderIndex w.validatorIndex).toNat
            { bb with balance := saturatingSub bb.balance w.amount }).toArray⟩ }
      | none => .error (.builderIndexOutOfRange (convertValidatorIndexToBuilderIndex w.validatorIndex)) := by
  have hdata : (t.builders gloas).data = bs.toArray := by rw [ht]
  unfold applyWithdrawal
  rw [dite_eq_left ⟨gloas, hib⟩]
  simp only [getBuilder, hdata, List.getElem?_toArray]
  cases h : bs[(convertValidatorIndexToBuilderIndex w.validatorIndex).toNat]? with
  | none => rfl
  | some bb =>
    have hlt : (convertValidatorIndexToBuilderIndex w.validatorIndex).toNat < bs.length := by
      rcases Nat.lt_or_ge (convertValidatorIndexToBuilderIndex w.validatorIndex).toNat bs.length with h1 | h1
      · exact h1
      · rw [List.getElem?_eq_none h1] at h
        cases h
    have inside : (convertValidatorIndexToBuilderIndex w.validatorIndex).toNat < (t.builders gloas).data.size := by
      rw [hdata]
      exact hlt
    simp only [except_ok_bind]
    unfold BeaconState.setBuilder
    rw [dite_eq_left inside]
    have harr : ∀ x : Builder, (t.builders gloas).data.set
        (convertValidatorIndexToBuilderIndex w.validatorIndex).toNat x inside =
        (bs.set (convertValidatorIndexToBuilderIndex w.validatorIndex).toNat x).toArray := by
      intro x
      apply Array.ext'
      rw [Array.toList_set, hdata]
    simp only [BeaconState.putBuilder, harr]

/-- From Gloas the expected withdrawals touch the balances, the builders, the queues and the three indices. -/
theorem applyExpectedWithdrawals_gloas {fork : Fork} (s : BeaconState Preset.mainnet fork) (capella : .shapella ≤ fork)
    (electra : .pectra ≤ fork) (gloas : .glamsterdam ≤ fork) (exp : ExpectedWithdrawals) :
    applyExpectedWithdrawals s capella exp =
      (exp.withdrawals.toList.foldlM applyWithdrawal s >>= fun s1 =>
        updateNextWithdrawalIndex s1 exp.withdrawals >>= fun s2 =>
          updatePayloadExpectedWithdrawals s2 exp.withdrawals >>= fun s2 =>
          updateNextWithdrawalBuilderIndex
            (updatePendingPartialWithdrawals
              (updateBuilderPendingWithdrawals s2 gloas
                exp.processedBuilderWithdrawalsCount) electra exp.processedPartialWithdrawalsCount) gloas
            exp.processedBuildersSweepCount >>= fun s3 =>
          updateNextWithdrawalValidatorIndex s3 capella exp.withdrawals) := by
  unfold applyExpectedWithdrawals applyWithdrawals
  rw [← Array.foldlM_toList]
  simp only [gloas, electra, ↓reduceDIte, bind_assoc, pure_bind]

end LeanLh.Spec
