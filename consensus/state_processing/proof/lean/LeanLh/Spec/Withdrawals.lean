module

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
# What the withdrawals of a payload change

Source: `Refines/Withdrawals.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

variable {fork : Fork}

/-- The balances after the withdrawals: as many as before, each at most one from before. -/
def WithdrawnBalances {fork : Fork} (s t : BeaconState Preset.mainnet fork) : Prop :=
  t.balances.data.size = s.balances.data.size ∧
    ∀ b ∈ t.balances.data.toList, ∃ b0 ∈ s.balances.data.toList, b.toNat ≤ b0.toNat

/-- Between Electra and Gloas the expected withdrawals touch the balances, both indices and the partial queue. -/
theorem applyExpectedWithdrawals_electra (s : BeaconState Preset.mainnet fork) (capella : .shapella ≤ fork)
    (electra : .pectra ≤ fork) (hfork : fork < .glamsterdam) (exp : ExpectedWithdrawals) :
    applyExpectedWithdrawals s capella exp =
      (exp.withdrawals.toList.foldlM (fun st w => decreaseBalance st w.validatorIndex w.amount) s >>= fun s1 =>
        updateNextWithdrawalIndex s1 exp.withdrawals >>= fun s2 =>
          updateNextWithdrawalValidatorIndex
            (updatePendingPartialWithdrawals s2 electra exp.processedPartialWithdrawalsCount) capella
            exp.withdrawals) := by
  have hng : ¬ .glamsterdam ≤ fork := Nat.not_le_of_lt hfork
  have happly : (applyWithdrawal : BeaconState Preset.mainnet fork → Withdrawal → _) =
      fun st w => decreaseBalance st w.validatorIndex w.amount := by
    funext st w
    simp [applyWithdrawal, hng]
  unfold applyExpectedWithdrawals applyWithdrawals
  rw [← Array.foldlM_toList, happly]
  simp only [hng, electra, ↓reduceDIte]
  rfl

end LeanLh.Spec
