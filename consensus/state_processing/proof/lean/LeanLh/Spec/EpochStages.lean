module

public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.Rewards
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Shuffle
public import EthLib.Consensus.Proofs.ShufflePermutation
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.BuilderPayments
public import EthLib.Consensus.Proofs.Transition.EffectiveKept
public import EthLib.Consensus.Proofs.Transition.EpochDecomposition
public import EthLib.Consensus.Proofs.Transition.EpochJustification
public import EthLib.Consensus.Proofs.Transition.EpochPending
public import EthLib.Consensus.Proofs.Transition.EpochUpdates
public import EthLib.Consensus.Proofs.Transition.ForkBoundary
public import EthLib.Consensus.Proofs.Transition.InactivityLeakVoter
public import EthLib.Consensus.Proofs.Transition.Invariants
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# What each stage of an epoch needs of its state

`Shaped` is the shape of a state that each step assumes.
`RewardsReady`, `DepositsReady` and `ConsolidationsReady` are the conditions of three stages beyond the shape.

Source: `Refines/EpochStages.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

variable {fork : Fork}

/-- The shape of a valid state that every step assumes. -/
structure Shaped (t : BeaconState Preset.mainnet fork) : Prop where
  count : t.validators.data.size < 2 ^ 32
  balances : BalancesMatch t
  participation : ParticipationMatches t
  scores : InactivityScoresMatch t
  keys : (validatorKeys t).Nodup

section Stages

variable {config : Config} {budget scoreBound : Nat} {t : BeaconState Preset.mainnet fork}

/-- What the rewards need of the state, beyond its shape. -/
structure RewardsReady (config : Config) (budget scoreBound : Nat) (t : BeaconState Preset.mainnet fork) : Prop where
  finalized : FinalizedSettled t
  aligned : EffectiveBalancesAligned t
  funded : BaseRewardsFunded t
  capped : ∀ x ∈ t.validators.data, x.effectiveBalance.toNat ≤ Preset.mainnet.largestEffectiveBalance
  summed : effectiveBalanceSum t ≤ budget
  balances : ∀ b ∈ t.balances.data, b.toNat ≤ budget
  scored : ∀ altair, ∀ score ∈ (t.inactivityScores altair).data, score.toNat ≤ scoreBound

/-- What pending deposits need of the state, beyond its shape. -/
def DepositsReady (t : BeaconState Preset.mainnet fork) : Prop :=
  ∀ electra : .pectra ≤ fork, t.validators.data.size + (t.pendingDeposits electra).data.size < 2 ^ 32 ∧
    balanceSum t + pendingAmount (t.pendingDeposits electra).data.toList < 2 ^ 64

/-- What pending consolidations need of the state, beyond its shape. -/
def ConsolidationsReady (t : BeaconState Preset.mainnet fork) : Prop :=
  balanceSum t < 2 ^ 64 ∧ ∀ electra : .pectra ≤ fork, (t.pendingConsolidations electra).data.size < 2 ^ 64 ∧
    ∀ c ∈ (t.pendingConsolidations electra).data,
      c.sourceIndex.toNat < t.validators.data.size ∧ c.targetIndex.toNat < t.validators.data.size

theorem history_not_due (fusaka : .fusaka ≤ fork) (hlt : (getCurrentEpoch t).toNat + 1 < 2 ^ 64)
    (hnd : ¬ (getCurrentEpoch t + 1) % (Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT / Preset.mainnet.SLOTS_PER_EPOCH) = 0) :
    EpochAction config .history t = .ok t := by
  have capella : .shapella ≤ fork := Nat.le_trans (by decide) fusaka
  have hno : (getCurrentEpoch t).toNat + (1 : UInt64).toNat < 2 ^ 64 := by rw [UInt64.toNat_one]; exact hlt
  simp only [EpochAction, EpochStage.action, capella, ↓reduceDIte, processHistoricalSummariesUpdate, liftAccessor,
    liftArith, Uint64.addChecked, hno, ↓reduceIte, Except.mapError, except_ok_bind, hnd]
  rfl

theorem participation_step (fusaka : .fusaka ≤ fork) :
    EpochAction config .participation t = .ok (processParticipationFlagUpdates t (Nat.le_trans (by decide) fusaka)) := by
  have altair : .altair ≤ fork := Nat.le_trans (by decide) fusaka
  simp only [EpochAction, EpochStage.action, altair, ↓reduceDIte]
  rfl

theorem sync_not_due (fusaka : .fusaka ≤ fork) (hlt : (getCurrentEpoch t).toNat + 1 < 2 ^ 64)
    (hnd : ¬ (getCurrentEpoch t + 1) % Preset.mainnet.EPOCHS_PER_SYNC_COMMITTEE_PERIOD = 0) :
    EpochAction config .syncCommittees t = .ok t := by
  have altair : .altair ≤ fork := Nat.le_trans (by decide) fusaka
  have hno : (getCurrentEpoch t).toNat + (1 : UInt64).toNat < 2 ^ 64 := by rw [UInt64.toNat_one]; exact hlt
  simp only [EpochAction, EpochStage.action, altair, ↓reduceDIte, processSyncCommitteeUpdates, liftAccessor,
    liftArith, Uint64.addChecked, hno, ↓reduceIte, Except.mapError, except_ok_bind, hnd]
  rfl

end Stages

end LeanLh.Spec
