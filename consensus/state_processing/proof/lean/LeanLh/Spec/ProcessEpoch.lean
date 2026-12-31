module

public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.EpochStages
public import LeanLh.Spec.KeysValid
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.ProposerLookahead
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Participation
public import EthLib.Consensus.Proofs.Shuffle
public import EthLib.Consensus.Proofs.ShufflePermutation
public import EthLib.Consensus.Proofs.Transition.ActiveKept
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
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.Totality.Bound
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# What an epoch needs, stage by stage

`EpochNeeds` states each condition at the stage that uses it.
`EpochNeeds.of_start` in `EpochTargetBefore` gives it from the state before the epoch.

Source: `Refines/ProcessEpoch.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

variable {fork : Fork}

theorem run_append {σ ε : Type} (action : EpochStage → σ → Except ε σ) (xs ys : List EpochStage) (s : σ) :
    EpochTrace.run action (xs ++ ys) s = EpochTrace.run action xs s >>= EpochTrace.run action ys := by
  simp only [EpochTrace.run, List.foldlM_append]
  rfl

theorem trace_of_eq {σ ε : Type} {action : EpochStage → σ → Except ε σ} {ks ks' : List EpochStage} {s t : σ}
    (h : EpochTrace action ks s t) (hks : ks = ks' := by decide) : EpochTrace action ks' s t :=
  hks ▸ h

/-- What Silver's steps assume of the states EthLib reaches from `s`. -/
structure EpochNeeds (config : Config) (budget scoreBound : Nat)
    (s : BeaconState Preset.mainnet fork) : Prop where
  shaped : ∀ stage, Before config s stage Shaped
  total : ∀ stage ∈ EpochStage.stagesBefore .effectiveBalances,
    Before config s stage fun t => getTotalActiveBalance t = getTotalActiveBalance s
  target : Before config s .effectiveBalances fun t =>
    ∀ altair, specTargetWeight t altair (getCurrentEpoch t).toNat = specTargetWeight s altair (getCurrentEpoch s).toNat
  inactivity : Before config s .inactivity fun t => FinalizedSettled t ∧
    ∀ altair, ∀ score ∈ (t.inactivityScores altair).data, score.toNat + config.INACTIVITY_SCORE_BIAS.toNat < 2 ^ 64
  rewards : Before config s .rewards (RewardsReady config budget scoreBound)
  slashings : Before config s .slashings fun t =>
    slashedBalanceSum t * (parameters Preset.mainnet fork).PROPORTIONAL_SLASHING_MULTIPLIER.toNat < 2 ^ 64 ∧
      ∀ x ∈ t.validators.data, x.effectiveBalance.toNat ≤ 2 ^ 42
  deposits : Before config s .pendingDeposits DepositsReady
  consolidations : Before config s .pendingConsolidations ConsolidationsReady
  effective : Before config s .effectiveBalances fun t => balanceSum t + effectiveBalanceSum t < 2 ^ 62
  history : Before config s .history fun t =>
    ∀ capella, (t.historicalSummaries capella).data.size < Preset.mainnet.HISTORICAL_ROOTS_LIMIT.toNat
  keysValid : Before config s .syncCommittees KeysValid
  reseed : ∀ t, EpochTrace (EpochAction config) EpochStage.epochStages s t → effectiveBalanceSum t * 3 < 2 ^ 64

section Stages

variable {config : Config} {t : BeaconState Preset.mainnet fork}

theorem not_gloas_payments (h : ¬ .glamsterdam ≤ fork) : EpochAction config .payments t = .ok t := by
  simp only [EpochAction, EpochStage.action, h, ↓reduceDIte]
  rfl

theorem not_gloas_ptc (h : ¬ .glamsterdam ≤ fork) : EpochAction config .ptcWindow t = .ok t := by
  simp only [EpochAction, EpochStage.action, h, ↓reduceDIte]
  rfl

end Stages

end LeanLh.Spec
