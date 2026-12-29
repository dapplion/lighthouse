module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.SlashValidator
public import EthLib.Base.Proofs.ByteOrder
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Containers.Bid
public import EthLib.Consensus.Proofs.Containers.Builder
public import EthLib.Consensus.Proofs.Containers.Misc
public import EthLib.Consensus.Proofs.Containers.State
public import EthLib.Consensus.Proofs.ForkSchedule
public import EthLib.Consensus.Proofs.Participation
public import EthLib.Consensus.Proofs.PayloadTimeliness
public import EthLib.Consensus.Proofs.Shuffle
public import EthLib.Consensus.Proofs.ShufflePermutation
public import EthLib.Consensus.Proofs.Signing
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.AttesterSlashingEpoch
public import EthLib.Consensus.Proofs.Transition.BalanceNotRaised
public import EthLib.Consensus.Proofs.Transition.BalanceNotRaisedBlock
public import EthLib.Consensus.Proofs.Transition.Block
public import EthLib.Consensus.Proofs.Transition.BlockLedger
public import EthLib.Consensus.Proofs.Transition.BuilderDebtWithdrawals
public import EthLib.Consensus.Proofs.Transition.BuilderPayments
public import EthLib.Consensus.Proofs.Transition.BuilderRequests
public import EthLib.Consensus.Proofs.Transition.EffectiveKept
public import EthLib.Consensus.Proofs.Transition.EpochDecomposition
public import EthLib.Consensus.Proofs.Transition.EpochJustification
public import EthLib.Consensus.Proofs.Transition.EpochParticipation
public import EthLib.Consensus.Proofs.Transition.EpochPending
public import EthLib.Consensus.Proofs.Transition.EpochReads
public import EthLib.Consensus.Proofs.Transition.EpochRewards
public import EthLib.Consensus.Proofs.Transition.EpochUpdates
public import EthLib.Consensus.Proofs.Transition.FfgStake
public import EthLib.Consensus.Proofs.Transition.ForkBoundary
public import EthLib.Consensus.Proofs.Transition.InactivityLeakVoter
public import EthLib.Consensus.Proofs.Transition.Invariants
public import EthLib.Consensus.Proofs.Transition.Operations
public import EthLib.Consensus.Proofs.Transition.PartialWithdrawalQueue
public import EthLib.Consensus.Proofs.Transition.ParticipationFrames
public import EthLib.Consensus.Proofs.Transition.PayloadInputs
public import EthLib.Consensus.Proofs.Transition.PaymentReleaseRun
public import EthLib.Consensus.Proofs.Transition.ProposerLookahead
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.Requests
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.SlashingsHistory
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.SyncAggregate
public import EthLib.Consensus.Proofs.Transition.Totality.Bound
public import EthLib.Consensus.Proofs.Transition.Totality.ChainBlock
public import EthLib.Consensus.Proofs.Transition.Totality.EpochBounds
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.PendingDeposits
public import EthLib.Consensus.Proofs.Transition.Totality.PotentialSteps
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoad
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadChain
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proofs.Transition.Totality.Shape
public import EthLib.Consensus.Proofs.Transition.Totality.SlashValidator
public import EthLib.Consensus.Proofs.Transition.Totality.Supply
public import EthLib.Consensus.Proofs.Transition.Totality.SupplyBlock
public import EthLib.Consensus.Proofs.Transition.Upgrade
public import EthLib.Consensus.Proofs.Transition.ValidatorCaps
public import EthLib.Consensus.Proofs.Transition.Withdrawals
public import EthLib.Consensus.Proofs.Transition.WithdrawalsPass
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.BuilderRequests
public import EthLib.Consensus.Transition.ForkBoundary
public import EthLib.Consensus.Transition.ParentPayload
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# The builder payments along a chain

`PaymentsOk` is a field of `Carried`: the builders cover their debts, and each queued withdrawal has a positive amount.

Source: `Refines/PaymentsWalk.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

variable {fork : Fork} {config : Config} {checks : SignatureChecks}

/-- Each queued builder withdrawal has a positive amount. -/
def QueuedPositive (s : BeaconState Preset.mainnet fork) (gloas : .glamsterdam ≤ fork) : Prop :=
  ∀ entry ∈ (s.builderPendingWithdrawals gloas).data.toList, 0 < entry.amount

/-- A covered debt places each queued withdrawal of a positive amount inside the registry of builders. -/
theorem QueuedPositive.inside {s : BeaconState Preset.mainnet fork} {gloas : .glamsterdam ≤ fork}
    (held : QueuedPositive s gloas) (debt : BuilderDebtCovered s gloas) : BuilderWithdrawalsInside s gloas := by
  intro pending member
  refine Nat.lt_of_not_le fun outside => ?_
  have owed := amount_le_owedBy member
  have covered := debt.covered pending.builderIndex
  unfold pendingBuilderTotal at covered
  simp [builderBalance, Array.getElem?_eq_none outside] at covered
  have := UInt64.lt_iff_toNat_lt.mp (held pending member)
  simp at this
  omega

/-- An open payment pays a positive amount. -/
theorem openWithdrawal_pos {s : BeaconState Preset.mainnet fork} {gloas : .glamsterdam ≤ fork} {slot : Consensus.Slot}
    (opened : PaymentOpen s gloas slot) : 0 < (openWithdrawal s gloas slot).amount := by
  unfold openWithdrawal
  rcases opened with ⟨position, found, positive⟩ | ⟨-, -, -, value⟩
  · simp only [found]
    simp only [positive, ↓reduceIte]
  · split
    · dsimp only
      split
      · assumption
      · exact value
    · exact value

/-- One slot keeps `QueuedPositive`, since the epoch releases only payments with weight. -/
theorem queuedPositive_advanceSlot {s t : BeaconState Preset.mainnet fork} {gloas : .glamsterdam ≤ fork}
    (funded : WeightedPaymentsFunded s gloas) (computed : advanceSlot config checks s = .ok t)
    (held : QueuedPositive s gloas) : QueuedPositive t gloas := by
  obtain ⟨next, cached, -, -, cachedFrame, ⟨-, rfl⟩ | ⟨-, pending, paid, -, before, paidOk, tail⟩⟩ :=
    advanceSlot_builderSplit (gloas := gloas) computed
  · intro entry member
    have member : entry ∈ (cached.builderPendingWithdrawals gloas).data.toList := member
    rw [cachedFrame.withdrawals] at member
    exact held entry member
  · obtain ⟨quorum, quorumOk, queue, -⟩ := processBuilderPendingPayments_spec paidOk
    have weighted := (funded.of_frame cachedFrame).of_frame before
    intro entry member
    rw [tail.withdrawals] at member
    have member : entry ∈ (paid.builderPendingWithdrawals gloas).data.toList := member
    rw [queue, releasedPayments_eq_map, List.mem_append] at member
    rcases member with old | released
    · rw [before.withdrawals, cachedFrame.withdrawals] at old
      exact held entry old
    · obtain ⟨position, kept, rfl⟩ := List.mem_map.mp released
      have reached := of_decide_eq_true (List.mem_filter.mp kept).2
      exact weighted position (UInt64.lt_of_lt_of_le
        (getBuilderPaymentQuorumThreshold_pos paymentQuorumPositive_presets.1 quorumOk) reached)

/-- A block keeps `QueuedPositive`, since it queues only the open payment of its parent. -/
theorem queuedPositive_processBlock {s d : BeaconState Preset.mainnet fork} {gloas : .glamsterdam ≤ fork}
    {engine : ExecutionEngine Preset.mainnet fork} {block : BeaconBlock Preset.mainnet fork}
    (facts : PaymentFacts s gloas) (validatorsFit : d.validators.data.size ≤ 2 ^ 40)
    (buildersFit : (d.builders gloas).data.size ≤ 2 ^ 40)
    (computed : processBlock config checks engine s block = .ok d) (held : QueuedPositive s gloas) :
    QueuedPositive d gloas := by
  obtain ⟨released, step, -⟩ := processBlock_paymentStep paymentQuorumPositive_presets.1 (by decide) facts.covered
    facts.bidAt validatorsFit buildersFit computed
  obtain ⟨count, queue⟩ := step.queue
  intro entry member
  rw [queue] at member
  rcases List.mem_append.mp (List.mem_of_mem_drop member) with old | new
  · exact held entry old
  · obtain ⟨slot, inside, rfl⟩ := List.mem_map.mp new
    exact openWithdrawal_pos (step.opened slot inside)

/-- From Gloas and short of Heze: EthLib's facts on the payments, and `QueuedPositive`. -/
def PaymentsOk (forked : ForkedBeaconState Preset.mainnet) : Prop :=
  ∀ gloas : .glamsterdam ≤ forked.fork, forked.fork < .hegota →
    PaymentFacts forked.state gloas ∧ QueuedPositive forked.state gloas

/-- The upgrades due at a slot keep `PaymentsOk`, and the upgrade to Gloas establishes it. -/
theorem processUpgrades_paymentsOk {forked after : ForkedBeaconState Preset.mainnet}
    (computed : processUpgrades config .bls forked = .ok after) (holds : PaymentsOk forked) : PaymentsOk after := by
  refine processUpgrades_induction (property := PaymentsOk) ?_ holds computed
  intro pre post held stepOk gloas notHeze
  obtain ⟨preFork, preState⟩ := pre
  cases preFork <;>
    simp only [upgradeNext, bind_ok_iff, pure, Except.pure, Except.ok.injEq, throw, throwThe,
      MonadExceptOf.throw, reduceCtorEq] at stepOk
  all_goals first
    | (obtain ⟨a, ok, rfl⟩ := stepOk
       first
         | exact ⟨paymentFacts_upgradeToGloas ok, fun entry member => by
             simp [(upgradeToGloas_builderFields ok).2.1] at member⟩
         | (dsimp only at gloas notHeze
            first
              | exact absurd gloas (by decide)
              | exact absurd notHeze (by decide)))

/-- A walk of slots keeps `PaymentsOk`, and establishes it where it crosses into Gloas. -/
theorem advanceSlotsAcross_paymentsOk :
    ∀ {count : Nat} {forked after : ForkedBeaconState Preset.mainnet},
      advanceSlotsAcross config .bls count forked = .ok after → PaymentsOk forked → PaymentsOk after
  | 0, forked, after, computed, holds => by
    simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at computed
    exact computed ▸ holds
  | count + 1, forked, after, computed, holds => by
    simp only [advanceSlotsAcross, bind_ok_iff] at computed
    obtain ⟨next, nextOk, rest⟩ := computed
    obtain ⟨advanced, advancedOk, upgraded⟩ := bind_ok_iff.mp nextOk
    have stepped : PaymentsOk ⟨forked.fork, advanced⟩ := fun gloas notHeze =>
      ⟨(holds gloas notHeze).1.advanceSlot paymentQuorumPositive_presets.1 advancedOk,
        queuedPositive_advanceSlot (holds gloas notHeze).1.funded advancedOk (holds gloas notHeze).2⟩
    exact advanceSlotsAcross_paymentsOk rest (processUpgrades_paymentsOk upgraded stepped)

/-- The slots before a block keep `PaymentsOk`, with the upgrades on the way. -/
theorem processSlotsAcross_paymentsOk {forked after : ForkedBeaconState Preset.mainnet} {slot : Consensus.Slot}
    (computed : processSlotsAcross config .bls forked slot = .ok after) (holds : PaymentsOk forked) :
    PaymentsOk after := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at computed
  obtain ⟨_, _, advanced⟩ := computed
  exact advanceSlotsAcross_paymentsOk advanced holds

/-- A block keeps `PaymentsOk`, with each registry within `2 ^ 40` entries after it. -/
theorem paymentsOk_processBlock {s d : BeaconState Preset.mainnet fork}
    {engine : ExecutionEngine Preset.mainnet fork} {block : BeaconBlock Preset.mainnet fork}
    (holds : PaymentsOk ⟨fork, s⟩) (validatorsFit : d.validators.data.size ≤ 2 ^ 40)
    (buildersFit : ∀ gloas : .glamsterdam ≤ fork, (d.builders gloas).data.size ≤ 2 ^ 40)
    (computed : processBlock config checks engine s block = .ok d) : PaymentsOk ⟨fork, d⟩ :=
  fun gloas notHeze =>
    ⟨(holds gloas notHeze).1.processBlock paymentQuorumPositive_presets.1 (by decide) validatorsFit
        (buildersFit gloas) computed,
      queuedPositive_processBlock (holds gloas notHeze).1 validatorsFit (buildersFit gloas) computed
        (holds gloas notHeze).2⟩

end LeanLh.Spec
