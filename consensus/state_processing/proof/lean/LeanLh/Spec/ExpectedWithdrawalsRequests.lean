module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.BodyGloasStage
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.EpochTargetBefore
public import LeanLh.Spec.HeaderFrame
public import LeanLh.Spec.HeaderOrder
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.ParentPayloadFrame
public import LeanLh.Spec.QueuesFit
public import LeanLh.Spec.WithdrawalIndexKept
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
# The withdrawals succeed after a parent payload with requests

Source: `Refines/ExpectedWithdrawalsRequests.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

variable {fork : Fork} {config : Config} {checks : SignatureChecks}

/-- The payment of the parent queues only builder withdrawals of positive amounts. -/
theorem settleParentPayment_queued {s t : BeaconState Preset.mainnet fork} {gloas : .glamsterdam ≤ fork}
    (computed : settleParentPayment s gloas = .ok t) :
    ∀ entry ∈ (t.builderPendingWithdrawals gloas).data.toList,
      entry ∈ (s.builderPendingWithdrawals gloas).data.toList ∨ 0 < entry.amount := by
  intro entry member
  unfold settleParentPayment at computed
  split at computed
  · obtain ⟨_, -, queue⟩ := settleBuilderPayment_spec (liftAccessor_ok.mp computed)
    rw [queue, List.mem_append] at member
    rcases member with old | pushed
    · exact .inl old
    · dsimp only at pushed
      split at pushed
      · rename_i positive
        rw [List.mem_singleton.mp pushed]
        exact .inr positive
      · cases pushed
  · dsimp only at computed
    split at computed
    · rename_i positive
      cases computed
      simp only [Array.toList_push, List.mem_append, List.mem_singleton] at member
      rcases member with old | rfl
      · exact .inl old
      · exact .inr positive
    · cases computed
      exact .inl member

/-- The payload of the parent queues only builder withdrawals of positive amounts. -/
theorem parentPayload_queued {s t : BeaconState Preset.mainnet fork} {gloas : .glamsterdam ≤ fork}
    {body : BeaconBlockBody Preset.mainnet fork}
    (computed : processParentExecutionPayload config checks s gloas body = .ok t) :
    ∀ entry ∈ (t.builderPendingWithdrawals gloas).data.toList,
      entry ∈ (s.builderPendingWithdrawals gloas).data.toList ∨ 0 < entry.amount := by
  rcases processParentExecutionPayload_ok computed with ⟨-, -, rfl⟩ |
    ⟨-, settled, _, _, consolidated, builderDeposited, exited, _, settledOk, depositsOk, withdrawalsOk,
      consolidationsOk, buildersOk, exitsOk, -, rfl⟩
  · exact fun _ member => .inl member
  have requests := (builderFrame_validatorRequests depositsOk withdrawalsOk consolidationsOk).withdrawals
  have deposited := foldlM_ok_invariant
    (fun u : BeaconState Preset.mainnet fork => u.builderPendingWithdrawals = settled.builderPendingWithdrawals)
    (fun _ _ _ before ok => by obtain ⟨_, rfl⟩ := processBuilderDepositRequest_builders ok; exact before)
    requests buildersOk
  have left := foldlM_ok_invariant
    (fun u : BeaconState Preset.mainnet fork => u.builderPendingWithdrawals = settled.builderPendingWithdrawals)
    (fun _ _ _ before ok => by obtain ⟨_, rfl⟩ := processBuilderExitRequest_builders ok; exact before)
    deposited exitsOk
  intro entry member
  change entry ∈ (exited.builderPendingWithdrawals gloas).data.toList at member
  rw [left] at member
  exact settleParentPayment_queued settledOk entry member

/-- The payload of the parent never shrinks the registry of builders. -/
theorem parentPayload_buildersGrow {s t : BeaconState Preset.mainnet fork} {gloas : .glamsterdam ≤ fork}
    {body : BeaconBlockBody Preset.mainnet fork}
    (computed : processParentExecutionPayload config checks s gloas body = .ok t) :
    (s.builders gloas).data.size ≤ (t.builders gloas).data.size := by
  rcases processParentExecutionPayload_ok computed with ⟨-, -, rfl⟩ |
    ⟨-, _, _, _, _, _, exited, _, settledOk, depositsOk, withdrawalsOk, consolidationsOk, buildersOk, exitsOk, -,
      rfl⟩
  · exact Nat.le_refl _
  have paid := settleParentPayment_builders settledOk
  have requests := builderFrame_validatorRequests depositsOk withdrawalsOk consolidationsOk
  have deposited := foldlM_ok_invariant
    (fun u : BeaconState Preset.mainnet fork => (s.builders gloas).data.size ≤ (u.builders gloas).data.size)
    (fun _ _ _ before ok => Nat.le_trans before (processBuilderDepositRequest_buildersGrow ok))
    (Nat.le_of_eq (by rw [requests.builders, paid])) buildersOk
  show (s.builders gloas).data.size ≤ (exited.builders gloas).data.size
  exact foldlM_ok_invariant
    (fun u : BeaconState Preset.mainnet fork => (s.builders gloas).data.size ≤ (u.builders gloas).data.size)
    (fun _ _ _ before ok => Nat.le_trans before (processBuilderExitRequest_buildersGrow ok)) deposited exitsOk

/-- EthLib's conditions for the withdrawals hold after the parent payload and the header.

The parent payload may carry requests. -/
theorem withdrawalsPass_after_parent {s parented headed : BeaconState Preset.mainnet fork}
    {gloas : .glamsterdam ≤ fork} {block : BeaconBlock Preset.mainnet fork} (ready : WithdrawalsReady s gloas)
    (nonempty : 0 < s.validators.data.size)
    (fit : QueuesFit s (Nat.le_trans (by decide) gloas))
    (room : (s.builders gloas).data.size +
      ((block.body.parentExecutionRequests gloas).builderDeposits gloas).data.size ≤ 2 ^ 40)
    (parentOk : processParentExecutionPayload config checks s gloas block.body = .ok parented)
    (headedOk : processBlockHeader parented block = .ok headed) : WithdrawalsPass headed gloas := by
  obtain ⟨settled, -, -⟩ := ready.debtCovered.headed parentOk headedOk
  have frame := parentPayloadFrame parentOk
  have kept := (frame_processParentExecutionPayload parentOk).toFrame
  have index := withdrawalIndexKept_parentPayload parentOk
  have queue := parentPayload_queued parentOk
  obtain ⟨_, _, rfl⟩ := processBlockHeader_eq headedOk
  have builders := parentPayload_buildersGrow parentOk
  refine ⟨Nat.lt_of_lt_of_eq nonempty frame.sizes.1.symm, ?_, Nat.le_trans frame.builders room, 
    kept.balancesMatch ready.balancesMatch, kept.sweepStartInside ready.sweepStartInside,
    kept.builderSweepStartInside ready.builderSweepStartInside,
    kept.partialWithdrawalsInside ready.partialWithdrawalsInside, fun pending member => ?_,
    fun index => Nat.le_trans (Nat.le_add_right _ _) (settled.covered index), ?_, ?_⟩
  · show parented.validators.data.size ≤ _
    rw [frame.sizes.1]
    exact ready.validatorsFit
  · rcases queue pending member with old | positive
    · exact Nat.lt_of_lt_of_le (ready.queuedInside pending old) builders
    · refine Nat.lt_of_not_le fun outside => ?_
      have owed : pending.amount.toNat ≤
          owedBy pending.builderIndex (parented.builderPendingWithdrawals gloas).data.toList :=
        amount_le_owedBy member
      have covered := settled.covered pending.builderIndex
      unfold pendingBuilderTotal at covered
      simp [builderBalance, Array.getElem?_eq_none outside] at covered
      have := UInt64.lt_iff_toNat_lt.mp positive
      simp at this
      omega
  · show (parented.nextWithdrawalIndex _).toNat + _ < _
    rw [index]
    exact ready.indexRoom
  · have bound := (frame.fit fit).1
    show (parented.pendingPartialWithdrawals _).data.size < _
    omega

/-- The expected withdrawals exist after the parent payload, with or without parent requests.

This is the `hexp` field of `GloasBlockNeeds`. -/
theorem expected_of_withdrawalsReady_requests {s hd : BeaconState Preset.mainnet fork}
    {gloas : .glamsterdam ≤ fork} {block : BeaconBlock Preset.mainnet fork} {parentSlot : Consensus.Slot}
    (ready : WithdrawalsReady s gloas) (nonempty : 0 < s.validators.data.size)
    (fit : QueuesFit s (Nat.le_trans (by decide) gloas))
    (room : (s.builders gloas).data.size +
      ((block.body.parentExecutionRequests gloas).builderDeposits gloas).data.size ≤ 2 ^ 40)
    (headed : processBlockHeader s block = .ok hd) (hslot : s.latestBlockHeader.slot = parentSlot) :
    ∀ t, processParentExecutionPayloadAt config SignatureChecks.bls hd gloas block.body parentSlot = .ok t →
      isParentBlockFull t gloas = true →
      ∃ exp, getExpectedWithdrawals t (Nat.le_trans (by decide) gloas) = .ok exp := by
  intro t paid full
  subst hslot
  have swapped := (parent_payload_header_swap config SignatureChecks.bls s gloas block t).mpr
    (by rw [headed]; exact paid)
  obtain ⟨parented, parentOk, headedOk⟩ := bind_ok_iff.mp swapped
  exact expected_of_withdrawalsPass (withdrawalsPass_after_parent ready nonempty fit room parentOk headedOk)
    full

/-- The withdrawals succeed after the parent payload, with or without parent requests. -/
theorem withdrawn_of_withdrawalsReady_requests {s hd : BeaconState Preset.mainnet fork}
    {gloas : .glamsterdam ≤ fork} {block : BeaconBlock Preset.mainnet fork} {parentSlot : Consensus.Slot}
    (ready : WithdrawalsReady s gloas) (nonempty : 0 < s.validators.data.size)
    (fit : QueuesFit s (Nat.le_trans (by decide) gloas))
    (room : (s.builders gloas).data.size +
      ((block.body.parentExecutionRequests gloas).builderDeposits gloas).data.size ≤ 2 ^ 40)
    (headed : processBlockHeader s block = .ok hd) (hslot : s.latestBlockHeader.slot = parentSlot) :
    ∀ t, processParentExecutionPayloadAt config SignatureChecks.bls hd gloas block.body parentSlot = .ok t →
      ∃ after, processWithdrawals t (Nat.le_trans (by decide) gloas)
        (fun before => absurd gloas (Nat.not_le_of_lt before)) = .ok after := by
  intro t paid
  subst hslot
  have swapped := (parent_payload_header_swap config SignatureChecks.bls s gloas block t).mpr
    (by rw [headed]; exact paid)
  obtain ⟨parented, parentOk, headedOk⟩ := bind_ok_iff.mp swapped
  exact (withdrawalsPass_after_parent ready nonempty fit room parentOk headedOk).processWithdrawals_ok
    Preset.mainnet_withdrawalsFit _ _

end LeanLh.Spec
