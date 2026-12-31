module

public import LeanLh.Spec.AttestationApplied
public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.EpochNeedsBefore
public import LeanLh.Spec.EpochTargetBefore
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.PendingSum
public import LeanLh.Spec.PtcWindowKept
public import LeanLh.Spec.StageScoresKept
public import LeanLh.Spec.TargetTotal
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
public import EthLib.Consensus.Proofs.Transition.ChainRoots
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
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryElectra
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
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.BuilderRequests
public import EthLib.Consensus.Transition.ForkBoundary
public import EthLib.Consensus.Transition.ParentPayload
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted
import all EthLib.Consensus.Proofs.Transition.Totality.RegistryElectra

/-!
# The requests of the execution layer do not fail

This file is a candidate for EthLib: it states and proves a fact about the spec alone.

EthLib proves what a request keeps once it succeeds.
This file proves that each request succeeds, from bounds on the state it runs on.
`RequestRoom` holds those bounds.
The churn lemmas of EthLib are private, hence the `import all`.

Source: `Upstream/RequestsTotal.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open Uint64

variable {preset : Preset} {fork : Fork} {config : Config}

/-- The bounds of a state under which a request of the execution layer does not fail.

`bound` covers the first epoch of a new exit, both queue ends and each exit epoch that is set. -/
structure RequestRoom (config : Config) (s : BeaconState preset fork) (electra : .pectra ≤ fork) (bound : Nat) :
    Prop where
  quotient : (if .glamsterdam ≤ fork then config.CHURN_LIMIT_QUOTIENT_GLOAS else config.CHURN_LIMIT_QUOTIENT) ≠ 0
  within : s.RegistryWithinLimit
  increment : 0 < preset.EFFECTIVE_BALANCE_INCREMENT
  minimum : preset.EFFECTIVE_BALANCE_INCREMENT ≤ config.MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA
  maximum : preset.EFFECTIVE_BALANCE_INCREMENT ≤ config.MAX_PER_EPOCH_ACTIVATION_EXIT_CHURN_LIMIT
  activation : preset.EFFECTIVE_BALANCE_INCREMENT ≤ preset.MIN_ACTIVATION_BALANCE
  matched : BalancesMatch s
  period : (getCurrentEpoch s).toNat + config.SHARD_COMMITTEE_PERIOD.toNat < 2 ^ 64
  first : (getCurrentEpoch s).toNat + 1 + preset.MAX_SEED_LOOKAHEAD.toNat ≤ bound
  exitQueue : (s.earliestExitEpoch electra).toNat ≤ bound
  consolidationQueue : (s.earliestConsolidationEpoch electra).toNat ≤ bound
  exits : ExitsBelow s bound
  carried : (s.exitBalanceToConsume electra).toNat + 3 * exitChurnCeiling config s < 2 ^ 64
  room : bound + exitCost preset s + config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY.toNat < 2 ^ 64 - 1

theorem RequestRoom.summed {s : BeaconState preset fork} {electra : .pectra ≤ fork} {bound : Nat}
    (facts : RequestRoom config s electra bound) : effectiveBalanceSum s < 2 ^ 64 := by
  have := facts.carried
  unfold exitChurnCeiling at this
  omega

/-- An append to a list that is not at its limit succeeds. -/
theorem appendWithinLimit_total {switch : Fork} {α : Type} {limit : Nat} (list : ForkList switch fork α limit none)
    (item : α) (room : list.data.size ≠ limit) : ∃ after, appendWithinLimit list item = .ok after := by
  unfold appendWithinLimit
  split
  · exact ⟨_, rfl⟩
  · rename_i full
    exact absurd (withinBound_forkLimit_none fun before => by have := list.size_le before; omega) full

/-- A computation that succeeds gives no error. -/
theorem ne_error_of_total {ε α : Type} {x : Except ε α} (total : ∃ a, x = .ok a) (e : ε) : x ≠ .error e := by
  obtain ⟨a, ok⟩ := total
  rw [ok]
  exact fun h => nomatch h

theorem liftAccessor_total {α : Type} {x : Except AccessorError α} (total : ∃ a, x = .ok a) :
    ∃ a, liftAccessor x = .ok a := by
  obtain ⟨a, ok⟩ := total
  exact ⟨a, liftAccessor_ok.mpr ok⟩

/-- The queued partial withdrawals of a validator sum without an error. -/
theorem getPendingBalanceToWithdraw_total {s : BeaconState preset fork} {electra : .pectra ≤ fork}
    (fits : PendingFits s electra) (index : ValidatorIndex) :
    ∃ owed, getPendingBalanceToWithdraw s electra index = .ok owed := by
  have bound := Nat.lt_of_le_of_lt (Nat.le_add_right _ _) (fits index)
  unfold pendingWithdrawalSum at bound
  exact ⟨UInt64.ofNatLT _ bound, getPendingBalanceToWithdraw_ok_iff.mpr ⟨bound, UInt64.toNat_ofNatLT ..⟩⟩

/-- A deposit request succeeds while the pending deposits are below their limit. -/
theorem processDepositRequest_total {s : BeaconState preset fork} {electra : .pectra ≤ fork}
    (request : DepositRequest)
    (room : (s.pendingDeposits electra).data.size < preset.PENDING_DEPOSITS_LIMIT.toNat) :
    ∃ t, processDepositRequest s electra request = .ok t := by
  have same : ((recordDepositRequestsStart s request.index).pendingDeposits electra) = s.pendingDeposits electra := by
    unfold recordDepositRequestsStart
    repeat' split
    all_goals rfl
  rw [← same] at room
  simp only [processDepositRequest, addPendingDeposit, liftAccessor, Except.mapError, bind, Except.bind, pure,
    Except.pure]
  split
  · rename_i heq
    split at heq
    · exact absurd ‹_› (ne_error_of_total (appendWithinLimit_total _ _ (Nat.ne_of_lt room)) _)
    · cases heq
  · exact ⟨_, rfl⟩

/-- The check on who may send a request succeeds for an epoch that leaves room for the committee period. -/
theorem canRequest_total {s : BeaconState preset fork} (validator : Validator)
    (period : (getCurrentEpoch s).toNat + config.SHARD_COMMITTEE_PERIOD.toNat < 2 ^ 64) :
    ∃ allowed, canRequestWithdrawal config s validator = .ok allowed := by
  unfold canRequestWithdrawal
  dsimp only
  split
  · exact ⟨_, rfl⟩
  · rename_i active
    simp only [Bool.or_eq_true, Bool.not_eq_true', bne_iff_ne, not_or, Bool.not_eq_false, isActiveValidator,
      Bool.and_eq_true, decide_eq_true_eq] at active
    have activated := UInt64.le_iff_toNat_le.mp active.1.1
    rw [addChecked_of_lt (by omega)]
    exact ⟨_, rfl⟩

/-- Before Gloas, the churn of consolidations succeeds and is at most the bound of the exit churn. -/
theorem getConsolidationChurnLimit_total {s : BeaconState preset fork} (before : fork < .glamsterdam)
    (quotient : config.CHURN_LIMIT_QUOTIENT ≠ 0) (within : s.RegistryWithinLimit)
    (summed : effectiveBalanceSum s < 2 ^ 64) (increment : 0 < preset.EFFECTIVE_BALANCE_INCREMENT)
    (minimum : preset.EFFECTIVE_BALANCE_INCREMENT ≤ config.MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA) :
    ∃ churn, getConsolidationChurnLimit config s = .ok churn ∧ churn.toNat ≤ exitChurnCeiling config s := by
  obtain ⟨total, totalOk, -, totalLe⟩ := getTotalActiveBalance_exists_ok within summed
  have totalLe : total.toNat ≤ preset.EFFECTIVE_BALANCE_INCREMENT.toNat + effectiveBalanceSum s := by
    rcases totalLe with rfl | le <;> omega
  have rounded := roundToIncrement_eq (preset := preset) (fun zero => absurd increment (by rw [zero]; decide))
    (max config.MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA (total / config.CHURN_LIMIT_QUOTIENT))
  obtain ⟨-, upper⟩ := roundToIncrement_share_bounds minimum rounded
  have notGloas : ¬ Fork.glamsterdam ≤ fork := Nat.not_le.mpr before
  refine ⟨_, by simp only [getConsolidationChurnLimit, notGloas, ↓reduceIte, getActivationExitChurnLimit,
    getBalanceChurnLimit, totalOk, liftArith, divChecked, quotient, ↓reduceIte, rounded, Except.mapError, bind, Except.bind, pure,
    Except.pure]; rfl, ?_⟩
  unfold exitChurnCeiling
  generalize max config.MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA (total / config.CHURN_LIMIT_QUOTIENT) -
    max config.MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA (total / config.CHURN_LIMIT_QUOTIENT) %
      preset.EFFECTIVE_BALANCE_INCREMENT = churn at upper ⊢
  have least : min config.MAX_PER_EPOCH_ACTIVATION_EXIT_CHURN_LIMIT churn ≤ churn :=
    UInt64.le_iff_toNat_le.mpr (by rw [UInt64.toNat_min]; omega)
  rw [UInt64.toNat_sub_of_le _ _ least]
  omega

/-- The churn of exits succeeds within the registry limit, between one increment and its bound. -/
theorem exitChurnLimitAtFork_total {s : BeaconState preset fork}
    (quotient : (if .glamsterdam ≤ fork then config.CHURN_LIMIT_QUOTIENT_GLOAS else config.CHURN_LIMIT_QUOTIENT) ≠ 0)
    (within : s.RegistryWithinLimit) (summed : effectiveBalanceSum s < 2 ^ 64)
    (increment : 0 < preset.EFFECTIVE_BALANCE_INCREMENT)
    (minimum : preset.EFFECTIVE_BALANCE_INCREMENT ≤ config.MIN_PER_EPOCH_CHURN_LIMIT_ELECTRA)
    (maximum : preset.EFFECTIVE_BALANCE_INCREMENT ≤ config.MAX_PER_EPOCH_ACTIVATION_EXIT_CHURN_LIMIT) :
    ∃ churn, exitChurnLimitAtFork config s = .ok churn ∧ preset.EFFECTIVE_BALANCE_INCREMENT.toNat ≤ churn.toNat ∧
      churn.toNat ≤ exitChurnCeiling config s := by
  obtain ⟨total, totalOk, -, totalLe⟩ := getTotalActiveBalance_exists_ok within summed
  have totalLe : total.toNat ≤ preset.EFFECTIVE_BALANCE_INCREMENT.toNat + effectiveBalanceSum s := by
    rcases totalLe with rfl | le <;> omega
  have rounded (share : Gwei) := roundToIncrement_eq (preset := preset)
    (fun zero => absurd increment (by rw [zero]; decide)) share
  unfold exitChurnLimitAtFork exitChurnCeiling
  by_cases gloas : Fork.glamsterdam ≤ fork <;> simp only [gloas, ↓reduceIte] at quotient ⊢
  · obtain ⟨lower, upper⟩ := roundToIncrement_share_bounds minimum (rounded _) (total := total)
      (quotient := config.CHURN_LIMIT_QUOTIENT_GLOAS)
    exact ⟨_, getExitChurnLimit_ok_iff.mpr ⟨total, totalOk, quotient, rounded _⟩, lower, by omega⟩
  · obtain ⟨lower, upper⟩ := roundToIncrement_share_bounds minimum (rounded _) (total := total)
      (quotient := config.CHURN_LIMIT_QUOTIENT)
    refine ⟨_, bind_ok_iff.mpr ⟨_, getBalanceChurnLimit_ok_iff.mpr ⟨total, totalOk, quotient, rounded _⟩, rfl⟩, ?_⟩
    have := UInt64.le_iff_toNat_le.mp maximum
    rw [UInt64.toNat_min]
    omega

/-- The epochs that a queue adds for the amount `x`, with the churn `a` available and `C` for each epoch. -/
theorem queue_room {x a C : Nat} (small : a < 2 ^ 64) (room : x + C ≤ 2 ^ 64) :
    (if x ≤ a then 0 else (x - a - 1) / C + 1) ≤ x / C + 1 ∧
      a + (if x ≤ a then 0 else (x - a - 1) / C + 1) * C < 2 ^ 64 := by
  split
  · exact ⟨Nat.zero_le _, by omega⟩
  · have := Nat.div_le_div_right (c := C) (show x - a - 1 ≤ x by omega)
    have := Nat.div_mul_le_self (x - a - 1) C
    rw [Nat.add_mul, Nat.one_mul]
    constructor <;> omega

/-- A queue of churn places an amount, within a bound on its epochs.

The bound covers the end of the queue and the first epoch. -/
theorem churnQueue_total {earliest first churn left amount : UInt64} {bound increment : Nat}
    (positive : 0 < increment) (least : increment ≤ churn.toNat) (earliestLe : earliest.toNat ≤ bound)
    (firstLe : first.toNat ≤ bound) (room : bound + (amount.toNat / increment + 1) < 2 ^ 64)
    (churnRoom : amount.toNat + churn.toNat ≤ 2 ^ 64) :
    ∃ epoch rest, placeInChurnQueue ⟨earliest, left⟩ first churn amount = .ok ⟨epoch, rest⟩ ∧
      epoch.toNat ≤ bound + (amount.toNat / increment + 1) := by
  have shares : amount.toNat / churn.toNat ≤ amount.toNat / increment := Nat.div_le_div_left least positive
  have openLe : (max earliest first).toNat ≤ bound := by
    rw [UInt64.toNat_max]
    omega
  have nonzero : churn ≠ 0 := fun zero => by rw [zero, UInt64.toNat_zero] at least; omega
  have added := queue_room (UInt64.toNat_lt (if earliest < max earliest first then churn else left)) churnRoom
  obtain ⟨epoch, rest, queueOk, -⟩ := placeInChurnQueue_eq_ok (earliest := earliest) (first := first) (churn := churn)
    (left := left) (amount := amount) (.inl nonzero) (by omega) added.2
  refine ⟨epoch, rest, queueOk, ?_⟩
  obtain ⟨placed, spent, last⟩ := placeInChurnQueue_spend queueOk
  have placed := UInt64.le_iff_toNat_le.mp placed
  have := Nat.zero_le (amount.toNat / increment)
  rcases last with same | below
  · rw [same]
    omega
  · have epochs := epochs_le_div_add_one (epochs := epoch.toNat - (max earliest first).toNat)
      (amount := amount.toNat) positive least (by omega) below
    omega

/-- The first epoch of a new exit, below a bound that fits. -/
theorem computeActivationExitEpoch_total {epoch : Epoch} {bound : Nat}
    (first : epoch.toNat + 1 + preset.MAX_SEED_LOOKAHEAD.toNat ≤ bound) (fits : bound < 2 ^ 64) :
    ∃ result, computeActivationExitEpoch preset epoch = .ok result ∧ result.toNat ≤ bound := by
  have value : (epoch.toNat + 1 + preset.MAX_SEED_LOOKAHEAD.toNat).toUInt64.toNat =
      epoch.toNat + 1 + preset.MAX_SEED_LOOKAHEAD.toNat := by
    change (_ % 2 ^ 64) = _
    exact Nat.mod_eq_of_lt (by omega)
  exact ⟨_, computeActivationExitEpoch_ok_iff.mpr ⟨by omega, value⟩, by omega⟩

/-- The exit churn takes an amount, when the epochs and the churn leave room for it. -/
theorem computeExitEpochAndUpdateChurn_total {s : BeaconState preset fork} {electra : .pectra ≤ fork} {bound : Nat}
    (facts : RequestRoom config s electra bound) (amount : Gwei)
    (churnRoom : amount.toNat + exitChurnCeiling config s ≤ 2 ^ 64)
    (room : bound + (amount.toNat / preset.EFFECTIVE_BALANCE_INCREMENT.toNat + 1) < 2 ^ 64) :
    ∃ epoch left, computeExitEpochAndUpdateChurn config s electra amount =
        .ok ({ s with exitBalanceToConsume := fun _ => left, earliestExitEpoch := fun _ => epoch }, epoch) ∧
      epoch.toNat ≤ bound + (amount.toNat / preset.EFFECTIVE_BALANCE_INCREMENT.toNat + 1) := by
  obtain ⟨churn, churnOk, churnLower, churnUpper⟩ := exitChurnLimitAtFork_total (config := config) facts.quotient
    facts.within facts.summed facts.increment facts.minimum facts.maximum
  have := Nat.zero_le (amount.toNat / preset.EFFECTIVE_BALANCE_INCREMENT.toNat)
  obtain ⟨firstEpoch, firstOk, firstLe⟩ := computeActivationExitEpoch_total facts.first (by omega)
  obtain ⟨epoch, left, queueOk, epochLe⟩ := churnQueue_total (earliest := s.earliestExitEpoch electra)
    (first := firstEpoch) (churn := churn) (left := s.exitBalanceToConsume electra) (amount := amount)
    (UInt64.lt_iff_toNat_lt.mp facts.increment) churnLower facts.exitQueue firstLe room (by omega)
  exact ⟨epoch, left, computeExitEpochAndUpdateChurn_eq_result
    { firstEpoch, firstEpochOk := firstOk, perEpochChurn := churn, perEpochChurnOk := churnOk, epoch, left,
      placed := queueOk }, epochLe⟩

/-- The churn of consolidations takes an amount, when the epochs and the churn leave room for it.

The churn is above the activation balance, which a consolidation request checks. -/
theorem computeConsolidationEpochAndUpdateChurn_total {s : BeaconState preset fork} {electra : .pectra ≤ fork}
    {bound : Nat} (facts : RequestRoom config s electra bound) (amount : Gwei) {churn : Gwei}
    (churnOk : getConsolidationChurnLimit config s = .ok churn) (above : preset.MIN_ACTIVATION_BALANCE < churn)
    (churnRoom : amount.toNat + churn.toNat ≤ 2 ^ 64)
    (room : bound + (amount.toNat / preset.EFFECTIVE_BALANCE_INCREMENT.toNat + 1) < 2 ^ 64) :
    ∃ epoch left, computeConsolidationEpochAndUpdateChurn config s electra amount = .ok
        ({ s with consolidationBalanceToConsume := fun _ => left, earliestConsolidationEpoch := fun _ => epoch },
          epoch) ∧
      epoch.toNat ≤ bound + (amount.toNat / preset.EFFECTIVE_BALANCE_INCREMENT.toNat + 1) := by
  have least : preset.EFFECTIVE_BALANCE_INCREMENT.toNat ≤ churn.toNat := by
    have := UInt64.le_iff_toNat_le.mp facts.activation
    have := UInt64.lt_iff_toNat_lt.mp above
    omega
  have := Nat.zero_le (amount.toNat / preset.EFFECTIVE_BALANCE_INCREMENT.toNat)
  obtain ⟨firstEpoch, firstOk, firstLe⟩ := computeActivationExitEpoch_total facts.first (by omega)
  obtain ⟨epoch, left, queueOk, epochLe⟩ := churnQueue_total (earliest := s.earliestConsolidationEpoch electra)
    (first := firstEpoch) (churn := churn) (left := s.consolidationBalanceToConsume electra) (amount := amount)
    (UInt64.lt_iff_toNat_lt.mp facts.increment) least facts.consolidationQueue firstLe room churnRoom
  exact ⟨epoch, left, computeConsolidationEpochAndUpdateChurn_eq_result
    { firstEpoch, firstEpochOk := firstOk, perEpochChurn := churn, perEpochChurnOk := churnOk, epoch, left,
      placed := queueOk }, epochLe⟩

/-- A partial withdrawal succeeds for a validator of the registry, while the queue is not at its limit.

`cap` bounds each balance. -/
theorem requestPartialWithdrawal_total {s : BeaconState preset fork} {electra : .pectra ≤ fork} {bound cap : Nat}
    (facts : RequestRoom config s electra bound) (pending : PendingFits s electra) {index : ValidatorIndex}
    (inside : index.toNat < s.validators.data.size) (validator : Validator) (amount : Gwei) {owed : Gwei}
    (owedOk : getPendingBalanceToWithdraw s electra index = .ok owed)
    (notFull : (s.pendingPartialWithdrawals electra).data.size ≠ preset.PENDING_PARTIAL_WITHDRAWALS_LIMIT.toNat)
    (capped : ∀ balance ∈ s.balances.data, balance.toNat ≤ cap)
    (churnRoom : cap + exitChurnCeiling config s ≤ 2 ^ 64)
    (room : bound + (cap / preset.EFFECTIVE_BALANCE_INCREMENT.toNat + 1) +
      config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY.toNat < 2 ^ 64) :
    ∃ t, requestPartialWithdrawal config s electra index validator amount owed = .ok t := by
  have balanceInside : index.toNat < s.balances.data.size := facts.matched ▸ inside
  have balanceOk : getBalance s index = .ok s.balances.data[index.toNat] :=
    getBalance_eq_ok_iff.mpr (Array.getElem?_eq_getElem balanceInside)
  have balanceLe := capped _ (Array.getElem_mem balanceInside)
  generalize s.balances.data[index.toNat] = balance at balanceOk balanceLe
  have owedEq := (getPendingBalanceToWithdraw_ok_iff.mp owedOk).2
  have fits := pending index
  unfold pendingWithdrawalSum at fits
  have keptOk : addChecked preset.MIN_ACTIVATION_BALANCE owed = .ok (preset.MIN_ACTIVATION_BALANCE + owed) :=
    addChecked_of_lt (by omega)
  simp only [requestPartialWithdrawal, balanceOk, keptOk, liftAccessor, liftArith, Except.mapError, bind,
    Except.bind, pure, Except.pure]
  split
  · rename_i allowed
    simp only [Bool.and_eq_true, decide_eq_true_eq] at allowed
    have below := UInt64.lt_iff_toNat_lt.mp allowed.2
    have sub := UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr (Nat.le_of_lt below))
    have least : ((balance - (preset.MIN_ACTIVATION_BALANCE + owed)) ⊓ amount).toNat ≤ cap := by
      rw [UInt64.toNat_min]
      omega
    generalize (balance - (preset.MIN_ACTIVATION_BALANCE + owed)) ⊓ amount = toWithdraw at least ⊢
    have shares := Nat.div_le_div_right (c := preset.EFFECTIVE_BALANCE_INCREMENT.toNat) least
    obtain ⟨epoch, left, churned, epochLe⟩ := computeExitEpochAndUpdateChurn_total facts toWithdraw (by omega)
      (by omega)
    have delayed : addChecked epoch config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY =
        .ok (epoch + config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY) := addChecked_of_lt (by omega)
    simp only [churned, delayed]
    split
    · rename_i heq
      split at heq
      · exact absurd ‹_› (ne_error_of_total (appendWithinLimit_total _ _ notFull) _)
      · cases heq
    · exact ⟨_, rfl⟩
  · exact ⟨_, rfl⟩

/-- A withdrawal request succeeds.

`cap` bounds each balance, and so the amount of a partial withdrawal. -/
theorem processWithdrawalRequest_total {s : BeaconState preset fork} {electra : .pectra ≤ fork} {bound cap : Nat}
    (facts : RequestRoom config s electra bound) (pending : PendingFits s electra) (request : WithdrawalRequest)
    (capped : ∀ balance ∈ s.balances.data, balance.toNat ≤ cap)
    (churnRoom : cap + exitChurnCeiling config s ≤ 2 ^ 64)
    (room : bound + (cap / preset.EFFECTIVE_BALANCE_INCREMENT.toNat + 1) +
      config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY.toNat < 2 ^ 64) :
    ∃ t, processWithdrawalRequest config s electra request = .ok t := by
  unfold processWithdrawalRequest
  simp only [bind, Except.bind, pure, Except.pure]
  split
  · exact ⟨_, rfl⟩
  rename_i notFull
  split
  · rename_i position located
    have fitsWord : position.val < 2 ^ 64 :=
      Nat.lt_of_lt_of_le position.isLt (Nat.le_trans facts.within (Nat.le_of_lt (UInt64.toNat_lt _)))
    have indexOk : liftAccessor (liftArith (ofNatChecked position.val)) = .ok (UInt64.ofNatLT position.val fitsWord) :=
      liftAccessor_ok.mpr (mapError_ok_iff.mpr (ofNatChecked_ok_iff.mpr ⟨fitsWord, UInt64.toNat_ofNatLT ..⟩))
    have inside : (UInt64.ofNatLT position.val fitsWord).toNat < s.validators.data.size := by
      rw [UInt64.toNat_ofNatLT]
      exact position.isLt
    simp only [indexOk]
    generalize UInt64.ofNatLT position.val fitsWord = index at inside ⊢
    split
    · obtain ⟨allowed, allowedOk⟩ := canRequest_total (config := config) s.validators.data[position] facts.period
      simp only [allowedOk]
      split
      · obtain ⟨owed, owedOk⟩ := getPendingBalanceToWithdraw_total pending index
        simp only [liftAccessor_ok.mpr owedOk]
        split
        · split
          · obtain ⟨exited, exitedOk⟩ := initiateValidatorExit_total_of_electra electra facts.quotient facts.within
              facts.summed facts.increment facts.minimum facts.maximum inside facts.first facts.exitQueue
              facts.exits facts.carried facts.room
            exact ⟨exited, liftAccessor_ok.mpr exitedOk⟩
          · exact ⟨_, rfl⟩
        · rename_i partialAmount
          refine requestPartialWithdrawal_total facts pending inside _ _ owedOk (fun full => notFull ?_) capped churnRoom
            room
          simp only [full, beq_self_eq_true, Bool.true_and, Bool.not_eq_true']
          simpa using partialAmount
      · exact ⟨_, rfl⟩
    · exact ⟨_, rfl⟩
  · exact ⟨_, rfl⟩

theorem setValidator_of_lt {s : BeaconState preset fork} {index : ValidatorIndex} (validator : Validator)
    (inside : index.toNat < s.validators.data.size) :
    s.setValidator index validator = .ok (s.putValidator index.toNat inside validator) := by
  simp only [BeaconState.setValidator, inside, ↓reduceDIte]

theorem setBalance_of_lt {s : BeaconState preset fork} {index : ValidatorIndex} (balance : Gwei)
    (inside : index.toNat < s.balances.data.size) :
    s.setBalance index balance = .ok (s.putBalance index.toNat inside balance) := by
  simp only [BeaconState.setBalance, inside, ↓reduceDIte]

/-- Queueing the excess balance of a validator succeeds while the pending deposits are below their limit. -/
theorem queueExcessActiveBalance_total {s : BeaconState preset fork} {electra : .pectra ≤ fork}
    {index : ValidatorIndex} (inside : index.toNat < s.validators.data.size) (matched : BalancesMatch s)
    (room : (s.pendingDeposits electra).data.size < preset.PENDING_DEPOSITS_LIMIT.toNat) :
    ∃ t, queueExcessActiveBalance s electra index = .ok t := by
  have balanceInside : index.toNat < s.balances.data.size := matched ▸ inside
  have balanceOk := getBalance_eq_ok_iff.mpr (Array.getElem?_eq_getElem balanceInside)
  have validatorOk := getValidator_eq_ok_iff.mpr (Array.getElem?_eq_getElem inside)
  simp only [queueExcessActiveBalance, balanceOk, validatorOk, setBalance_of_lt _ balanceInside, bind, Except.bind,
    pure, Except.pure]
  split
  · split
    · exact absurd ‹_› (ne_error_of_total (appendWithinLimit_total _ _ (Nat.ne_of_lt room)) _)
    · exact ⟨_, rfl⟩
  · exact ⟨_, rfl⟩

/-- A switch to compounding credentials succeeds while the pending deposits are below their limit. -/
theorem switchToCompoundingValidator_total {s : BeaconState preset fork} {electra : .pectra ≤ fork}
    {index : ValidatorIndex} (inside : index.toNat < s.validators.data.size) (matched : BalancesMatch s)
    (room : (s.pendingDeposits electra).data.size < preset.PENDING_DEPOSITS_LIMIT.toNat) :
    ∃ t, switchToCompoundingValidator s electra index = .ok t := by
  have validatorOk := getValidator_eq_ok_iff.mpr (Array.getElem?_eq_getElem inside)
  simp only [switchToCompoundingValidator, validatorOk, setValidator_of_lt _ inside, bind, Except.bind]
  have sizes := sameSizes_setValidator (setValidator_of_lt (s := s) (index := index)
    { s.validators.data[index.toNat] with withdrawalCredentials :=
        s.validators.data[index.toNat].withdrawalCredentials.set 0 COMPOUNDING_WITHDRAWAL_PREFIX[0] } inside)
  exact queueExcessActiveBalance_total (by rw [sizes.1]; exact inside)
    (by unfold BalancesMatch at matched ⊢; rw [sizes.1, sizes.2]; exact matched) room

/-- Queueing a consolidation succeeds for a source that has not started to exit.

The churn of consolidations is above the activation balance, and the queue is not at its limit. -/
theorem queueConsolidation_total {s : BeaconState preset fork} {electra : .pectra ≤ fork} {bound : Nat}
    (facts : RequestRoom config s electra bound) {sourceIndex : ValidatorIndex}
    (inside : sourceIndex.toNat < s.validators.data.size) {source : Validator}
    (member : source ∈ s.validators.data) (stays : source.exitEpoch = FAR_FUTURE_EPOCH)
    (targetIndex : ValidatorIndex) {churn : Gwei} (churnOk : getConsolidationChurnLimit config s = .ok churn)
    (above : preset.MIN_ACTIVATION_BALANCE < churn) (churnLe : churn.toNat ≤ exitChurnCeiling config s)
    (notFull : (s.pendingConsolidations electra).data.size ≠ preset.PENDING_CONSOLIDATIONS_LIMIT.toNat) :
    ∃ t, queueConsolidation config s electra sourceIndex source targetIndex = .ok t := by
  have cost : source.effectiveBalance.toNat / preset.EFFECTIVE_BALANCE_INCREMENT.toNat + 1 ≤ exitCost preset s := by
    unfold exitCost
    exact List.le_sum_of_mem (List.mem_map.mpr ⟨source, List.mem_filter.mpr
      ⟨Array.mem_toList_iff.mpr member, by simpa using stays⟩, rfl⟩)
  have sumLe := effectiveBalance_le_effectiveBalanceSum member
  have ceiling : effectiveBalanceSum s ≤ exitChurnCeiling config s := by
    unfold exitChurnCeiling
    omega
  have carried := facts.carried
  have room := facts.room
  obtain ⟨epoch, left, churned, epochLe⟩ := computeConsolidationEpochAndUpdateChurn_total facts
    source.effectiveBalance churnOk above (by omega) (by omega)
  have delayed : addChecked epoch config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY =
      .ok (epoch + config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY) := addChecked_of_lt (by omega)
  generalize ({ s with consolidationBalanceToConsume := fun _ => left, earliestConsolidationEpoch := fun _ => epoch } :
    BeaconState preset fork) = churnedState at churned
  obtain ⟨validators, queue⟩ : churnedState.validators = s.validators ∧
      churnedState.pendingConsolidations = s.pendingConsolidations := by
    have result := (computeConsolidationEpochAndUpdateChurn_steps churned).choose_spec
    rw [Prod.mk.injEq] at result
    rw [result.1]
    exact ⟨rfl, rfl⟩
  have insideChurned : sourceIndex.toNat < churnedState.validators.data.size := by
    rw [validators]
    exact inside
  have notFullChurned : (churnedState.pendingConsolidations electra).data.size ≠
      preset.PENDING_CONSOLIDATIONS_LIMIT.toNat := by
    rw [queue]
    exact notFull
  simp only [queueConsolidation, churned, delayed, setValidator_of_lt _ insideChurned, liftAccessor, liftArith,
    Except.mapError, bind, Except.bind, pure, Except.pure]
  split
  · rename_i heq
    split at heq
    · exact absurd ‹_› (ne_error_of_total (appendWithinLimit_total _ _ notFullChurned) _)
    · cases heq
  · exact ⟨_, rfl⟩

/-- A consolidation request succeeds before Gloas, while the pending deposits are below their limit. -/
theorem processConsolidationRequest_total {s : BeaconState preset fork} {electra : .pectra ≤ fork} {bound : Nat}
    (facts : RequestRoom config s electra bound) (pending : PendingFits s electra) (before : fork < .glamsterdam)
    (request : ConsolidationRequest)
    (room : (s.pendingDeposits electra).data.size < preset.PENDING_DEPOSITS_LIMIT.toNat) :
    ∃ t, processConsolidationRequest config s electra request = .ok t := by
  unfold processConsolidationRequest
  simp only [bind, Except.bind, pure, Except.pure]
  have fitsWord (position : Fin s.validators.data.size) : position.val < 2 ^ 64 :=
    Nat.lt_of_lt_of_le position.isLt (Nat.le_trans facts.within (Nat.le_of_lt (UInt64.toNat_lt _)))
  have indexOk (position : Fin s.validators.data.size) :
      liftAccessor (liftArith (ofNatChecked position.val)) = .ok (UInt64.ofNatLT position.val (fitsWord position)) :=
    liftAccessor_ok.mpr (mapError_ok_iff.mpr (ofNatChecked_ok_iff.mpr ⟨fitsWord position, UInt64.toNat_ofNatLT ..⟩))
  have inside (position : Fin s.validators.data.size) :
      (UInt64.ofNatLT position.val (fitsWord position)).toNat < s.validators.data.size := by
    rw [UInt64.toNat_ofNatLT]
    exact position.isLt
  simp only [indexOk]
  split
  · split
    · split
      · obtain ⟨t, ok⟩ := switchToCompoundingValidator_total (electra := electra) (inside _) facts.matched room
        exact ⟨t, liftAccessor_ok.mpr ok⟩
      · exact ⟨_, rfl⟩
    · exact ⟨_, rfl⟩
  split
  · exact ⟨_, rfl⟩
  rename_i notFull
  have notGloas : ¬ Fork.glamsterdam ≤ fork := Nat.not_le.mpr before
  have quotient := facts.quotient
  simp only [notGloas, ↓reduceIte] at quotient
  obtain ⟨churn, churnOk, churnLe⟩ := getConsolidationChurnLimit_total (config := config) before quotient
    facts.within facts.summed facts.increment facts.minimum
  simp only [liftAccessor_ok.mpr churnOk]
  split
  · exact ⟨_, rfl⟩
  rename_i above
  repeat' split
  all_goals try exact ⟨_, rfl⟩
  · have active := ‹(isActiveValidator _ (getCurrentEpoch s) && isActiveValidator _ (getCurrentEpoch s)) = true›
    simp only [Bool.and_eq_true, isActiveValidator, decide_eq_true_eq] at active
    have activated := UInt64.le_iff_toNat_le.mp active.1.1
    have period := facts.period
    exact absurd ‹liftAccessor (liftArith (addChecked _ _)) = .error _›
      (ne_error_of_total ⟨_, liftAccessor_ok.mpr (mapError_ok_iff.mpr (addChecked_of_lt (by omega)))⟩ _)
  · exact absurd ‹liftAccessor (getPendingBalanceToWithdraw s electra _) = .error _›
      (ne_error_of_total (liftAccessor_total (getPendingBalanceToWithdraw_total pending _)) _)
  · have stays := ‹(_ == FAR_FUTURE_EPOCH && _ == FAR_FUTURE_EPOCH) = true›
    simp only [Bool.and_eq_true, beq_iff_eq] at stays
    exact queueConsolidation_total facts (inside _) (Array.getElem_mem _) stays.1 _ churnOk
      (UInt64.lt_iff_toNat_lt.mpr (Nat.lt_of_not_le (mt UInt64.le_iff_toNat_le.mpr above))) churnLe
      (by simpa using notFull)

/-- The deposit requests of a list succeed while the queue of pending deposits has room for each.

Each request adds one pending deposit. -/
theorem depositRequests_total {electra : .pectra ≤ fork} (requests : List DepositRequest) :
    ∀ {s : BeaconState preset fork},
      (s.pendingDeposits electra).data.size + requests.length ≤ preset.PENDING_DEPOSITS_LIMIT.toNat →
      ∃ t, requests.foldlM (processDepositRequest · electra ·) s = .ok t ∧
        (t.pendingDeposits electra).data.size = (s.pendingDeposits electra).data.size + requests.length := by
  induction requests with
  | nil => exact fun _ => ⟨_, rfl, rfl⟩
  | cons request rest ih =>
    intro s room
    rw [List.length_cons] at room
    obtain ⟨middle, ok⟩ := processDepositRequest_total (s := s) (electra := electra) request (by omega)
    have pushed := (depositRequest_ok ok).1
    obtain ⟨t, folded, size⟩ := ih (s := middle) (by rw [pushed, Array.size_push]; omega)
    refine ⟨t, ?_, ?_⟩
    · simp only [List.foldlM_cons, ok, bind, Except.bind]
      exact folded
    · rw [size, pushed, Array.size_push, List.length_cons]
      omega

end LeanLh.Spec
