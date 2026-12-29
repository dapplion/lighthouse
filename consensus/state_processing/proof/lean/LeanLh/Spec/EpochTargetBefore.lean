module

public import LeanLh.Spec.EffectiveBalance
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.EpochNeedsBefore
public import LeanLh.Spec.EpochStages
public import LeanLh.Spec.KeysValid
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.ProcessEpoch
public import LeanLh.Spec.ProcessSlots
public import LeanLh.Spec.ProposerLookahead
public import LeanLh.Spec.Rewards
public import LeanLh.Spec.TargetTotal
public import LeanLh.Spec.Upgrade
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Participation
public import EthLib.Consensus.Proofs.Shuffle
public import EthLib.Consensus.Proofs.ShufflePermutation
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.BalanceNotRaised
public import EthLib.Consensus.Proofs.Transition.Block
public import EthLib.Consensus.Proofs.Transition.BuilderPayments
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
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.Requests
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.SlashingsHistory
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.Totality.Bound
public import EthLib.Consensus.Proofs.Transition.Totality.ChainBlock
public import EthLib.Consensus.Proofs.Transition.Totality.EpochBounds
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.PendingDeposits
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoad
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proofs.Transition.Totality.Shape
public import EthLib.Consensus.Proofs.Transition.Totality.Supply
public import EthLib.Consensus.Proofs.Transition.Upgrade
public import EthLib.Consensus.Proofs.Transition.ValidatorCaps
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.ForkBoundary
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# `EpochNeeds`, from the state before the epoch

`EpochStart` is what the epoch needs of the state it starts from.
`EpochNeeds.of_start` gives from it the conditions of each stage inside the epoch.
`UpgradeNeeds.of_start` does the same for the upgrade to Gloas.

Source: `Refines/EpochTargetBefore.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

variable {fork : Fork} {config : Config} {s a b c : BeaconState Preset.mainnet fork}

/-- Each validator of the first state keeps its slashed flag in the second. -/
def SlashedKept (a b : BeaconState Preset.mainnet fork) : Prop :=
  ∀ (i : Nat) (x : Validator), a.validators.data[i]? = some x →
    ∃ y : Validator, b.validators.data[i]? = some y ∧ y.slashed = x.slashed

/-- Flags that match the registry still match it, and each validator of the first state keeps its flags. -/
def FlagsKept (a b : BeaconState Preset.mainnet fork) : Prop :=
  ∀ altair : .altair ≤ fork, (a.currentEpochParticipation altair).data.size = a.validators.data.size →
    (b.currentEpochParticipation altair).data.size = b.validators.data.size ∧
      ∀ i < a.validators.data.size,
        (b.currentEpochParticipation altair).data.getD i 0 = (a.currentEpochParticipation altair).data.getD i 0

theorem FlagsKept.trans (one : FlagsKept a b) (two : FlagsKept b c)
    (grows : a.validators.data.size ≤ b.validators.data.size) : FlagsKept a c := fun altair matched =>
  have first := one altair matched
  have second := two altair first.1
  ⟨second.1, fun i inside => (second.2 i (Nat.lt_of_lt_of_le inside grows)).trans (first.2 i inside)⟩

theorem kept_of_same (validators : b.validators = a.validators)
    (current : b.currentEpochParticipation = a.currentEpochParticipation) : SlashedKept a b ∧ FlagsKept a b :=
  ⟨fun i x found => ⟨x, by rw [validators]; exact found, rfl⟩,
    fun altair matched => ⟨by rw [current, validators]; exact matched, fun i _ => by rw [current]⟩⟩

/-- What the target weight reads of each validator stays as it is. -/
def TargetKept (a b : BeaconState Preset.mainnet fork) : Prop :=
  TotalKept a b ∧ SlashedKept a b ∧ FlagsKept a b

theorem TargetKept.refl (a : BeaconState Preset.mainnet fork) : TargetKept a a :=
  ⟨TotalKept.refl a, (kept_of_same rfl rfl).1, (kept_of_same rfl rfl).2⟩

theorem TargetKept.trans (one : TargetKept a b) (two : TargetKept b c) : TargetKept a c :=
  ⟨one.1.trans two.1, fun i x found => by
      obtain ⟨y, foundY, sameY⟩ := one.2.1 i x found
      obtain ⟨z, foundZ, sameZ⟩ := two.2.1 i y foundY
      exact ⟨z, foundZ, sameZ.trans sameY⟩,
    one.2.2.trans two.2.2 one.1.2.1⟩

theorem flagsKept_addValidatorToRegistry {pubkey : Cryptography.Bls.BLSPubkey} {credentials : Bytes32} {amount : Gwei}
    (computed : addValidatorToRegistry a pubkey credentials amount = .ok b) : FlagsKept a b := by
  intro altair matched
  have pushed := addValidatorToRegistry_validators_eq_push computed
  unfold addValidatorToRegistry at computed
  simp only [altair, ↓reduceDIte, addValidatorToRegistryAltair, liftAccessor_ok, bind_ok_iff, pure, Except.pure,
    Except.ok.injEq] at computed
  obtain ⟨index, indexOk, _, _, _, _, _, _, current, currentOk, _, _, rfl⟩ := computed
  have atEnd : index.toNat = (a.currentEpochParticipation altair).data.size := by
    rw [(getIndexForNewValidator_ok_iff.mp indexOk).2, matched]
  simp only [setOrAppendList, atEnd, ↓reduceIte, appendWithinLimit] at currentOk
  split at currentOk
  · cases currentOk
    refine ⟨?_, fun i inside => ?_⟩
    · rw [pushed]
      simp [matched]
    · have inside' : i < (a.currentEpochParticipation altair).data.size := matched ▸ inside
      show ((a.currentEpochParticipation altair).data.push 0).getD i 0 = _
      have longer : i < ((a.currentEpochParticipation altair).data.push 0).size := by
        rw [Array.size_push]
        exact Nat.lt_succ_of_lt inside'
      simp only [Array.getD, inside', longer, ↓reduceDIte]
      exact Array.getElem_push_lt inside'
  · cases currentOk

/-- The pending deposits keep the flags of each validator, and give a new validator no flag. -/
theorem flagsKept_processPendingDeposits {electra : .pectra ≤ fork}
    (computed : processPendingDeposits config SignatureChecks.bls a electra = .ok b) : FlagsKept a b :=
  (processPendingDeposits_of
    (fun a b : BeaconState Preset.mainnet fork => a.validators.data.size ≤ b.validators.data.size ∧ FlagsKept a b)
    (fun a => ⟨Nat.le_refl _, (kept_of_same rfl rfl).2⟩)
    (fun one two => ⟨Nat.le_trans one.1 two.1, one.2.trans two.2 one.1⟩)
    (fun {a b _} step => by
      rcases applyPendingDeposit_cases step with rfl | ⟨_, raised⟩ | ⟨_, added⟩
      · exact ⟨Nat.le_refl _, (kept_of_same rfl rfl).2⟩
      · have validators : b.validators = a.validators := by rw [increaseBalance_frame raised]
        have current : b.currentEpochParticipation = a.currentEpochParticipation := by
          rw [increaseBalance_frame raised]
        exact ⟨by rw [validators], (kept_of_same validators current).2⟩
      · exact ⟨by rw [addValidatorToRegistry_validators_eq_push added]; simp,
          flagsKept_addValidatorToRegistry added⟩)
    (fun _ _ _ => ⟨Nat.le_refl _, (kept_of_same rfl rfl).2⟩) computed).2

/-- Each stage before the effective balance updates keeps what the target weight reads. -/
theorem targetKept_edge {k : EpochStage} (member : k ∈ EpochStage.stagesBefore .effectiveBalances)
    (edge : EpochStage.Edge config SignatureChecks.bls k a b) : TargetKept a b := by
  refine ⟨totalKept_edge member edge, ?_⟩
  cases k <;> simp only [EpochStage.Edge] at edge
  case justification =>
    have same := processJustificationAndFinalization_eq edge
    exact kept_of_same (by rw [same]) (by rw [same])
  case inactivity =>
    split at edge
    · have same := processInactivityUpdates_frame edge
      exact kept_of_same (by rw [same]) (by rw [same])
    · exact edge ▸ kept_of_same rfl rfl
  case rewards =>
    have same := processRewardsAndPenalties_frame edge
    exact kept_of_same (by rw [same]) (by rw [same])
  case registry =>
    have fields := processRegistryUpdates_fields edge
    have sizes := sameSizes_processRegistryUpdates edge
    refine ⟨fun i x found => ?_, fun altair matched => ⟨?_, fun i _ => by rw [fields.2.2.1]⟩⟩
    · obtain ⟨y, foundY, same⟩ := (processRegistryUpdates_kept edge).1 i x found
      exact ⟨y, foundY, same.2.2.2⟩
    · rw [fields.2.2.1, sizes.1]
      exact matched
  case slashings =>
    have same := processSlashings_frame edge
    exact kept_of_same (by rw [same]) (by rw [same])
  case eth1Reset =>
    split at edge
    · have same := processEth1DataReset_frame edge
      exact kept_of_same (by rw [same]) (by rw [same])
    · exact edge ▸ kept_of_same rfl rfl
  case pendingDeposits =>
    split at edge
    · exact ⟨fun i x found => ⟨x, processPendingDeposits_getElem? edge i x found, rfl⟩,
        flagsKept_processPendingDeposits edge⟩
    · exact edge ▸ kept_of_same rfl rfl
  case pendingConsolidations =>
    split at edge
    · have fields := processPendingConsolidations_fields edge
      exact kept_of_same fields.1 fields.2.2.1
    · exact edge ▸ kept_of_same rfl rfl
  case payments =>
    split at edge
    · have same := processBuilderPendingPayments_eq edge
      exact kept_of_same (by rw [same]) (by rw [same])
    · exact edge ▸ kept_of_same rfl rfl
  all_goals exact absurd member (by decide)

theorem rangeSum_of_zero {m n : Nat} {f : Nat → Nat} (le : m ≤ n) (zero : ∀ i, m ≤ i → i < n → f i = 0) :
    rangeSum n f = rangeSum m f := by
  induction n, le using Nat.le_induction with
  | base => rfl
  | succ n le ih =>
    rw [rangeSum_succ, ih fun i low high => zero i low (Nat.lt_succ_of_lt high), zero n le (Nat.lt_succ_self n)]
    rfl

/-- The target weight of the current epoch, across a step that keeps what it reads. -/
theorem TargetKept.weight (kept : TargetKept a b) (altair : .altair ≤ fork)
    (matched : (a.currentEpochParticipation altair).data.size = a.validators.data.size) :
    specTargetWeight b altair (getCurrentEpoch b).toNat = specTargetWeight a altair (getCurrentEpoch a).toNat := by
  obtain ⟨⟨⟨slot, active⟩, grows, effective⟩, slashed, flags⟩ := kept
  have epoch : getCurrentEpoch b = getCurrentEpoch a := by simp only [getCurrentEpoch, slot]
  have activeAt : ∀ i, isActiveAt b (getCurrentEpoch a) i = isActiveAt a (getCurrentEpoch a) i :=
    active _ (getCurrentEpoch_le_activityFixedEpoch a)
  rw [epoch]
  unfold specTargetWeight
  rw [rangeSum_of_zero grows]
  · refine rangeSum_congr fun i inside => ?_
    obtain ⟨y, foundY, sameSlashed⟩ := slashed i _ (Array.getElem?_eq_getElem inside)
    have sameEffective := effective i inside
    have sameActive := activeAt i
    have sameFlags := (flags altair matched).2 i inside
    simp only [effectiveAt, foundY, Array.getElem?_eq_getElem inside, Option.map_some, Option.getD_some]
      at sameEffective
    simp only [isActiveAt, foundY, Array.getElem?_eq_getElem inside, Option.map_some, Option.getD_some,
      isActiveValidator] at sameActive
    have iff : (y.activationEpoch.toNat ≤ (getCurrentEpoch a).toNat ∧ (getCurrentEpoch a).toNat < y.exitEpoch.toNat) ↔
        ((a.validators.data[i]).activationEpoch.toNat ≤ (getCurrentEpoch a).toNat ∧
          (getCurrentEpoch a).toNat < (a.validators.data[i]).exitEpoch.toNat) := by
      have := congrArg (· = true) sameActive
      simpa [UInt64.le_iff_toNat_le, UInt64.lt_iff_toNat_lt] using this
    simp only [foundY, Array.getElem?_eq_getElem inside, sameSlashed, sameFlags, sameEffective, ← and_assoc, iff]
  · intro i low high
    have sameActive := activeAt i
    simp only [isActiveAt, Array.getElem?_eq_getElem high, Array.getElem?_eq_none low, Option.map_some,
      Option.map_none, Option.getD_some, Option.getD_none, isActiveValidator] at sameActive
    have inactive : ¬ ((b.validators.data[i]).activationEpoch.toNat ≤ (getCurrentEpoch a).toNat ∧
        (getCurrentEpoch a).toNat < (b.validators.data[i]).exitEpoch.toNat) := by
      simpa [UInt64.le_iff_toNat_le, UInt64.lt_iff_toNat_lt] using sameActive
    simp only [Array.getElem?_eq_getElem high, ← and_assoc, inactive, false_and, ↓reduceIte]

/-- The `target` field of `EpochNeeds`, from flags that match the registry before the epoch. -/
theorem target_before (matched : ParticipationMatches s) :
    Before config s .effectiveBalances fun t =>
      ∀ altair, specTargetWeight t altair (getCurrentEpoch t).toNat = specTargetWeight s altair (getCurrentEpoch s).toNat :=
  fun t trace altair =>
    (Before.of_edges TargetKept TargetKept.refl (fun one two => one.trans two)
      (fun _ member _ _ edge => targetKept_edge member edge) t trace).weight altair (matched altair).2

/-- The `rewards` field of `EpochNeeds`, from the state before the epoch.

Justification and the inactivity updates change only the checkpoints and the scores. -/
theorem rewards_before {budget scoreBound bound : Nat} (altair : .altair ≤ fork)
    (ordered : CheckpointsOrdered s) (settled : JustifiedSettled s) (aligned : EffectiveBalancesAligned s)
    (funded : BaseRewardsFunded s)
    (capped : ∀ x ∈ s.validators.data, x.effectiveBalance.toNat ≤ Preset.mainnet.largestEffectiveBalance)
    (summed : effectiveBalanceSum s ≤ budget) (balances : ∀ b ∈ s.balances.data, b.toNat ≤ budget)
    (scored : ∀ score ∈ (s.inactivityScores altair).data, score.toNat ≤ bound)
    (room : bound + config.INACTIVITY_SCORE_BIAS.toNat ≤ scoreBound) :
    Before config s .rewards (RewardsReady config budget scoreBound) := fun t trace => by
  have two : EpochTrace (EpochAction config) [.justification, .inactivity] s t := trace
  cases two
  rename_i t1 ok1 rest
  cases rest
  rename_i u ok2 rest
  cases rest
  have e1 : processJustificationAndFinalization s = .ok t1 := EpochStage.action_cases.mp ok1
  have e2 := EpochStage.action_cases.mp ok2
  simp only [EpochStage.Edge, altair, ↓reduceDIte] at e2
  have eq1 := processJustificationAndFinalization_eq e1
  have eq2 := processInactivityUpdates_frame e2
  have fin1 := processJustificationAndFinalization_finalizedSettled ordered settled e1
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  · rw [eq2]
    exact fin1
  · rw [eq2, eq1]
    exact aligned
  · rw [eq2, eq1]
    exact funded
  · rw [eq2, eq1]
    exact capped
  · rw [eq2, eq1]
    exact summed
  · rw [eq2, eq1]
    exact balances
  · intro _ score member
    have scored1 : ∀ score ∈ (t1.inactivityScores altair).data, score.toNat ≤ bound := by
      rw [eq1]
      exact scored
    exact Nat.le_trans (processInactivityUpdates_scoreBound e2 scored1 score member) room

/-- What `EpochNeeds` assumes of the state the epoch starts from. -/
structure EpochStart (config : Config) (budget scoreBound bound : Nat)
    (s : BeaconState Preset.mainnet fork) : Prop where
  altair : .altair ≤ fork
  shaped : Consensus.Shaped s
  keys : (validatorKeys s).Nodup
  load : registryLoad s < 2 ^ 32
  queue : ∀ electra, (s.pendingConsolidations electra).data.size < 2 ^ 64
  slashed : slashedBalanceSum s * (parameters Preset.mainnet fork).PROPORTIONAL_SLASHING_MULTIPLIER.toNat < 2 ^ 64
  history : ∀ capella, (s.historicalSummaries capella).data.size < Preset.mainnet.HISTORICAL_ROOTS_LIMIT.toNat
  based : BaseRewardsFunded s
  summed : effectiveBalanceSum s ≤ budget
  balances : ∀ b ∈ s.balances.data, b.toNat ≤ budget
  scored : ∀ score ∈ (s.inactivityScores altair).data, score.toNat ≤ bound
  room : bound + config.INACTIVITY_SCORE_BIAS.toNat ≤ scoreBound
  fits : scoreBound < 2 ^ 64
  invariant : Invariant s
  supplied : ∃ total, getTotalActiveBalance s = .ok total ∧
    balanceSum s + effectiveBalanceSum s + 2 * pendingDepositSum s +
      issuanceBound (effectiveBalanceSum s) total.toNat < 2 ^ 62
  valid : KeysValid s

section Derived

variable {budget scoreBound bound : Nat}
  (start : EpochStart config budget scoreBound bound s)

include start

theorem EpochStart.ordered : CheckpointsOrdered s := start.invariant.ordered

theorem EpochStart.settled : JustifiedSettled s := start.invariant.settled

theorem EpochStart.aligned : EffectiveBalancesAligned s := start.invariant.aligned maxEffectiveBalancesAligned_mainnet

theorem EpochStart.capped : ∀ x ∈ s.validators.data, x.effectiveBalance.toNat ≤ Preset.mainnet.largestEffectiveBalance :=
  fun x member => Nat.le_trans (UInt64.le_iff_toNat_le.mp (start.shaped.capped x member))
    (withdrawalMaxEffectiveBalance_le_largestEffectiveBalance Preset.mainnet fork x)

theorem EpochStart.effective : ∀ x ∈ s.validators.data, x.effectiveBalance.toNat ≤ 2 ^ 42 := fun x member =>
  Nat.le_trans (start.capped x member) (by decide)

theorem EpochStart.within : s.RegistryWithinLimit := by
  have load := start.load
  have : s.validators.data.size ≤ registryLoad s := Nat.le_add_right _ _
  show s.validators.data.size ≤ 2 ^ 40
  omega

end Derived

/-- The balances plus the pending deposits stay under the cap of `EpochStart.supplied` through the later stages. -/
theorem EpochStart.supply {budget scoreBound bound : Nat}
    (start : EpochStart config budget scoreBound bound s) {stage : EpochStage}
    (late : stage ∈ ([.registry, .slashings, .eth1Reset, .pendingDeposits, .pendingConsolidations, .payments,
      .effectiveBalances] : List EpochStage)) :
    Before config s stage fun t =>
      balanceSum t + pendingDepositSum t + (effectiveBalanceSum s + pendingDepositSum s) < 2 ^ 62 := fun t trace => by
  obtain ⟨total, active, cap⟩ := start.supplied
  have := supply_before start.altair start.within start.shaped.participationMatches (by omega) active late t trace
  omega

/-- The effective balances after the epoch are at most 4/3 of the balances, which the cap bounds. -/
theorem EpochStart.reseed {budget scoreBound bound : Nat}
    (start : EpochStart config budget scoreBound bound s) :
    ∀ t, EpochTrace (EpochAction config) EpochStage.epochStages s t → effectiveBalanceSum t * 3 < 2 ^ 64 :=
  fun t trace => by
    have computed : processEpoch config SignatureChecks.bls s = .ok t :=
      (processEpoch_eq_run config SignatureChecks.bls s).trans (EpochTrace.run_ok_iff.mpr trace)
    -- The stages from the effective balances on keep the balances.
    obtain ⟨u, v, head, updated, tail⟩ := processEpoch_cut .effectiveBalances computed
    have supply := start.supply (stage := .effectiveBalances) (by decide) u head
    have kept := balanceSum_eq_of_balances (sameBalancesRegistryScores_tail start.altair tail).1
    have written := balanceSum_eq_of_balances (processEffectiveBalanceUpdates_balances (EpochStage.action_cases.mp updated))
    have ratio := processEpoch_effectiveBalanceSum_le start.invariant maxEffectiveBalancesAligned_mainnet computed
    have quotient : Preset.mainnet.HYSTERESIS_QUOTIENT.toNat = 4 := rfl
    have downward : Preset.mainnet.HYSTERESIS_DOWNWARD_MULTIPLIER.toNat = 1 := rfl
    rw [quotient, downward] at ratio
    omega

/-- `EpochNeeds`, from the state before the epoch. -/
theorem EpochNeeds.of_start {budget scoreBound bound : Nat}
    (start : EpochStart config budget scoreBound bound s) :
    EpochNeeds config budget scoreBound s where
  shaped := shaped_before start.shaped start.keys (count_before start.load)
  total := total_before
  target := target_before start.shaped.participationMatches
  inactivity := inactivity_before start.ordered start.settled fun _ score member => by
    have := start.scored score member
    have := start.room
    have := start.fits
    omega
  rewards := rewards_before start.altair start.ordered start.settled start.aligned start.based start.capped
    start.summed start.balances start.scored start.room
  slashings := slashings_field start.slashed start.effective
  deposits := deposits_before start.load fun t trace electra => by
    have := start.supply (by decide) t trace
    simp only [pendingDepositSum, electra, ↓reduceDIte] at this
    omega
  consolidations := consolidations_before start.shaped start.queue fun t trace => by
    have := start.supply (by decide) t trace
    omega
  effective := fun t trace => by
    have := start.supply (by decide) t trace
    have := effectiveSupply_before t trace
    omega
  history := history_before start.history
  keysValid := fun _ trace => keysValid_trace trace start.valid
  reseed := start.reseed

/-- The caching of a slot writes no field that `EpochStart` reads. -/
theorem EpochStart.of_processSlot {budget scoreBound bound : Nat}
    {w c : BeaconState Preset.mainnet fork} (cached : processSlot w = .ok c)
    (start : EpochStart config budget scoreBound bound w) : EpochStart config budget scoreBound bound c := by
  obtain ⟨writes, rfl⟩ := processSlot_ok cached
  exact ⟨start.altair, ⟨start.shaped.balancesMatch, start.shaped.participationMatches,
      start.shaped.inactivityScoresMatch, start.shaped.capped, start.shaped.inside⟩, start.keys, start.load,
    start.queue, start.slashed, start.history, start.based, start.summed, start.balances, start.scored,
    start.room, start.fits,
    (frame_processSlot cached).invariant start.invariant, start.supplied, start.valid⟩

set_option linter.unusedSimpArgs false in
/-- A new slot in the same epoch changes no fact of `EpochStart`. -/
theorem EpochStart.of_slot {budget scoreBound bound : Nat}
    {c : BeaconState Preset.mainnet fork} {next : Consensus.Slot}
    (same : getCurrentEpoch ({ c with slot := next } : BeaconState Preset.mainnet fork) = getCurrentEpoch c)
    (start : EpochStart config budget scoreBound bound c) :
    EpochStart config budget scoreBound bound { c with slot := next } :=
  ⟨start.altair,
    ⟨start.shaped.balancesMatch, start.shaped.participationMatches, start.shaped.inactivityScoresMatch, start.shaped.capped, start.shaped.inside⟩,
    start.keys,
    start.load,
    start.queue,
    start.slashed,
    start.history,
    (by simp only [BaseRewardsFunded, getTotalActiveBalance, getPreviousEpoch, same]; exact start.based),
    start.summed,
    start.balances,
    start.scored,
    start.room,
    start.fits,
    ⟨start.invariant.balancesMatch, start.invariant.exitsOrdered, start.invariant.ordered, (by simp only [JustifiedSettled, getPreviousEpoch, same]; exact start.invariant.settled), start.invariant.aligned, start.invariant.sweepStartInside, start.invariant.builderSweepStartInside, start.invariant.partialWithdrawalsInside, start.invariant.registryIndexable⟩,
    (by
      obtain ⟨total, active, cap⟩ := start.supplied
      exact ⟨total, (getTotalActiveBalance_congr (s := c) (s' := { c with slot := next }) rfl same).trans active, cap⟩),
    start.valid⟩

/-- A slot that does not end an epoch keeps `EpochStart`. -/
theorem EpochStart.of_advanceSlot {budget scoreBound bound : Nat}
    {t u : BeaconState Preset.mainnet fork} (start : EpochStart config budget scoreBound bound t)
    (advanced : advanceSlot config .bls t = .ok u) (inside : u.slot.toNat % 32 ≠ 0) :
    EpochStart config budget scoreBound bound u := by
  have next := advanceSlot_slot advanced
  rw [advanceSlot_inside next inside] at advanced
  cases cached : processSlot t with
  | error e =>
    rw [cached] at advanced
    cases advanced
  | ok c =>
    rw [cached] at advanced
    simp only [except_ok_bind, pure, Except.pure, Except.ok.injEq] at advanced
    have slot : c.slot = t.slot := by
      obtain ⟨writes, rfl⟩ := processSlot_ok cached
      rfl
    rw [← advanced]
    refine (start.of_processSlot cached).of_slot (UInt64.toNat_inj.mp ?_)
    rw [getCurrentEpoch_toNat, getCurrentEpoch_toNat, slot]
    show u.slot.toNat / 32 = t.slot.toNat / 32
    omega

/-- Slots that end no epoch keep `EpochStart`. -/
theorem EpochStart.of_advanceSlots {budget scoreBound bound : Nat} (count : Nat) :
    ∀ {t u : BeaconState Preset.mainnet fork}, EpochStart config budget scoreBound bound t →
      (∀ j, 0 < j → j ≤ count → (t.slot.toNat + j) % 32 ≠ 0) → advanceSlots config .bls count t = .ok u →
      EpochStart config budget scoreBound bound u := by
  induction count with
  | zero =>
    intro t u start _ walked
    cases walked
    exact start
  | succ k ih =>
    intro t u start inside walked
    simp only [advanceSlots] at walked
    cases stepped : advanceSlot config .bls t with
    | error e =>
      rw [stepped] at walked
      cases walked
    | ok v =>
      rw [stepped] at walked
      have next := advanceSlot_slot stepped
      refine ih (start.of_advanceSlot stepped ?_) (fun j low high => ?_) walked
      · rw [next]
        exact inside 1 (by omega) (by omega)
      · have := inside (j + 1) (by omega) (by omega)
        rw [next]
        omega

/-- `EpochStart` at the one epoch boundary of a walk that stops before the end of the next epoch. -/
theorem EpochStart.first_boundary {budget scoreBound bound target : Nat}
    {s : BeaconState Preset.mainnet fork} (start : EpochStart config budget scoreBound bound s)
    (near : target < (s.slot.toNat / 32 + 2) * 32) {m : Nat} {f : Fork} {w c : BeaconState Preset.mainnet f}
    (walked : advanceSlotsAcross config .bls m ⟨fork, s⟩ = .ok ⟨f, w⟩) (cached : processSlot w = .ok c)
    (last : (c.slot.toNat + 1) % 32 = 0) (early : c.slot.toNat < target) :
    EpochStart config budget scoreBound bound c := by
  have slots := advanceSlotsAcross_slot m walked
  have same : c.slot = w.slot := by
    obtain ⟨writes, rfl⟩ := processSlot_ok cached
    rfl
  rw [same] at last early
  have inside : ∀ j, 0 < j → j ≤ m → (s.slot.toNat + j) % 32 ≠ 0 := by
    intro j low high
    have : w.slot.toNat = s.slot.toNat + m := slots
    omega
  rw [advanceSlotsAcross_inside m s inside] at walked
  cases advanced : advanceSlots config .bls m s with
  | error e =>
    rw [advanced] at walked
    cases walked
  | ok v =>
    rw [advanced] at walked
    cases walked
    exact (EpochStart.of_advanceSlots m start inside advanced).of_processSlot cached

/-- Distinct keys last through the stages of an epoch. -/
theorem keys_trace {ks : List EpochStage} {a b : BeaconState Preset.mainnet fork}
    (trace : EpochTrace (EpochAction config) ks a b) (keys : (validatorKeys a).Nodup) : (validatorKeys b).Nodup :=
  trace.transport (fun a b => (validatorKeys a).Nodup → (validatorKeys b).Nodup) (fun _ => id)
    (fun one two held => two (one held))
    (fun k _ a b ok held => by
      have edge := EpochStage.action_cases.mp ok
      by_cases justification : k = .justification
      · subst justification
        have same : b.validators = a.validators := edge.validators_eq ⟨nofun, nofun, nofun⟩
        simp only [validatorKeys, same]
        exact held
      · exact (edge.frame justification).pubkeysDistinct held) keys

/-- `UpgradeNeeds` of the first Gloas-epoch state, from the last Fulu state before its epoch transition. -/
theorem UpgradeNeeds.of_start {budget scoreBound bound : Nat}
    {w c u : BeaconState Preset.mainnet .fusaka} (start : EpochStart config budget scoreBound bound c)
    (cached : processSlot w = .ok c) (advanced : advanceSlot config .bls w = .ok u) (first : u.slot.toNat % 32 = 0)
    (spare : registryLoad c + 1 < 2 ^ 32)
    (draws : ∀ ahead : UInt64, ahead = 1 ∨ ahead = 2 → ∀ active,
      getActiveValidatorIndicesChecked c (getCurrentEpoch c + ahead) = .ok active → 32 ≤ active.length) :
    UpgradeNeeds u := by
  have next := advanceSlot_slot advanced
  have slot : c.slot = w.slot := by
    obtain ⟨writes, rfl⟩ := processSlot_ok cached
    rfl
  have epoch : getCurrentEpoch u = getCurrentEpoch c + 1 := UInt64.toNat_inj.mp (by
    rw [UInt64.toNat_add, getCurrentEpoch_toNat, getCurrentEpoch_toNat, slot]
    show u.slot.toNat / 32 = (w.slot.toNat / 32 + 1) % 2 ^ 64
    have := u.slot.toNat_lt
    omega)
  rw [advanceSlot_last next first, cached] at advanced
  simp only [except_ok_bind] at advanced
  cases epoched : processEpoch config .bls c with
  | error err =>
    rw [epoched] at advanced
    cases advanced
  | ok e =>
    rw [epoched] at advanced
    simp only [except_ok_bind, pure, Except.pure, Except.ok.injEq] at advanced
    have keys := keys_trace (processEpoch_trace epoched) start.keys
    have load := processEpoch_registryLoad_le epoched
    have active := activeKept_processEpoch epoched
    simp only [registryLoad, show Fork.pectra ≤ Fork.fusaka from by decide, ↓reduceDIte] at load spare
    have validators : u.validators = e.validators := by rw [← advanced]
    have pending : u.pendingDeposits = e.pendingDeposits := by rw [← advanced]
    refine ⟨?_, ?_, ?_, ?_⟩
    · rw [validators]
      exact keys
    · rw [validators]
      omega
    · rw [pending]
      omega
    · intro ep found which read
      have same : getActiveValidatorIndicesChecked u ep = getActiveValidatorIndicesChecked e ep := by
        simp only [getActiveValidatorIndicesChecked, validators]
      rw [same] at read
      have fixed := activityFixedEpoch_toNat c
      have lookahead : Preset.mainnet.MAX_SEED_LOOKAHEAD.toNat = 4 := rfl
      have bounded := (getCurrentEpoch c).toNat_lt
      rw [lookahead] at fixed
      rw [epoch] at which
      rcases which with rfl | rfl
      · rw [active.getActiveValidatorIndicesChecked_eq (by
          rw [UInt64.le_iff_toNat_le, UInt64.toNat_add]
          have : (1 : UInt64).toNat = 1 := rfl
          omega)] at read
        exact draws 1 (.inl rfl) found read
      · rw [active.getActiveValidatorIndicesChecked_eq (by
          rw [UInt64.le_iff_toNat_le, UInt64.toNat_add, UInt64.toNat_add]
          have : (1 : UInt64).toNat = 1 := rfl
          omega), UInt64.add_assoc] at read
        exact draws 2 (.inr rfl) found read

/-- The upgrade to Gloas at the one epoch boundary of a walk that stops before the end of the next epoch. -/
theorem EpochStart.upgrade_first {budget scoreBound bound target : Nat}
    {s : BeaconState Preset.mainnet fork} (start : EpochStart config budget scoreBound bound s)
    (near : target < (s.slot.toNat / 32 + 2) * 32)
    (gloas : ∀ m w (c : BeaconState Preset.mainnet .fusaka), advanceSlotsAcross config .bls m ⟨fork, s⟩ = .ok ⟨.fusaka, w⟩ →
      processSlot w = .ok c → c.slot.toNat + 1 = config.GLOAS_FORK_EPOCH.toNat * 32 →
      registryLoad c + 1 < 2 ^ 32 ∧ ∀ ahead : UInt64, ahead = 1 ∨ ahead = 2 → ∀ active,
        getActiveValidatorIndicesChecked c (getCurrentEpoch c + ahead) = .ok active → 32 ≤ active.length) :
    ∀ m w u, advanceSlotsAcross config .bls m ⟨fork, s⟩ = .ok ⟨.fusaka, w⟩ →
      advanceSlot config .bls w = .ok u → u.slot.toNat = config.GLOAS_FORK_EPOCH.toNat * 32 → u.slot.toNat ≤ target →
      UpgradeNeeds u := by
  intro m w u walked advanced due early
  obtain ⟨run, -⟩ := advanceSlot_steps advanced
  have cached := run.cachedOk
  have next := advanceSlot_slot advanced
  have slot : run.cached.slot.toNat = w.slot.toNat := by
    obtain ⟨writes, same⟩ := processSlot_ok cached
    rw [same]
  obtain ⟨spare, draws⟩ := gloas m w run.cached walked cached (by omega)
  exact UpgradeNeeds.of_start (start.first_boundary near walked cached (by omega) (by omega)) cached advanced
    (by omega) spare draws

end LeanLh.Spec
