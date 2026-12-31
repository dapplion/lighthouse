module

public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.Slashings
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Transition.BalanceNotRaised
public import EthLib.Consensus.Proofs.Transition.EpochDecomposition
public import EthLib.Consensus.Proofs.Transition.EpochRewards
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.Totality.Bound
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proofs.Transition.Totality.Supply

/-!
# What the rewards of one epoch add to the balances, for any participation

The rewards of an epoch go to the voters of the previous epoch, and the spec divides them by the stake that is active
now. The voters can hold more than that: a validator can vote and exit at the start of the next epoch. EthLib bounds the
issuance only when no flag has more balance than is active. The bound here has no such condition: the voters hold at
most the effective balance of the whole registry.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus
open EthLib.Base.Uint64

variable {fork : Fork} {config : Config} {checks : SignatureChecks} {s t : BeaconState Preset.mainnet fork}

/-- At most what the rewards of one epoch issue, in Gwei.

`stake` is the sum of all effective balances and `active` the total active balance. With `n` whole ETH of stake and `a` of
active stake, each of the `n` gets the base reward times `n / a`, as if all the stake had voted.

At 36 million ETH, all of it active, this is 12 ETH. -/
def issuanceBound (stake active : Nat) : Nat :=
  max 1 (stake / 10 ^ 9) ^ 2 * (10 ^ 9 * 64 / Nat.sqrt active) / (active / 10 ^ 9)

/-- The voters of each flag hold at most the effective balance of the registry. -/
theorem voted_le_stake (altair : .altair ≤ fork) (within : s.RegistryWithinLimit) (matched : ParticipationMatches s)
    (small : effectiveBalanceSum s < 2 ^ 64) :
    ∃ voted : Fin PARTICIPATION_FLAG_WEIGHTS.length → Gwei,
      (∀ flagIndex, ∃ indices,
        getUnslashedParticipatingIndices s altair flagIndex.val.toUInt64 (getPreviousEpoch s) = .ok indices ∧
          getTotalBalance s indices = .ok (voted flagIndex)) ∧
      ∀ flagIndex, (voted flagIndex).toNat ≤ max (10 ^ 9) (effectiveBalanceSum s) := by
  have each : ∀ flagIndex : Fin PARTICIPATION_FLAG_WEIGHTS.length, ∃ voted : Gwei, (∃ indices,
      getUnslashedParticipatingIndices s altair flagIndex.val.toUInt64 (getPreviousEpoch s) = .ok indices ∧
        getTotalBalance s indices = .ok voted) ∧ voted.toNat ≤ max (10 ^ 9) (effectiveBalanceSum s) := by
    intro flagIndex
    obtain ⟨indices, listed, inside⟩ :=
      getUnslashedParticipatingIndices_exists_ok within altair flagIndex.val.toUInt64
        (by revert flagIndex; decide) (.inl rfl) matched
    obtain ⟨voted, weighed, le⟩ := getTotalBalance_exists_ok inside small
    exact ⟨voted, ⟨indices, listed, weighed⟩, le⟩
  choose voted weighed le using each
  exact ⟨voted, weighed, le⟩

theorem flag_weights_sum : ((List.finRange PARTICIPATION_FLAG_WEIGHTS.length).map fun flagIndex =>
    PARTICIPATION_FLAG_WEIGHTS[flagIndex].toNat).sum = 54 := by decide

/-- The rewards and penalties raise a measure of the balances by at most `issuanceBound`. -/
theorem rewards_measure_le {measure : BeaconState Preset.mainnet fork → Nat} (raise : DeltasRaise measure)
    (altair : .altair ≤ fork) (within : s.RegistryWithinLimit) (matched : ParticipationMatches s)
    (small : effectiveBalanceSum s < 2 ^ 64) {total : Gwei} (active : getTotalActiveBalance s = .ok total)
    (computed : processRewardsAndPenalties config s = .ok t) :
    measure t ≤ measure s + issuanceBound (effectiveBalanceSum s) total.toNat := by
  obtain ⟨voted, weighed, le⟩ := voted_le_stake altair within matched small
  have low := getTotalActiveBalance_ge active
  obtain ⟨per, perOk, -⟩ := getBaseRewardPerIncrement_le (preset := Preset.mainnet) (by decide) (by decide) low
  have bound := processRewardsAndPenalties_measure_le raise altair within.indexable computed active perOk weighed
  have value := toNat_getBaseRewardPerIncrement perOk
  have increment : Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat = 10 ^ 9 := rfl
  have factor : Preset.mainnet.BASE_REWARD_FACTOR.toNat = 64 := rfl
  have lowNat := UInt64.le_iff_toNat_le.mp low
  rw [increment, factor] at value
  rw [increment] at lowNat
  rw [increment, show WEIGHT_DENOMINATOR.toNat = 64 from rfl] at bound
  have positive : 0 < total.toNat / 10 ^ 9 := Nat.div_pos lowNat (by decide)
  unfold issuanceBound
  rw [← value]
  generalize per.toNat = rate at *
  generalize total.toNat / 10 ^ 9 = a at *
  -- Each flag has at most `n` increments.
  have flags : ((List.finRange PARTICIPATION_FLAG_WEIGHTS.length).map fun flagIndex =>
      PARTICIPATION_FLAG_WEIGHTS[flagIndex].toNat * rate * ((voted flagIndex).toNat / 10 ^ 9) ^ 2).sum ≤
      54 * (rate * max 1 (effectiveBalanceSum s / 10 ^ 9) ^ 2) := by
    rw [← flag_weights_sum, ← sum_map_mul_right]
    refine sum_map_le_sum_map fun flagIndex _ => ?_
    have share : (voted flagIndex).toNat / 10 ^ 9 ≤ max 1 (effectiveBalanceSum s / 10 ^ 9) := by
      have := le flagIndex
      omega
    rw [Nat.mul_assoc]
    exact Nat.mul_le_mul_left _ (Nat.mul_le_mul_left _ (Nat.pow_le_pow_left share 2))
  generalize max 1 (effectiveBalanceSum s / 10 ^ 9) ^ 2 = square at *
  have scaled : (measure t - measure s) * a ≤ square * rate := by
    have : (measure t - measure s) * (a * 64) ≤ 54 * (rate * square) := by
      rw [Nat.sub_mul]
      omega
    rw [Nat.mul_comm square rate]
    have same : (measure t - measure s) * (a * 64) = (measure t - measure s) * a * 64 := (Nat.mul_assoc ..).symm
    omega
  have := (Nat.le_div_iff_mul_le positive).mpr scaled
  omega

/-- The first three steps of the epoch raise the balances and the pending deposits by at most `issuanceBound`. -/
theorem supply_le_of_votes (altair : .altair ≤ fork) (within : s.RegistryWithinLimit) (matched : ParticipationMatches s)
    (small : effectiveBalanceSum s < 2 ^ 64) {total : Gwei} (active : getTotalActiveBalance s = .ok total)
    (trace : EpochTrace (EpochStage.action config checks) [.justification, .inactivity, .rewards] s t) :
    balanceSum t + pendingDepositSum t ≤
      balanceSum s + pendingDepositSum s + issuanceBound (effectiveBalanceSum s) total.toNat := by
  obtain _ | ⟨justifiedOk, trace⟩ := trace
  obtain _ | ⟨scoredOk, trace⟩ := trace
  obtain _ | ⟨rewardedOk, trace⟩ := trace
  cases trace
  rename_i justified scored
  have one := processJustificationAndFinalization_eq (EpochStage.action_cases.mp justifiedOk)
  have two := EpochStage.action_cases.mp scoredOk
  simp only [EpochStage.Edge, altair, ↓reduceDIte] at two
  have two := processInactivityUpdates_frame two
  have three : processRewardsAndPenalties config scored = .ok t := EpochStage.action_cases.mp rewardedOk
  -- The two steps before the rewards write the checkpoints and the scores.
  generalize justified.previousJustifiedCheckpoint = c1 at one
  generalize justified.currentJustifiedCheckpoint = c2 at one
  generalize justified.justificationBits = c3 at one
  generalize justified.finalizedCheckpoint = c4 at one
  generalize scored.inactivityScores = scores at two
  subst one
  subst two
  have rise := rewards_measure_le (s := { s with
      previousJustifiedCheckpoint := c1, currentJustifiedCheckpoint := c2, justificationBits := c3
      finalizedCheckpoint := c4, inactivityScores := scores })
    deltasRaise_supply altair within matched small active three
  exact rise

/-! ## When the bound is small -/

/-- The bound is below `2^61` Gwei with at most a million ETH in the registry, or with 1024 ETH active and at most
`2^57` Gwei (144 million ETH) in the registry. -/
theorem issuanceBound_lt {stake active : Nat} (one : 10 ^ 9 ≤ active)
    (sane : stake ≤ 10 ^ 6 * 10 ^ 9 ∨ stake ≤ 2 ^ 57 ∧ 1024 * 10 ^ 9 ≤ active) : issuanceBound stake active < 2 ^ 61 := by
  have bound : ∀ {n root a : Nat}, max 1 (stake / 10 ^ 9) ≤ n → 0 < root → root * root ≤ active → 0 < a → a ≤ active / 10 ^ 9 →
      n ^ 2 * (10 ^ 9 * 64 / root) / a < 2 ^ 61 → issuanceBound stake active < 2 ^ 61 := by
    intro n root a most positive square some least small
    refine Nat.lt_of_le_of_lt ?_ small
    unfold issuanceBound
    refine Nat.div_le_div (Nat.mul_le_mul (Nat.pow_le_pow_left most 2) ?_) least (Nat.ne_of_gt some)
    exact Nat.div_le_div_left (Nat.le_sqrt.mpr square) positive
  rcases sane with little | ⟨most, enough⟩
  · exact bound (n := 10 ^ 6) (root := 31622) (a := 1) (by omega) (by decide) (by omega) (by decide) (by omega) (by decide)
  · exact bound (n := 144115188) (root := 1011928) (a := 1024) (by omega) (by decide) (by omega) (by decide) (by omega) (by decide)

/-- The field `supplied` of `EpochSupply` holds when the balances are small and the network is sane: at most a million ETH
in the registry, or at least 1024 ETH active. -/
theorem supplied_of_stake (within : s.RegistryWithinLimit)
    (small : balanceSum s + effectiveBalanceSum s + 2 * pendingDepositSum s ≤ 2 ^ 61)
    (sane : effectiveBalanceSum s ≤ 10 ^ 6 * 10 ^ 9 ∨ effectiveBalanceSum s ≤ 2 ^ 57 ∧
      ∀ total, getTotalActiveBalance s = .ok total → 1024 * 10 ^ 9 ≤ total.toNat) :
    ∃ total, getTotalActiveBalance s = .ok total ∧
      balanceSum s + effectiveBalanceSum s + 2 * pendingDepositSum s +
        issuanceBound (effectiveBalanceSum s) total.toNat < 2 ^ 62 := by
  obtain ⟨total, active, low, -⟩ := getTotalActiveBalance_exists_ok within (by omega)
  have issued := issuanceBound_lt (stake := effectiveBalanceSum s) (UInt64.le_iff_toNat_le.mp low)
    (sane.imp id fun large => ⟨large.1, large.2 total active⟩)
  exact ⟨total, active, by omega⟩

end LeanLh.Spec
