module

public import LeanLh.Spec.Rewards
public import EthLib.Consensus.Proofs.Transition.EffectiveKept
public import EthLib.Consensus.Proofs.Transition.EpochReads
import EthLib.Consensus.Proofs.Participation
import Mathlib.Tactic.Ring
import EthLib.Consensus.Proofs.Transition.Totality.Bound
import EthLib.Consensus.Proofs.Transition.Totality.Rewards

/-!
# How far a balance can fall below the effective balance

An epoch sets each effective balance to at most a quarter of an ETH above the balance. Inside the epoch that follows,
only three steps lower a balance: a slashing, the sync committee and the withdrawals. A slashing happens once and takes
1/4096 of the effective balance. A block takes at most 512 sync rewards. A withdrawal leaves 32 ETH, unless the
validator can withdraw in full. So `BalanceFloor` holds in each state, and at the end of an epoch it gives
`BaseRewardsFunded`, for a stake of at most 140 million ETH.

`formalhouse` (https://github.com/eserilev/formalhouse, Apache-2.0) has the idea to prove this and not to assume it.
The bound and the proof here are ours.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Base.Uint64

variable {fork : Fork} {config : Config}

/-- A validator cannot withdraw before it exits. If its exit has a date, the delay of the network is between the two. -/
def ExitWaits (config : Config) (v : Validator) : Prop :=
  v.exitEpoch ≤ v.withdrawableEpoch ∧ (v.exitEpoch ≠ FAR_FUTURE_EPOCH →
    v.exitEpoch.toNat + config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY.toNat ≤ v.withdrawableEpoch.toNat)

/-- The slots of the current epoch up to the one of the latest block. -/
def slotsWithBlock (s : BeaconState Preset.mainnet fork) : ℕ :=
  s.latestBlockHeader.slot.toNat + 1 - s.slot.toNat / 32 * 32

/-- What a slashing takes at once from the balance. -/
def slashingPaid (v : Validator) : ℕ := if v.slashed then v.effectiveBalance.toNat / 4096 else 0

/-- How far the balance of a validator can be below its effective balance, or below 32 ETH if that is less.

`floor` leaves out a validator that can withdraw in full, because a withdrawal takes its whole balance. -/
structure BalanceFloor (config : Config) (s : BeaconState Preset.mainnet fork) : Prop where
  delay : 0 < config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY.toNat
  exits : ∀ v ∈ s.validators.data, ExitWaits config v
  floor : ∀ (i : ValidatorIndex) v, s.validators.data[i.toNat]? = some v → getCurrentEpoch s < v.withdrawableEpoch →
    min v.effectiveBalance.toNat (32 * 10 ^ 9) ≤ actualBalanceAt ⟨fork, s⟩ i.toNat + 250000000 + slashingPaid v +
      slotsWithBlock s * (512 * syncRewardAt s)

/-- With `r` the root of the stake, one validator with all 512 seats loses at most `2 * (r + 2)` in the 32 blocks of an epoch. -/
theorem sync_loss_le {total r : ℕ} (root : r = total.sqrt) :
    32 * (512 * (10 ^ 9 * 64 / r * (total / 10 ^ 9) * 2 / 64 / 32 / 512)) ≤ 2 * (r + 2) := by
  have upper : total ≤ r * (r + 2) := by
    have := Nat.lt_succ_sqrt total
    rw [← root] at this
    have : r.succ * r.succ = r * (r + 2) + 1 := by rw [Nat.succ_eq_add_one]; ring
    omega
  have per : 10 ^ 9 * 64 / r * r ≤ 10 ^ 9 * 64 := Nat.div_mul_le_self _ _
  have whole : total / 10 ^ 9 * 10 ^ 9 ≤ total := Nat.div_mul_le_self _ _
  generalize 10 ^ 9 * 64 / r = p at *
  generalize total / 10 ^ 9 = n at *
  have product : p * n ≤ 64 * (r + 2) := by
    have one : p * (n * 10 ^ 9) ≤ p * (r * (r + 2)) := Nat.mul_le_mul_left p (Nat.le_trans whole upper)
    have two : p * r * (r + 2) ≤ 10 ^ 9 * 64 * (r + 2) := Nat.mul_le_mul_right _ per
    have : p * (n * 10 ^ 9) = p * n * 10 ^ 9 := by ring
    have : p * (r * (r + 2)) = p * r * (r + 2) := by ring
    omega
  generalize p * n = x at *
  omega

/-- The numbers of `BalanceFloor` at the end of an epoch, for a stake of at most 140 million ETH: the base reward `e / 10^9 * p`
is at most the balance `b`. -/
theorem base_reward_le_of_floor {total r e b loss : ℕ} (root : r = total.sqrt) (least : 10 ^ 9 ≤ total)
    (stake : total ≤ 140 * 10 ^ 15) (small : e ≤ 2048 * 10 ^ 9) (lost : loss ≤ 2 * (r + 2))
    (floor : min e (32 * 10 ^ 9) ≤ b + 250000000 + e / 4096 + loss) : e / 10 ^ 9 * (10 ^ 9 * 64 / r) ≤ b := by
  have low : 31622 ≤ r := by
    rw [root, Nat.le_sqrt]
    omega
  have high : r ≤ 374165738 := by
    have : r * r ≤ total := by rw [root]; exact Nat.sqrt_le total
    by_contra above
    have : 374165739 * 374165739 ≤ r * r := Nat.mul_le_mul (by omega) (by omega)
    omega
  have whole : e / 10 ^ 9 * 10 ^ 9 ≤ e := Nat.div_mul_le_self _ _
  by_cases tiny : r ≤ 10 ^ 6
  · have per : 10 ^ 9 * 64 / r ≤ 2023907 :=
      Nat.le_trans (Nat.div_le_div_left low (by decide)) (by decide)
    have := Nat.mul_le_mul_left (e / 10 ^ 9) per
    omega
  · have per : 10 ^ 9 * 64 / r ≤ 64000 :=
      Nat.le_trans (Nat.div_le_div_left (Nat.le_of_lt (Nat.lt_of_not_le tiny)) (by decide)) (by decide)
    have := Nat.mul_le_mul_left (e / 10 ^ 9) per
    omega

theorem le_far (e : Epoch) : e ≤ FAR_FUTURE_EPOCH := by
  have far : FAR_FUTURE_EPOCH.toNat = 18446744073709551615 := rfl
  have := e.toNat_lt
  rw [UInt64.le_iff_toNat_le]
  omega

/-- A validator that gets rewards and penalties at the end of an epoch cannot withdraw yet. -/
theorem ExitWaits.locked {s : BeaconState Preset.mainnet fork} {v : Validator} (waits : ExitWaits config v)
    (delay : 0 < config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY.toNat)
    (eligible : isEligibleValidator (getPreviousEpoch s) v = .ok true) : getCurrentEpoch s < v.withdrawableEpoch := by
  have now : (getCurrentEpoch s).toNat = s.slot.toNat / 32 := getCurrentEpoch_toNat s
  have before : (getPreviousEpoch s).toNat = s.slot.toNat / 32 - 1 := getPreviousEpoch_toNat s
  have fits := s.slot.toNat_lt
  have far : FAR_FUTURE_EPOCH.toNat = 18446744073709551615 := rfl
  rw [UInt64.lt_iff_toNat_lt]
  unfold isEligibleValidator at eligible
  split at eligible
  · rename_i active
    simp only [isActiveValidator, Bool.and_eq_true, decide_eq_true_eq, UInt64.lt_iff_toNat_lt] at active
    by_cases set : v.exitEpoch = FAR_FUTURE_EPOCH
    · have := UInt64.le_iff_toNat_le.mp waits.1
      rw [set] at this
      omega
    · have := waits.2 set
      omega
  · split at eligible
    · simp only [bind_ok_iff, liftAccessor_ok, liftArith, mapError_ok_iff, addChecked_ok_iff, pure, Except.pure,
        Except.ok.injEq, decide_eq_true_eq, UInt64.lt_iff_toNat_lt] at eligible
      obtain ⟨next, ⟨-, sum⟩, less⟩ := eligible
      have : (1 : UInt64).toNat = 1 := rfl
      omega
    · cases eligible

/-- At the end of an epoch each validator that gets rewards and penalties holds at least its base reward. -/
theorem BalanceFloor.funded {s : BeaconState Preset.mainnet fork} (held : BalanceFloor config s) (altair : .altair ≤ fork)
    (header : s.latestBlockHeader.slot ≤ s.slot) (last : (s.slot.toNat + 1) % 32 = 0)
    (indexable : s.validators.data.size ≤ 2 ^ 64)
    (small : ∀ v ∈ s.validators.data, v.effectiveBalance.toNat ≤ 2048 * 10 ^ 9)
    (stake : effectiveBalanceSum s ≤ 140 * 10 ^ 15) : BaseRewardsFunded s := by
  intro total totalOk j inside eligible base baseOk balance read
  have index : j.toUInt64.toNat = j := by
    rw [Nat.toUInt64_eq, UInt64.toNat_ofNat_of_lt' (by show j < 2 ^ 64; omega)]
  have found : s.validators.data[j.toUInt64.toNat]? = some s.validators.data[j] := by
    rw [index]; exact Array.getElem?_eq_getElem inside
  have member := Array.getElem_mem inside
  generalize s.validators.data[j] = v at *
  have floor := held.floor j.toUInt64 v found ((held.exits v member).locked held.delay eligible)
  rw [index] at floor
  have paid : slashingPaid v ≤ v.effectiveBalance.toNat / 4096 := by
    unfold slashingPaid; split <;> omega
  have actual : actualBalanceAt ⟨fork, s⟩ j = balance.toNat := by simp [actualBalanceAt, read]
  obtain ⟨least, most⟩ := getTotalActiveBalance_bounds totalOk
  have increment : Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat = 10 ^ 9 := by decide
  have factor : Preset.mainnet.BASE_REWARD_FACTOR.toNat = 64 := by decide
  rw [increment] at least most
  have sum := getTotalActiveBalance_toNat totalOk
  have positive : 0 < total.toNat.sqrt := Nat.sqrt_pos.mpr (by omega)
  obtain ⟨per, perOk, -⟩ := getBaseRewardPerIncrement_le (preset := Preset.mainnet) (by decide) (by decide)
    (total := total) (by rw [UInt64.le_iff_toNat_le, increment]; exact least)
  have perValue : per.toNat = 10 ^ 9 * 64 / total.toNat.sqrt := by
    simp only [getBaseRewardPerIncrement, liftArith, mapError_ok_iff, bind_ok_iff, mulChecked_ok_iff, divChecked_ok_iff] at perOk
    obtain ⟨_, ⟨-, product⟩, -, quotient⟩ := perOk
    rw [quotient, product, increment, factor, toNat_integerSquareroot]
  obtain ⟨u, _, same, perOk', value⟩ := getBaseReward_eq_mul_of_altair altair baseOk
  obtain rfl := Except.ok.inj (perOk.symm.trans perOk')
  obtain rfl := Option.some.inj (same.symm.trans found)
  rw [increment, perValue] at value
  have blocks : slotsWithBlock s ≤ 32 := by
    have := UInt64.le_iff_toNat_le.mp header
    unfold slotsWithBlock
    omega
  have reward : syncRewardAt s = 10 ^ 9 * 64 / total.toNat.sqrt * (total.toNat / 10 ^ 9) * 2 / 64 / 32 / 512 := by
    unfold syncRewardAt
    rw [← sum, increment, factor]
    rfl
  have loss : slotsWithBlock s * (512 * syncRewardAt s) ≤ 2 * (total.toNat.sqrt + 2) :=
    Nat.le_trans (Nat.mul_le_mul_right _ blocks) (by rw [reward]; exact sync_loss_le rfl)
  rw [UInt64.le_iff_toNat_le, value]
  exact base_reward_le_of_floor rfl least (by omega) (small _ member) loss (by omega)

end LeanLh.Spec
