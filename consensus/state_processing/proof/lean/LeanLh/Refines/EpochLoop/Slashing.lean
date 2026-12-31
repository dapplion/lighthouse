module

public import EthLib.Consensus.Transition.EpochUpdates
public import LeanLh.Refines.EpochLoop.Steps

/-!
# `process_single_slashing`

The slashing penalty of one validator, from Electra on.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open lean_entry.state_processing.per_epoch_processing.single_pass

attribute [-simp] safe_add_eq safe_sub_eq safe_mul_eq safe_div_eq

/-- The balance after the slashing penalty.

The penalty is due when a slashed validator reaches the middle of its wait to withdraw. -/
def slashedBalance (slashed : Bool) (withdrawableEpoch dueEpoch : Nat)
    (effectiveBalance increment perIncrement balance : Nat) : Nat :=
  if slashed ∧ dueEpoch = withdrawableEpoch then
    balance - perIncrement * (effectiveBalance / increment)
  else balance

theorem slashedBalance_le (slashed : Bool) (w d e i p b : Nat) :
    slashedBalance slashed w d e i p b ≤ b := by
  unfold slashedBalance
  split <;> omega

/-! ## Lighthouse -/

/-- The bounds under which nothing overflows. -/
structure SlashingFits (effectiveBalance increment perIncrement : Nat) : Prop where
  incrementPos : increment ≠ 0
  penalty : perIncrement * (effectiveBalance / increment) < 2 ^ 64

theorem electra_enabled_of {f : types.fork.fork_name.ForkName} (late : f = .Fulu ∨ f = .Gloas) :
    f.electra_enabled = ok true := by
  rcases late with rfl | rfl <;>
    simp [types.fork.fork_name.ForkName.electra_enabled, core.cmp.PartialOrd.ge.trait_default,
      core.cmp.PartialOrd.ge.default, core.cmp.PartialOrd.ge_body,
      types.fork.fork_name.ForkName.Insts.CoreCmpPartialOrdForkName.partial_cmp,
      types.fork.fork_name.ForkName.Insts.CoreCmpOrd.cmp,
      types.fork.fork_name.ForkName.read_discriminant] <;>
    rfl

theorem process_single_slashing_ok (balance : milhouse.cow.Cow U64)
    (v : types.validator.validator.Validator) (ctx : SlashingsContext) (state : StateContext)
    (spec : types.core.chain_spec.ChainSpec)
    (late : state.fork_name = .Fulu ∨ state.fork_name = .Gloas)
    (fits : SlashingFits v.effective_balance.val spec.effective_balance_increment.val
      ctx.penalty_per_effective_balance_increment.val) :
    ∃ b : U64, process_single_slashing balance v ctx state spec = ok (.Ok (), ⟨b⟩) ∧
      b.val = slashedBalance v.slashed v.withdrawable_epoch.val ctx.target_withdrawable_epoch.val
        v.effective_balance.val spec.effective_balance_increment.val
        ctx.penalty_per_effective_balance_increment.val balance.value.val := by
  unfold process_single_slashing slashedBalance
  cases slashed : v.slashed
  · exact ⟨balance.value, by simp, by simp⟩
  by_cases due : ctx.target_withdrawable_epoch = v.withdrawable_epoch
  · obtain ⟨q, divide, q_val⟩ := safe_div_ok (a := v.effective_balance) fits.incrementPos
    obtain ⟨p, multiply, p_val⟩ := safe_mul_ok
      (a := ctx.penalty_per_effective_balance_increment) (b := q)
      (by rw [q_val]; exact fits.penalty)
    refine ⟨core.num.U64.saturating_sub balance.value p, ?_, ?_⟩
    · simp [types.core.slot_epoch.Epoch.Insts.CoreCmpPartialEqEpoch.eq, due,
        electra_enabled_of late, divide, multiply, milhouse.cow.Cow.Insts.CoreOpsDerefDeref.deref,
        milhouse.cow.Cow.make_mut, core.result.Try.branch.branch_at_mut, lift]
    · rw [saturating_sub_val, p_val, q_val, due]
      simp
  · have other : ctx.target_withdrawable_epoch.val ≠ v.withdrawable_epoch.val :=
      fun h => due (UScalar.eq_of_val_eq h)
    exact ⟨balance.value,
      by simp [types.core.slot_epoch.Epoch.Insts.CoreCmpPartialEqEpoch.eq, due], by simp [other]⟩

/-- The spec's step on the state changes the balance at `index` as Lighthouse does. -/
theorem applySlashingPenaltyElectra_eq {preset : Preset} {fork : Base.Fork}
    (state : BeaconState preset fork) (perIncrement : Gwei) (index : Nat) {v : Validator}
    (read : state.validators.data[index]? = some v) (inside : index < state.balances.data.size)
    (small : index < 2 ^ 64) (increment : preset.EFFECTIVE_BALANCE_INCREMENT ≠ 0)
    (due : (getCurrentEpoch state).toNat + preset.EPOCHS_PER_SLASHINGS_VECTOR.toNat / 2 < 2 ^ 64)
    (fits : perIncrement.toNat *
      (v.effectiveBalance.toNat / preset.EFFECTIVE_BALANCE_INCREMENT.toNat) < 2 ^ 64) :
    applySlashingPenaltyElectra state perIncrement index = .ok (state.putBalance index inside
      (slashedBalance v.slashed v.withdrawableEpoch.toNat
        ((getCurrentEpoch state).toNat + preset.EPOCHS_PER_SLASHINGS_VECTOR.toNat / 2)
        v.effectiveBalance.toNat preset.EFFECTIVE_BALANCE_INCREMENT.toNat perIncrement.toNat
        state.balances.data[index].toNat).toUInt64) := by
  have same : state.putBalance index inside state.balances.data[index] = state := by
    simp [BeaconState.putBalance]
  have position : index.toUInt64.toNat = index := by simp; omega
  have half : (preset.EPOCHS_PER_SLASHINGS_VECTOR / 2).toNat =
      preset.EPOCHS_PER_SLASHINGS_VECTOR.toNat / 2 := by simp
  have sum := addChecked_fits (a := getCurrentEpoch state)
    (b := preset.EPOCHS_PER_SLASHINGS_VECTOR / 2) (by rw [half]; exact due)
  have epoch : (getCurrentEpoch state + preset.EPOCHS_PER_SLASHINGS_VECTOR / 2).toNat =
      (getCurrentEpoch state).toNat + preset.EPOCHS_PER_SLASHINGS_VECTOR.toNat / 2 := by
    rw [UInt64.toNat_add, half, Nat.mod_eq_of_lt due]
  have product := mulChecked_fits (a := perIncrement)
    (b := v.effectiveBalance / preset.EFFECTIVE_BALANCE_INCREMENT)
    (by rw [UInt64.toNat_div]; exact fits)
  have quotient : divChecked v.effectiveBalance preset.EFFECTIVE_BALANCE_INCREMENT =
      .ok (v.effectiveBalance / preset.EFFECTIVE_BALANCE_INCREMENT) := ite_eq_right increment
  unfold applySlashingPenaltyElectra slashedBalance
  simp only [getValidatorAt, read, liftAccessor, liftArith, Except.mapError, Bind.bind, Except.bind]
  cases slashed : v.slashed
  · simp [same, pure, Except.pure]
  simp only [ite_true, sum, true_and]
  by_cases reached : getCurrentEpoch state + preset.EPOCHS_PER_SLASHINGS_VECTOR / 2 =
      v.withdrawableEpoch
  · rw [ite_eq_left reached, ite_eq_left (by rw [← epoch, reached])]
    simp only [quotient, product, ofNatChecked_fits small]
    simp only [decreaseBalance, getBalance, position, Array.getElem?_eq_getElem inside,
      BeaconState.setBalance, inside, dite_eq_left, Bind.bind, Except.bind]
    congr 2
    apply UInt64.toNat_inj.mp
    rw [saturatingSub_toNat, UInt64.toNat_mul, UInt64.toNat_div, Nat.mod_eq_of_lt fits]
    have := state.balances.data[index].toNat_lt
    simp
    omega
  · rw [ite_eq_right reached, ite_eq_right (fun h => reached (UInt64.toNat_inj.mp (epoch.trans h)))]
    simp [same, pure, Except.pure]

end LeanLh.Refines.SinglePass
