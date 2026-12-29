module

public import LeanLh.Refines.Payload.Builders

/-!
# `settle_builder_payment`

It moves the payment at an index to the queue of builder withdrawals, and writes an empty payment there. A
payment of amount 0 is dropped. An index past the 64 payments is an error on both sides.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- A vector of the state after a write, as the write of the spec. -/
theorem rooted_writeBack {N : Nat} {α β : Type} [SszType β] (g : α → β) (xs : Model.FixedList N α) (i : Nat)
    (inside : i < N) (x : α) (ys : Model.FixedList N α) (written : ys.vals = Model.writeBack xs.vals i (some x)) :
    rooted g ys = (rooted g xs).set i (g x) inside := by
  refine RootedVector.ext ?_
  simp only [rooted, RootedVector.elements_set, RootedVector.elements_ofVector]
  apply Vector.toArray_inj.mp
  simp [vec, written, Model.writeBack]

/-- One value of a vector of the state. -/
theorem rooted_getElem {N : Nat} {α β : Type} [SszType β] (g : α → β) (xs : Model.FixedList N α) (i : Nat)
    (inside : i < N) {x : α} (held : xs.vals[i]? = some x) : (rooted g xs)[i] = g x := by
  show (vec g xs)[i] = _
  obtain ⟨_, same⟩ := List.getElem?_eq_some_iff.mp held
  simp [vec, same]

theorem empty_payment : builderPendingPayment ⟨0#u64, ⟨Array.repeat 20#usize 0#u8, 0#u64, 0#u64⟩, 0#u64⟩ =
    BuilderPendingPayment.empty := by
  have zero : bytes (Array.repeat 20#usize 0#u8) = Vector.replicate 20 0 := by decide
  simp only [builderPendingPayment, builderPendingWithdrawal, zero, BuilderPendingPayment.empty]
  rfl

theorem default_payment : types.builder.builder_pending_payment.BuilderPendingPayment.Insts.CoreDefaultDefault.default =
    ok ⟨0#u64, ⟨Array.repeat 20#usize 0#u8, 0#u64, 0#u64⟩, 0#u64⟩ := by
  simp only [types.builder.builder_pending_payment.BuilderPendingPayment.Insts.CoreDefaultDefault.default,
    types.builder.builder_pending_withdrawal.BuilderPendingWithdrawal.Insts.CoreDefaultDefault.default,
    alloy_primitives.bits.address.Address.Insts.CoreDefaultDefault.default, bind_ok, bind_tc_ok]
  rfl

/-- The spec at an index inside the vector. -/
theorem settleBuilderPayment_inside (v : View .gloas) (i : UInt64)
    (inside : i.toNat < 2 * Preset.mainnet.SLOTS_PER_EPOCH.toNat)
    {payment : types.builder.builder_pending_payment.BuilderPendingPayment}
    (held : v.extra.builder_pending_payments.vals[i.toNat]? = some payment) :
    settleBuilderPayment v.abs (by decide) i = .ok { v.abs with
      builderPendingWithdrawals := fun _ =>
        ⟨if 0 < u64 payment.withdrawal.amount then
            (v.abs.builderPendingWithdrawals (by decide)).data.push (builderPendingWithdrawal payment.withdrawal)
          else (v.abs.builderPendingWithdrawals (by decide)).data⟩
      builderPendingPayments := fun _ => (v.abs.builderPendingPayments (by decide)).set i.toNat .empty inside } := by
  have entry : (v.abs.builderPendingPayments (by decide))[i.toNat]'inside = builderPendingPayment payment :=
    rooted_getElem builderPendingPayment v.extra.builder_pending_payments i.toNat inside held
  simp only [settleBuilderPayment, dite_eq_left inside, entry]
  rfl

/-- The state of the code after the write of an empty payment and of the queue. -/
theorem settled_abs (v : View .gloas) (i : Nat) (inside : i < 2 * Preset.mainnet.SLOTS_PER_EPOCH.toNat)
    (payments : milhouse.vector.Vector.U64 types.builder.builder_pending_payment.BuilderPendingPayment
      (milhouse.update_map.MaxMap (vec_map.VecMap types.builder.builder_pending_payment.BuilderPendingPayment)))
    (queue : milhouse.progressive_list.ProgressiveList types.builder.builder_pending_withdrawal.BuilderPendingWithdrawal
      (milhouse.update_map.MaxMap (vec_map.VecMap types.builder.builder_pending_withdrawal.BuilderPendingWithdrawal)))
    (written : payments.vals = Model.writeBack v.extra.builder_pending_payments.vals i
      (some ⟨0#u64, ⟨Array.repeat 20#usize 0#u8, 0#u64, 0#u64⟩, 0#u64⟩)) :
    ({ v with extra := { v.extra with
        builder_pending_payments := payments, builder_pending_withdrawals := queue } } : View .gloas).abs =
      { v.abs with
        builderPendingWithdrawals := fun _ => ⟨(queue.vals.map builderPendingWithdrawal).toArray⟩
        builderPendingPayments := fun _ => (v.abs.builderPendingPayments (by decide)).set i .empty inside } := by
  have same := rooted_writeBack (N := 2 * Preset.mainnet.SLOTS_PER_EPOCH.toNat) builderPendingPayment
    v.extra.builder_pending_payments i inside _ payments written
  rw [empty_payment] at same
  exact congrArg (fun p => ({ v.abs with
      builderPendingWithdrawals := fun _ => ⟨(queue.vals.map builderPendingWithdrawal).toArray⟩
      builderPendingPayments := fun _ => p } : BeaconState Preset.mainnet .glamsterdam)) same

theorem settle_builder_payment_corr (setting : Setting spec config) (v : View .gloas) (i : Usize)
    (room : BuilderQueueRoom v.abs (by decide)) :
    StepCorr (state_processing.per_block_processing.settle_builder_payment v.state i)
      (settleBuilderPayment v.abs (by decide) (index i)) (fun _ w => SettleKeep v w) := by
  have size : v.extra.builder_pending_payments.vals.length = 64 := v.extra.builder_pending_payments.len_eq
  have number : (index i).toNat = i.val := index_toNat setting.h64 i
  by_cases inside : (index i).toNat < 2 * Preset.mainnet.SLOTS_PER_EPOCH.toNat
  · have small : i.val < 64 := number ▸ inside
    obtain ⟨payment, held⟩ : ∃ p, v.extra.builder_pending_payments.vals[i.val]? = some p :=
      ⟨_, List.getElem?_eq_getElem (by omega)⟩
    have same : types.builder.builder_pending_withdrawal.BuilderPendingWithdrawal.Insts.CoreCloneClone.clone
        payment.withdrawal = ok payment.withdrawal := by
      simp only [types.builder.builder_pending_withdrawal.BuilderPendingWithdrawal.Insts.CoreCloneClone.clone,
        alloy_primitives.bits.address.Address.Insts.CoreCloneClone.clone, core.clone.impls.CloneU64.clone, lift,
        bind_ok]
    rw [settleBuilderPayment_inside v (index i) inside (number.symm ▸ held)]
    simp only [state_processing.per_block_processing.settle_builder_payment, lh,
      milhouse.vector.Vector.get_mut.U64, held, default_payment, same]
    have written : Model.writeBack v.extra.builder_pending_payments.vals i.val
          (some ⟨0#u64, ⟨Array.repeat 20#usize 0#u8, 0#u64, 0#u64⟩, 0#u64⟩) =
        Model.writeBack v.extra.builder_pending_payments.vals (index i).toNat
          (some ⟨0#u64, ⟨Array.repeat 20#usize 0#u8, 0#u64, 0#u64⟩, 0#u64⟩) := by rw [number]
    by_cases paid : payment.withdrawal.amount > 0#u64
    · have pays : 0 < u64 payment.withdrawal.amount := by
        rw [UInt64.lt_iff_toNat_lt, u64_toNat]; exact paid
      have fits : v.extra.builder_pending_withdrawals.vals.length < Usize.max := by
        have room : (v.extra.builder_pending_withdrawals.vals.map builderPendingWithdrawal).toArray.size + 1 < 2 ^ 64 := room
        have max := Hashing.usize_max setting.h64
        simp only [List.size_toArray, List.length_map] at room; omega
      obtain ⟨queue, pushed, vals⟩ := push_ok (x := payment.withdrawal) fits fits
      simp only [paid, ↓reduceIte, milhouse.progressive_list.ProgressiveList.push, pushed, lh, pays]
      refine Corr.both ⟨_, ({ v with extra := { v.extra with
        builder_pending_payments := ⟨Model.writeBack v.extra.builder_pending_payments.vals i.val (some _),
          by simp [Model.writeBack, size]⟩, builder_pending_withdrawals := queue } } : View .gloas), rfl, ?_, _, _, rfl⟩
      rw [settled_abs v _ inside _ queue written, vals, List.map_append, List.map_cons, List.map_nil, ← List.push_toArray]
      rfl
    · have pays : ¬ 0 < u64 payment.withdrawal.amount := by
        rw [UInt64.lt_iff_toNat_lt, u64_toNat]; exact paid
      simp only [paid, ↓reduceIte, lh, pays]
      refine Corr.both ⟨_, ({ v with extra := { v.extra with
        builder_pending_payments := ⟨Model.writeBack v.extra.builder_pending_payments.vals i.val (some _),
          by simp [Model.writeBack, size]⟩ } } : View .gloas), rfl, ?_, _, _, rfl⟩
      exact settled_abs v _ inside ⟨_, by simp [Model.writeBack, size]⟩ v.extra.builder_pending_withdrawals written
  · have none : v.extra.builder_pending_payments.vals[i.val]? = none :=
      List.getElem?_eq_none (by rw [size, ← number]; exact Nat.not_lt.mp inside)
    simp only [state_processing.per_block_processing.settle_builder_payment, settleBuilderPayment, lh,
      milhouse.vector.Vector.get_mut.U64, none, dite_eq_right inside]
    exact .stop ⟨_, rfl⟩

end LeanLh.Refines
