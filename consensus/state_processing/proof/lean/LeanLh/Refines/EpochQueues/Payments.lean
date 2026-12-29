module

public import LeanLh.Refines.EpochQueues.Iterators
public import LeanLh.Refines.EpochQueues.Defs
public import LeanLh.Refines.Registry.Payments
public import LeanLh.Refines.Operations.Iterators

/-!
# `process_builder_pending_payments`

From Gloas: the payments of the previous epoch that reach the quorum join the queue of the withdrawals of the builders, the
payments of this epoch move down, and the second half empties.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open lean_entry LeanLh.StateAbs View LeanLh.Refines.Withdrawals LeanLh.Refines.Registry LeanLh.Refines.Operations
open state_processing.per_epoch_processing.single_pass

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## In the spec -/

/-- The attesting balance that releases a payment, for a total active balance. -/
def quorumOf (total : Gwei) : Gwei :=
  total / Preset.mainnet.SLOTS_PER_EPOCH * BUILDER_PAYMENT_THRESHOLD_NUMERATOR / BUILDER_PAYMENT_THRESHOLD_DENOMINATOR

/-- The state after the payments, for a quorum. -/
def settle {preset : Preset} {fork : Base.Fork} (gloas : .glamsterdam ≤ fork) (quorum : Gwei) (state : BeaconState preset fork) :
    BeaconState preset fork :=
  { state with
    builderPendingWithdrawals := fun _ => ⟨(state.builderPendingWithdrawals gloas).data ++
      (releasedPayments (state.builderPendingPayments gloas).elements.toList preset.SLOTS_PER_EPOCH.toNat quorum).toArray⟩
    builderPendingPayments := fun _ => shiftPayments (state.builderPendingPayments gloas) }

theorem quorum_fits (total : UInt64) : (total / 32).toNat * (6 : UInt64).toNat < 2 ^ 64 := by
  have := total.toNat_lt
  rw [UInt64.toNat_div]
  simp only [UInt64.reduceToNat]
  omega

theorem getBuilderPaymentQuorumThreshold_eq {fork : Base.Fork} {state : BeaconState Preset.mainnet fork} {total : Gwei}
    (sum : getTotalActiveBalance state = .ok total) : getBuilderPaymentQuorumThreshold state = .ok (quorumOf total) := by
  have fits := quorum_fits total
  have product : mulChecked (total / Preset.mainnet.SLOTS_PER_EPOCH) BUILDER_PAYMENT_THRESHOLD_NUMERATOR =
      .ok (total / Preset.mainnet.SLOTS_PER_EPOCH * BUILDER_PAYMENT_THRESHOLD_NUMERATOR) :=
    mulChecked_of_lt fits
  simp only [getBuilderPaymentQuorumThreshold, sum, product, quorumOf, lh]

theorem builder_payments_settle {fork : Base.Fork} {state : BeaconState Preset.mainnet fork} (gloas : .glamsterdam ≤ fork) {total : Gwei}
    (sum : getTotalActiveBalance state = .ok total) :
    processBuilderPendingPayments state gloas = .ok (settle gloas (quorumOf total) state) := by
  simp only [processBuilderPendingPayments, getBuilderPaymentQuorumThreshold_eq sum, lh]
  rfl

/-! ## Iterators -/

theorem range_yields (n : Nat) : ∀ r : core.ops.range.Range Usize, r.end.val = r.start.val + n →
    ∃ xs : List Usize, xs.length = n ∧ Yields (core.iter.traits.iterator.IteratorRange core.iter.range.StepUsize) xs r := by
  induction n with
  | zero => intro r size; exact ⟨[], rfl, r, Hashing.next_ge_usize r (by omega)⟩
  | succ n ih =>
    intro r size
    obtain ⟨r', start, last, next⟩ := Hashing.next_lt_usize r (by omega)
    obtain ⟨xs, length, yields⟩ := ih r' (by rw [last, start, size]; omega)
    exact ⟨r.start :: xs, by simp [length], r', next, yields⟩

abbrev Payment := types.builder.builder_pending_payment.BuilderPendingPayment
abbrev PaymentWithdrawal := types.builder.builder_pending_withdrawal.BuilderPendingWithdrawal

theorem withdrawal_clone (w : PaymentWithdrawal) :
    types.builder.builder_pending_withdrawal.BuilderPendingWithdrawal.Insts.CoreCloneClone.clone w = ok w := by
  simp only [types.builder.builder_pending_withdrawal.BuilderPendingWithdrawal.Insts.CoreCloneClone.clone,
    alloy_primitives.bits.address.Address.Insts.CoreCloneClone.clone, core.clone.impls.CloneU64.clone, lh]

theorem payment_clone (p : Payment) :
    types.builder.builder_pending_payment.BuilderPendingPayment.Insts.CoreCloneClone.clone p = ok p := by
  simp only [types.builder.builder_pending_payment.BuilderPendingPayment.Insts.CoreCloneClone.clone, withdrawal_clone,
    core.clone.impls.CloneU64.clone, lh]

/-! ## The code -/

theorem get_builder_payment_quorum_threshold_ok (setting : Setting spec config) (ctxt : StateContext) :
    ∃ quorum, get_builder_payment_quorum_threshold ctxt spec = ok (.Ok quorum) ∧
      u64 quorum = quorumOf (u64 ctxt.total_active_balance) := by
  have numerator := setting.fits.builder_payment_threshold_numerator
  have denominator := setting.fits.builder_payment_threshold_denominator
  have fits := quorum_fits (u64 ctxt.total_active_balance)
  have slots : u64 32#u64 = 32 := rfl
  have first : divChecked (u64 ctxt.total_active_balance) 32 = .ok (u64 ctxt.total_active_balance / 32) := rfl
  have second : mulChecked (u64 ctxt.total_active_balance / 32) BUILDER_PAYMENT_THRESHOLD_NUMERATOR =
      .ok (u64 ctxt.total_active_balance / 32 * BUILDER_PAYMENT_THRESHOLD_NUMERATOR) := mulChecked_of_lt fits
  have third : ∀ x, divChecked x BUILDER_PAYMENT_THRESHOLD_DENOMINATOR = .ok (x / BUILDER_PAYMENT_THRESHOLD_DENOMINATOR) :=
    fun _ => rfl
  refine ⟨toU64 (quorumOf (u64 ctxt.total_active_balance)), ?_, u64_toU64 _⟩
  simp only [get_builder_payment_quorum_threshold, lh, slots, first, checked_ok, u64_toU64, numerator, denominator, second, third]
  rfl

/-- The loop that adds the released withdrawals. -/
theorem release_loop_ok (ws : List PaymentWithdrawal) :
    ∀ (iter : alloc.vec.into_iter.IntoIter PaymentWithdrawal) (v : View .gloas), iter.val = ws →
      v.extra.builder_pending_withdrawals.vals.length + ws.length ≤ Usize.max →
      ∃ queue, process_builder_pending_payments_loop iter v.state =
          ok (({ v with extra := { v.extra with builder_pending_withdrawals := queue } } : View .gloas).state, none) ∧
        queue.vals = v.extra.builder_pending_withdrawals.vals ++ ws := by
  unfold process_builder_pending_payments_loop
  induction ws with
  | nil =>
    intro iter v same _
    refine ⟨v.extra.builder_pending_withdrawals, ?_, by simp⟩
    rw [loop.eq_1]
    simp only [process_builder_pending_payments_loop.body, Attestations.into_iter_none same, lh]
  | cons w ws ih =>
    intro iter v same room
    simp only [List.length_cons] at room
    obtain ⟨iter', next, same'⟩ := Attestations.into_iter_some same
    obtain ⟨longer, push, value⟩ := push_ok (x := w) (xs := v.extra.builder_pending_withdrawals) (by omega) (by omega)
    obtain ⟨queue, runs, value'⟩ := ih iter' { v with extra := { v.extra with builder_pending_withdrawals := longer } } same'
      (by rw [value]; simp; omega)
    refine ⟨queue, ?_, by rw [value', value]; simp⟩
    have step : process_builder_pending_payments_loop.body iter v.state =
        ok (.cont (iter', ({ v with extra := { v.extra with builder_pending_withdrawals := longer } } : View .gloas).state)) := by
      simp only [process_builder_pending_payments_loop.body, next, lh, push, okOr, milhouse.progressive_list.ProgressiveList.push]
    rw [loop.eq_1]
    simp only [step, bind_ok]
    exact runs

/-- The payments after one epoch. -/
def shifted (payments : List Payment) : List Payment := payments.drop 32 ++ List.replicate 32 noPayment

/-- One payment of the state. -/
theorem payment_at {U : Type} (xs : milhouse.vector.Vector.U64 Payment U) (i : Nat) (inside : i < xs.vals.length)
    (inside' : i < 2 * Preset.mainnet.SLOTS_PER_EPOCH.toNat) :
    (rooted builderPendingPayment xs : BuilderPendingPayments Preset.mainnet)[i] = builderPendingPayment xs.vals[i] := by
  show (vec builderPendingPayment xs)[i] = _
  simp [vec]

theorem shiftPayments_eq {U : Type} (old new : milhouse.vector.Vector.U64 Payment U) (value : new.vals = shifted old.vals) :
    shiftPayments (preset := Preset.mainnet) (rooted builderPendingPayment old) = rooted builderPendingPayment new := by
  have none_ : builderPendingPayment noPayment = .empty := by decide
  have length := old.len_eq
  refine congrArg RootedVector.ofVector (Vector.ext fun i small => ?_)
  have small' : i < 64 := small
  have slots : Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 := rfl
  refine Eq.trans ?_ (show builderPendingPayment (new.vals[i]'(by rw [new.len_eq]; exact small)) =
    (vec builderPendingPayment new)[i] by simp [vec])
  rw [Vector.getElem_ofFn]
  simp only [value, shifted]
  by_cases early : i < 32
  · rw [dite_eq_left (show i < Preset.mainnet.SLOTS_PER_EPOCH.toNat from early),
      List.getElem_append_left (by rw [List.length_drop]; omega), List.getElem_drop]
    refine (payment_at old (i + 32) (by omega) (show i + 32 < 64 by omega)).trans ?_
    simp only [Nat.add_comm]
  · rw [dite_eq_right (show ¬ i < Preset.mainnet.SLOTS_PER_EPOCH.toNat from early),
      List.getElem_append_right (by rw [List.length_drop]; omega), List.getElem_replicate, none_]

/-- The withdrawals that the code releases. -/
def releasedOf (quorum : U64) (payments : List Payment) : List PaymentWithdrawal :=
  ((payments.take 32).filter fun p => decide (p.weight.val ≥ quorum.val)).map (·.withdrawal)

theorem released_eq {U : Type} (quorum : U64) (payments : milhouse.vector.Vector.U64 Payment U) :
    releasedPayments (rooted builderPendingPayment payments).elements.toList Preset.mainnet.SLOTS_PER_EPOCH.toNat (u64 quorum) =
      (releasedOf quorum payments.vals).map builderPendingWithdrawal := by
  have slots : Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 := rfl
  have elements : (rooted builderPendingPayment payments).elements.toList = payments.vals.map builderPendingPayment := by
    rw [rooted, RootedVector.elements_ofVector]; simp [vec]
  rw [releasedPayments, elements, slots, releasedOf, ← List.map_take, List.filter_map, List.map_map, List.map_map]
  congr 1

theorem process_builder_pending_payments_ok (setting : Setting spec config) (v : View .gloas) (ctxt : StateContext)
    (gloas : .glamsterdam ≤ Live.gloas.fork) (room : v.extra.builder_pending_withdrawals.vals.length + 32 ≤ Usize.max) :
    ∃ queue payments, process_builder_pending_payments v.state ctxt spec =
        ok (.Ok (), ({ v with extra := { v.extra with
          builder_pending_withdrawals := queue, builder_pending_payments := payments } } : View .gloas).state) ∧
      settle gloas (quorumOf (u64 ctxt.total_active_balance)) v.abs = ({ v with extra := { v.extra with
          builder_pending_withdrawals := queue, builder_pending_payments := payments } } : View .gloas).abs := by
  have max := Hashing.usize_max setting.h64
  obtain ⟨quorum, threshold, value⟩ := get_builder_payment_quorum_threshold_ok setting ctxt
  have size := v.extra.builder_pending_payments.len_eq
  have thirtytwo : typenum.uint.Unsigned.to_usize.U16_U0 = ok 32#usize := rfl
  have few : (releasedOf quorum v.extra.builder_pending_payments.vals).length ≤ 32 := by
    rw [releasedOf, List.length_map]
    exact (List.length_filter_le _ _).trans (by rw [List.length_take]; omega)
  -- The withdrawals of the payments that reach the quorum.
  have yields := map_yields _
    process_builder_pending_payments.closure_1.Insts.CoreOpsFunctionFnMutTupleBuilderPendingPaymentBuilderPendingWithdrawal
    () (·.withdrawal) (fun p => by
      simp only [process_builder_pending_payments.closure_1.Insts.CoreOpsFunctionFnMutTupleBuilderPendingPaymentBuilderPendingWithdrawal.call_mut,
        withdrawal_clone, lh]) _ _
    (filter_yields _ process_builder_pending_payments.closure.Insts.CoreOpsFunctionFnMutTupleBuilderPendingPaymentBool quorum
      (fun p => decide (p.weight.val ≥ quorum.val)) (fun p => by
        simp only [process_builder_pending_payments.closure.Insts.CoreOpsFunctionFnMutTupleBuilderPendingPaymentBool.call_mut]; rfl) _ _
      (take_yields _ _ _ (interface_yields (U := milhouse.update_map.MaxMap (vec_map.VecMap Payment)) v.extra.builder_pending_payments.vals)
        32 32#usize rfl))
  obtain ⟨released, collect, value'⟩ := Attestations.collect_vec_ok _ _ _ yields (by
    show (releasedOf quorum v.extra.builder_pending_payments.vals).length ≤ _; omega)
  obtain ⟨iter, into, same_⟩ : ∃ iter : alloc.vec.into_iter.IntoIter PaymentWithdrawal,
      alloc.vec.IntoIteratorVec.into_iter released = ok iter ∧ iter.val = released.val := ⟨released, rfl, rfl⟩
  obtain ⟨queue, runs, queued⟩ := release_loop_ok released.val iter v same_ (by
    rw [value']; show _ + (releasedOf quorum v.extra.builder_pending_payments.vals).length ≤ _; omega)
  -- The payments of the next epoch.
  obtain ⟨positions, count, range⟩ := range_yields 32 ⟨0#usize, 32#usize⟩ rfl
  have yields' := chain_yields _ _ _ _ _ _
    (cloned_yields _ types.builder.builder_pending_payment.BuilderPendingPayment.Insts.CoreCloneClone payment_clone _ _
      (skip_yields _ _ _ (interface_yields (U := milhouse.update_map.MaxMap (vec_map.VecMap Payment)) v.extra.builder_pending_payments.vals)
        32#usize))
    (map_yields _ process_builder_pending_payments.closure_2.Insts.CoreOpsFunctionFnMutTupleUsizeBuilderPendingPayment () (fun _ => noPayment)
      (fun _ => by
        simp only [process_builder_pending_payments.closure_2.Insts.CoreOpsFunctionFnMutTupleUsizeBuilderPendingPayment.call_mut,
          noPayment_ok, lh]) _ _ range)
  have same : v.extra.builder_pending_payments.vals.drop (32#usize).val ++ positions.map (fun _ => noPayment) =
      shifted v.extra.builder_pending_payments.vals := by
    rw [shifted, List.map_const', count]; rfl
  rw [same] at yields'
  have length : (shifted v.extra.builder_pending_payments.vals).length = 64 := by simp [shifted, size]
  obtain ⟨updated, collect', value''⟩ := Attestations.collect_vec_ok _ _ _ yields' (by omega)
  have full : updated.val.length = 64 := by rw [value'', length]
  refine ⟨queue, ⟨updated.val, full⟩, ?_, ?_⟩
  · have made : milhouse.vector.Vector.new.U64 (milhouse.update_map.MaxMap (vec_map.VecMap Payment)) updated =
        ok (.Ok ⟨updated.val, full⟩) := by
      simp only [milhouse.vector.Vector.new.U64, full, ↓reduceDIte]
    have take_ : ∀ it : milhouse.interface_iter.InterfaceIter Payment (milhouse.update_map.MaxMap (vec_map.VecMap Payment)),
        core.iter.traits.iterator.Iterator.take.default it 32#usize = ok ⟨it, 32#usize⟩ := fun _ => rfl
    have blanket : ∀ it, core.iter.traits.collect.IntoIterator.Blanket.into_iter
        (core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator
          (core.iter.traits.iterator.IteratorRange core.iter.range.StepUsize)
          process_builder_pending_payments.closure_2.Insts.CoreOpsFunctionFnMutTupleUsizeBuilderPendingPayment) it = ok it :=
      fun _ => rfl
    -- The state after the loop as one name.
    suffices run : ∀ w : View .gloas, process_builder_pending_payments_loop iter v.state = ok (w.state, none) →
        w.extra.builder_pending_payments = v.extra.builder_pending_payments →
        process_builder_pending_payments v.state ctxt spec = ok (.Ok (), ({ w with extra := { w.extra with
          builder_pending_payments := ⟨updated.val, full⟩ } } : View .gloas).state) from run _ runs rfl
    intro w runs kept
    simp only [process_builder_pending_payments, threshold, thirtytwo, lh, milhouse.vector.Vector.iter.U64,
      core.iter.traits.iterator.Iterator.take.trait_default, core.iter.traits.iterator.Iterator.filter,
      core.iter.traits.iterator.Iterator.map, core.iter.traits.iterator.Iterator.skip, core.iter.traits.iterator.Iterator.cloned,
      core.iter.traits.iterator.Iterator.chain, take_, blanket, collect, into, runs, kept, collect', made, okOr]
  · have shift := shiftPayments_eq v.extra.builder_pending_payments ⟨updated.val, full⟩ value''
    have release := released_eq quorum v.extra.builder_pending_payments
    have value' : released.val = releasedOf quorum v.extra.builder_pending_payments.vals := value'
    have joined : (⟨(v.extra.builder_pending_withdrawals.vals.map builderPendingWithdrawal).toArray ++
        (releasedPayments (rooted builderPendingPayment v.extra.builder_pending_payments).elements.toList
          Preset.mainnet.SLOTS_PER_EPOCH.toNat (u64 quorum)).toArray⟩ : ProgressiveList BuilderPendingWithdrawal) =
        ⟨(queue.vals.map builderPendingWithdrawal).toArray⟩ := by
      rw [release, queued, value', List.map_append, List.append_toArray]
    rw [← value]
    exact congr (congrArg (fun q p => { v.abs with
      builderPendingWithdrawals := fun _ => q, builderPendingPayments := fun _ => p }) joined) shift

end LeanLh.Refines
