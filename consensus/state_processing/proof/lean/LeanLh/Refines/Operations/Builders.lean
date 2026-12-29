module

public import LeanLh.Refines.Operations.Iterators
public import LeanLh.Refines.Operations.Keep

/-!
# Builders: the reads

The builder with a key, whether a builder is active, and what it still owes. The registry of builders has no
cache of keys in this code: each request scans the registry.
-/

@[expose] public section

namespace LeanLh.Refines.Operations

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Withdrawals

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem u64_index_toNat (i : U64) : (u64 i).toNat = i.val := rfl

theorem builders_data (v : View .gloas) (gloas) :
    (v.abs.builders gloas).data = (v.extra.builders.vals.map builder).toArray := rfl

theorem builders_get (v : View .gloas) (gloas) (i : Nat) :
    (v.abs.builders gloas).data[i]? = v.extra.builders.vals[i]?.map builder := by
  simp [builders_data]

theorem key_eq (a b : bls.generic_public_key_bytes.GenericPublicKeyBytes blst.min_pk.PublicKey) :
    decide (a.bytes.val = b.bytes.val) = (pubkey a == pubkey b) := by
  rw [Bool.eq_iff_iff, decide_eq_true_eq, beq_iff_eq]
  constructor
  · intro h
    have same : a.bytes = b.bytes := Std.Array.ext _ _ h
    simp only [pubkey, same]
  · intro h
    rw [Registry.pubkey_injective h]

/-- A scan for the builder with a key gives the builder of the spec. -/
theorem find_builder {P : Type} (setting : Setting spec config) (v : View .gloas) (gloas)
    (key : bls.generic_public_key_bytes.GenericPublicKeyBytes blst.min_pk.PublicKey)
    (fn : core.ops.function.FnMut P types.builder.builder.Builder Bool) (p : P)
    (run : ∀ b, fn.call_mut p b = ok (decide (b.pubkey.bytes.val = key.bytes.val), p)) :
    (∃ it, core.iter.traits.iterator.Iterator.position
        (milhouse.progressive_list.ProgressiveListIter.Insts.CoreIterTraitsIteratorIterator types.builder.builder.Builder
          (milhouse.update_map.MaxMap (vec_map.VecMap types.builder.builder.Builder))) fn ⟨v.extra.builders.vals⟩ p =
          ok (none, it) ∧ findBuilderByPubkey v.abs gloas (pubkey key) = none) ∨
    (∃ (i : Usize) (it : _) (b : _) (h : i.val < (v.abs.builders gloas).data.size),
      core.iter.traits.iterator.Iterator.position
        (milhouse.progressive_list.ProgressiveListIter.Insts.CoreIterTraitsIteratorIterator types.builder.builder.Builder
          (milhouse.update_map.MaxMap (vec_map.VecMap types.builder.builder.Builder))) fn ⟨v.extra.builders.vals⟩ p =
          ok (some i, it) ∧ v.extra.builders.vals[i.val]? = some b ∧ (v.abs.builders gloas).data[i.val] = builder b ∧
        findBuilderByPubkey v.abs gloas (pubkey key) = some ⟨i.val, h⟩) := by
  have small : v.extra.builders.vals.length < 2 ^ 64 := by
    have most := v.extra.builders.len_le_max
    have max := Hashing.usize_max setting.h64
    omega
  obtain ⟨r, it, go, eq⟩ := position_ok setting.h64 _ fn p _ run _ _ (progressive_yields v.extra.builders.vals) small
  have spec_eq : (findBuilderByPubkey v.abs gloas (pubkey key)).map (·.val) = r.map (·.val) := by
    rw [eq, findBuilderByPubkey, ← Array.findIdx?_eq_map_findFinIdx?_val, builders_data, List.findIdx?_toArray,
      List.findIdx?_map]
    congr 1
    funext b
    exact (key_eq b.pubkey key).symm
  cases r with
  | none =>
    refine .inl ⟨it, go, ?_⟩
    simpa using spec_eq
  | some i =>
    obtain ⟨⟨j, h⟩, found, same⟩ := Option.map_eq_some_iff.mp spec_eq
    simp only at same
    subst same
    have inside : i.val < v.extra.builders.vals.length := by simpa [builders_data] using h
    exact .inr ⟨i, it, v.extra.builders.vals[i.val], h, go, List.getElem?_eq_getElem inside, by simp [builders_data], found⟩

/-- `get_builder` is `getBuilder`. -/
theorem get_builder_ok (setting : Setting spec config) (v : View .gloas) (gloas) (i : U64) :
    types.state.beacon_state.BeaconState.get_builder v.state i = ok (match v.extra.builders.vals[i.val]? with
      | some b => .Ok b
      | none => .Err (.UnknownBuilder i)) ∧
    getBuilder v.abs gloas (u64 i) = match v.extra.builders.vals[i.val]? with
      | some b => .ok (builder b)
      | none => .error (.builderIndexOutOfRange (u64 i)) := by
  constructor
  · simp only [types.state.beacon_state.BeaconState.get_builder, lh, milhouse.progressive_list.ProgressiveList.get,
      cast_usize_val setting.h64]
    cases v.extra.builders.vals[i.val]? <;> rfl
  · rw [getBuilder, builders_get, u64_index_toNat]
    cases v.extra.builders.vals[i.val]? <;> rfl

/-- `is_active_builder` is `isActiveBuilder`. -/
theorem is_active_builder_corr (setting : Setting spec config) (v : View .gloas) (gloas) (i : U64) :
    ReadCorr (types.state.beacon_state.BeaconState.is_active_builder v.state i spec)
      (isActiveBuilder v.abs gloas (u64 i)) (· = ·) := by
  obtain ⟨run, found⟩ := get_builder_ok setting v gloas i
  simp only [types.state.beacon_state.BeaconState.is_active_builder, isActiveBuilder, run, found, lh]
  cases v.extra.builders.vals[i.val]? with
  | none => simp only [lh]; exact .stop ⟨_, rfl⟩
  | some b =>
    simp only [lh]
    rw [View.abs_finalized_checkpoint]
    show Corr (if u64 b.deposit_epoch < u64 v.finalized_checkpoint.epoch then _ else _)
      (.ok (decide (u64 b.deposit_epoch < u64 v.finalized_checkpoint.epoch) &&
        u64 b.withdrawable_epoch == FAR_FUTURE_EPOCH)) _ _
    split
    · rename_i deposited
      exact .both ⟨_, rfl, by simp [deposited, setting.fits.far_future_epoch, Bool.beq_eq_decide_eq]⟩
    · rename_i deposited
      exact .both ⟨_, rfl, by simp [deposited]⟩

/-- An active builder has not started to exit. -/
theorem active_builder_staying (setting : Setting spec config) (v : View .gloas) (gloas) (i : U64)
    {b : types.builder.builder.Builder} (entry : v.extra.builders.vals[i.val]? = some b)
    (active : isActiveBuilder v.abs gloas (u64 i) = .ok true) : u64 b.withdrawable_epoch = FAR_FUTURE_EPOCH := by
  obtain ⟨-, found⟩ := get_builder_ok setting v gloas i
  rw [entry] at found
  rw [isActiveBuilder, found] at active
  have both : (decide ((builder b).depositEpoch < v.abs.finalizedCheckpoint.epoch) &&
      (builder b).withdrawableEpoch == FAR_FUTURE_EPOCH) = true := Except.ok.inj active
  exact beq_iff_eq.mp (Bool.and_eq_true_iff.mp both).2

/-- The place of a builder as a `u64`. -/
theorem place_u64 (setting : Setting spec config) (i : Usize) :
    ofNatChecked i.val = .ok (u64 (UScalar.cast .U64 i)) := by
  have value := Hashing.cast_u64_val setting.h64 i
  exact ofNatChecked_ok_iff.mpr ⟨Hashing.usize_lt setting.h64 i, value⟩

/-! ## What a builder owes -/

/-- The amount of a queued withdrawal, if it is one of the builder. -/
def amountFor (i : U64) (w : types.builder.builder_pending_withdrawal.BuilderPendingWithdrawal) : Option U64 :=
  if w.builder_index = i then some w.amount else none

theorem owedBy_eq (i : U64) (xs : List types.builder.builder_pending_withdrawal.BuilderPendingWithdrawal) :
    owedBy (u64 i) (xs.map builderPendingWithdrawal) =
      ((xs.filterMap (amountFor i)).map fun x => (u64 x).toNat).sum := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    rw [owedBy] at ih ⊢
    rw [List.map_cons, List.map_cons, List.sum_cons, ih]
    by_cases same : x.builder_index = i
    · rw [List.filterMap_cons_some (by simp [amountFor, same]; rfl), List.map_cons, List.sum_cons]
      simp [builderPendingWithdrawal, same]
    · have other : ¬ u64 x.builder_index = u64 i := by rwa [u64_eq_iff]
      rw [List.filterMap_cons_none (by simp [amountFor, same])]
      simp [builderPendingWithdrawal, other]

/-- `get_pending_balance_to_withdraw_for_builder` adds two checked sums, and the spec takes the sum of all. -/
theorem get_pending_balance_to_withdraw_for_builder_corr (setting : Setting spec config) (v : View .gloas) (gloas)
    (i : U64) :
    ReadCorr (types.state.beacon_state.BeaconState.get_pending_balance_to_withdraw_for_builder v.state i)
      (getPendingBalanceToWithdrawForBuilder v.abs gloas (u64 i)) (fun r total => u64 r = total) := by
  have queued : ∀ w, types.state.beacon_state.BeaconState.get_pending_balance_to_withdraw_for_builder.closure.Insts.CoreOpsFunctionFnMutTupleBuilderPendingWithdrawalOptionU64.call_mut
      i w = ok (amountFor i w, i) := by
    intro w
    simp [types.state.beacon_state.BeaconState.get_pending_balance_to_withdraw_for_builder.closure.Insts.CoreOpsFunctionFnMutTupleBuilderPendingWithdrawalOptionU64.call_mut,
      core.bool.Bool.then_some, amountFor]
  have promised : ∀ p, types.state.beacon_state.BeaconState.get_pending_balance_to_withdraw_for_builder.closure_1.Insts.CoreOpsFunctionFnMutTupleBuilderPendingPaymentOptionU64.call_mut
      i p = ok (amountFor i p.withdrawal, i) := by
    intro p
    simp [types.state.beacon_state.BeaconState.get_pending_balance_to_withdraw_for_builder.closure_1.Insts.CoreOpsFunctionFnMutTupleBuilderPendingPaymentOptionU64.call_mut,
      core.bool.Bool.then_some, amountFor]
  have sum := safe_sum_eq _ _ _ (filter_map_yields _
    types.state.beacon_state.BeaconState.get_pending_balance_to_withdraw_for_builder.closure.Insts.CoreOpsFunctionFnMutTupleBuilderPendingWithdrawalOptionU64
    i _ queued _ _ (progressive_yields (U := milhouse.update_map.MaxMap (vec_map.VecMap types.builder.builder_pending_withdrawal.BuilderPendingWithdrawal)) v.extra.builder_pending_withdrawals.vals))
  have sum' := safe_sum_eq _ _ _ (filter_map_yields _
    types.state.beacon_state.BeaconState.get_pending_balance_to_withdraw_for_builder.closure_1.Insts.CoreOpsFunctionFnMutTupleBuilderPendingPaymentOptionU64
    i _ promised _ _ (interface_yields (U := milhouse.update_map.MaxMap (vec_map.VecMap types.builder.builder_pending_payment.BuilderPendingPayment)) v.extra.builder_pending_payments.vals))
  have total : pendingBuilderTotal v.abs gloas (u64 i) =
      ((v.extra.builder_pending_withdrawals.vals.filterMap (amountFor i)).map fun x => (u64 x).toNat).sum +
      ((v.extra.builder_pending_payments.vals.filterMap fun p => amountFor i p.withdrawal).map
          fun x => (u64 x).toNat).sum := by
    have split := owedBy_eq i (v.extra.builder_pending_payments.vals.map (·.withdrawal))
    rw [List.filterMap_map] at split
    rw [pendingBuilderTotal, View.abs_builder_pending_withdrawals, View.abs_builder_pending_payments]
    refine congr (congrArg _ (owedBy_eq i _)) (Eq.trans (congrArg (owedBy (u64 i)) ?_) split)
    show ((v.extra.builder_pending_payments.vals.map builderPendingPayment).toArray.toList.map (·.withdrawal)) = _
    simp only [List.map_map]
    rfl
  have start : (0 : UInt64).toNat = 0 := rfl
  rw [sum_checked, start, Nat.zero_add] at sum sum'
  rw [getPendingBalanceToWithdrawForBuilder, total]
  simp only [types.state.beacon_state.BeaconState.get_pending_balance_to_withdraw_for_builder, lh,
    milhouse.progressive_list.ProgressiveList.iter, milhouse.vector.Vector.iter.U64,
    core.iter.traits.iterator.Iterator.filter_map, sum, sum']
  generalize ((v.extra.builder_pending_withdrawals.vals.filterMap (amountFor i)).map fun x => (u64 x).toNat).sum = queue
  generalize ((v.extra.builder_pending_payments.vals.filterMap fun p => amountFor i p.withdrawal).map
      fun x => (u64 x).toNat).sum = bids
  clear total sum sum' queued promised
  cases first : Uint64.ofNat? queue with
  | none =>
    rw [ofNat?_eq_none_iff] at first
    rw [ofNat?_eq_none_iff.mpr (show 2 ^ 64 ≤ queue + bids by omega)]
    simp only [checked, lh]
    exact .stop ⟨_, rfl⟩
  | some a =>
    rw [ofNat?_eq_some_iff] at first
    cases second : Uint64.ofNat? bids with
    | none =>
      rw [ofNat?_eq_none_iff] at second
      rw [ofNat?_eq_none_iff.mpr (show 2 ^ 64 ≤ queue + bids by omega)]
      simp only [checked, lh]
      exact .stop ⟨_, rfl⟩
    | some b =>
      rw [ofNat?_eq_some_iff] at second
      subst first second
      simp only [checked, lh, u64_toU64]
      by_cases small : a.toNat + b.toNat < 2 ^ 64
      · rw [addChecked_of_lt small, ← toNat_add_of_lt small, ofNat?_toNat]
        exact .both ⟨_, rfl, u64_toU64 _⟩
      · rw [addChecked, ite_eq_right small, ofNat?_eq_none_iff.mpr (show 2 ^ 64 ≤ a.toNat + b.toNat by omega)]
        simp only [lh, core.convert.into.as_FnOnce.call_once]
        exact .stop ⟨_, rfl⟩

end LeanLh.Refines.Operations
