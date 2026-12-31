module

public import LeanLh.Refines.Registry.SlashReady
public import LeanLh.Refines.Operations.Basics

/-!
# Compounding credentials, and the queue of the excess balance

The write of the credentials changes no field that a cache reads.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Registry

@[lh] theorem validator_clone_eq (x) : types.validator.validator.Validator.Insts.CoreCloneClone.clone x = ok x := by
  cases x
  simp only [types.validator.validator.Validator.Insts.CoreCloneClone.clone, lh,
    bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreCloneClone.clone,
    alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCloneClone.clone, core.clone.impls.CloneU64.clone,
    core.clone.impls.CloneBool.clone, types.core.slot_epoch.Epoch.Insts.CoreCloneClone.clone]

/-- The write of the first byte of the credentials. -/
theorem compound_ok (c : alloy_primitives.bits.fixed.FixedBytes 32#usize) (b : U8) :
    ∃ c', Array.update c 0#usize b = ok c' ∧ root c' = (root c).set 0 (byte b) := by
  obtain ⟨c', run, eq⟩ := Hashing.spec_imp_exists (Array.update_spec c 0#usize b (by simp))
  refine ⟨c', run, ?_⟩
  subst eq
  apply Vector.toArray_inj.mp
  simp [root, bytes, List.map_set]

theorem infinity_bytes : bytes Model.infinitySignature = Cryptography.Bls.Signatures.G2_POINT_AT_INFINITY := by decide

end Registry

open Registry

theorem queue_excess_active_balance_corr (setting : Setting spec config) (v : View f) (ready : RegistryReady v)
    (i : Usize) (room : f = .gloas → v.pending_deposits.vals.length < 2 ^ 63) :
    StepCorr (types.state.beacon_state.BeaconState.queue_excess_active_balance v.state i spec)
      (queueExcessActiveBalance v.abs f.electra (index i))
      (fun _ w => (∃ balances pending_deposits, w = { v with balances, pending_deposits }) ∧ RegistryReady w) := by
  have h64 := setting.h64
  have minimum := setting.fits.min_activation_balance
  simp only [types.state.beacon_state.BeaconState.queue_excess_active_balance, queueExcessActiveBalance,
    getBalance_abs h64, lh]
  cases entry : v.balances.vals[i.val]? with
  | none =>
    simp only [lh]
    exact .err
  | some balance =>
    have inside : i.val < v.balances.vals.length := (List.getElem?_eq_some_iff.mp entry).1
    simp only [lh]
    have same : balance > spec.min_activation_balance ↔ Preset.mainnet.MIN_ACTIVATION_BALANCE < u64 balance := by
      rw [← minimum]; exact Iff.rfl
    by_cases above : Preset.mainnet.MIN_ACTIVATION_BALANCE < u64 balance
    · have enough : Uint64.subChecked (u64 balance) (u64 spec.min_activation_balance) =
          .ok (u64 balance - Preset.mainnet.MIN_ACTIVATION_BALANCE) := by
        rw [minimum]; exact ite_eq_left (UInt64.le_of_lt above)
      simp only [same.mpr above, above, ↓reduceIte, enough, lh]
      cases found : v.validators.vals[i.val]? with
      | none =>
        simp only [lh, setVals_writeBack_some, View.ofMut1099511627776_mutOf, getValidator_abs h64, found]
        exact .err (s := View.state (v.setBalance i.val spec.min_activation_balance))
      | some x =>
        have write := setBalance_abs h64 v i spec.min_activation_balance inside
        rw [minimum] at write
        simp only [lh, setVals_writeBack_some, View.ofMut1099511627776_mutOf, getValidator_abs h64, found, write,
          View.abs_pending_deposits, bls.generic_signature.GenericSignature.infinity,
          bls.generic_signature_bytes.GenericSignatureBytes.Insts.CoreConvertFromGenericSignature.from]
        generalize deposit : types.deposit.pending_deposit.PendingDeposit.mk x.pubkey x.withdrawal_credentials
          (toU64 (u64 balance - Preset.mainnet.MIN_ACTIVATION_BALANCE)) ⟨Model.infinitySignature⟩ spec.genesis_slot = d
        have deposited : (⟨(validator x).pubkey, (validator x).withdrawalCredentials,
            u64 balance - Preset.mainnet.MIN_ACTIVATION_BALANCE, Cryptography.Bls.Signatures.G2_POINT_AT_INFINITY,
            GENESIS_SLOT⟩ : PendingDeposit) = pendingDeposit d := by
          rw [← deposit, ← infinity_bytes, ← setting.fits.genesis_slot]
          simp only [pendingDeposit, validator, u64_toU64, signature]
        rw [deposited]
        refine (?_ : StepCorr _ ((appendWithinLimit (View.vals pendingDeposit v.pending_deposits) (pendingDeposit d)).bind
          fun pending => .ok { (v.setBalance i.val spec.min_activation_balance).abs with pendingDeposits := fun _ => pending }) _)
        rcases Operations.push_append h64 (by decide) pendingDeposit v.pending_deposits d room with
          ⟨ys, run, _, append⟩ | ⟨e, run, append⟩
        · rw [append]
          simp only [run, lh, okOr_ok, View.ofMut134217728_mutOf, Except.bind]
          exact .inl ⟨_, _, rfl, rfl, (), { v.setBalance i.val spec.min_activation_balance with pending_deposits := ys }, rfl,
            View.abs_with_pending_deposits _ ys, ⟨_, _, rfl⟩,
            (ready.with_balances (setAt v.balances i.val spec.min_activation_balance) (by simp)).with_pending_deposits ys⟩
        · rw [append]
          simp only [run, lh, Except.bind, BeaconStateError.From_milhouse_error_Error.BeaconStateError.From_milhouse_error_Error.from]
          exact .inr ⟨_, _, rfl, rfl, _, rfl⟩
    · simp only [show ¬ balance > spec.min_activation_balance from fun h => above (same.mp h), above, ↓reduceIte, lh]
      rw [setVals_writeBack_some, setAt_self entry, View.ofMut1099511627776_mutOf]
      exact .ok ⟨⟨_, _, rfl⟩, ready⟩

theorem switch_to_compounding_validator_corr (setting : Setting spec config) (v : View f) (ready : RegistryReady v)
    (i : Usize) (room : f = .gloas → v.pending_deposits.vals.length < 2 ^ 63) :
    StepCorr (types.state.beacon_state.BeaconState.switch_to_compounding_validator v.state i spec)
      (switchToCompoundingValidator v.abs f.electra (index i))
      (fun _ w => (∃ validators balances pending_deposits,
          w = { v with validators, balances, pending_deposits }) ∧ RegistryReady w) := by
  have h64 := setting.h64
  simp only [types.state.beacon_state.BeaconState.switch_to_compounding_validator, switchToCompoundingValidator,
    getValidator_abs h64, lh]
  cases found : v.validators.vals[i.val]? with
  | none =>
    simp only [lh]
    exact .err
  | some x =>
    have inside : i.val < v.validators.vals.length := (List.getElem?_eq_some_iff.mp found).1
    obtain ⟨c, update, changed⟩ := compound_ok x.withdrawal_credentials spec.compounding_withdrawal_prefix_byte
    simp only [alloy_primitives.bits.fixed.FixedBytes.Insts.CoreConvertAsMutArrayU8N.as_mut, update, lh,
      setVals_writeBack_some, View.ofMut1099511627776_mutOf]
    generalize written : types.validator.validator.Validator.mk x.pubkey c x.effective_balance x.slashed
      x.activation_eligibility_epoch x.activation_epoch x.exit_epoch x.withdrawable_epoch = y
    have write := setValidator_abs h64 v i y inside
    have same : validator y = { validator x with
        withdrawalCredentials := (validator x).withdrawalCredentials.set 0 COMPOUNDING_WITHDRAWAL_PREFIX[0] } := by
      rw [← written, ← setting.fits.compounding_withdrawal_prefix_byte]
      simp only [validator, changed]
    rw [← same, write]
    simp only [lh]
    have epochs : y.exit_epoch = x.exit_epoch ∧ y.slashed = x.slashed ∧ y.pubkey = x.pubkey ∧
        y.effective_balance = x.effective_balance ∧ y.activation_epoch = x.activation_epoch := by simp [← written]
    have ready' : RegistryReady (v.setValidator i.val y) := by
      refine ready_of_written ready v.exit_cache
        (written_of_view found rfl rfl rfl epochs.2.2.1 epochs.2.2.2.1 epochs.2.2.2.2 fun epoch _ => ?_) epochs.2.1 ?_
      · rw [same]; rfl
      · refine (exitsOk_iff _ _).mpr fun built => ?_
        have before := (exitsOk_iff v v.exit_cache).mp ready.caches.exits built
        exact Nat.le_trans before (Nat.le_of_eq (exits_congr (map_set_same _ found epochs.1)).symm)
    rcases queue_excess_active_balance_corr setting (v.setValidator i.val y) ready' i room with
      ⟨_, _, run, accepted, _, w, r_eq, abs, ⟨_, _, shape⟩, ready2⟩ | ⟨⟨_, _⟩, _, run, rejected, e, rfl⟩
    · subst r_eq
      simp only [View.setValidator] at run accepted ⊢
      simp only [run, accepted, lh]
      exact .inl ⟨_, _, rfl, rfl, (), w, rfl, abs, ⟨_, _, _, shape⟩, ready2⟩
    · simp only [View.setValidator] at run rejected ⊢
      simp only [run, rejected, lh]
      exact .inr ⟨_, _, rfl, rfl, _, rfl⟩

/-! ## The balance that waits to be withdrawn -/

namespace Registry

abbrev PartialWithdrawal := types.withdrawal.pending_partial_withdrawal.PendingPartialWithdrawal

/-- The amounts of the withdrawals of one validator. -/
def amountsOf (i : Usize) (xs : List PartialWithdrawal) : Nat :=
  (xs.map fun x => if (UScalar.cast .Usize x.validator_index : Usize) = i then x.amount.val else 0).sum

open types.state.beacon_state.BeaconState.get_pending_balance_to_withdraw.closure.Insts in
/-- The filter goes past a withdrawal of another validator. -/
theorem pending_skip (f : Live) (i : Usize) (x : PartialWithdrawal) (xs : List PartialWithdrawal) (total : U64)
    (other : (UScalar.cast .Usize x.validator_index : Usize) ≠ i) :
    types.state.beacon_state.BeaconState.get_pending_balance_to_withdraw_loop.body ⟨View.iterOf f (x :: xs), i⟩ total =
      types.state.beacon_state.BeaconState.get_pending_balance_to_withdraw_loop.body ⟨View.iterOf f xs, i⟩ total := by
  have head : ∀ it, it = View.iterOf f (x :: xs) →
      core.iter.adapters.filter.Filter.Insts.CoreIterTraitsIteratorIterator.next
        (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator PartialWithdrawal
          (milhouse.update_map.MaxMap (vec_map.VecMap PartialWithdrawal)))
        CoreOpsFunctionFnMutTuplePendingPartialWithdrawalBool ⟨it, i⟩ =
      core.iter.adapters.filter.Filter.Insts.CoreIterTraitsIteratorIterator.next
        (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator PartialWithdrawal
          (milhouse.update_map.MaxMap (vec_map.VecMap PartialWithdrawal)))
        CoreOpsFunctionFnMutTuplePendingPartialWithdrawalBool ⟨View.iterOf f xs, i⟩ := by
    rintro _ rfl
    conv => lhs; rw [core.iter.adapters.filter.Filter.Insts.CoreIterTraitsIteratorIterator.next.eq_1]
    simp only [View.iterOf_next_cons, lh, CoreOpsFunctionFnMutTuplePendingPartialWithdrawalBool.call_mut, other, ↓reduceIte]
  simp only [types.state.beacon_state.BeaconState.get_pending_balance_to_withdraw_loop.body, head _ rfl]

open types.state.beacon_state.BeaconState.get_pending_balance_to_withdraw.closure.Insts in
theorem pending_add (f : Live) (i : Usize) (x : PartialWithdrawal) (xs : List PartialWithdrawal) (total : U64)
    (mine : (UScalar.cast .Usize x.validator_index : Usize) = i) :
    ∃ c, types.state.beacon_state.BeaconState.get_pending_balance_to_withdraw_loop.body ⟨View.iterOf f (x :: xs), i⟩ total = ok c ∧
      if total.val + x.amount.val < 2 ^ 64 then ∃ sum, c = .cont (⟨View.iterOf f xs, i⟩, sum) ∧ sum.val = total.val + x.amount.val
      else ∃ e, c = .done (.Err e) := by
  simp only [types.state.beacon_state.BeaconState.get_pending_balance_to_withdraw_loop.body]
  rw [core.iter.adapters.filter.Filter.Insts.CoreIterTraitsIteratorIterator.next.eq_1]
  simp only [View.iterOf_next_cons, lh, CoreOpsFunctionFnMutTuplePendingPartialWithdrawalBool.call_mut, mine, ↓reduceIte]
  by_cases fits : total.val + x.amount.val < 2 ^ 64
  · have sum : Uint64.addChecked (u64 total) (u64 x.amount) = .ok (u64 total + u64 x.amount) :=
      ite_eq_left (by rw [u64_toNat, u64_toNat]; exact fits)
    simp only [sum, lh, ite_eq_left fits]
    refine ⟨_, rfl, _, rfl, ?_⟩
    rw [← u64_toNat, u64_toU64, UInt64.toNat_add, u64_toNat, u64_toNat, Nat.mod_eq_of_lt fits]
  · have sum : ∃ err, Uint64.addChecked (u64 total) (u64 x.amount) = .error err :=
      ⟨_, ite_eq_right (by rw [u64_toNat, u64_toNat]; exact fits)⟩
    obtain ⟨err, sum⟩ := sum
    obtain ⟨err', failed⟩ := checked_error err
    simp only [sum, failed, lh, ite_eq_right fits]
    exact ⟨_, rfl, _, rfl⟩

theorem pending_loop_ok (f : Live) (i : Usize) (xs : List PartialWithdrawal) (total : U64) :
    ∃ r, types.state.beacon_state.BeaconState.get_pending_balance_to_withdraw_loop ⟨View.iterOf f xs, i⟩ total = ok r ∧
      if total.val + amountsOf i xs < 2 ^ 64 then ∃ sum, r = .Ok sum ∧ sum.val = total.val + amountsOf i xs
      else ∃ e, r = .Err e := by
  unfold types.state.beacon_state.BeaconState.get_pending_balance_to_withdraw_loop
  induction xs generalizing total with
  | nil =>
    have stop : types.state.beacon_state.BeaconState.get_pending_balance_to_withdraw_loop.body ⟨View.iterOf f [], i⟩ total = ok (.done (.Ok total)) := by
      simp only [types.state.beacon_state.BeaconState.get_pending_balance_to_withdraw_loop.body]
      rw [core.iter.adapters.filter.Filter.Insts.CoreIterTraitsIteratorIterator.next.eq_1]
      simp only [View.iterOf_next_nil, lh]
    refine ⟨.Ok total, by rw [loop.eq_1]; simp only [stop, bind_ok], ?_⟩
    rw [ite_eq_left (by simpa [amountsOf] using total.hBounds)]
    exact ⟨_, rfl, by simp [amountsOf]⟩
  | cons x xs ih =>
    by_cases mine : (UScalar.cast .Usize x.validator_index : Usize) = i
    · have more : amountsOf i (x :: xs) = x.amount.val + amountsOf i xs := by simp [amountsOf, mine]
      obtain ⟨c, run, eq⟩ := pending_add f i x xs total mine
      rw [loop.eq_1]
      simp only [run, bind_ok, more]
      by_cases fits : total.val + x.amount.val < 2 ^ 64
      · rw [ite_eq_left fits] at eq
        obtain ⟨sum, rfl, value⟩ := eq
        obtain ⟨r, run', eq'⟩ := ih sum
        exact ⟨r, run', by rw [← Nat.add_assoc, ← value]; exact eq'⟩
      · rw [ite_eq_right fits] at eq
        obtain ⟨e, rfl⟩ := eq
        exact ⟨_, rfl, by rw [ite_eq_right (by omega)]; exact ⟨_, rfl⟩⟩
    · have skip : amountsOf i (x :: xs) = amountsOf i xs := by simp [amountsOf, mine]
      rw [skip]
      obtain ⟨r, run, eq⟩ := ih total
      refine ⟨r, ?_, eq⟩
      rw [loop.eq_1] at run ⊢
      simp only [pending_skip f i x xs total mine]
      exact run

end Registry

theorem get_pending_balance_to_withdraw_corr (setting : Setting spec config) (v : View f) (i : Usize) :
    ReadCorr (types.state.beacon_state.BeaconState.get_pending_balance_to_withdraw v.state i)
      (getPendingBalanceToWithdraw v.abs f.electra (index i)) (fun x y => u64 x = y) := by
  have h64 := setting.h64
  obtain ⟨r, run, eq⟩ := pending_loop_ok f i v.pending_partial_withdrawals.vals 0#u64
  simp only [types.state.beacon_state.BeaconState.get_pending_balance_to_withdraw,
    core.iter.traits.iterator.Iterator.filter, lh]
  have same : ((v.abs.pendingPartialWithdrawals f.electra).data.toList.map fun withdrawal =>
      if withdrawal.validatorIndex = index i then withdrawal.amount.toNat else 0).sum =
      amountsOf i v.pending_partial_withdrawals.vals := by
    simp only [View.abs_pending_partial_withdrawals_data, List.map_map, amountsOf]
    congr 1
    refine List.map_congr_left fun x _ => ?_
    have iff : u64 x.validator_index = index i ↔ (UScalar.cast .Usize x.validator_index : Usize) = i := by
      rw [← UInt64.toNat_inj, u64_toNat, index_toNat h64, ← Hashing.cast_usize_val h64]
      exact UScalar.eq_equiv .. |>.symm
    simp only [Function.comp_apply, pendingPartialWithdrawal, iff, u64_toNat]
  have start : (0#u64 : U64).val + amountsOf i v.pending_partial_withdrawals.vals =
      amountsOf i v.pending_partial_withdrawals.vals := Nat.zero_add _
  rw [start] at eq
  unfold getPendingBalanceToWithdraw
  simp only [same]
  by_cases fits : amountsOf i v.pending_partial_withdrawals.vals < 2 ^ 64
  · rw [ite_eq_left fits] at eq
    obtain ⟨sum, rfl, value⟩ := eq
    have spec_eq : Uint64.ofNat? (amountsOf i v.pending_partial_withdrawals.vals) = some (u64 sum) :=
      Uint64.ofNat?_eq_some_iff.mpr (by rw [← value, u64_toNat])
    simp only [run, spec_eq]
    exact .inl ⟨_, _, rfl, rfl, _, rfl, rfl⟩
  · rw [ite_eq_right fits] at eq
    obtain ⟨e, rfl⟩ := eq
    have spec_eq : Uint64.ofNat? (amountsOf i v.pending_partial_withdrawals.vals) = none :=
      Uint64.ofNat?_eq_none_iff.mpr (by omega)
    simp only [run, spec_eq]
    exact .inr ⟨_, _, rfl, rfl, _, rfl⟩

end LeanLh.Refines
