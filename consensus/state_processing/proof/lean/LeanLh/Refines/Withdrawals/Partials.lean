module

public import LeanLh.Refines.Withdrawals.Bodies
public import LeanLh.Refines.Withdrawals.Ranges

/-!
# Withdrawals: the queued partial withdrawals

`get_pending_partial_withdrawals` reads the queue in its order. It stops at an entry that is not yet withdrawable, or
when the list is full.
-/

@[expose] public section

namespace LeanLh.Refines.Withdrawals

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- One step of the loop. -/
theorem partials_step (state) (spec) (epoch) (limit) (iter) (index) (all) (count) :
    partialsLoop state spec epoch limit iter index all count = (do
      let r ← partialsBody state spec epoch limit iter index all count
      match r with
      | .cont (iter, index, all, count) => partialsLoop state spec epoch limit iter index all count
      | .done r => ok r) := by
  unfold partialsLoop
  refine (loop.eq_1 _ _).trans (congrArg (Std.bind _) (funext fun r => ?_))
  cases r <;> rfl

/-- Each entry of a queue that names a validator names one with an address. -/
def HaveAddress (v : View f) (queue : List types.withdrawal.pending_partial_withdrawal.PendingPartialWithdrawal) : Prop :=
  ∀ pending ∈ queue, ∀ x, v.validators.vals[pending.validator_index.val]? = some x →
    hasExecutionWithdrawalCredential (validator x) = true

theorem u64_min {a b c : U64} (h : c.val = min a.val b.val) : u64 c = min (u64 a) (u64 b) := by
  apply u64_of_val
  rw [h]
  show _ = (if u64 a ≤ u64 b then u64 a else u64 b).toNat
  split
  · rename_i le; exact Nat.min_eq_left le
  · rename_i gt; exact Nat.min_eq_right (Nat.le_of_not_le gt)

theorem partials_loop_corr (setting : Setting spec config) (v : View f) (epoch : types.core.slot_epoch.Epoch)
    (limit : Usize) (small : limit.val < 16) (prior : Array Withdrawal) (stop : Nat) (same : stop = limit.val)
    (queue : List types.withdrawal.pending_partial_withdrawal.PendingPartialWithdrawal) (address : HaveAddress v queue)
    (index : U64) (all : alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal) (count : U64) (bound : Nat)
    (s : WithdrawalsPart) (part : Part prior limit.val index all count s)
    (few : count.val + queue.length ≤ bound) (fits : bound < 2 ^ 64) :
    PartCorr prior limit.val bound
      (partialsLoop v.state spec epoch limit (View.iterOf f queue) index all count)
      (getPendingPartialWithdrawals.loop v.abs prior (u64 epoch) stop (queue.map pendingPartialWithdrawal)
        s.withdrawals s.withdrawalIndex s.processedCount) := by
  induction queue generalizing index all count s with
  | nil =>
    rw [partials_step]
    simp only [partialsBody, List.map_nil, getPendingPartialWithdrawals.loop, lh]
    exact .both ⟨count, rfl, by omega, part⟩
  | cons pending queue ih =>
    have ih := ih fun p member => address p (List.mem_cons_of_mem _ member)
    have here := address pending List.mem_cons_self
    simp only [List.length_cons] at few
    rw [partials_step]
    simp only [partialsBody, List.map_cons, getPendingPartialWithdrawals.loop, lh]
    have length := part.length
    have most := part.size
    change PartCorr _ _ _ _ (if u64 epoch < u64 pending.withdrawable_epoch ∨ _ then _ else _)
    by_cases early : u64 pending.withdrawable_epoch ≤ u64 epoch
    swap
    · have late : u64 epoch < u64 pending.withdrawable_epoch := UInt64.not_le.mp early
      simp only [early, late, decide_false, true_or, ↓reduceIte, lh]
      exact .both ⟨count, rfl, by omega, part⟩
    have early' : ¬ u64 epoch < u64 pending.withdrawable_epoch := UInt64.not_lt.mpr early
    by_cases full : limit.val ≤ all.val.length
    · have full' : alloc.vec.Vec.len all ≥ limit := by scalar_tac
      have full'' : stop ≤ prior.size + s.withdrawals.size := by omega
      simp only [early, full', full'', decide_true, or_true, ↓reduceIte, lh]
      exact .both ⟨count, rfl, by omega, part⟩
    have full' : ¬ alloc.vec.Vec.len all ≥ limit := by scalar_tac
    have full'' : ¬ stop ≤ prior.size + s.withdrawals.size := by omega
    obtain ⟨count', counted, more⟩ := bump count (by omega)
    have named : (pendingPartialWithdrawal pending).validatorIndex = u64 pending.validator_index := rfl
    simp only [early, early', full', full'', decide_true, or_false, ↓reduceIte, lh, get_validator_eq,
      cast_usize_val setting.h64, named, getValidator_u64 setting.h64]
    cases entry : v.validators.vals[pending.validator_index.val]? with
    | none =>
      simp only [lh]
      exact .stop ⟨_, rfl⟩
    | some x =>
    have address := here x entry
    have left := get_balance_after_withdrawals_corr setting v pending.validator_index (alloc.vec.Vec.deref all)
    rw [deref_val, part.items] at left
    rcases left with ⟨_, _, run, run', b, rfl, rfl⟩ | ⟨_, _, run, run', e, rfl⟩
    swap
    · simp only [lh, run, run']
      exact .stop ⟨_, rfl⟩
    simp only [lh, run, run', is_eligible_eq setting]
    by_cases eligible : isEligibleForPartialWithdrawals Preset.mainnet (validator x) (u64 b) = true
    swap
    · simp only [eligible, lh, counted, Bool.false_eq_true, ↓reduceIte]
      exact ih index all count' _ (part.skip more) (by omega)
    have above : u64 spec.min_activation_balance ≤ u64 b := by
      simp only [isEligibleForPartialWithdrawals, ← setting.fits.min_activation_balance, Bool.and_eq_true,
        decide_eq_true_eq] at eligible
      exact UInt64.le_of_lt eligible.2
    have rest : subChecked (u64 b) (u64 spec.min_activation_balance) = .ok (u64 b - u64 spec.min_activation_balance) := by
      simp only [subChecked, above, ↓reduceIte]
    obtain ⟨amount, least, amountIs⟩ := min_u64_ok (toU64 (u64 b - u64 spec.min_activation_balance)) pending.amount
    obtain ⟨all', pushed, items⟩ := push_vec all ⟨index, pending.validator_index, addressOf x, amount⟩ (by omega)
    simp only [eligible, ↓reduceIte, lh, rest, least, get_address_eq setting, address, pushed, appendWithdrawal, ← part.index]
    cases addChecked (u64 index) 1 with
    | error e =>
      obtain ⟨e', failed⟩ := checked_error e
      simp only [failed, lh]
      exact .stop ⟨_, rfl⟩
    | ok next =>
      simp only [counted, lh]
      have done := ih (toU64 next) all' count' _ (part.push items (by omega) more next) (by omega)
      have paid : withdrawal ⟨index, pending.validator_index, addressOf x, amount⟩ =
          ⟨u64 index, u64 pending.validator_index, credentialAddress (validator x).withdrawalCredentials,
            min (u64 b - Preset.mainnet.MIN_ACTIVATION_BALANCE) (u64 pending.amount)⟩ := by
        simp only [withdrawal, addressOf_bytes, u64_min amountIs, u64_toU64, setting.fits.min_activation_balance]
      rw [paid] at done
      exact done

theorem ref_into_iter (xs : Model.BoundedList (f.limit 134217728) types.withdrawal.pending_partial_withdrawal.PendingPartialWithdrawal) :
    milhouse.any_list.IntoIterator.into_iter.U134217728 (View.refOf134217728 (U := milhouse.update_map.MaxMap
      (vec_map.VecMap types.withdrawal.pending_partial_withdrawal.PendingPartialWithdrawal)) xs) = ok (View.iterOf f xs.vals) := by
  cases f <;> rfl

/-- The condition on the spec state, on the values of the code. -/
theorem haveAddress_of (setting : Setting spec config) (v : View f) (address : PartialsHaveAddress v.abs) :
    HaveAddress v v.pending_partial_withdrawals.vals := by
  intro pending member x entry
  refine address (pectra_le f) (pendingPartialWithdrawal pending) ?_ (validator x) ?_
  · rw [View.abs_pending_partial_withdrawals_data]
    exact List.mem_toArray.mpr (List.mem_map_of_mem member)
  · show getValidator v.abs (u64 pending.validator_index) = _
    rw [getValidator_u64 setting.h64, entry]

theorem get_pending_partial_withdrawals_corr (setting : Setting spec config) (v : View f)
    (address : PartialsHaveAddress v.abs) (index : U64)
    (all : alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal) (small : all.val.length < 16) :
    PartCorr (absList all.val) 15 v.pending_partial_withdrawals.vals.length
      (state_processing.per_block_processing.withdrawals.get_pending_partial_withdrawals v.state index all spec)
      (getPendingPartialWithdrawals v.abs (pectra_le f) (u64 index) (absList all.val)) := by
  have fifteen : subChecked Preset.mainnet.MAX_WITHDRAWALS_PER_PAYLOAD 1 = .ok 15 := rfl
  have room : (usizeOf 15).val = 15 := usizeOf_val (by rw [setting.h64]; decide)
  have eight : (UScalar.cast .Usize spec.max_pending_partials_per_withdrawals_sweep : Usize).val =
      Preset.mainnet.MAX_PENDING_PARTIALS_PER_WITHDRAWALS_SWEEP.toNat := by
    rw [cast_usize_val setting.h64, ← setting.fits.max_pending_partials_per_withdrawals_sweep]; rfl
  have eight' : Preset.mainnet.MAX_PENDING_PARTIALS_PER_WITHDRAWALS_SWEEP.toNat = 8 := rfl
  have length : (alloc.vec.Vec.len all).val = all.val.length := by scalar_tac
  have fits : (alloc.vec.Vec.len all).val + (UScalar.cast .Usize spec.max_pending_partials_per_withdrawals_sweep : Usize).val
      < 2 ^ System.Platform.numBits := by rw [setting.h64, eight, eight', length]; omega
  obtain ⟨limit, least, limitIs⟩ := min_usize_ok (usizeOf ((alloc.vec.Vec.len all).val +
    (UScalar.cast .Usize spec.max_pending_partials_per_withdrawals_sweep : Usize).val)) (usizeOf 15)
  rw [usizeOf_val fits, room, length, eight, eight'] at limitIs
  have size : (absList all.val).size = all.val.length := by simp
  have inside : (alloc.vec.Vec.len all).val ≤ limit.val := by omega
  have inside' : (absList all.val).size ≤ min ((absList all.val).size + 8) 15 := by omega
  simp only [state_processing.per_block_processing.withdrawals.get_pending_partial_withdrawals, getPendingPartialWithdrawals,
    lh, fifteen, fits, show (1#usize).val ≤ (16#usize).val by decide, show (16#usize).val - (1#usize).val = 15 by decide,
    ↓reduceIte, least, UScalar.le_equiv, inside, eight', show (15 : UInt64).toNat = 15 from rfl, inside', ensure,
    partials_loop_eq, ref_into_iter]
  have most : v.pending_partial_withdrawals.vals.length < 2 ^ 64 :=
    Nat.lt_of_le_of_lt v.pending_partial_withdrawals.len_le_max (usize_max setting.h64)
  have run := partials_loop_corr setting v v.currentEpoch limit (by omega) (absList all.val)
    (min ((absList all.val).size + 8) 15) (by omega) v.pending_partial_withdrawals.vals (haveAddress_of setting v address)
    index all 0#u64 v.pending_partial_withdrawals.vals.length ⟨#[], u64 index, 0⟩
    ⟨by simp, rfl, rfl, by omega⟩ (by simp) most
  rw [View.abs_pending_partial_withdrawals_data]
  exact run.mono (fun _ _ ⟨count, value, few, part⟩ =>
    ⟨count, value, few, part.items, part.index, part.count, Nat.le_trans part.size (by omega)⟩) fun _ => id

end LeanLh.Refines.Withdrawals
