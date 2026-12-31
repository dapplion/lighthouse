module

public import LeanLh.Refines.Withdrawals.BalanceAfter

/-!
# Withdrawals: what each part of the expected withdrawals returns, and the queued builder withdrawals

Lighthouse passes one list through all parts, and each part appends to it. The spec gives each part the
withdrawals before it, and the part returns its own. `Part` relates the two.
-/

@[expose] public section

namespace LeanLh.Refines.Withdrawals

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The state of a part of the computation, in the code and in the spec.

`prior` holds the withdrawals of the parts before, `s.withdrawals` those of this part, and at most `limit` in all. -/
structure Part (prior : Array Withdrawal) (limit : Nat) (index : U64)
    (all : alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal) (count : U64) (s : WithdrawalsPart) :
    Prop where
  items : absList all.val = prior ++ s.withdrawals
  index : u64 index = s.withdrawalIndex
  count : count.val = s.processedCount
  size : all.val.length ≤ limit

theorem Part.length {prior : Array Withdrawal} {limit : Nat} {index : U64}
    {all : alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal} {count : U64} {s : WithdrawalsPart}
    (part : Part prior limit index all count s) : all.val.length = prior.size + s.withdrawals.size := by
  have := congrArg Array.size part.items
  simpa using this

/-- The theorem of a part that returns `Ok(None)` before its fork. `bound` limits the count. -/
abbrev PartCorr {ε : Type} (prior : Array Withdrawal) (limit bound : Nat)
    (run : Result (core.result.Result (Option U64) state_processing.per_block_processing.errors.BlockProcessingError × U64 ×
      alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal))
    (spec : Except ε WithdrawalsPart) : Prop :=
  Corr run spec (fun r s => ∃ count, r.1 = .Ok (some count) ∧ count.val ≤ bound ∧ Part prior limit r.2.1 r.2.2 count s)
    (fun r => ∃ e, r.1 = .Err e)

/-- One more withdrawal at the end. -/
theorem Part.push {prior : Array Withdrawal} {limit : Nat} {index : U64}
    {all all' : alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal} {count count' : U64}
    {s : WithdrawalsPart} (part : Part prior limit index all count s)
    {w : types.withdrawal.withdrawal.Withdrawal} (items : all'.val = all.val ++ [w]) (room : all.val.length < limit)
    (more : count'.val = count.val + 1) (next : UInt64) :
    Part prior limit (toU64 next) all' count' ⟨s.withdrawals.push (withdrawal w), next, s.processedCount + 1⟩ where
  items := by
    have := part.items
    simp only [absList] at this ⊢
    rw [items, List.map_append, ← List.append_toArray, this, Array.append_assoc]
    rfl
  index := u64_toU64 next
  count := by rw [more, part.count]
  size := by rw [items, List.length_append]; exact room

/-- One entry read, with no withdrawal. -/
theorem Part.skip {prior : Array Withdrawal} {limit : Nat} {index : U64}
    {all : alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal} {count count' : U64}
    {s : WithdrawalsPart} (part : Part prior limit index all count s)
    (more : count'.val = count.val + 1) : Part prior limit index all count' ⟨s.withdrawals, s.withdrawalIndex, s.processedCount + 1⟩ :=
  ⟨part.items, part.index, by rw [more, part.count], part.size⟩

theorem push_vec {T : Type} (xs : alloc.vec.Vec T) (x : T) (room : xs.val.length < 16) :
    ∃ ys, alloc.vec.Vec.push xs x = ok ys ∧ ys.val = xs.val ++ [x] := by
  have fits : xs.val.length < Usize.max := by scalar_tac
  have := alloc.vec.Vec.push_spec xs x fits
  revert this
  cases alloc.vec.Vec.push xs x <;> simp

/-- One more, when there is room for it. -/
theorem bump (count : U64) (room : count.val + 1 < 2 ^ 64) :
    ∃ next : U64, addChecked (u64 count) 1 = .ok (u64 next) ∧ next.val = count.val + 1 := by
  have fits : (u64 count).toNat + (1 : UInt64).toNat < 2 ^ 64 := room
  refine ⟨toU64 (u64 count + 1), by simp only [addChecked, fits, ↓reduceIte, u64_toU64], ?_⟩
  rw [toU64_val, UInt64.toNat_add]
  exact Nat.mod_eq_of_lt fits

theorem usize_max (h64 : System.Platform.numBits = 64) : Usize.max < 2 ^ 64 := by
  simp [Usize.max, Usize.numBits, h64]

/-! ## The queued builder withdrawals -/

/-- One step of the loop. -/
theorem builder_step (iter : milhouse.progressive_list.ProgressiveListIter
      types.builder.builder_pending_withdrawal.BuilderPendingWithdrawal
      (milhouse.update_map.MaxMap (vec_map.VecMap types.builder.builder_pending_withdrawal.BuilderPendingWithdrawal)))
    (index : U64) (all : alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal) (limit : Usize) (count : U64) :
    state_processing.per_block_processing.withdrawals.get_builder_withdrawals_loop iter index all limit count = (do
      let r ← state_processing.per_block_processing.withdrawals.get_builder_withdrawals_loop.body limit iter index all count
      match r with
      | .cont (iter, index, all, count) =>
        state_processing.per_block_processing.withdrawals.get_builder_withdrawals_loop iter index all limit count
      | .done r => ok r) := by
  unfold state_processing.per_block_processing.withdrawals.get_builder_withdrawals_loop
  refine (loop.eq_1 _ _).trans (congrArg (Std.bind _) (funext fun r => ?_))
  cases r <;> rfl

theorem builder_loop (limit : Usize) (small : limit.val < 16) (prior : Array Withdrawal) (stop : UInt64)
    (same : stop.toNat = limit.val)
    (queue : List types.builder.builder_pending_withdrawal.BuilderPendingWithdrawal)
    (index : U64) (all : alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal) (count : U64) (bound : Nat)
    (s : WithdrawalsPart) (part : Part prior limit.val index all count s)
    (few : count.val + queue.length ≤ bound) (fits : bound < 2 ^ 64) :
    PartCorr prior limit.val bound
      (state_processing.per_block_processing.withdrawals.get_builder_withdrawals_loop ⟨queue⟩ index all limit count)
      (getBuilderWithdrawals.loop prior stop (queue.map builderPendingWithdrawal) s.withdrawals s.withdrawalIndex s.processedCount) := by
  induction queue generalizing index all count s with
  | nil =>
    rw [builder_step]
    simp only [state_processing.per_block_processing.withdrawals.get_builder_withdrawals_loop.body, List.map_nil,
      getBuilderWithdrawals.loop, lh, milhouse.progressive_list.ProgressiveListIter.Insts.CoreIterTraitsIteratorIterator.next,
      Model.Iter.next]
    exact .both ⟨count, rfl, by omega, part⟩
  | cons pending queue ih =>
    rw [builder_step]
    simp only [state_processing.per_block_processing.withdrawals.get_builder_withdrawals_loop.body, List.map_cons,
      getBuilderWithdrawals.loop, lh, milhouse.progressive_list.ProgressiveListIter.Insts.CoreIterTraitsIteratorIterator.next,
      Model.Iter.next]
    have length := part.length
    have most := part.size
    by_cases full : all.val.length = limit.val
    · have full' : alloc.vec.Vec.len all = limit := by scalar_tac
      have full'' : stop.toNat ≤ prior.size + s.withdrawals.size := by omega
      simp only [full', full'', ↓reduceIte, lh]
      exact .both ⟨count, rfl, by omega, part⟩
    · have full' : ¬ alloc.vec.Vec.len all = limit := by scalar_tac
      have full'' : ¬ stop.toNat ≤ prior.size + s.withdrawals.size := by omega
      simp only [full', full'', ↓reduceIte, lh]
      obtain ⟨all', pushed, items⟩ := push_vec all ⟨index, namedIndex pending.builder_index, pending.fee_recipient, pending.amount⟩
        (by omega)
      simp only [pushed, lh, appendWithdrawal, ← part.index]
      cases addChecked (u64 index) 1 with
      | error e =>
        obtain ⟨e', failed⟩ := checked_error e
        simp only [failed, lh]
        exact .stop ⟨_, rfl⟩
      | ok next =>
        obtain ⟨count', counted, more⟩ := bump count (by simp only [List.length_cons] at few; omega)
        simp only [counted, lh]
        exact ih (toU64 next) all' count' _ (part.push items (by omega) more next)
          (by simp only [List.length_cons] at few; omega)

theorem get_builder_withdrawals_corr (setting : Setting spec config) (v : View .gloas) (index : U64)
    (all : alloc.vec.Vec types.withdrawal.withdrawal.Withdrawal) (small : all.val.length < 16) :
    PartCorr (absList all.val) 15 v.extra.builder_pending_withdrawals.vals.length
      (state_processing.per_block_processing.withdrawals.get_builder_withdrawals v.state index all)
      (getBuilderWithdrawals v.abs (by decide) (u64 index) (absList all.val)) := by
  have limit : (usizeOf 15).val = 15 := usizeOf_val (by rw [setting.h64]; decide)
  have fifteen : subChecked Preset.mainnet.MAX_WITHDRAWALS_PER_PAYLOAD 1 = .ok 15 := rfl
  have inside : (alloc.vec.Vec.len all).val ≤ (usizeOf 15).val := by rw [limit]; scalar_tac
  have inside' : (absList all.val).size ≤ (15 : UInt64).toNat := by simp; omega
  have queue : (v.abs.builderPendingWithdrawals (by decide)).data.toList =
      v.extra.builder_pending_withdrawals.vals.map builderPendingWithdrawal := rfl
  simp only [state_processing.per_block_processing.withdrawals.get_builder_withdrawals, getBuilderWithdrawals, lh, fifteen,
    show (1#usize).val ≤ (16#usize).val by decide, show (16#usize).val - (1#usize).val = 15 by decide, ↓reduceIte,
    UScalar.le_equiv, inside, inside', ensure, queue,
    milhouse.progressive_list.ProgressiveList.Insts.CoreIterTraitsCollectIntoIteratorTProgressiveListIter.into_iter]
  have := builder_loop (usizeOf 15) (by omega) (absList all.val) 15 limit.symm v.extra.builder_pending_withdrawals.vals
    index all 0#u64 v.extra.builder_pending_withdrawals.vals.length ⟨#[], u64 index, 0⟩
    ⟨by simp, rfl, rfl, by omega⟩ (by simp)
    (Nat.lt_of_le_of_lt v.extra.builder_pending_withdrawals.len_le_max (usize_max setting.h64))
  rwa [limit] at this

end LeanLh.Refines.Withdrawals
