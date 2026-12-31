module

public import LeanLh.Refines.Attestations.NewFlag
public import LeanLh.Refines.EpochRest.Forks

/-!
# The loop over the flags of one attester

Each fork has its own copy of the loop. Both visit the three flags with their weights and keep `Turned`: the flags of the
attester in the list are those of the spec, and the numerator is the one of the spec.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Withdrawals LeanLh.Refines.Operations
open types.state.beacon_state types.state.progressive_balances_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Attestations

/-! ## The flags with their weights -/

/-- A flag with its weight, as the code visits it. -/
def flagItem (k : Fin PARTICIPATION_FLAG_WEIGHTS.length) : Usize × U64 :=
  (usizeOf k.val, types.core.consts.altair.PARTICIPATION_FLAG_WEIGHTS.val.getD k.val 0#u64)

theorem flagItem_index (k : Fin PARTICIPATION_FLAG_WEIGHTS.length) : (flagItem k).1.val = k.val :=
  usizeOf_val (Nat.lt_of_lt_of_le k.isLt (by have : PARTICIPATION_FLAG_WEIGHTS.length = 3 := rfl; rw [this]; scalar_tac))

theorem flagItem_weight (k : Fin PARTICIPATION_FLAG_WEIGHTS.length) : u64 (flagItem k).2 = PARTICIPATION_FLAG_WEIGHTS[k] := by
  have cases : k = ⟨0, by decide⟩ ∨ k = ⟨1, by decide⟩ ∨ k = ⟨2, by decide⟩ := by
    obtain ⟨k, inside⟩ := k
    have : k < 3 := inside
    simp only [Fin.mk.injEq]
    omega
  rcases cases with rfl | rfl | rfl <;>
    simp only [flagItem, types.core.consts.altair.PARTICIPATION_FLAG_WEIGHTS, types.core.consts.altair.TIMELY_SOURCE_WEIGHT,
      types.core.consts.altair.TIMELY_TARGET_WEIGHT, types.core.consts.altair.TIMELY_HEAD_WEIGHT] <;> rfl

theorem weights_yield : Yields (core.iter.traits.iterator.IteratorEnumerate (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator U64))
    ((List.finRange PARTICIPATION_FLAG_WEIGHTS.length).map flagItem)
    ⟨⟨Array.to_slice types.core.consts.altair.PARTICIPATION_FLAG_WEIGHTS, 0⟩, 0#usize⟩ := by
  have all := enumerate_all_yields _ _ _ (slice_yields (Array.to_slice types.core.consts.altair.PARTICIPATION_FLAG_WEIGHTS))
    (Nat.le_trans (by simp) (by scalar_tac : 3 ≤ Usize.max))
  have same : numbered 0 (Array.to_slice types.core.consts.altair.PARTICIPATION_FLAG_WEIGHTS).val =
      (List.finRange PARTICIPATION_FLAG_WEIGHTS.length).map flagItem := by
    have three : List.finRange PARTICIPATION_FLAG_WEIGHTS.length = [⟨0, by decide⟩, ⟨1, by decide⟩, ⟨2, by decide⟩] := rfl
    rw [three]
    simp only [List.map_cons, List.map_nil, flagItem, types.core.consts.altair.PARTICIPATION_FLAG_WEIGHTS]
    rfl
  rwa [same] at all

/-! ## The state at a flag -/

/-- The start of an attester: the view `u`, the validator `x` at `i` with the flags `raw0` and the balance `b`. -/
structure AttesterStart (config : Config) (u : View f) (e : types.core.slot_epoch.Epoch) (current : Bool) (i : Usize) (x : Validator)
    (raw0 : types.attestation.participation_flags.ParticipationFlags) (b : U64) : Prop where
  good : Flagging config u e current
  attester : Attester u e i x
  flagged : (u.flagsOf current).vals[i.val]? = some raw0
  balance : u64 b = x.effectiveBalance

theorem setAt_self {N : Nat} {T : Type} (l : Model.BoundedList N T) {i : Nat} {x : T} (h : l.vals[i]? = some x) : setAt l i x = l := by
  refine Model.BoundedList.ext_vals ?_
  rw [setAt_vals]
  obtain ⟨inside, value⟩ := List.getElem?_eq_some_iff.mp h
  rw [← value]
  exact List.set_getElem_self inside

theorem setAt_setAt {N : Nat} {T : Type} (l : Model.BoundedList N T) (i : Nat) (x y : T) : setAt (setAt l i x) i y = setAt l i y := by
  refine Model.BoundedList.ext_vals ?_
  simp

theorem AttesterStart.at_ {u : View f} {e current i x raw0 b} (h : AttesterStart config u e current i x raw0 b) {raw progressive}
    (good : Flagging config (u.withFlags (setAt (u.flagsOf current) i.val raw) progressive current) e current) :
    AttesterStart config (u.withFlags (setAt (u.flagsOf current) i.val raw) progressive current) e current i x raw b := by
  refine ⟨good, ⟨by rw [View.withFlags_abs_validators]; exact h.attester.here, h.attester.active⟩, ?_, h.balance⟩
  rw [View.withFlags_flagsOf, setAt_vals, List.getElem?_set_self (List.getElem?_eq_some_iff.mp h.flagged).1]

theorem addFlag_nonzero (p : ParticipationFlags) (k : Fin PARTICIPATION_FLAG_WEIGHTS.length) : addFlag p k.val.toUInt64 ≠ 0 := by
  intro zero
  have set := hasFlag_addFlag p k.val.toUInt64
  rw [zero] at set
  obtain ⟨k, inside⟩ := k
  have : k < 3 := inside
  have cases : k = 0 ∨ k = 1 ∨ k = 2 := by omega
  rcases cases with rfl | rfl | rfl
  · exact absurd set (by decide : ¬ hasFlag 0 (0 : Nat).toUInt64 = true)
  · exact absurd set (by decide : ¬ hasFlag 0 (1 : Nat).toUInt64 = true)
  · exact absurd set (by decide : ¬ hasFlag 0 (2 : Nat).toUInt64 = true)

/-- The earned flags, in the code and in the spec. -/
theorem earned_iff (setting : Setting spec config) (flags : List Usize) {j : Usize} (k : Nat) (same : j.val = k) (small : k < 3) :
    k.toUInt64 ∈ flags.map index ↔ j ∈ flags := by
  have value : k.toUInt64 = index j := by
    apply UInt64.toNat_inj.mp
    rw [index_toNat setting.h64, same]
    exact Nat.mod_eq_of_lt (Nat.lt_trans small (by decide))
  rw [value, List.mem_map]
  constructor
  · rintro ⟨y, inside, equal⟩
    have : y = j := by
      apply UScalar.eq_of_val_eq
      have := congrArg UInt64.toNat equal
      rwa [index_toNat setting.h64, index_toNat setting.h64] at this
    exact this ▸ inside
  · exact fun inside => ⟨j, inside, rfl⟩

/-- `get_epoch_participation_mut`, `get_mut` and the write, as the turn of a flag uses them. -/
theorem flag_access {u : View f} {e : types.core.slot_epoch.Epoch} {current : Bool} (good : Flagging config u e current)
    {previous now : types.core.slot_epoch.Epoch} (hprevious : u64 previous = getPreviousEpoch u.abs)
    (hnow : u64 now = getCurrentEpoch u.abs) :
    BeaconState.get_epoch_participation_mut u.state e previous now = ok (.Ok (View.mutOf1099511627776 (u.flagsOf current)),
      fun x => (u.withFlags (View.ofMut1099511627776 (u.flagsOf current) (okOr x (View.mutOf1099511627776 (u.flagsOf current))))
        u.progressive_balances_cache current).state) := by
  refine get_epoch_participation_mut_eq u e previous now current ?_
  have epoch := good.epoch
  cases current with
  | true => simpa [hnow] using epoch
  | false => simpa [hnow, hprevious] using epoch

theorem update_progressive_eq (v : View f) (e : types.core.slot_epoch.Epoch) (j : Usize) (b : U64) (slashed : Bool) :
    state_processing.common.update_progressive_balances_cache.update_progressive_balances_on_attestation v.state e j b slashed =
      (do
        let (r, cache) ← ProgressiveBalancesCache.on_new_attestation v.progressive_balances_cache e slashed j b
        match r with
        | .Ok _ => ok (.Ok (), ({ v with progressive_balances_cache := cache } : View f).state)
        | .Err e => ok (.Err (.BeaconStateError e), ({ v with progressive_balances_cache := cache } : View f).state)) := by
  have enabled : types.state.progressive_balances_cache.is_progressive_balances_enabled v.state = ok true := by
    simp only [types.state.progressive_balances_cache.is_progressive_balances_enabled, EpochRest.fork_name_unchecked_eq,
      bind_ok, bind_tc_ok, EpochRest.altair_enabled_live]
  simp only [state_processing.common.update_progressive_balances_cache.update_progressive_balances_on_attestation, enabled, lh, ↓reduceIte]
  refine congrArg (Aeneas.Std.bind _) (funext fun r => ?_)
  obtain ⟨r, cache⟩ := r
  cases r <;> simp only [lh]

/-- What the code reads and writes for a flag that the attester earns for the first time. -/
theorem new_flag (setting : Setting spec config) {u : View f} {e : types.core.slot_epoch.Epoch} {current : Bool} {i : Usize}
    {x : Validator} {raw : types.attestation.participation_flags.ParticipationFlags} {b : U64}
    (start : AttesterStart config u e current i x raw b) {total : Gwei} (sum : getTotalActiveBalance u.abs = .ok total)
    {j : Usize} (inside : j.val < 3) (fresh : hasFlag (participation raw) j.val.toUInt64 = false) :
    ∃ raw' reward progressive,
      types.attestation.participation_flags.ParticipationFlags.add_flag raw j = ok (.Ok (), raw') ∧
      participation raw' = addFlag (participation raw) j.val.toUInt64 ∧
      BeaconState.get_base_reward (u.withFlags (setAt (u.flagsOf current) i.val raw') u.progressive_balances_cache current).state i =
        ok (.Ok reward) ∧
      getBaseReward u.abs total (index i) = .ok (u64 reward) ∧
      state_processing.common.update_progressive_balances_cache.update_progressive_balances_on_attestation
        (u.withFlags (setAt (u.flagsOf current) i.val raw') u.progressive_balances_cache current).state e j b x.slashed =
        ok (.Ok (), (u.withFlags (setAt (u.flagsOf current) i.val raw') progressive current).state) ∧
      Flagging config (u.withFlags (setAt (u.flagsOf current) i.val raw') progressive current) e current := by
  obtain ⟨raw', add, more⟩ := add_flag_ok raw inside
  obtain ⟨progressive, run, built, new⟩ := new_totals start.good start.attester start.flagged inside fresh more start.balance
  have joined := start.good.joined start.attester
  have here := start.attester.here
  have capped := start.good.votes.fit.capped x (Array.mem_of_getElem? here)
  obtain ⟨reward, value⟩ : ∃ reward, getBaseReward u.abs total (index i) = .ok (u64 reward) :=
    let ⟨reward, _, value⟩ := base_reward_ok setting start.good.ready.caches.epoch joined capped sum
    ⟨reward, value⟩
  refine ⟨raw', reward, progressive, add, more, ?_, value, ?_, start.good.with_flags start.attester raw' built new⟩
  · have same : ∀ w : View f, w.epoch_cache = u.epoch_cache → w.abs.validators = u.abs.validators →
        BeaconState.get_base_reward w.state i = BeaconState.get_base_reward u.state i := by
      intro w cache _
      simp only [BeaconState.get_base_reward, lh, cache]
    rw [same _ (View.withFlags_epoch_cache ..) (View.withFlags_abs_validators ..)]
    obtain ⟨reward', read, value'⟩ := base_reward_ok setting start.good.ready.caches.epoch joined capped sum
    rw [value] at value'
    rw [read, u64_injective (Except.ok.inj value')]
  · rw [update_progressive_eq, View.withFlags_progressive, run]
    have back : ({ u.withFlags (setAt (u.flagsOf current) i.val raw') u.progressive_balances_cache current with
        progressive_balances_cache := progressive } : View f) =
          u.withFlags (setAt (u.flagsOf current) i.val raw') progressive current := by cases current <;> rfl
    simp only [lh, back]

theorem deref_flags (flags : smallvec.SmallVec (Std.Array Usize 3#usize) Usize) :
    smallvec.SmallVec.Insts.CoreOpsDerefDerefSlice.deref (Array.Insts.SmallvecArray Usize 3#usize) flags = ok (alloc.vec.Vec.deref flags.vec) := rfl

theorem flags_contain (flags : smallvec.SmallVec (Std.Array Usize 3#usize) Usize) (j : Usize) :
    core.slice.Slice.contains core.cmp.PartialEqUsize (alloc.vec.Vec.deref flags.vec) j = ok (decide (j ∈ flags.vec.val)) := by
  rw [usize_contains]
  simp [alloc.vec.Vec.deref]

/-- A write of the flags `y` at `i`, or no write. -/
theorem written_flags {U E : Type} (xs : Model.BoundedList (f.limit 1099511627776) types.attestation.participation_flags.ParticipationFlags)
    (old : milhouse.any_list.AnyListMut.U1099511627776 _ U) (i : Usize)
    {y y' : types.attestation.participation_flags.ParticipationFlags} (here : xs.vals[i.val]? = some y) :
    View.ofMut1099511627776 xs (okOr (.Ok (View.mutOf1099511627776 (f := f) (U := U)
      (xs.setVals (Model.writeBack xs.vals i.val (some y')))) : core.result.Result _ E) old) = setAt xs i.val y' := by
  rw [okOr_ok, View.ofMut1099511627776_mutOf, setVals_writeBack_some]

/-- A turn against the spec, for the view `v` at its start. `new` says whether it sets a flag. -/
def Turned (config : Config) (v : View f) (e : types.core.slot_epoch.Epoch) (current : Bool) (i : Usize)
    (raw : types.attestation.participation_flags.ParticipationFlags) (state : types.state.beacon_state.BeaconState) (numerator : U64)
    (new : Bool) (p : ParticipationFlags × Gwei) : Prop :=
  ∃ raw' progressive, state = (v.withFlags (setAt (v.flagsOf current) i.val raw') progressive current).state ∧
    participation raw' = p.1 ∧ Flagging config (v.withFlags (setAt (v.flagsOf current) i.val raw') progressive current) e current ∧
    u64 numerator = p.2 ∧ ((new = false ∧ raw' = raw) ∨ (new = true ∧ p.1 ≠ 0))

theorem AttesterStart.unchanged {v : View f} {e current i x raw b} (h : AttesterStart config v e current i x raw b) (numerator : U64) :
    Turned config v e current i raw v.state numerator false (participation raw, u64 numerator) :=
  ⟨raw, v.progressive_balances_cache, by rw [setAt_self _ h.flagged, View.withFlags_self], rfl,
    by rw [setAt_self _ h.flagged, View.withFlags_self]; exact h.good, rfl, .inl ⟨rfl, rfl⟩⟩

theorem AttesterStart.kept {v : View f} {e current i x raw b} (h : AttesterStart config v e current i x raw b) (numerator : U64) :
    Turned config v e current i raw (v.withFlags (setAt (v.flagsOf current) i.val raw) v.progressive_balances_cache current).state
      numerator false (participation raw, u64 numerator) := by
  have := h.unchanged numerator
  rwa [setAt_self _ h.flagged, View.withFlags_self]

open state_processing.per_block_processing.process_operations in
/-- One turn at Fulu. -/
theorem fulu_flag_turn (setting : Setting spec config) {v : View f} {e : types.core.slot_epoch.Epoch} {current : Bool} {i : Usize}
    {x : Validator} {raw : types.attestation.participation_flags.ParticipationFlags} {b : U64}
    (start : AttesterStart config v e current i x raw b) {previous now : types.core.slot_epoch.Epoch}
    (hprevious : u64 previous = getPreviousEpoch v.abs) (hnow : u64 now = getCurrentEpoch v.abs)
    (c : types.attestation.checkpoint.Checkpoint) (target : c.epoch = e) {total : Gwei} (sum : getTotalActiveBalance v.abs = .ok total)
    (flags : smallvec.SmallVec (Std.Array Usize 3#usize) Usize) (k : Fin PARTICIPATION_FLAG_WEIGHTS.length)
    (iter iter' : core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter U64))
    (next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator U64) iter =
      ok (some (flagItem k), iter')) (numerator : U64) :
    Corr (altair_deneb.process_attestation_loop0_loop0.body previous now c flags i b x.slashed iter v.state numerator)
      (addFlagReward v.abs total (flags.vec.val.map index) (index i) (participation raw, u64 numerator) k)
      (fun r p' => ∃ state' numerator' new, r = .cont (iter', state', numerator') ∧ Turned config v e current i raw state' numerator' new p')
      (fun r => ∃ b, r = .done b ∧ ∃ e, b.2.2.2 = some (.Err e)) := by
  have inside : (flagItem k).1.val < 3 := by rw [flagItem_index]; exact k.isLt
  have weight := flagItem_weight k
  have number := flagItem_index k
  generalize flagItem k = item at next inside weight number
  obtain ⟨j, w⟩ := item
  simp only at inside weight number
  have flagged := start.flagged
  have earned := earned_iff setting flags.vec.val k.val number k.isLt
  unfold altair_deneb.process_attestation_loop0_loop0.body
  rw [next]
  simp only [lh, target, flag_access start.good hprevious hnow, deref_flags, flags_contain, addFlagReward]
  by_cases member : j ∈ flags.vec.val
  · simp only [member, ↓reduceIte, lh, flagged, has_flag_eq _ inside, earned, true_and, number]
    cases fresh : hasFlag (participation raw) k.val.toUInt64 with
    | true =>
      simp only [↓reduceIte, lh, written_flags _ _ _ flagged, Bool.true_eq_false]
      exact .both ⟨_, _, false, rfl, start.kept numerator⟩
    | false =>
      obtain ⟨raw', reward, progressive, add, more, read, value, update, good⟩ :=
        new_flag setting start sum inside (number.symm ▸ fresh)
      rw [number] at more
      simp only [↓reduceIte, Bool.false_eq_true, lh, add, written_flags _ _ _ flagged, read, value, update, weight]
      cases product : mulChecked (u64 reward) PARTICIPATION_FLAG_WEIGHTS[k] with
      | error e =>
        obtain ⟨e', same⟩ := checked_error e
        simp only [same, lh, liftArith, liftAccessor]
        exact .stop ⟨_, rfl, _, rfl⟩
      | ok weighted =>
        simp only [checked_ok, u64_toU64, lh, liftArith, liftAccessor, Except.mapError]
        cases added : addChecked (u64 numerator) weighted with
        | error e =>
          obtain ⟨e', same⟩ := checked_error e
          simp only [same, lh]
          exact .stop ⟨_, rfl, _, rfl⟩
        | ok sum =>
          simp only [checked_ok, lh]
          exact .both ⟨_, _, true, rfl, raw', progressive, rfl, more, good, u64_toU64 _, .inr ⟨rfl, addFlag_nonzero _ k⟩⟩
  · simp only [member, ↓reduceIte, lh, earned, false_and]
    rw [okOr_ok, View.ofMut1099511627776_mutOf, View.withFlags_self]
    exact .both ⟨_, _, false, rfl, start.unchanged numerator⟩

open state_processing.per_block_processing.process_operations in
/-- One turn at Gloas. -/
theorem gloas_flag_turn (setting : Setting spec config) {v : View f} {e : types.core.slot_epoch.Epoch} {current : Bool} {i : Usize}
    {x : Validator} {raw : types.attestation.participation_flags.ParticipationFlags} {b : U64}
    (start : AttesterStart config v e current i x raw b) {previous now : types.core.slot_epoch.Epoch}
    (hprevious : u64 previous = getPreviousEpoch v.abs) (hnow : u64 now = getCurrentEpoch v.abs)
    {total : Gwei} (sum : getTotalActiveBalance v.abs = .ok total)
    (flags : smallvec.SmallVec (Std.Array Usize 3#usize) Usize) (k : Fin PARTICIPATION_FLAG_WEIGHTS.length)
    (iter iter' : core.iter.adapters.enumerate.Enumerate (core.slice.iter.Iter U64))
    (next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator U64) iter =
      ok (some (flagItem k), iter')) (numerator : U64) (will : Bool) :
    Corr (gloas.process_attestation_loop0_loop0.body previous now e flags i b x.slashed iter v.state numerator will)
      (addFlagReward v.abs total (flags.vec.val.map index) (index i) (participation raw, u64 numerator) k)
      (fun r p' => ∃ state' numerator' new, r = .cont (iter', state', numerator', will || new) ∧ Turned config v e current i raw state' numerator' new p')
      (fun r => ∃ b, r = .done b ∧ ∃ e, b.2.2.2 = some (.Err e)) := by
  have inside : (flagItem k).1.val < 3 := by rw [flagItem_index]; exact k.isLt
  have weight := flagItem_weight k
  have number := flagItem_index k
  generalize flagItem k = item at next inside weight number
  obtain ⟨j, w⟩ := item
  simp only at inside weight number
  have flagged := start.flagged
  have earned := earned_iff setting flags.vec.val k.val number k.isLt
  unfold gloas.process_attestation_loop0_loop0.body
  rw [next]
  simp only [lh, flag_access start.good hprevious hnow, deref_flags, flags_contain, addFlagReward]
  by_cases member : j ∈ flags.vec.val
  · simp only [member, ↓reduceIte, lh, flagged, has_flag_eq _ inside, earned, true_and, number]
    cases fresh : hasFlag (participation raw) k.val.toUInt64 with
    | true =>
      simp only [↓reduceIte, lh, written_flags _ _ _ flagged, Bool.true_eq_false]
      exact .both ⟨_, _, false, by rw [Bool.or_false], start.kept numerator⟩
    | false =>
      obtain ⟨raw', reward, progressive, add, more, read, value, update, good⟩ :=
        new_flag setting start sum inside (number.symm ▸ fresh)
      rw [number] at more
      simp only [↓reduceIte, Bool.false_eq_true, lh, add, written_flags _ _ _ flagged, read, value, update, weight]
      cases product : mulChecked (u64 reward) PARTICIPATION_FLAG_WEIGHTS[k] with
      | error e =>
        obtain ⟨e', same⟩ := checked_error e
        simp only [same, lh, liftArith, liftAccessor]
        exact .stop ⟨_, rfl, _, rfl⟩
      | ok weighted =>
        simp only [checked_ok, u64_toU64, lh, liftArith, liftAccessor, Except.mapError]
        cases added : addChecked (u64 numerator) weighted with
        | error e =>
          obtain ⟨e', same⟩ := checked_error e
          simp only [same, lh]
          exact .stop ⟨_, rfl, _, rfl⟩
        | ok sum =>
          simp only [checked_ok, lh]
          exact .both ⟨_, _, true, by rw [Bool.or_true], raw', progressive, rfl, more, good, u64_toU64 _, .inr ⟨rfl, addFlag_nonzero _ k⟩⟩
  · simp only [member, ↓reduceIte, lh, earned, false_and]
    rw [okOr_ok, View.ofMut1099511627776_mutOf, View.withFlags_self]
    exact .both ⟨_, _, false, by rw [Bool.or_false], start.unchanged numerator⟩

/-! ## The loops -/

theorem total_with_flags (setting : Setting spec config) (v : View f) (flags progressive current) :
    getTotalActiveBalance (v.withFlags flags progressive current).abs = getTotalActiveBalance v.abs := by
  rw [getTotalActiveBalance_abs setting, getTotalActiveBalance_abs setting, View.withFlags_abs_validators, View.withFlags_currentEpoch]

theorem addFlagReward_with_flags (v : View f) (flags progressive current) :
    addFlagReward (v.withFlags flags progressive current).abs = addFlagReward v.abs := by
  funext total earned index step flag
  simp only [addFlagReward, getBaseReward, getValidator, View.withFlags_abs_validators]

theorem Turned.next {v : View f} {e current i} {raw raw' : types.attestation.participation_flags.ParticipationFlags} {progressive state}
    {numerator : U64} {new new' : Bool} {p p' : ParticipationFlags × Gwei}
    (first : (new = false ∧ raw' = raw) ∨ (new = true ∧ p.1 ≠ 0)) (more : p.1 ≠ 0 → p'.1 ≠ 0)
    (h : Turned config (v.withFlags (setAt (v.flagsOf current) i.val raw') progressive current) e current i raw' state numerator new' p') :
    Turned config v e current i raw state numerator (new || new') p' := by
  obtain ⟨raw'', progressive', rfl, flags, good, num, change⟩ := h
  simp only [View.withFlags_flagsOf, setAt_setAt, View.withFlags_withFlags] at good ⊢
  refine ⟨raw'', progressive', rfl, flags, good, num, ?_⟩
  rcases first with ⟨rfl, rfl⟩ | ⟨rfl, some_⟩
  · simpa using change
  · exact .inr ⟨rfl, more some_⟩

/-- The flags never go back to none. -/
theorem addFlagReward_nonzero {t : BeaconState Preset.mainnet f.fork} {total earned index} {p p' : ParticipationFlags × Gwei}
    {k : Fin PARTICIPATION_FLAG_WEIGHTS.length} (h : addFlagReward t total earned index p k = .ok p') (some_ : p.1 ≠ 0) : p'.1 ≠ 0 := by
  obtain ⟨p, n⟩ := p
  simp only [addFlagReward] at h
  split at h
  · simp only [bind_ok_iff] at h
    obtain ⟨_, _, _, _, _, _, h⟩ := h
    cases h
    exact addFlag_nonzero _ k
  · cases h
    exact some_

open state_processing.per_block_processing.process_operations in
/-- The loop over the flags at Fulu. -/
theorem fulu_flag_loop (setting : Setting spec config) {v : View f} {e : types.core.slot_epoch.Epoch} {current : Bool} {i : Usize}
    {x : Validator} {raw : types.attestation.participation_flags.ParticipationFlags} {b : U64}
    (start : AttesterStart config v e current i x raw b) {previous now : types.core.slot_epoch.Epoch}
    (hprevious : u64 previous = getPreviousEpoch v.abs) (hnow : u64 now = getCurrentEpoch v.abs)
    (c : types.attestation.checkpoint.Checkpoint) (target : c.epoch = e) {total : Gwei} (sum : getTotalActiveBalance v.abs = .ok total)
    (flags : smallvec.SmallVec (Std.Array Usize 3#usize) Usize) (numerator : U64) :
    Corr (altair_deneb.process_attestation_loop0_loop0 ⟨⟨Array.to_slice types.core.consts.altair.PARTICIPATION_FLAG_WEIGHTS, 0⟩, 0#usize⟩
        v.state previous now c flags numerator i b x.slashed)
      ((List.finRange PARTICIPATION_FLAG_WEIGHTS.length).foldlM (addFlagReward v.abs total (flags.vec.val.map index) (index i))
        (participation raw, u64 numerator))
      (fun r p => ∃ state' numerator' new, r = (state', c, numerator', none) ∧ Turned config v e current i raw state' numerator' new p)
      (fun r => ∃ e, r.2.2.2 = some (.Err e)) := by
  unfold altair_deneb.process_attestation_loop0_loop0
  refine Corr.loop_foldlM
    (Rel := fun ks s p => Yields (core.iter.traits.iterator.IteratorEnumerate (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator U64))
      (ks.map flagItem) s.1 ∧ ∃ new, Turned config v e current i raw s.2.1 s.2.2 new p) ?_ ?_ _ _ _
    ⟨weights_yield, false, start.unchanged numerator⟩
  · rintro ⟨iter, state, numerator⟩ p ⟨⟨iter', next⟩, new, turned⟩
    refine ⟨_, ?_, state, numerator, new, rfl, turned⟩
    have next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator U64) iter =
      ok (none, iter') := next
    simp only [altair_deneb.process_attestation_loop0_loop0.body, next, lh]
  · rintro k ks ⟨iter, state, numerator⟩ ⟨p, n⟩ ⟨⟨iter', next, rest⟩, new, raw', progressive, same, flags_, good, num, first⟩
    simp only at same flags_ num first
    subst same flags_ num
    have turn := fulu_flag_turn setting (start.at_ good) (by rw [View.withFlags_previousEpoch]; exact hprevious)
      (by rw [View.withFlags_currentEpoch]; exact hnow) c target ((total_with_flags setting v _ _ current).trans sum) flags k iter iter' next numerator
    rw [addFlagReward_with_flags] at turn
    rcases turn with ⟨r, p', run, eth, state', numerator', new', rfl, turned⟩ | stop
    · exact .inl ⟨_, p', run, eth, _, rfl, rest, _, turned.next first (addFlagReward_nonzero eth)⟩
    · exact .inr stop

open state_processing.per_block_processing.process_operations in
/-- The loop over the flags at Gloas. -/
theorem gloas_flag_loop (setting : Setting spec config) {v : View f} {e : types.core.slot_epoch.Epoch} {current : Bool} {i : Usize}
    {x : Validator} {raw : types.attestation.participation_flags.ParticipationFlags} {b : U64}
    (start : AttesterStart config v e current i x raw b) {previous now : types.core.slot_epoch.Epoch}
    (hprevious : u64 previous = getPreviousEpoch v.abs) (hnow : u64 now = getCurrentEpoch v.abs)
    {total : Gwei} (sum : getTotalActiveBalance v.abs = .ok total)
    (flags : smallvec.SmallVec (Std.Array Usize 3#usize) Usize) (numerator : U64) :
    Corr (gloas.process_attestation_loop0_loop0 ⟨⟨Array.to_slice types.core.consts.altair.PARTICIPATION_FLAG_WEIGHTS, 0⟩, 0#usize⟩
        v.state previous now e flags numerator i b x.slashed false)
      ((List.finRange PARTICIPATION_FLAG_WEIGHTS.length).foldlM (addFlagReward v.abs total (flags.vec.val.map index) (index i))
        (participation raw, u64 numerator))
      (fun r p => ∃ state' numerator' new, r = (state', numerator', new, none) ∧ Turned config v e current i raw state' numerator' new p)
      (fun r => ∃ e, r.2.2.2 = some (.Err e)) := by
  unfold gloas.process_attestation_loop0_loop0
  refine Corr.loop_foldlM
    (Rel := fun ks s p => Yields (core.iter.traits.iterator.IteratorEnumerate (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator U64))
      (ks.map flagItem) s.1 ∧ Turned config v e current i raw s.2.1 s.2.2.1 s.2.2.2 p) ?_ ?_ _ _ _
    ⟨weights_yield, start.unchanged numerator⟩
  · rintro ⟨iter, state, numerator, new⟩ p ⟨⟨iter', next⟩, turned⟩
    refine ⟨_, ?_, state, numerator, new, rfl, turned⟩
    have next : core.iter.adapters.enumerate.IteratorEnumerate.next (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator U64) iter =
      ok (none, iter') := next
    simp only [gloas.process_attestation_loop0_loop0.body, next, lh]
  · rintro k ks ⟨iter, state, numerator, new⟩ ⟨p, n⟩ ⟨⟨iter', next, rest⟩, raw', progressive, same, flags_, good, num, first⟩
    simp only at same flags_ num first
    subst same flags_ num
    have turn := gloas_flag_turn setting (start.at_ good) (by rw [View.withFlags_previousEpoch]; exact hprevious)
      (by rw [View.withFlags_currentEpoch]; exact hnow) ((total_with_flags setting v _ _ current).trans sum) flags k iter iter' next numerator new
    rw [addFlagReward_with_flags] at turn
    rcases turn with ⟨r, p', run, eth, state', numerator', new', rfl, turned⟩ | stop
    · exact .inl ⟨_, p', run, eth, _, rfl, rest, turned.next first (addFlagReward_nonzero eth)⟩
    · exact .inr stop

end Attestations

end LeanLh.Refines
