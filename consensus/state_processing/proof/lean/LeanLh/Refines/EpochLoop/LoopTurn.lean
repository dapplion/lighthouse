module

public import LeanLh.Refines.EpochLoop.LoopFacts

/-!
# One validator after the registry update

The slashing, the pending deposits and the effective balance of one validator, with the caches that go with them.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs View
open lean_entry.state_processing.per_epoch_processing.single_pass

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config} {budget scoreBound : Nat}

/-! ## The set of the validators in a consolidation -/

theorem any_equal {i : Usize} {test : Usize → Result Bool} (tests : ∀ y, test y = ok (decide (i = y))) (xs : List Usize) :
    ∃ found, Model.any test xs = ok found ∧ (found = true ↔ i ∈ xs) := by
  induction xs with
  | nil => exact ⟨false, rfl, by simp⟩
  | cons x xs ih =>
    obtain ⟨found, run, iff⟩ := ih
    rw [Model.any, tests, bind_ok]
    by_cases same : i = x
    · exact ⟨true, by simp [same], by simp [same]⟩
    · exact ⟨found, by simpa [same] using run, by simp [iff, same]⟩

/-- The lookup in a set of indices. -/
theorem set_contains_ok (members : alloc.collections.btree.set.BTreeSet Usize alloc.alloc.Global) (i : Usize) :
    ∃ found, alloc.collections.btree.set.BTreeSet.contains alloc.alloc.Global.Insts.CoreAllocAllocatorClone
        (core.borrow.Borrow.Blanket Usize) core.cmp.OrdUsize core.cmp.OrdUsize members i = ok found ∧
      (found = true ↔ i ∈ members.vals) := by
  refine any_equal (fun y => ?_) members.vals
  have compared : core.cmp.OrdUsize.cmp i y = ok (compare i.val y.val) := by simp [core.cmp.impls.OrdUsize.cmp]
  have borrowed : (core.borrow.Borrow.Blanket Usize).borrow y = ok y := rfl
  rw [borrowed, bind_ok, compared, bind_ok]
  rcases Nat.lt_trichotomy i.val y.val with h | h | h
  · rw [Nat.compare_eq_lt.mpr h, decide_eq_false fun same => by rw [same] at h; exact Nat.lt_irrefl _ h]
  · rw [Nat.compare_eq_eq.mpr h, decide_eq_true (UScalar.eq_of_val_eq h)]
  · rw [Nat.compare_eq_gt.mpr h, decide_eq_false fun same => by rw [same] at h; exact Nat.lt_irrefl _ h]

/-! ## The totals of the current epoch -/

/-- A validator after its registry update counts as before in the totals of the current epoch. -/
theorem CurrentTotalsOk.registry {validators : List Validator} {flags : List ParticipationFlags} {epoch : Epoch}
    {cache : types.state.progressive_balances_cache.ProgressiveBalancesCache} (totals : CurrentTotalsOk validators flags epoch cache)
    {i : Nat} {v w : Validator} {p : ParticipationFlags} (here : validators[i]? = some v) (flagged : flags[i]? = some p)
    (kept : EntryKept epoch v w) : CurrentTotalsOk (validators.set i w) flags epoch cache := by
  obtain ⟨inner, built, current, sums⟩ := totals
  refine ⟨inner, built, current, fun flag inside => ?_⟩
  obtain ⟨balance, at_, low, value⟩ := sums flag inside
  refine ⟨balance, at_, low, ?_⟩
  have change := flagSum_set here flagged epoch flag.toUInt64 w
  have same : LeanLh.Refines.flagWeight epoch flag.toUInt64 w p = LeanLh.Refines.flagWeight epoch flag.toUInt64 v p := by
    unfold LeanLh.Refines.flagWeight
    rw [kept.active epoch (by omega), kept.slashed, kept.effective]
  omega

/-! ## The penalty rate -/

theorem slashingRate_le (fork : Base.Fork) (sum : Gwei) {total : Gwei} (big : 10 ^ 9 ≤ total.toNat) :
    slashingRate fork sum total ≤ 2 * 10 ^ 9 := by
  unfold slashingRate
  have positive : 0 < total.toNat / 10 ^ 9 := Nat.div_pos big (by decide)
  refine (Nat.div_le_div_right (Nat.min_le_right _ _)).trans ?_
  refine Nat.le_of_lt_succ ((Nat.div_lt_iff_lt_mul positive).mpr ?_)
  have := Nat.lt_div_mul_add (a := total.toNat) (b := 10 ^ 9) (by decide)
  nlinarith

namespace Env.Ok

variable {env : Env f}

theorem total_ge (known : env.Ok spec config budget scoreBound) : 10 ^ 9 ≤ env.total.toNat :=
  UInt64.le_iff_toNat_le.mp (LeanLh.Spec.getTotalActiveBalance_ge known.entry.active)

theorem count (known : env.Ok spec config budget scoreBound) : env.list.length < 2 ^ 32 := by
  simpa using known.ready.count

theorem effective (known : env.Ok spec config budget scoreBound) {k : Nat} {x : types.validator.validator.Validator}
    (here : env.list[k]? = some x) : (validator x).effectiveBalance.toNat ≤ 2048 * 10 ^ 9 := by
  refine known.ready.effective_le (Array.mem_of_getElem? (i := k) ?_)
  have : env.v.validators.vals[k]? = some x := here
  simp [this]

/-- A validator with an activation epoch has an eligibility epoch. -/
theorem queued (known : env.Ok spec config budget scoreBound) {k : Nat} {x : types.validator.validator.Validator}
    (here : env.list[k]? = some x) :
    (validator x).activationEpoch ≠ FAR_FUTURE_EPOCH → (validator x).activationEligibilityEpoch ≠ FAR_FUTURE_EPOCH := by
  refine known.ready.queued k (validator x) ?_
  have : env.v.validators.vals[k]? = some x := here
  simp [this]

theorem context (known : env.Ok spec config budget scoreBound) : StateContextOk env.v env.ctx :=
  ⟨known.entry.current, known.entry.next, known.entry.named⟩

end Env.Ok

/-! ## The parts of the turn after the registry update -/

theorem turn_run (setting : Setting spec config) {env : Env f} (known : env.Ok spec config budget scoreBound) {w : Walked}
    {done : List types.validator.validator.Validator} {paid scores : List U64} {cache : state_processing.epoch_cache.PreEpochCache}
    {earliest : types.core.slot_epoch.Epoch} {left : U64}
    {progressive : types.state.progressive_balances_cache.ProgressiveBalancesCache} {exits : types.state.exit_cache.ExitCache}
    {key : types.state.epoch_cache.EpochCacheKey} (facts : Facts env w done paid scores cache earliest left progressive exits key)
    {i : Usize} (position : i.val = w.done.length) {x : types.validator.validator.Validator}
    (here : env.list[w.done.length]? = some x) (p : Flags) {c : Flags}
    (flag : env.v.current_epoch_participation.vals[w.done.length]? = some c) (balance score base : U64) {score' balance1 : U64}
    (scored : (env.s1.inactivityScores (late_altair f)).data[w.done.length]? = some (u64 score'))
    (rewarded : env.s2.balances.data[w.done.length]? = some (u64 balance1)) {x' : types.validator.validator.Validator}
    (entry : EntryKept env.now (validator x) (validator x')) :
    ∃ balance2 balance3 y cache' progressive',
      TurnRuns spec env.previous env.ctx env.slashings env.deposits env.members env.v.epoch_cache env.rewards env.band i x p c
        balance score cache progressive base score' balance1 balance2 balance3 x' y cache' progressive' ∧
      Turn env w x (validator x') done y balance3 score' cache' progressive' key ∧
      env.balance w.done.length (validator x') < 2 ^ 62 := by
  have more : w.done.length < env.list.length := (List.getElem?_eq_some_iff.mp here).1
  have value1 : env.rewarded w.done.length = balance1.val := by
    rw [Env.rewarded, List.getD_eq_getElem?_getD, Array.getElem?_toList, rewarded]; rfl
  -- the bounds
  have supply := known.supply
  have reach := env.reach_mono (Nat.succ_le_of_lt more)
  rw [Nat.succ_eq_add_one, env.reach_succ] at reach
  have most := env.balance_le w.done.length (validator x')
  have small : env.balance w.done.length (validator x') < 2 ^ 62 := by omega
  -- the slashing
  have late : env.ctx.fork_name = .Fulu ∨ env.ctx.fork_name = .Gloas := by
    rw [known.entry.named]; cases f <;> simp [Live.forkName]
  have increment := congrArg UInt64.toNat setting.fits.effective_balance_increment
  rw [u64_toNat, show Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat = 10 ^ 9 from rfl] at increment
  have cap := known.effective here
  have cap' : x'.effective_balance.val ≤ 2048 * 10 ^ 9 := by
    have : (validator x').effectiveBalance.toNat ≤ 2048 * 10 ^ 9 := by rw [entry.effective]; exact cap
    exact this
  have rate := slashingRate_le f.fork env.sum known.total_ge
  have fits : SlashingFits x'.effective_balance.val spec.effective_balance_increment.val
      env.slashings.penalty_per_effective_balance_increment.val := by
    refine ⟨by rw [increment]; decide, ?_⟩
    rw [increment, known.slashings.rate]
    have units : x'.effective_balance.val / 10 ^ 9 ≤ 2048 := by omega
    have := Nat.mul_le_mul rate units
    omega
  obtain ⟨balance2, slash, value2⟩ := process_single_slashing_ok ⟨balance1⟩ x' env.slashings env.ctx spec late fits
  rw [increment, known.slashings.rate, known.slashings.target] at value2
  have value2 : balance2.val + env.plan.credits w.done.length = env.balance w.done.length (validator x') := by
    rw [value2, Env.balance, afterSlashing, value1]; rfl
  -- the deposits
  obtain ⟨available, planned⟩ := known.deposits
  obtain ⟨balance3, deposit, value3⟩ := process_pending_deposits_for_validator_ok planned balance2
    (infoAt env.previous env.ctx.current_epoch i x p c base) (by simp only [infoAt, position]; omega)
  have value3 : balance3.val = env.balance w.done.length (validator x') := by
    have := congrArg UInt64.toNat value3
    simp only [infoAt, position] at this
    rw [u64_toNat, UInt64.toNat_add, u64_toNat, Nat.toUInt64_eq, UInt64.toNat_ofNat_of_lt' (by show _ < 2 ^ 64; omega),
      Nat.mod_eq_of_lt (by omega)] at this
    omega
  have value3' : u64 balance3 = (env.balance w.done.length (validator x')).toUInt64 := by
    rw [← value3]
    exact UInt64.toNat_inj.mp (by rw [u64_toNat, Nat.toUInt64_eq, UInt64.toNat_ofNat_of_lt' (by show _ < 2 ^ 64; omega)])
  -- the registry of the code
  have size := facts.size
  have back : env.list.drop w.done.length = x :: env.list.drop (w.done.length + 1) := by
    rw [List.drop_eq_getElem_cons more, (List.getElem?_eq_some_iff.mp here).2]
  have sizeDone : (done.map validator).length = w.done.length := by rw [List.length_map, size]
  have put : ∀ a b : Validator, (done.map validator ++ a :: (env.list.drop (w.done.length + 1)).map validator).set w.done.length b =
      done.map validator ++ b :: (env.list.drop (w.done.length + 1)).map validator := fun a b => by
    rw [List.set_append_right _ _ (by omega), sizeDone, Nat.sub_self]; rfl
  have get : ∀ a : Validator, (done.map validator ++ a :: (env.list.drop (w.done.length + 1)).map validator)[w.done.length]? = some a :=
    fun a => by rw [List.getElem?_append_right (by omega), sizeDone, Nat.sub_self]; rfl
  have take : ∀ a : Validator, (done.map validator ++ a :: (env.list.drop (w.done.length + 1)).map validator).take w.done.length =
      done.map validator := fun a => by rw [← sizeDone, List.take_left]
  have take' : ∀ a : Validator, (done.map validator ++ a :: (env.list.drop (w.done.length + 1)).map validator).take (w.done.length + 1) =
      done.map validator ++ [a] := fun a => by rw [List.take_add_one, take, get]; rfl
  have flagged : (env.v.current_epoch_participation.vals.map participation)[w.done.length]? = some (participation c) := by simp [flag]
  have totals := facts.totals
  rw [back, List.map_cons] at totals
  have totals := CurrentTotalsOk.registry totals (get _) flagged entry
  rw [put] at totals
  have sum : ((done.map validator ++ validator x' :: (env.list.drop (w.done.length + 1)).map validator).map
      (·.effectiveBalance.toNat)).sum < 2 ^ 63 := by
    have total := facts.supply
    have mono := env.reach_mono facts.inside
    rw [back] at total
    simp only [effectiveSum, List.map_append, List.map_cons, List.sum_append, List.sum_cons, entry.effective] at total ⊢
    omega
  have room : (done.map validator ++ validator x' :: (env.list.drop (w.done.length + 1)).map validator).length < 2 ^ 63 := by
    have := known.count
    simp only [List.length_append, List.length_map, List.length_cons, List.length_drop, size]
    omega
  have active : participation c ≠ 0 → isActiveValidator (validator x') env.now = true := fun set => by
    rw [entry.active env.now (by omega)]
    refine known.ready.flags.current w.done.length (validator x) (participation c) ?_ ?_ set
    · have : env.v.validators.vals[w.done.length]? = some x := here
      simp [this]
    · simp [flag]
  have covers := facts.next
  -- the effective balance
  obtain ⟨member, contained, iff⟩ := set_contains_ok env.members i
  have member_eq : member = inConsolidation env.v.abs f.electra' w.done.length := by
    rw [Bool.eq_iff_iff, iff, known.members, position]
  cases waits : inConsolidation env.v.abs f.electra' w.done.length with
  | true =>
    obtain ⟨cache', run, next, same⟩ := process_single_dummy_effective_balance_update_ok setting env.v known.context i x'
      (validators := done.map validator ++ validator x' :: (env.list.drop (w.done.length + 1)).map validator)
      (by rw [position]; exact get _) (cache := cache) (by rw [position, take]; exact covers) sum room
    rw [position, take'] at next
    refine ⟨balance2, balance3, x', cache', progressive, ⟨slash, deposit, member, contained, ?_⟩, ⟨?_, value3, scored, next,
      same.trans facts.key, by simpa using totals⟩, small⟩
    · rw [member_eq, waits]; exact ⟨run, rfl, rfl⟩
    · rw [Env.finish, waits]; rfl
  | false =>
    obtain ⟨y, cache', progressive', run, new, next, current, same⟩ := process_single_effective_balance_update_ok setting env.v
      known.context known.band (validators := done.map validator ++ validator x' :: (env.list.drop (w.done.length + 1)).map validator)
      (flags := env.v.current_epoch_participation.vals.map participation) (covered := w.done.length) i x'
      (by rw [position]; exact get _) c (by rw [position]; exact flagged) active balance3 (by omega) room (cache := cache)
      (by rw [take]; exact covers) totals sum (by omega)
    rw [position, put, show max w.done.length (w.done.length + 1) = w.done.length + 1 by omega, take'] at next
    rw [position, put] at current
    refine ⟨balance2, balance3, y, cache', progressive', ⟨slash, deposit, member, contained, ?_⟩, ⟨?_, value3, scored, next,
      same.trans facts.key, by simpa using current⟩, small⟩
    · rw [member_eq, waits]; exact run
    · rw [new, value3', Env.finish, waits]; rfl

end LeanLh.Refines.SinglePass
