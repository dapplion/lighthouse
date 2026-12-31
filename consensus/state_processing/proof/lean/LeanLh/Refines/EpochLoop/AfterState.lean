module

public import LeanLh.Refines.EpochLoop.Loop
public import LeanLh.Refines.EpochLoop.QueueStart
public import LeanLh.Refines.EpochQueues.Swap

/-!
# The state after the loop

`loop_state`: the state of the code after the loop is the state `s4` of the spec after the slashings, with the credits of
the plan of the deposits in the balances, and with the new effective balance of each validator in no pending
consolidation. From this state on the area `EpochQueues` takes over.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open lean_entry LeanLh.StateAbs View

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config} {budget scoreBound : Nat}

/-- The code writes the queue of the exits after the loop. -/
abbrev settle (x : View f) (e : types.core.slot_epoch.Epoch) (l : U64) : View f :=
  { x with earliest_exit_epoch := e, exit_balance_to_consume := l }

theorem u64_eq_of_val {b : U64} {n : Nat} (same : b.val = n) : u64 b = n.toUInt64 := by
  apply UInt64.toNat_inj.mp
  rw [u64_toNat, same, Nat.toUInt64_eq, UInt64.toNat_ofNat_of_lt' (by rw [← same]; exact b.hBounds)]

variable {env : Env f} {key : types.state.epoch_cache.EpochCacheKey} {w : Walked} {x : View f}
  {cache : state_processing.epoch_cache.PreEpochCache} {e : types.core.slot_epoch.Epoch} {l : U64}
  {s4 : BeaconState Preset.mainnet f.fork}

/-- The balances: what the slashings leave, and the credits of the plan. -/
theorem loop_balance (known : env.Ok spec config budget scoreBound) (looped : Looped env key w x cache e l)
    (slashed : Slashed config env.v.abs env.s1 env.s2 env.total env.sum w s4) {i : Nat} {u : Validator}
    (here : w.done[i]? = some u) :
    ∃ b b4, x.balances.vals[i]? = some b ∧ s4.balances.data[i]? = some b4 ∧ u64 b = b4 + (env.plan.credits i).toUInt64 ∧
      u64 b = (env.balance i u).toUInt64 := by
  have at_ := congrArg (·[i]?) looped.facts.balances
  simp only [List.getElem?_map, List.getElem?_mapIdx, here, Option.map_some] at at_
  obtain ⟨b, found, value⟩ := Option.map_eq_some_iff.mp at_
  have paid : env.s2.balances.data.size = env.list.length := by
    have := ((processRewardsAndPenalties_sameSizes known.rewardsPass).2.trans
      (processInactivityUpdates_sizes known.inactivity).1.2).trans known.ready.balances
    simpa using this
  have inside : i < env.s2.balances.data.size := by
    rw [paid, ← looped.length]; exact (List.getElem?_eq_some_iff.mp here).1
  obtain ⟨b4, found4, value4⟩ := slashed.balances i u _ here (Array.getElem?_eq_getElem inside)
  have old : env.rewarded i = env.s2.balances.data[i].toNat := by
    simp [Env.rewarded, List.getD_eq_getElem?_getD, Array.getElem?_eq_getElem inside]
  have total := u64_eq_of_val value
  refine ⟨b, b4, found, found4, ?_, total⟩
  rw [total, Env.balance, old, ← value4, Nat.toUInt64_eq, UInt64.ofNat_add, UInt64.ofNat_toNat]

/-! The next lemmas are for any preset: the kernel must not see the large numbers of mainnet. -/

theorem refreshed_of_fields {preset : Preset} {fork : Base.Fork} {t s : BeaconState preset fork} {scores validators balances e l}
    (fields : s = { t with
      inactivityScores := scores, validators, balances, earliestExitEpoch := e, exitBalanceToConsume := l })
    (done : Nat → Bool) (credits : Nat → Nat) :
    refreshed done (creditAll credits s) = { t with
      validators := (refreshed done (creditAll credits s)).validators, balances := creditList credits s.balances
      inactivityScores := scores, earliestExitEpoch := e, exitBalanceToConsume := l } := by
  subst fields; rfl

theorem refreshed_credited {preset : Preset} {fork : Base.Fork} (s : BeaconState preset fork) (done : Nat → Bool) (credits : Nat → Nat) :
    (refreshed done (creditAll credits s)).validators.data =
      refreshedList preset fork done s.validators.data (s.balances.data.mapIdx fun i b => b + (credits i).toUInt64) := rfl

theorem creditList_data {switch fork : Base.Fork} {limit : Nat} {later : Option Nat} (credits : Nat → Nat)
    (balances : ForkList switch fork Gwei limit later) :
    (creditList credits balances).data = balances.data.mapIdx fun i b => b + (credits i).toUInt64 := rfl

theorem settle_abs {v x : View f} {validators balances scores progressive exits}
    (fields : x = { v with
      validators, balances, inactivity_scores := scores, progressive_balances_cache := progressive, exit_cache := exits })
    (e : types.core.slot_epoch.Epoch) (l : U64) :
    (settle x e l).abs = { v.abs with
      validators := x.abs.validators, balances := x.abs.balances, inactivityScores := x.abs.inactivityScores
      earliestExitEpoch := fun _ => u64 e, exitBalanceToConsume := fun _ => u64 l } := by
  subst fields
  cases f <;> rfl

section
variable (known : env.Ok spec config budget scoreBound) (looped : Looped env key w x cache e l)
    (slashed : Slashed config env.v.abs env.s1 env.s2 env.total env.sum w s4)
include known looped slashed

theorem loop_sizes : w.done.length = s4.validators.data.size ∧ s4.balances.data.size = w.done.length := by
  refine ⟨by rw [← slashed.validators, Array.length_toList], ?_⟩
  have := (slashed.size.trans ((processRewardsAndPenalties_sameSizes known.rewardsPass).2.trans
    (processInactivityUpdates_sizes known.inactivity).1.2)).trans known.ready.balances
  rw [this, looped.length]; simp

theorem loop_balances : x.abs.balances = creditList env.plan.credits s4.balances := by
  obtain ⟨count, sizeS⟩ := loop_sizes known looped slashed
  apply View.forkList_ext
  apply Array.ext_getElem?
  intro i
  rw [creditList_data, abs_balances_data, List.getElem?_toArray, List.getElem?_map, Array.getElem?_mapIdx]
  cases here : w.done[i]? with
  | some u =>
    obtain ⟨b, b4, found, found4, value, -⟩ := loop_balance known looped slashed here
    rw [found, found4, Option.map_some, Option.map_some, value]
  | none =>
    have out := List.getElem?_eq_none_iff.mp here
    rw [List.getElem?_eq_none (by rw [looped.facts.size_paid]; exact out), Array.getElem?_eq_none (by omega)]
    rfl

theorem loop_scores : x.abs.inactivityScores = env.s1.inactivityScores := by
  funext late
  apply View.forkList_ext
  rw [abs_inactivity_scores_data]
  have size : (env.s1.inactivityScores (late_altair f)).data.size = w.done.length := by
    rw [(processInactivityUpdates_sizes known.inactivity).2, known.ready.scores (late_altair f), looped.length]
    simp
  rw [looped.facts.scores, List.take_of_length_le (by rw [Array.length_toList]; omega)]

theorem loop_members (i : Nat) : inConsolidation s4 f.electra' i = inConsolidation env.v.abs f.electra' i := by
  obtain ⟨_, _, fields⟩ := slashed.fields
  have queue : s4.pendingConsolidations = env.v.abs.pendingConsolidations := by rw [fields]
  simp only [inConsolidation, queue]

theorem loop_validators : x.abs.validators =
    (refreshed (fun i => decide (i < s4.validators.data.size) && !inConsolidation s4 f.electra' i)
      (creditAll env.plan.credits s4)).validators := by
  obtain ⟨count, sizeS⟩ := loop_sizes known looped slashed
  apply RootedForkList.ext
  apply Array.ext_getElem?
  intro i
  rw [refreshed_credited, abs_validators_data, refreshedList_getElem?, looped.facts.validators, List.getElem?_toArray,
    List.getElem?_mapIdx, ← Array.getElem?_toList, slashed.validators]
  cases here : w.done[i]? with
  | none => simp only [Option.map_none]
  | some u =>
    obtain ⟨b, b4, found, found4, value, value'⟩ := loop_balance known looped slashed here
    have inside : i < s4.validators.data.size := by rw [← count]; exact (List.getElem?_eq_some_iff.mp here).1
    have got : (s4.balances.data.mapIdx fun i b => b + (env.plan.credits i).toUInt64).getD i 0 = (env.balance i u).toUInt64 := by
      rw [Array.getD_eq_getD_getElem?, Array.getElem?_mapIdx, found4, Option.map_some, Option.getD_some, ← value', value]
    simp only [Option.map_some, got, inside, decide_true, Bool.true_and, loop_members known looped slashed, Env.finish]
    cases inConsolidation env.v.abs f.electra' i with
    | true => simp only [Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    | false => simp only [Bool.not_false, Bool.false_eq_true, ↓reduceIte]

theorem loop_state : (settle x e l).abs =
    refreshed (fun i => decide (i < s4.validators.data.size) && !inConsolidation s4 f.electra' i)
      (creditAll env.plan.credits s4) := by
  obtain ⟨_, _, _, _, _, same⟩ := looped.fields
  obtain ⟨_, _, fields⟩ := slashed.fields
  rw [refreshed_of_fields fields, settle_abs same e l, loop_validators known looped slashed, loop_balances known looped slashed,
    loop_scores known looped slashed, looped.facts.earliest, looped.facts.left]

end

end LeanLh.Refines.SinglePass
