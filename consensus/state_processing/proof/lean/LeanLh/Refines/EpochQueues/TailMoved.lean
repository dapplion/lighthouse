module

public import LeanLh.Refines.EpochQueues.TailCreated

/-!
# After the loop, third part: the consolidations, and the last effective balances
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open Serialization.Ssz (RootedForkList)
open lean_entry LeanLh.StateAbs View LeanLh.Refines.Withdrawals
open state_processing.per_epoch_processing.single_pass state_processing.epoch_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- A view with new effective balances is an early state of the spec. -/
theorem abs_refreshed (v : View f) (vs : Model.BoundedList (f.limit 1099511627776) types.validator.validator.Validator) (progressive)
    {done : Nat → Bool} (list : vs.vals.map validator = (refreshedList Preset.mainnet f.fork done v.abs.validators.data v.abs.balances.data).toList) :
    ({ v with validators := vs, progressive_balances_cache := progressive } : View f).abs = refreshed done v.abs := by
  have same : (RootedForkList.ofForkList (vals validator vs) : Validators Preset.mainnet f.fork) = (refreshed done v.abs).validators :=
    RootedForkList.ext (by rw [refreshed_validators]; exact (vals_data validator vs).trans (by rw [list]))
  refine Eq.trans ?_ (congrArg (fun q => ({ v.abs with validators := q } : BeaconState Preset.mainnet f.fork)) same)
  cases f <;> rfl

/-- The same for the end of the consolidations, that also cuts their queue. -/
theorem abs_ended (v : View f) (vs : Model.BoundedList (f.limit 1099511627776) types.validator.validator.Validator) (q) (progressive)
    {t : BeaconState Preset.mainnet f.fork} {done : Nat → Bool} {balances : Balances Preset.mainnet f.fork}
    {queue : .pectra ≤ f.fork → PendingConsolidations Preset.mainnet f.fork}
    (here : v.abs = refreshed done { t with balances })
    (list : vs.vals.map validator = (refreshedList Preset.mainnet f.fork (fun _ => true) t.validators.data balances.data).toList)
    (cut : ∀ e, (queue e).data = (q.vals.map pendingConsolidation).toArray) :
    ({ v with validators := vs, pending_consolidations := q, progressive_balances_cache := progressive } : View f).abs =
      refreshed (fun _ => true) { t with balances, pendingConsolidations := queue } := by
  have same : (RootedForkList.ofForkList (vals validator vs) : Validators Preset.mainnet f.fork) =
      (refreshed (fun _ => true) { t with balances }).validators :=
    RootedForkList.ext (by rw [refreshed_validators]; exact (vals_data validator vs).trans (by rw [list]))
  have rest : (fun _ => vals (N := 262144) pendingConsolidation q) = queue := funext fun e => forkList_ext (by rw [vals_data, cut e])
  have one := congrArg (fun a : BeaconState Preset.mainnet f.fork => { a with
    validators := .ofForkList (vals validator vs), pendingConsolidations := fun _ => vals (N := 262144) pendingConsolidation q }) here
  refine Eq.trans ?_ (one.trans ((congrArg (fun a => { refreshed done { t with balances } with
    validators := a, pendingConsolidations := fun _ => vals (N := 262144) pendingConsolidation q }) same).trans
    (congrArg (fun a => { refreshed (fun _ => true) { t with balances } with pendingConsolidations := a }) rest)))
  cases f <;> rfl

/-- The validators that the loop updates: those of the registry in no consolidation. -/
def loopDone (s : BeaconState Preset.mainnet f.fork) : Nat → Bool := fun i =>
  decide (i < s.validators.data.size) && !inConsolidation s f.electra' i

theorem moved_phase (setting : Setting spec config) {v w x : View f} {s t : BeaconState Preset.mainnet f.fork}
    {credits : Nat → Nat} {added : AddedList}
    (ready : QueuesReady s f.altair' f.electra') (start : v.abs = refreshed (loopDone s) (creditAll credits s))
    (deposits : DepositsDone config s (loopDone s) v w added t)
    {context : StateContext} (contextOk : StateContextOk w context) {band : EffectiveBalancesContext} (banded : BandOk band)
    {set : alloc.collections.btree.set.BTreeSet Usize alloc.alloc.Global}
    (ordered : set.vals.Pairwise (fun i j => i.val < j.val)) (members : ∀ i : Usize, i ∈ set.vals ↔ inConsolidation s f.electra' i.val = true)
    {cache : PreEpochCache} {made : Nat → Bool}
    (fields : ∃ validators progressive, x = { w with validators, progressive_balances_cache := progressive })
    (madeEq : ∀ j, made j = (decide (s.validators.data.size ≤ j) && decide (j < w.validators.vals.length)))
    (state : Refreshing w.abs.validators.data (w.balances.vals.map u64).toArray (w.current_epoch_participation.vals.map participation)
      (getCurrentEpoch w.abs) f.fork made w.validators.vals.length x.validators.vals cache x.progressive_balances_cache) :
    ∃ (y : View f) (cache' : PreEpochCache) (balances : Balances Preset.mainnet f.fork)
        (queue : .pectra ≤ f.fork → PendingConsolidations Preset.mainnet f.fork),
      process_pending_consolidations x.state set cache band true context spec = ok (.Ok (), y.state, cache') ∧
      processPendingConsolidations t f.electra' = .ok { t with balances, pendingConsolidations := queue } ∧
      y.abs = refreshed (fun _ => true) { t with balances, pendingConsolidations := queue } ∧
      (∃ validators balances queue progressive, y = { w with
        validators, balances, pending_consolidations := queue, progressive_balances_cache := progressive }) ∧
      NextCacheOk y.abs.validators.data.toList (getCurrentEpoch w.abs + 1) cache' ∧
      CurrentTotalsOk y.abs.validators.data.toList (y.abs.currentEpochParticipation f.altair').data.toList (getCurrentEpoch w.abs)
        y.progressive_balances_cache ∧
      balances.data.size = t.balances.data.size ∧ y.funds = w.funds ∧ cache'.epoch_key = cache.epoch_key := by
  have fits := refresh_fits ready start deposits
  have aligned := deposits.room.aligned
  -- The three groups of validators.
  obtain ⟨news, grown, -⟩ := deposits.validators
  have wData : w.abs.validators.data = refreshedList Preset.mainnet f.fork (loopDone s) t.validators.data t.balances.data := by
    rw [deposits.state]; rfl
  have wSize : w.abs.validators.data.size = w.validators.vals.length := by simp
  have tSize : t.validators.data.size = w.validators.vals.length := by rw [← wSize, wData, refreshedList_size]
  have sSize : s.validators.data.size ≤ w.validators.vals.length := by
    have := congrArg List.length grown
    rw [List.length_append, Array.length_toList, Array.length_toList] at this
    omega
  have consolidations : (t.pendingConsolidations f.electra') = s.pendingConsolidations f.electra' := by
    obtain ⟨_, _, _, _, _, _, _, e⟩ := deposits.fields; rw [e]
  have wQueue : (s.pendingConsolidations f.electra').data.toList = w.pending_consolidations.vals.map pendingConsolidation := by
    have := congrArg (fun a => (a.pendingConsolidations f.electra').data.toList) deposits.state
    rw [← consolidations]
    simpa [refreshed] using this.symm
  have named : ∀ c ∈ (s.pendingConsolidations f.electra').data.toList,
      (c.sourceIndex.toNat < s.validators.data.size ∧ c.targetIndex.toNat < s.validators.data.size) ∧
      inConsolidation s f.electra' c.sourceIndex.toNat = true ∧ inConsolidation s f.electra' c.targetIndex.toNat = true := by
    intro c member
    have member := Array.mem_toList_iff.mp member
    refine ⟨ready.inside f.electra' c member, ?_, ?_⟩ <;>
    · simp only [inConsolidation, Array.any_eq_true']
      exact ⟨c, member, by simp⟩
  have away : ∀ c ∈ w.pending_consolidations.vals,
      (c.source_index.val < s.validators.data.size ∧ c.target_index.val < s.validators.data.size) ∧
      inConsolidation s f.electra' c.source_index.val = true ∧ inConsolidation s f.electra' c.target_index.val = true := by
    intro c member
    exact named (pendingConsolidation c) (by rw [wQueue]; exact List.mem_map.mpr ⟨c, member, rfl⟩)
  -- Those of the loop and the new ones are in no consolidation.
  have apart : ∀ i, (loopDone s i || made i) = true → i < s.validators.data.size → inConsolidation s f.electra' i = false := by
    intro i done inside
    rw [madeEq, decide_eq_false (by omega : ¬ s.validators.data.size ≤ i), Bool.false_and, Bool.or_false, loopDone,
      Bool.and_eq_true] at done
    simpa using done.2
  obtain ⟨turn, covered⟩ := inTurn_sorted (size := w.abs.validators.data.size) set.vals made ordered (fun i member => by
    have on := (members i).mp member
    have inside : i.val < s.validators.data.size := by
      simp only [inConsolidation, Array.any_eq_true'] at on
      obtain ⟨c, there, hit⟩ := on
      have := ready.inside f.electra' c there
      simp only [Bool.or_eq_true, beq_iff_eq] at hit
      omega
    exact ⟨by omega, by rw [madeEq, decide_eq_false (by omega : ¬ s.validators.data.size ≤ i.val), Bool.false_and]⟩)
  -- `x` differs from `w` only in the validators.
  have xBalances : x.balances = w.balances := by obtain ⟨_, _, e⟩ := fields; rw [e]
  have xFlags : x.current_epoch_participation = w.current_epoch_participation := by obtain ⟨_, _, e⟩ := fields; rw [e]
  have xQueue : x.pending_consolidations = w.pending_consolidations := by obtain ⟨_, _, e⟩ := fields; rw [e]
  have xEpoch : getCurrentEpoch x.abs = getCurrentEpoch w.abs := by
    obtain ⟨_, _, e⟩ := fields; simp only [getCurrentEpoch, abs_slot, e]
  have xLength : x.validators.vals.length = w.validators.vals.length := by
    have := congrArg List.length state.registry
    rw [List.length_map, Array.length_toList, refreshedList_size, wSize] at this
    exact this
  have wBalances : w.abs.balances.data = (w.balances.vals.map u64).toArray := abs_balances_data w
  have xAbs : x.abs = refreshed (fun i => loopDone s i || made i) t := by
    have one : x.abs = refreshed made w.abs := by
      have := state.registry
      rw [← wBalances] at this
      obtain ⟨vs, p, e⟩ := fields
      rw [e] at this ⊢
      exact abs_refreshed w vs p this
    rw [one, deposits.state]
    refine refreshed_twice (fun i old => ?_) (fun _ _ => rfl)
    rw [loopDone, Bool.and_eq_true, decide_eq_true_eq] at old
    rw [madeEq, decide_eq_false (by omega : ¬ s.validators.data.size ≤ i), Bool.false_and]
  have xContext : StateContextOk x context := ⟨by rw [xEpoch]; exact contextOk.current, by rw [xEpoch]; exact contextOk.next, contextOk.fork⟩
  obtain ⟨w', y, read, cache', passed, moved, run, ⟨vs, q, progressive, yFields, cut⟩, after, key⟩ :=
    process_pending_consolidations_ok setting x xContext banded (by rw [xBalances, xLength]; exact aligned.balances)
      (fun c member => by rw [xQueue] at member; have := (away c member).1; omega)
      (by have := deposits.room.funds; have e : x.funds = w.funds := by simp only [View.funds, xBalances]
          omega)
      (registry := w.abs.validators.data) (by rw [xBalances, xFlags, xEpoch]; exact fits)
      (done := made) (covered := w.abs.validators.data.size) (cache := cache) (by rw [xBalances, xFlags, xEpoch, wSize]; exact state)
      (fun i new c member => by
        rw [xQueue] at member
        have := (away c member).1
        rw [madeEq, Bool.and_eq_true, decide_eq_true_eq] at new
        omega) set turn
  -- The same pass from the state of the spec.
  have tEpoch : getCurrentEpoch x.abs = getCurrentEpoch t := by rw [xAbs]; rfl
  have tQueue : (t.pendingConsolidations f.electra').data.toList = x.pending_consolidations.vals.map pendingConsolidation := by
    rw [consolidations, xQueue]; exact wQueue
  have next := nextEpoch_ok x
  rw [tEpoch] at next
  rw [tEpoch, ← tQueue, xAbs] at passed
  obtain ⟨balances, queue, ok, queueData, state', size⟩ := consolidations_early (electra := f.electra') (addChecked_ok_iff.mp next).1
    (fun c member => by
      rw [consolidations] at member
      obtain ⟨⟨one, two⟩, three, four⟩ := named c member
      constructor
      · refine Bool.eq_false_iff.mpr fun on => ?_
        rw [apart _ on one] at three; cases three
      · refine Bool.eq_false_iff.mpr fun on => ?_
        rw [apart _ on two] at four; cases four) passed
  -- No consolidation moves the balance of a validator of the loop.
  have newBalances : balances.data = (w'.balances.vals.map u64).toArray := by
    have := congrArg (·.balances.data) state'
    dsimp only [refreshed] at this
    rw [← this]; exact abs_balances_data w'
  have oldBalances : t.balances.data = (w.balances.vals.map u64).toArray := by
    have := congrArg (·.balances.data) deposits.state
    dsimp only [refreshed] at this
    rw [← this]; exact wBalances
  have kept : ∀ i, loopDone s i = true → t.balances.data.getD i 0 = balances.data.getD i 0 := by
    intro i old
    have inside : i < s.validators.data.size := by
      rw [loopDone, Bool.and_eq_true, decide_eq_true_eq] at old; exact old.1
    have out := apart i (by rw [old]; rfl) inside
    have := moved.others i (fun c member => by
      rw [xQueue] at member
      obtain ⟨-, one, two⟩ := away c member
      constructor
      · intro e; rw [e, out] at one; cases one
      · intro e; rw [e, out] at two; cases two)
    rw [newBalances, oldBalances, Array.getD_eq_getD_getElem?, Array.getD_eq_getD_getElem?, List.getElem?_toArray, List.getElem?_toArray,
      List.getElem?_map, List.getElem?_map, this, xBalances]
  have yBalances : y.balances = w'.balances := by rw [yFields]
  -- The updates of the loop, of the new validators and of the consolidations are all the updates.
  have registry : vs.vals.map validator = (refreshedList Preset.mainnet f.fork (fun _ => true) t.validators.data balances.data).toList := by
    have := after.registry
    rw [yBalances, ← newBalances, wData, refreshedList_congr (fun _ _ => rfl) (fun i _ old => kept i old), refreshedList_twice] at this
    · have e : y.validators = vs := by rw [yFields]
      rw [← e, this]
      congr 1
      refine refreshedList_congr (fun i inside => ?_) fun _ _ _ => rfl
      rw [doneAfter, madeEq, loopDone]
      by_cases old : i < s.validators.data.size
      · cases on : inConsolidation s f.electra' i with
        | false => simp [old]
        | true =>
          have fit : i < 2 ^ System.Platform.numBits := by have := ready.room; rw [setting.h64]; omega
          have member := (members ⟨i, fit⟩).mpr on
          have hit : (set.vals.any fun k => i == k.val) = true := List.any_eq_true.mpr ⟨_, member, beq_iff_eq.mpr rfl⟩
          rw [hit]; simp
      · have : i < w.validators.vals.length := by omega
        simp [old, this]; omega
    · intro i old
      have inside : i < s.validators.data.size := by
        rw [loopDone, Bool.and_eq_true, decide_eq_true_eq] at old; exact old.1
      have out := apart i (by rw [old]; rfl) inside
      have : (set.vals.any fun k => i == k.val) = false := by
        refine Bool.eq_false_iff.mpr fun hit => ?_
        obtain ⟨k, member, e⟩ := List.any_eq_true.mp hit
        rw [beq_iff_eq] at e
        have := (members k).mp member
        rw [← e, out] at this; cases this
      rw [doneAfter, this, madeEq, decide_eq_false (by omega : ¬ s.validators.data.size ≤ i)]; rfl
  have cut' : ∀ e, (queue e).data = (q.vals.map pendingConsolidation).toArray := by
    intro e
    rw [queueData e, cut, List.map_drop, ← tQueue]
    apply Array.toList_inj.mp
    simp
  have yAbs := abs_ended w' vs q progressive state' registry cut'
  rw [← yFields] at yAbs
  have listed : y.abs.validators.data.toList = y.validators.vals.map validator := by rw [abs_validators_data]
  have yLength : (y.validators.vals.map validator).length = w.abs.validators.data.size := by
    rw [after.registry, Array.length_toList, refreshedList_size]
  refine ⟨y, cache', balances, queue, run, ok, yAbs, ?_, ?_, ?_, size, ?_, key⟩
  · obtain ⟨bs, e⟩ := moved.fields
    obtain ⟨vs', p', e'⟩ := fields
    exact ⟨vs, bs, q, progressive, by rw [yFields, e, e']⟩
  · have := after.next
    rw [covered, ← yLength, List.take_length, xEpoch] at this
    rw [listed]; exact this
  · have := after.current
    rw [xEpoch] at this
    rw [listed, abs_current_epoch_participation_data]; exact this
  · have one := moved.funds
    simp only [View.funds, yBalances, xBalances] at one ⊢
    exact one

end LeanLh.Refines
