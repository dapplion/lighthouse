module

public import LeanLh.Refines.EpochLoop.Ready
public import LeanLh.Refines.EpochLoop.Slashing
public import LeanLh.Refines.EpochLoop.Votes
public import LeanLh.Refines.EpochLoop.Walk
public import EthLib.Consensus.Proofs.Transition.BalanceNotRaised

/-!
# The passes of the spec before the pending deposits

In a state with `Ready` the passes of the inactivity scores, of the rewards and of the slashings succeed. So the four
passes before the queues are the walk over the registry, with other lists for the scores and the balances.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus

variable {f : Live} {config : Config} {budget scoreBound : Nat} {t : BeaconState Preset.mainnet f.fork}

/-! ## Facts of a state with `Ready` -/

theorem Ready.count (ready : Ready config budget scoreBound t) : t.validators.data.size < 2 ^ 32 := by
  have := ready.load
  unfold registryLoad at this
  omega

theorem limit_of_count {fork : Base.Fork} {s : BeaconState Preset.mainnet fork} (count : s.validators.data.size < 2 ^ 32) :
    s.RegistryWithinLimit := by
  have limit : Preset.mainnet.VALIDATOR_REGISTRY_LIMIT.toNat = 2 ^ 40 := rfl
  show s.validators.data.size ≤ _
  generalize s.validators.data.size = size at count
  omega

theorem Ready.within (ready : Ready config budget scoreBound t) : t.RegistryWithinLimit := limit_of_count ready.count

theorem epoch_toNat {fork : Base.Fork} (s : BeaconState Preset.mainnet fork) : (getCurrentEpoch s).toNat = s.slot.toNat / 32 := by
  unfold getCurrentEpoch computeEpochAtSlot
  rw [UInt64.toNat_div]
  rfl

theorem Ready.epochEarly (ready : Ready config budget scoreBound t) : (getCurrentEpoch t).toNat + 2 ^ 20 < 2 ^ 64 := by
  have := ready.early
  rw [epoch_toNat]
  omega

theorem Ready.effective_le (ready : Ready config budget scoreBound t) {v : Validator} (member : v ∈ t.validators.data) :
    v.effectiveBalance.toNat ≤ 2048 * 10 ^ 9 :=
  ((UInt64.le_iff_toNat_le.mp (ready.capped v member)).trans
    (withdrawalMaxEffectiveBalance_le_largestEffectiveBalance Preset.mainnet f.fork v)).trans (by decide)

/-! ## The votes -/

/-- The rewards add at most the issuance of one epoch. -/
theorem issued_le (ready : Ready config budget scoreBound t)
    {s1 s2 : BeaconState Preset.mainnet f.fork} (inactivity : processInactivityUpdates config t (late_altair f) = .ok s1)
    (rewards : processRewardsAndPenalties config s1 = .ok s2) :
    balanceSum s2 + effectiveBalanceSum t + 2 * pendingDepositSum t < 2 ^ 62 := by
  obtain ⟨total, active, supply⟩ := ready.supplied
  have frame := processInactivityUpdates_frame inactivity
  generalize s1.inactivityScores = scores at frame
  subst frame
  have rise := LeanLh.Spec.rewards_measure_le (s := { t with inactivityScores := scores }) deltasRaise_balanceSum
    (late_altair f) ready.within ready.participation (show effectiveBalanceSum t < 2 ^ 64 by omega) active rewards
  have same : balanceSum { t with inactivityScores := scores } = balanceSum t := rfl
  have stake : effectiveBalanceSum { t with inactivityScores := scores } = effectiveBalanceSum t := rfl
  rw [same, stake] at rise
  omega

/-- The two passes of the votes succeed. -/
theorem votes_total (constants : ConfigReady config budget scoreBound) (ready : Ready config budget scoreBound t) :
    ∃ s1 s2, processInactivityUpdates config t (late_altair f) = .ok s1 ∧ processRewardsAndPenalties config s1 = .ok s2 := by
  obtain ⟨s1, inactivity⟩ := processInactivityUpdates_total config (late_altair f) ready.within ready.finalized ready.scores
    ready.participation (fun score member => Nat.lt_of_le_of_lt (ready.scored score member) ready.scoreBound)
  have sizes := (processInactivityUpdates_sizes inactivity).2
  have scoreLe := fun {i : Nat} {score : UInt64} => processInactivityUpdates_score_le inactivity (i := i) (score := score)
  have frame := processInactivityUpdates_frame inactivity
  generalize s1.inactivityScores = scores at frame sizes scoreLe
  subst frame
  have capped : ∀ v ∈ t.validators.data, v.effectiveBalance.toNat ≤ Preset.mainnet.largestEffectiveBalance :=
    fun v member => (UInt64.le_iff_toNat_le.mp (ready.capped v member)).trans
      (withdrawalMaxEffectiveBalance_le_largestEffectiveBalance Preset.mainnet f.fork v)
  obtain ⟨s2, rewards, -⟩ := processRewardsAndPenalties_total (state := { t with inactivityScores := scores })
    (late_altair f) Preset.divisorsPositive_mainnet constants.divisors constants.rewards ready.within ready.balances
    capped ready.summed ready.funded
    (by
      intro score member
      obtain ⟨i, inside, rfl⟩ := Array.mem_iff_getElem.mp member
      obtain ⟨old, olds, raised⟩ := scoreLe (Array.getElem?_eq_some_iff.mpr ⟨inside, rfl⟩)
      exact raised.trans (ready.scored old (Array.mem_of_getElem? olds)))
    ready.finalized (fun _ => sizes.trans (ready.scores _)) ready.participation
  exact ⟨_, s2, inactivity, rewards⟩

/-! ## The registry and the slashings -/

/-- The penalty for each increment of the effective balance of a slashed validator. -/
def slashingRate (fork : Base.Fork) (sum total : Gwei) : Nat :=
  min (sum.toNat * (parameters Preset.mainnet fork).PROPORTIONAL_SLASHING_MULTIPLIER.toNat) total.toNat /
    (total.toNat / 10 ^ 9)

/-- The balance of a validator after the slashings, from the validator after the registry pass. -/
def afterSlashing (fork : Base.Fork) (current : Epoch) (sum total : Gwei) (v : Validator) (balance : Nat) : Nat :=
  slashedBalance v.slashed v.withdrawableEpoch.toNat (current.toNat + 4096) v.effectiveBalance.toNat (10 ^ 9)
    (slashingRate fork sum total) balance

/-- The state `s4` after the slashings: `s1` is the state after the inactivity scores, `s2` the one after the rewards,
and `w` the walk over the registry. -/
structure Slashed (config : Config) (t s1 s2 : BeaconState Preset.mainnet f.fork) (total sum : Gwei) (w : Walked)
    (s4 : BeaconState Preset.mainnet f.fork) : Prop where
  passes : ∃ s3, processRegistryUpdates config s2 = .ok s3 ∧ processSlashings s3 = .ok s4
  fields : ∃ validators balances, s4 = { t with
    inactivityScores := s1.inactivityScores, validators, balances
    earliestExitEpoch := fun _ => w.earliest, exitBalanceToConsume := fun _ => w.left }
  validators : s4.validators.data.toList = w.done
  kept : WalkKept (getCurrentEpoch t) t.validators.data.toList w.done
  size : s4.balances.data.size = s2.balances.data.size
  balances : ∀ (j : Nat) (v : Validator) (b : UInt64), w.done[j]? = some v → s2.balances.data[j]? = some b →
    ∃ b', s4.balances.data[j]? = some b' ∧ b'.toNat = afterSlashing f.fork (getCurrentEpoch t) sum total v b.toNat

/-- The state after the rewards is the start with other scores and balances. -/
theorem rewarded_fields {s1 s2 : BeaconState Preset.mainnet f.fork}
    (inactivity : processInactivityUpdates config t (late_altair f) = .ok s1)
    (rewards : processRewardsAndPenalties config s1 = .ok s2) :
    s2 = { t with inactivityScores := s1.inactivityScores, balances := s2.balances } := by
  have one := processInactivityUpdates_frame inactivity
  have two := processRewardsAndPenalties_frame rewards
  generalize s1.inactivityScores = scores at one ⊢
  generalize s2.balances = balances at two ⊢
  subst one
  exact two

theorem slashings_at (ready : Ready config budget scoreBound t) {s1 s2 : BeaconState Preset.mainnet f.fork}
    (inactivity : processInactivityUpdates config t (late_altair f) = .ok s1)
    (rewards : processRewardsAndPenalties config s1 = .ok s2) (small : budget < 2 ^ 64)
    {total sum : Gwei} (active : getTotalActiveBalance t = .ok total) (summed : slashingsSum t = .ok sum) {w : Walked}
    {validators : Validators Preset.mainnet f.fork} (list : validators.data.toList = w.done)
    (kept : WalkKept (getCurrentEpoch t) t.validators.data.toList w.done)
    (registry : processRegistryUpdates config s2 = .ok (walkedState s2 validators w.earliest w.left)) :
    ∃ s4, Slashed config t s1 s2 total sum w s4 := by
  have fields := rewarded_fields inactivity rewards
  have sizes : s2.balances.data.size = t.validators.data.size := by
    have := (processRewardsAndPenalties_sameSizes rewards).2.trans (processInactivityUpdates_sizes inactivity).1.2
    exact this.trans ready.balances
  have size : validators.data.size = t.validators.data.size := by
    rw [← Array.length_toList, list, kept.size, Array.length_toList]
  have within : (walkedState s2 validators w.earliest w.left).RegistryWithinLimit := by
    refine limit_of_count ?_
    show validators.data.size < _
    rw [size]; exact ready.count
  have epoch : getCurrentEpoch (walkedState s2 validators w.earliest w.left) = getCurrentEpoch t := by
    rw [fields]; rfl
  have each : ∀ v ∈ validators.data, ∃ x ∈ t.validators.data, v.effectiveBalance = x.effectiveBalance := by
    intro v member
    obtain ⟨j, inside, rfl⟩ := Array.mem_iff_getElem.mp member
    obtain ⟨y, at_, entry⟩ := kept.each j t.validators.data[j] (by simp [Array.getElem?_eq_getElem (size ▸ inside)])
    rw [← list, Array.getElem?_toList, Array.getElem?_eq_getElem inside] at at_
    exact ⟨_, Array.getElem_mem (size ▸ inside), (Option.some.inj at_) ▸ entry.effective⟩
  have sameSum : effectiveBalanceSum (walkedState s2 validators w.earliest w.left) = effectiveBalanceSum t := by
    show (validators.data.toList.map _).sum = (t.validators.data.toList.map _).sum
    rw [list]
    refine congrArg List.sum (List.ext_getElem (by simp [kept.size]) fun j low high => ?_)
    simp only [List.length_map] at low high
    obtain ⟨y, at_, entry⟩ := kept.each j _ (List.getElem?_eq_getElem high)
    rw [List.getElem?_eq_getElem low] at at_
    obtain rfl := Option.some.inj at_
    simp only [List.getElem_map]
    rw [entry.effective]
  have slashedSum : slashedBalanceSum (walkedState s2 validators w.earliest w.left) = slashedBalanceSum t := by
    rw [fields]; rfl
  have multiplier : 1 ≤ (parameters Preset.mainnet f.fork).PROPORTIONAL_SLASHING_MULTIPLIER.toNat := by
    cases f <;> decide
  have bound := ready.slashed
  have half : (Preset.mainnet.EPOCHS_PER_SLASHINGS_VECTOR / 2).toNat = 4096 := rfl
  obtain ⟨s4, slashings⟩ := processSlashings_total (state := walkedState s2 validators w.earliest w.left)
    Preset.divisorsPositive_mainnet within (sizes.trans size.symm)
    (by rw [sameSum]; exact Nat.lt_of_le_of_lt ready.summed small)
    (fun v member => by
      obtain ⟨x, found, same⟩ := each v member
      rw [same]
      exact Nat.lt_of_le_of_lt (ready.effective_le found) (by decide))
    (by rw [slashedSum]; exact Nat.lt_of_le_of_lt (Nat.le_mul_of_pos_right _ multiplier) bound)
    (by rw [slashedSum]; exact bound)
    (by rw [epoch, half]; have := ready.epochEarly; omega)
    (fun old => absurd (late_electra f) (Nat.not_le_of_lt old))
  have frame := processSlashings_frame slashings
  obtain ⟨total', sum', active', summed', -, balances⟩ := processSlashings_balances_toNat_of_electra (late_electra f)
    within.indexable slashings
  have sameTotal : total' = total := by
    have : getTotalActiveBalance (walkedState s2 validators w.earliest w.left) = getTotalActiveBalance t := by
      have lists : activeSum validators.data.toList (getCurrentEpoch t) = activeSum t.validators.data.toList (getCurrentEpoch t) := by
        rw [list]; exact kept.activeSum (by omega)
      rw [total_eq _ within, total_eq _ ready.within, epoch]
      simp only [walkedState, lists]
    exact Except.ok.inj (active'.symm.trans (this.trans active))
  have sameSum' : sum' = sum := by
    have : slashingsSum (walkedState s2 validators w.earliest w.left) = slashingsSum t := by rw [fields]; rfl
    exact Except.ok.inj (summed'.symm.trans (this.trans summed))
  subst sameTotal sameSum'
  refine ⟨s4, ⟨_, registry, slashings⟩, ⟨validators, s4.balances, ?_⟩, ?_, kept, (sameSizes_processSlashings slashings).2, ?_⟩
  · generalize s4.balances = after at frame ⊢
    rw [frame, fields]
    rfl
  · have : s4.validators = validators := by rw [frame]; rfl
    rw [this]; exact list
  · intro j v b at_ holds
    rw [← list, Array.getElem?_toList] at at_
    obtain ⟨v', found, value⟩ := (balances j).1 (Array.getElem?_eq_some_iff.mp at_).1
    obtain rfl : v' = v := Option.some.inj (found.symm.trans at_)
    have holds' : (walkedState s2 validators w.earliest w.left).balances.data[j]? = some b := holds
    rw [holds', Option.map_some] at value
    obtain ⟨b', found', value⟩ := Option.map_eq_some_iff.mp value
    refine ⟨b', found', ?_⟩
    rw [value, epoch, afterSlashing, slashedBalance, slashingRate]
    have due : SlashingPenaltyDue Preset.mainnet (getCurrentEpoch t) v' ↔
        (v'.slashed = true ∧ (getCurrentEpoch t).toNat + 4096 = v'.withdrawableEpoch.toNat) := by
      unfold SlashingPenaltyDue
      rw [← UInt64.toNat_inj, UInt64.toNat_add, half, Nat.mod_eq_of_lt (by have := ready.epochEarly; omega)]
    by_cases h : SlashingPenaltyDue Preset.mainnet (getCurrentEpoch t) v'
    · rw [if_pos h, if_pos (due.mp h)]; rfl
    · rw [if_neg h, if_neg (fun g => h (due.mpr g))]; rfl

/-- The sum of the slashed balances fits. -/
theorem slashingsSum_ok (ready : Ready config budget scoreBound t) :
    ∃ sum, slashingsSum t = .ok sum ∧ sum.toNat = slashedBalanceSum t ∧
      sum.toNat * (parameters Preset.mainnet f.fork).PROPORTIONAL_SLASHING_MULTIPLIER.toNat < 2 ^ 64 := by
  have multiplier : 1 ≤ (parameters Preset.mainnet f.fork).PROPORTIONAL_SLASHING_MULTIPLIER.toNat := by
    cases f <;> decide
  have bound := ready.slashed
  have fits : slashedBalanceSum t < 2 ^ 64 := Nat.lt_of_le_of_lt (Nat.le_mul_of_pos_right _ multiplier) bound
  obtain ⟨sum, run, value⟩ := foldlM_addChecked_exists_ok t.slashings.elements.toList 0
    (by simpa [slashedBalanceSum] using fits)
  have value : sum.toNat = slashedBalanceSum t := by simpa [slashedBalanceSum] using value
  exact ⟨sum, by unfold slashingsSum; rw [run]; rfl, value, by rw [value]; exact bound⟩

/-! ## The four passes -/

theorem runStages_cons {fork : Base.Fork} (stage : EpochStage) (rest : List EpochStage) (s : BeaconState Preset.mainnet fork) :
    runStages config (stage :: rest) s = EpochStage.action config .bls stage s >>= runStages config rest := rfl

/-- The passes before the pending deposits are the walk over the registry. -/
theorem loopStages_run (constants : ConfigReady config budget scoreBound) (ready : Ready config budget scoreBound t)
    {s1 s2 : BeaconState Preset.mainnet f.fork} (inactivity : processInactivityUpdates config t (late_altair f) = .ok s1)
    (rewards : processRewardsAndPenalties config s1 = .ok s2) {total sum : Gwei}
    (active : getTotalActiveBalance t = .ok total) (summed : slashingsSum t = .ok sum) :
    match t.validators.data.toList.foldlM (walkStep config f.fork (getCurrentEpoch t) t.finalizedCheckpoint.epoch total)
        ⟨[], t.earliestExitEpoch (late_electra f), t.exitBalanceToConsume (late_electra f)⟩ with
    | .ok w => ∃ s4, Slashed config t s1 s2 total sum w s4 ∧
        ∀ rest, runStages config (loopStages ++ rest) t = runStages config rest s4
    | .error _ => ∃ failure, ∀ rest, runStages config (loopStages ++ rest) t = .error failure := by
  have fields := rewarded_fields inactivity rewards
  have start : ∀ rest, runStages config (loopStages ++ rest) t =
      (processRegistryUpdates config s2 >>= fun s3 => processSlashings s3 >>= runStages config rest) := by
    intro rest
    have one : EpochStage.action config .bls .inactivity t = .ok s1 := by
      simp only [EpochStage.action, late_altair f, ↓reduceDIte, inactivity]
    have two : EpochStage.action config .bls .rewards s1 = .ok s2 := rewards
    show runStages config (.inactivity :: .rewards :: .registry :: .slashings :: rest) t = _
    rw [runStages_cons, one, LeanLh.Spec.except_ok_bind, runStages_cons, two, LeanLh.Spec.except_ok_bind]
    rfl
  have walk := processRegistryUpdates_walk (config := config) (s := s2) (late_electra f)
    (by rw [fields]; exact ready.within) (total := total) (by rw [fields]; exact active)
    (by rw [fields]; show (getCurrentEpoch t).toNat + 5 < _; have := ready.epochEarly; omega)
  have same : s2.validators.data.toList.foldlM (walkStep config f.fork (getCurrentEpoch s2) s2.finalizedCheckpoint.epoch total)
        ⟨[], s2.earliestExitEpoch (late_electra f), s2.exitBalanceToConsume (late_electra f)⟩ =
      t.validators.data.toList.foldlM (walkStep config f.fork (getCurrentEpoch t) t.finalizedCheckpoint.epoch total)
        ⟨[], t.earliestExitEpoch (late_electra f), t.exitBalanceToConsume (late_electra f)⟩ := by
    rw [fields]; rfl
  rw [same] at walk
  cases walked : t.validators.data.toList.foldlM (walkStep config f.fork (getCurrentEpoch t) t.finalizedCheckpoint.epoch total)
      ⟨[], t.earliestExitEpoch (late_electra f), t.exitBalanceToConsume (late_electra f)⟩ with
  | error e =>
    rw [walked] at walk
    obtain ⟨failure, stops⟩ := walk
    exact ⟨failure, fun rest => by rw [start, stops]; rfl⟩
  | ok w =>
    rw [walked] at walk
    obtain ⟨validators, list, kept, registry⟩ := walk
    have kept' : WalkKept (getCurrentEpoch t) t.validators.data.toList w.done := by
      rw [fields] at kept; exact kept
    obtain ⟨s4, slashed⟩ := slashings_at ready inactivity rewards constants.rewards.budget_lt active summed list kept' registry
    refine ⟨s4, slashed, fun rest => ?_⟩
    obtain ⟨s3, registry', slashings⟩ := slashed.passes
    obtain rfl := Except.ok.inj (registry'.symm.trans registry)
    rw [start, registry]
    show (processSlashings _ >>= _) = _
    rw [slashings]
    rfl

/-- The stages of the queues are the passes of the area `EpochQueues`. -/
theorem queueStages_run (s : BeaconState Preset.mainnet f.fork) (rest : List EpochStage) :
    runStages config (queueStages ++ rest) s = queuePasses config .bls s >>= runStages config rest := by
  have one : EpochStage.action config .bls .pendingDeposits s = processPendingDeposits config .bls s (late_electra f) := by
    simp only [EpochStage.action, late_electra f, ↓reduceDIte]
  have two : ∀ x : BeaconState Preset.mainnet f.fork,
      EpochStage.action config .bls .pendingConsolidations x = processPendingConsolidations x (late_electra f) := by
    intro x; simp only [EpochStage.action, late_electra f, ↓reduceDIte]
  have three : ∀ x : BeaconState Preset.mainnet f.fork, EpochStage.action config .bls .payments x = builderPayments x :=
    fun _ => rfl
  have four : ∀ x : BeaconState Preset.mainnet f.fork,
      EpochStage.action config .bls .effectiveBalances x = processEffectiveBalanceUpdates x := fun _ => rfl
  simp only [queuePasses, processPendingBalances, late_electra f, ↓reduceDIte, bind_assoc]
  show runStages config (.pendingDeposits :: .pendingConsolidations :: .payments :: .effectiveBalances :: rest) s = _
  rw [runStages_cons, one]
  refine congrArg _ (funext fun a => ?_)
  rw [runStages_cons, two]
  refine congrArg _ (funext fun b => ?_)
  rw [runStages_cons, three]
  refine congrArg _ (funext fun c => ?_)
  rw [runStages_cons, four]

end LeanLh.Refines.SinglePass
