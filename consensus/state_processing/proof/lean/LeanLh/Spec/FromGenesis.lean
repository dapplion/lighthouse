module

public import LeanLh.Spec.SpecStart
public import LeanLh.Spec.GenesisKeys
public import EthLib.Consensus.Proofs.Transition.OnForkSchedule
import LeanLh.Spec.EffectiveFitsWalk
import EthLib.Consensus.Proofs.SyncCommittee
import EthLib.Consensus.Proofs.Transition.ActivationExitOrder
import EthLib.Consensus.Proofs.Transition.ForkVersions
import EthLib.Consensus.Proofs.Transition.PaymentFactsRun
import EthLib.Consensus.Proofs.Transition.TargetUpgrades
import EthLib.Consensus.Proofs.Transition.Totality.Genesis
import EthLib.Consensus.Proofs.Transition.Totality.RunStep
import EthLib.Consensus.Proofs.PlausibleLivenessSteps

/-!
# The facts about the first state hold along every run from genesis

`Carried` and `CarriedFacts` are facts about the state that a chain starts from. This file proves them for each state of Fulu or of
Gloas that a run of the spec reaches from a genesis state built from deposits, through all upgrades on the way. So they are not
assumptions about such a chain.

Two facts are not consequences of the rules, and stay conditions on the state itself: the sum of the effective balances
(`EffectiveFits`), and at Gloas, whose lists have no limit, the sizes of the two registries.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

variable {config : Config} {checks : SignatureChecks} {fork : Fork} {g x : ForkedBeaconState Preset.mainnet}

/-! ## Induction on a run -/

theorem advanceSlotsAcross_one {s t : ForkedBeaconState Preset.mainnet} (ok : advanceSlotAcross config checks s = .ok t) :
    advanceSlotsAcross config checks 1 s = .ok t := by
  simp only [advanceSlotsAcross, bind_ok_iff]
  exact ⟨t, ok, rfl⟩

/-- A property holds along a run when each slot with its upgrades and each block keeps it. -/
theorem run_slots {property : ForkedBeaconState Preset.mainnet → Prop} (start : property g)
    (slots : ∀ {s t : ForkedBeaconState Preset.mainnet}, advanceSlotsAcross config checks 1 s = .ok t → property s → property t)
    (blocks : ∀ {f : Fork} {s t : BeaconState Preset.mainnet f} {engine : ExecutionEngine Preset.mainnet f}
      {block : BeaconBlock Preset.mainnet f}, processBlock config checks engine s block = .ok t →
      property ⟨f, s⟩ → property ⟨f, t⟩)
    (run : Run config checks g x) : property x := by
  induction run with
  | nil => exact start
  | snoc _ step held =>
    cases step with
    | slot ok => exact slots (advanceSlotsAcross_one ok) held
    | block engine signed _ ok =>
      obtain ⟨blockRun, rfl⟩ := applySignedBlock_steps ok
      exact blocks blockRun.processedOk held

/-- A property holds along a run when each slot, each upgrade and each block keeps it. -/
theorem run_walk {property : ForkedBeaconState Preset.mainnet → Prop} (start : property g)
    (slot : ∀ {f : Fork} {s t : BeaconState Preset.mainnet f}, advanceSlot config checks s = .ok t →
      property ⟨f, s⟩ → property ⟨f, t⟩)
    (upgrade : ∀ {pre : ForkedBeaconState Preset.mainnet}
      {post : {post : ForkedBeaconState Preset.mainnet // pre.fork < post.fork}}, upgradeDue config pre = true →
      upgradeNext config checks pre = .ok post → property pre → property post.val)
    (blocks : ∀ {f : Fork} {s t : BeaconState Preset.mainnet f} {engine : ExecutionEngine Preset.mainnet f}
      {block : BeaconBlock Preset.mainnet f}, processBlock config checks engine s block = .ok t →
      property ⟨f, s⟩ → property ⟨f, t⟩)
    (run : Run config checks g x) : property x := by
  refine run_slots start (fun {s t} ok held => ?_) blocks run
  simp only [advanceSlotsAcross, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at ok
  obtain ⟨_, across, rfl⟩ := ok
  obtain ⟨advanced, advancedOk, upgraded⟩ := bind_ok_iff.mp across
  exact processUpgrades_induction_due (property := property) (fun due held step => upgrade due step held)
    (slot advancedOk held) upgraded

/-- Genesis is before Altair, so it has no fact about a later fork to show. -/
theorem not_since_of_genesis (genesis : Genesis config checks g) {later : Fork} (altair : .altair ≤ later) : ¬ later ≤ g.fork :=
  fun since => Nat.not_le_of_lt genesis.before (Nat.le_trans altair since)

theorem nextFork_not_gloas {one two : Fork} (next : (config.nextConsensusFork one).map Prod.fst = some two) (before : ¬ .fusaka ≤ one) :
    ¬ .glamsterdam ≤ two := by
  cases one <;> simp only [Config.nextConsensusFork, Option.map_some, Option.map_none, Option.some.injEq, reduceCtorEq] at next <;>
    first
      | (subst next; decide)
      | exact absurd (by decide) before

/-- An upgrade of a state before Fulu ends before Gloas. -/
theorem upgradeNext_not_gloas {pre : ForkedBeaconState Preset.mainnet}
    {post : {post : ForkedBeaconState Preset.mainnet // pre.fork < post.fork}}
    (ok : upgradeNext config checks pre = .ok post) (before : ¬ .fusaka ≤ pre.fork) : ¬ .glamsterdam ≤ post.val.fork :=
  nextFork_not_gloas (upgradeNext_fork ok) before

theorem eq_gloas : ∀ {f : Fork}, .glamsterdam ≤ f → f = .glamsterdam := by
  intro f
  cases f <;> decide

/-! ## `Carried` -/

/-- Along a run from genesis, each list of the registry has one entry for each validator, and effective balances have their caps. -/
theorem shaped_of_genesis_run (genesis : Genesis config checks g) (run : Run config checks g x) : Consensus.Shaped x.state := by
  refine run_slots (property := fun st => Consensus.Shaped st.state) ?_ (fun ok => advanceSlotsAcross_shaped ok)
    (fun ok => processBlock_shaped (by decide) ok) run
  exact ⟨genesis.invariant.balancesMatch, fun since => absurd since (not_since_of_genesis genesis (by decide)),
    fun since => absurd since (not_since_of_genesis genesis (by decide)),
    Run.effectiveBalance_capped (.nil : Run config checks g g) genesis CapOrder.mainnet,
    fun since => absurd since (not_since_of_genesis genesis (by decide))⟩

theorem queuesOk_of_genesis_run (genesis : Genesis config .bls g) (run : Run config .bls g x) : QueuesOk x := by
  refine run_slots (property := QueuesOk) (fun since => absurd since (not_since_of_genesis genesis (by decide)))
    (fun ok => advanceSlotsAcross_queuesOk ok) (fun {f _ t _ _} ok held electra => ?_) run
  by_cases gloas : Fork.glamsterdam ≤ f
  · exact queuesFit_processBlock gloas ok (held electra)
  · exact QueuesFit.of_pre t electra (Nat.lt_of_not_le gloas)

theorem envelopeOk_of_genesis_run (schedule : config.blobScheduleValid Preset.mainnet = true)
    (electraBlobs : config.MAX_BLOBS_PER_BLOCK_ELECTRA ≤ Preset.mainnet.MAX_BLOB_COMMITMENTS_PER_BLOCK)
    (genesis : Genesis config checks g) (run : Run config checks g x) : EnvelopeOk x :=
  run_slots (property := EnvelopeOk) (fun since => absurd since (not_since_of_genesis genesis (by decide)))
    (fun ok => advanceSlotsAcross_envelopeOk ok) (fun ok held => processBlock_envelopeOk (fun _ => ⟨schedule, electraBlobs⟩) held ok) run

/-- When the forks start in order and Altair does not start at genesis, a run from genesis has the fork of the schedule. -/
theorem onSchedule_of_genesis_run (ordered : config.ForkEpochsOrdered) (altair : 0 < config.ALTAIR_FORK_EPOCH)
    (genesis : Genesis config checks g) (run : Run config checks g x) : OnForkSchedule config x := by
  refine run.onForkSchedule ordered ?_
  obtain ⟨_, _, _, phase0, initialized⟩ := genesis
  exact (onForkSchedule_iff_of_phase0 ordered phase0 (initializeBeaconStateFromEth1_checkpoints initialized).1).mpr altair

/-- From Fulu, a run from genesis has a validator: the lookahead names one. -/
theorem nonempty_of_genesis_run (genesis : Genesis config checks g) (run : Run config checks g x) (fulu : .fusaka ≤ x.fork) :
    0 < x.state.validators.data.size := by
  have active := Run.lookaheadActive (by decide) genesis run fulu 0 (by decide) (getCurrentEpoch x.state) (by simp)
  by_contra none
  have empty : x.state.validators.data.size = 0 := by omega
  simp [isActiveAt, Array.getElem?_eq_none (Nat.le_trans (Nat.le_of_eq empty) (Nat.zero_le _))] at active

/-- At Gloas the lists of validators and of builders have no limit. This says that they are short. -/
def RegistriesFit (st : ForkedBeaconState Preset.mainnet) : Prop :=
  st.state.RegistryWithinLimit ∧ ∀ gloas : .glamsterdam ≤ st.fork, (st.state.builders gloas).data.size ≤ 2 ^ 40

/-- No registry shrinks, so when they are short after a step they were short before it. -/
theorem RegistriesFit.before {s t : ForkedBeaconState Preset.mainnet} (fits : RegistriesFit t)
    (step : ChainStep config checks s t) (forward : s.fork ≤ t.fork) : RegistriesFit s := by
  refine ⟨Nat.le_trans step.registryGrows fits.1, fun gloas => ?_⟩
  have late := Nat.le_trans gloas forward
  exact Nat.le_trans (step.buildersGrowAcross gloas late) (fits.2 late)

/-- Along a run from genesis with short registries, the committees of the payload votes name validators of the registry, and the
payments of the builders are in order. -/
theorem windowOk_and_paymentsOk_of_genesis_run (ordered : config.ForkEpochsOrdered) (altair : 0 < config.ALTAIR_FORK_EPOCH)
    (apart : config.FULU_FORK_EPOCH < config.GLOAS_FORK_EPOCH) (genesis : Genesis config .bls g)
    (run : Run config .bls g x) (fits : RegistriesFit x) : WindowOk x ∧ PaymentsOk x := by
  induction run with
  | nil =>
    exact ⟨fun since => absurd since (not_since_of_genesis genesis (by decide)),
      fun since => absurd since (not_since_of_genesis genesis (by decide))⟩
  | @snoc middle last pre step held =>
    have whole := step.chainStep
    cases step with
    | slot ok =>
      have one := advanceSlotsAcross_one ok
      have forward := advanceSlotsAcross_fork_le one
      have before := held (fits.before whole forward)
      refine ⟨fun gloas => ?_, advanceSlotsAcross_paymentsOk one before.2⟩
      have fulu : .fusaka ≤ middle.fork := by
        have scheduled := onSchedule_of_genesis_run ordered altair genesis pre
        have reached := onSchedule_of_genesis_run ordered altair genesis (pre.snoc (.slot ok))
        have next := advanceSlotsAcross_slot 1 one
        by_contra early
        have small : ¬ config.FULU_FORK_EPOCH ≤ computeEpochAtSlot Preset.mainnet middle.state.slot := fun started => by
          rw [scheduled] at early
          exact early (Config.le_consensusForkAtEpoch rfl started)
        have big : config.GLOAS_FORK_EPOCH ≤ computeEpochAtSlot Preset.mainnet last.state.slot := by
          have same : config.consensusForkAtEpoch (computeEpochAtSlot Preset.mainnet last.state.slot) = .glamsterdam := by
            rw [← reached]
            exact eq_gloas gloas
          exact (Config.consensusForkAtEpoch_eq_glamsterdam_iff _).mp same
        simp only [computeEpochAtSlot, UInt64.le_iff_toNat_le, UInt64.lt_iff_toNat_lt, UInt64.toNat_div] at small big apart
        have length : Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 := rfl
        rw [length] at small big
        omega
      exact advanceSlotsAcross_windowOk one fits.1 (nonempty_of_genesis_run genesis pre fulu) before.1 gloas
    | block engine signed _ ok =>
      obtain ⟨blockRun, rfl⟩ := applySignedBlock_steps ok
      have applied := blockRun.processedOk
      have before := held (fits.before whole (Nat.le_refl _))
      exact ⟨fun gloas => (before.1 gloas).of_kept (congrFun (windowKept_processBlock gloas applied) gloas)
        (stepKeeps_processBlock applied).1, paymentsOk_processBlock before.2 fits.1 fits.2 applied⟩

/-! ## `CarriedFacts` -/

theorem flagsActive_of_genesis_run (genesis : Genesis config checks g) (run : Run config checks g x) :
    Consensus.FlagsActive x.state := by
  refine flagsActive_of_chainSteps (by decide) run.chainSteps
    (fun since => absurd since (not_since_of_genesis genesis (by decide))) fun before => ?_
  obtain ⟨_, _, _, _, initialized⟩ := genesis
  have previous : (g.state.previousEpochAttestations before).data = #[] := initializeBeaconStateFromEth1_pending initialized false
  have current : (g.state.currentEpochAttestations before).data = #[] := initializeBeaconStateFromEth1_pending initialized true
  rw [previous, current]
  exact ⟨fun _ member => by simp at member, fun _ member => by simp at member⟩

theorem bidAtHeader_of_genesis_run (genesis : Genesis config checks g) (run : Run config checks g x) : BidAtHeader x.state := by
  refine run_walk (property := fun st => BidAtHeader st.state)
    (fun since => absurd since (not_since_of_genesis genesis (by decide))) (fun ok held => bidAtHeader_advanceSlot ok held)
    (fun {pre _} _ ok held => ?_) (fun ok _ => bidAtHeader_processBlock ok) run
  by_cases fulu : .fusaka ≤ pre.fork
  · exact bidAtHeader_upgradeNext fulu ok held
  · exact fun gloas => absurd gloas (upgradeNext_not_gloas ok fulu)

theorem builderQueueBound_of_genesis_run (genesis : Genesis config checks g) (run : Run config checks g x) :
    BuilderQueueBound x.state := by
  refine run_walk (property := fun st => BuilderQueueBound st.state)
    (fun since => absurd since (not_since_of_genesis genesis (by decide))) (fun ok held => builderQueueBound_advanceSlot ok held)
    (fun {pre _} _ ok held => ?_) (fun ok held => builderQueueBound_processBlock ok held) run
  by_cases fulu : .fusaka ≤ pre.fork
  · exact builderQueueBound_upgradeNext fulu ok held
  · exact fun gloas => absurd gloas (upgradeNext_not_gloas ok fulu)

/-- Along a run from genesis, a state has the version of its fork, the one before it, and the epoch of the upgrade. -/
theorem versionsKept_of_genesis_run (genesis : Genesis config checks g) (run : Run config checks g x) : VersionsKept config x := by
  refine (run_walk
    (property := fun st => VersionsKept config st ∧ st.state.forkVersions.currentVersion = config.forkVersion st.fork)
    ?_ (fun ok held => ⟨versionsKept_advanceSlot ok held.1, (congrArg (·.currentVersion) (advanceSlot_kept ok).1).trans held.2⟩)
    (fun {pre post} due ok held => ?_)
    (fun ok held => ⟨versionsKept_processBlock ok held.1,
      (congrArg (·.currentVersion) (frame_processBlock ok).forkVersions).trans held.2⟩) run).1
  · have phase0 := genesis.phase0
    obtain ⟨_, _, _, _, initialized⟩ := genesis
    have versions := initializeBeaconStateFromEth1_forkVersions initialized
    refine ⟨⟨fun same => ?_, fun same => ?_, ?_⟩, ?_⟩
    · rw [phase0] at same
      cases same
    · rw [phase0] at same
      cases same
    · rw [versions]
      exact UInt64.le_iff_toNat_le.mpr (Nat.zero_le _)
    · rw [versions, phase0]
      rfl
  · have versions := upgradeNext_forkVersions ok
    have next := upgradeNext_fork ok
    have slot := (upgradeFrame_upgradeNext ok).slot
    have scheduled := due
    simp only [upgradeDue, Bool.and_eq_true, beq_iff_eq] at scheduled
    refine ⟨⟨fun same => ?_, fun same => ?_, ?_⟩, by rw [versions]⟩
    · have before : pre.fork = .pectra := by
        rw [same] at next
        cases found : pre.fork <;> rw [found] at next <;> first
          | rfl
          | exact absurd next (by simp [Config.nextConsensusFork])
      have epoch : getCurrentEpoch pre.state = config.FULU_FORK_EPOCH := by
        have now := scheduled.2
        simp only [before, Config.nextConsensusFork, Option.any_some, beq_iff_eq] at now
        exact now
      rw [versions, held.2, congrArg config.forkVersion before, congrArg config.forkVersion same, epoch]
      rfl
    · have before : pre.fork = .fusaka := by
        rw [same] at next
        cases found : pre.fork <;> rw [found] at next <;> first
          | rfl
          | exact absurd next (by simp [Config.nextConsensusFork])
      have epoch : getCurrentEpoch pre.state = config.GLOAS_FORK_EPOCH := by
        have now := scheduled.2
        simp only [before, Config.nextConsensusFork, Option.any_some, beq_iff_eq] at now
        exact now
      rw [versions, held.2, congrArg config.forkVersion before, congrArg config.forkVersion same, epoch]
      rfl
    · rw [versions]
      exact currentEpoch_le_of_slot_le (Nat.le_of_eq (congrArg UInt64.toNat slot.symm))

/-- The upgrades to Electra and to Fulu keep that each queued partial withdrawal names a compounding validator: the queue starts
empty, and Fulu copies it. -/
theorem partialsCompound_of_genesis_run (genesis : Genesis config checks g) (run : Run config checks g x) :
    PartialsCompound x.state := by
  refine run_walk (property := fun st => PartialsCompound st.state)
    (fun since => absurd since (not_since_of_genesis genesis (by decide))) (fun {f _ _} ok held => ?_)
    (fun {pre _} _ ok held => ?_) (fun {f _ _ _ _} ok held => ?_) run
  · by_cases electra : .pectra ≤ f
    · exact partialsCompound_advanceSlot electra ok held
    · exact fun since => absurd since electra
  · by_cases fulu : .fusaka ≤ pre.fork
    · exact partialsCompound_upgradeNext fulu ok held
    obtain ⟨preFork, preState⟩ := pre
    dsimp only at fulu
    cases preFork <;>
      simp only [upgradeNext, bind_ok_iff, pure, Except.pure, Except.ok.injEq, throw, throwThe, MonadExceptOf.throw,
        reduceCtorEq] at ok
    all_goals try exact absurd (by decide) fulu
    case phase0 =>
      obtain ⟨_, _, rfl⟩ := ok
      exact fun since => absurd since (by dsimp only; decide)
    case altair | bellatrix | shapella =>
      subst ok
      exact fun since => absurd since (by dsimp only; decide)
    case dencun =>
      obtain ⟨after, upgraded, rfl⟩ := ok
      intro since entry member
      have none := partials_upgradeToElectra upgraded since
      dsimp only at member
      rw [none] at member
      simp at member
    case pectra =>
      obtain ⟨_, upgraded, rfl⟩ := ok
      simp only [upgradeToFulu, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at upgraded
      obtain ⟨_, -, rfl⟩ := upgraded
      exact fun _ entry member => held (by dsimp only; decide) entry member
  · by_cases electra : .pectra ≤ f
    · exact partialsCompound_processBlock electra ok held
    · exact fun since => absurd since electra

/-- Along a run from genesis, both sync committees have the sum of their keys. The upgrade to Altair draws them. -/
theorem syncCommitteesOk_of_genesis_run (genesis : Genesis config checks g) (run : Run config checks g x) :
    SyncCommitteesOk x.state := by
  refine run_walk (property := fun st => SyncCommitteesOk st.state)
    (fun since => absurd since (not_since_of_genesis genesis (by decide))) (fun ok held => syncCommitteesOk_advanceSlot ok held)
    (fun {pre _} _ ok held => ?_) (fun ok held => syncCommitteesOk_processBlock ok held) run
  by_cases fulu : .fusaka ≤ pre.fork
  · exact syncCommitteesOk_upgradeNext fulu ok held
  obtain ⟨preFork, preState⟩ := pre
  dsimp only at fulu
  cases preFork <;>
    simp only [upgradeNext, bind_ok_iff, pure, Except.pure, Except.ok.injEq, throw, throwThe, MonadExceptOf.throw,
      reduceCtorEq] at ok
  all_goals try exact absurd (by decide) fulu
  case phase0 =>
    obtain ⟨_, upgraded, rfl⟩ := ok
    simp only [upgradeToAltair, bind_ok_iff, liftAccessor_ok, pure, Except.pure, Except.ok.injEq] at upgraded
    obtain ⟨_, -, committee, drawn, rfl⟩ := upgraded
    exact fun _ => ⟨syncKeysOk_getNextSyncCommittee drawn, syncKeysOk_getNextSyncCommittee drawn⟩
  case altair | bellatrix | shapella =>
    subst ok
    exact fun _ => held (by dsimp only; decide)
  case dencun =>
    obtain ⟨_, upgraded, rfl⟩ := ok
    intro since
    have kept := committees_upgradeToElectra upgraded since (by decide)
    dsimp only
    rw [kept.1, kept.2]
    exact held (by dsimp only; decide)
  case pectra =>
    obtain ⟨_, upgraded, rfl⟩ := ok
    simp only [upgradeToFulu, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at upgraded
    obtain ⟨_, -, rfl⟩ := upgraded
    exact fun _ => held (by dsimp only; decide)

/-- Along a run from genesis, each slashed validator had been active. -/
theorem slashedWereActive_of_genesis_run (genesis : Genesis config checks g) (run : Run config checks g x) :
    SlashedWereActive x.state := by
  refine run_walk (property := fun st => SlashedWereActive st.state) ?_ (fun ok held => slashedWereActive_advanceSlot ok held)
    (fun _ ok held => ?_) (fun ok held => slashedWereActive_processBlock ok held) run
  · obtain ⟨_, _, _, _, initialized⟩ := genesis
    intro v member slashed
    rw [initializeBeaconStateFromEth1_unslashed initialized v member] at slashed
    cases slashed
  · have frame := upgradeFrame_upgradeNext ok
    exact held.of_flags (registryLifecycle_upgradeNext ok) (fun i => by rw [frame.slashed i])
      (Nat.le_of_eq (by simp only [getCurrentEpoch, frame.slot]))

/-- Along a run from genesis, each validator of a Fulu or a Gloas state can pay its penalties. The first Fulu slot starts an epoch,
where the effective balances are new. -/
theorem balanceFloor_of_genesis_run (delay : 0 < config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY.toNat)
    (genesis : Genesis config checks g) (run : Run config checks g x) (fulu : .fusaka ≤ x.fork)
    (within : x.state.RegistryWithinLimit) : BalanceFloor config x.state := by
  induction run with
  | nil => exact absurd fulu (not_since_of_genesis genesis (by decide))
  | @snoc middle last pre step held =>
    have small : middle.state.RegistryWithinLimit := Nat.le_trans step.chainStep.registryGrows within
    have run := pre.snoc step
    have valid : Invariant middle.state := Run.invariant genesis.invariant pre
    cases step with
    | slot ok =>
      by_cases before : .fusaka ≤ middle.fork
      · exact balanceFloor_advanceSlotsAcross before valid (advanceSlotsAcross_one ok) (held before small)
      · have first : last.state.slot % Preset.mainnet.SLOTS_PER_EPOCH = 0 := by
          obtain ⟨advanced, _, upgraded⟩ := bind_ok_iff.mp ok
          rw [processUpgrades_slot upgraded]
          by_cases due : upgradeDue config ⟨middle.fork, advanced⟩ = true
          · simp only [upgradeDue, Bool.and_eq_true, beq_iff_eq] at due
            exact due.1
          · rw [processUpgrades] at upgraded
            simp only [due, Bool.false_eq_true, ↓reduceIte, ↓reduceDIte, pure, Except.pure, Except.ok.injEq] at upgraded
            subst upgraded
            exact absurd fulu before
        exact .of_hysteresis delay (Run.invariant genesis.invariant run).balancesMatch
          (fun v member => ⟨Run.exitWithdrawableOrder run genesis v member, fun set => by
            obtain ⟨i, found⟩ := Array.mem_iff_getElem?.mp member
            exact Run.exit_withdrawable_delay run genesis i v found set⟩)
          (hysteresis_of_run_slot genesis Preset.incrementWithinUpwardBand_mainnet CapOrder.mainnet
            ActivationWithinMaxEffective.mainnet pre ok first)
    | block engine signed _ ok =>
      obtain ⟨blockRun, rfl⟩ := applySignedBlock_steps ok
      exact balanceFloor_processBlock (Nat.le_trans (by decide) fulu) small blockRun.processedOk (held fulu small)

/-! ## The three facts of a chain -/

/-- A run from genesis tracks the forks of the schedule. -/
theorem forkTracks_of_genesis_run (ordered : config.ForkEpochsOrdered) (altair : 0 < config.ALTAIR_FORK_EPOCH)
    (genesis : Genesis config checks g) (run : Run config checks g x)
    (two : x.fork = .fusaka ∨ x.fork = .glamsterdam) :
    ForkTracks config x ∧ config.FULU_FORK_EPOCH.toNat ≤ (getCurrentEpoch x.state).toNat := by
  have scheduled : x.fork = config.consensusForkAtEpoch (getCurrentEpoch x.state) := onSchedule_of_genesis_run ordered altair genesis run
  have epoch : (getCurrentEpoch x.state).toNat = x.state.slot.toNat / 32 := getCurrentEpoch_toNat x.state
  obtain ⟨first, starts, started⟩ := Config.activationEpoch_consensusForkAtEpoch (config := config) (getCurrentEpoch x.state)
  rw [← scheduled] at starts
  have started := UInt64.le_iff_toNat_le.mp started
  have later := UInt64.le_iff_toNat_le.mp ordered.2.2.2.2.2
  have fulu : .fusaka ≤ x.fork := by rcases two with same | same <;> rw [same] <;> decide
  refine ⟨⟨⟨fulu, fun gloas => ?_⟩, fulu, fun same => ?_⟩, ?_⟩
  · have same : x.fork = .glamsterdam := two.resolve_left fun same => absurd (same ▸ gloas) (by decide)
    rw [same] at starts
    obtain rfl := Option.some.inj starts
    omega
  · by_contra late
    have reached := Config.le_consensusForkAtEpoch (config := config) (fork := .glamsterdam) rfl
      (UInt64.le_iff_toNat_le.mpr (by omega : config.GLOAS_FORK_EPOCH.toNat ≤ (getCurrentEpoch x.state).toNat))
    rw [← scheduled, same] at reached
    exact absurd reached (by decide)
  · rcases two with same | same <;> rw [same] at starts <;> obtain rfl := Option.some.inj starts <;> omega

/-- `Carried` holds along a run from genesis. -/
theorem carried_of_genesis_run (ordered : config.ForkEpochsOrdered) (altair : 0 < config.ALTAIR_FORK_EPOCH)
    (apart : config.FULU_FORK_EPOCH < config.GLOAS_FORK_EPOCH) (schedule : config.blobScheduleValid Preset.mainnet = true)
    (electraBlobs : config.MAX_BLOBS_PER_BLOCK_ELECTRA ≤ Preset.mainnet.MAX_BLOB_COMMITMENTS_PER_BLOCK)
    (genesis : Genesis config .bls g) (run : Run config .bls g x) (fulu : .fusaka ≤ x.fork)
    (fits : RegistriesFit x) (effective : EffectiveFits x.state) : Carried x :=
  have both := windowOk_and_paymentsOk_of_genesis_run ordered altair apart genesis run fits
  { shaped := shaped_of_genesis_run genesis run
    keys := keys_of_genesis_run genesis run
    invariant := Run.invariant genesis.invariant run
    window := both.1
    effective
    nonempty := nonempty_of_genesis_run genesis run fulu
    payments := both.2
    queues := queuesOk_of_genesis_run genesis run
    lookahead := Run.lookaheadActive (by decide) genesis run
    envelope := envelopeOk_of_genesis_run schedule electraBlobs genesis run
    header := headerSlot_le_of_run genesis run
    valid := keysValid_of_genesis_run genesis run
    pending := pendingOk_of_genesis_run genesis run
    votes := votesOk_of_genesis_run genesis run
    counted := countedOk_of_genesis_run genesis run }

/-- A validator with an activation epoch has an eligibility epoch, along a run from genesis. EthLib proves that the
eligibility epoch of such a validator is at most the finalized epoch, which is not the far future. -/
theorem activatedWereQueued_of_genesis_run (genesis : Genesis config checks g) (run : Run config checks g x) :
    ActivatedWereQueued x.state := by
  intro index validator found assigned far
  have low := Run.eligibility_le_finalized run genesis index validator found assigned
  rw [far] at low
  exact UInt64.not_lt.mpr low (finalized_lt_far (Run.invariant genesis.invariant run))

/-- `CarriedFacts` holds along a run from genesis. -/
theorem carriedFacts_of_genesis_run (delay : 0 < config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY.toNat)
    (genesis : Genesis config checks g) (run : Run config checks g x) (fulu : .fusaka ≤ x.fork)
    (within : x.state.RegistryWithinLimit) : CarriedFacts config x where
  flags := flagsActive_of_genesis_run genesis run
  bid := bidAtHeader_of_genesis_run genesis run
  versions := versionsKept_of_genesis_run genesis run
  capped := (shaped_of_genesis_run genesis run).capped
  queue := builderQueueBound_of_genesis_run genesis run
  partials := partialsCompound_of_genesis_run genesis run
  committees := syncCommitteesOk_of_genesis_run genesis run
  slashed := slashedWereActive_of_genesis_run genesis run
  queued := activatedWereQueued_of_genesis_run genesis run
  floor := balanceFloor_of_genesis_run delay genesis run fulu within

end LeanLh.Spec
