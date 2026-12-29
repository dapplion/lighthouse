module

public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.Issuance
public import LeanLh.Spec.EpochStages
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.TargetTotal
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Participation
public import EthLib.Consensus.Proofs.Shuffle
public import EthLib.Consensus.Proofs.ShufflePermutation
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.BalanceNotRaised
public import EthLib.Consensus.Proofs.Transition.Block
public import EthLib.Consensus.Proofs.Transition.BuilderPayments
public import EthLib.Consensus.Proofs.Transition.EffectiveKept
public import EthLib.Consensus.Proofs.Transition.EpochDecomposition
public import EthLib.Consensus.Proofs.Transition.EpochJustification
public import EthLib.Consensus.Proofs.Transition.EpochParticipation
public import EthLib.Consensus.Proofs.Transition.EpochPending
public import EthLib.Consensus.Proofs.Transition.EpochReads
public import EthLib.Consensus.Proofs.Transition.EpochRewards
public import EthLib.Consensus.Proofs.Transition.EpochUpdates
public import EthLib.Consensus.Proofs.Transition.FfgStake
public import EthLib.Consensus.Proofs.Transition.ForkBoundary
public import EthLib.Consensus.Proofs.Transition.InactivityLeakVoter
public import EthLib.Consensus.Proofs.Transition.Invariants
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.Requests
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.SlashingsHistory
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.Totality.Bound
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.PendingDeposits
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoad
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proofs.Transition.Totality.Shape
public import EthLib.Consensus.Proofs.Transition.Totality.Supply
public import EthLib.Consensus.Proofs.Transition.ValidatorCaps
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.ForkBoundary
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# Facts of `EpochNeeds`, from the state the epoch starts from

`EpochNeeds` states its facts of the states EthLib reaches inside one epoch.
The lemmas below derive some of them from the state before the epoch.

Source: `Refines/EpochNeedsBefore.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

variable {fork : Fork} {config : Config} {s : BeaconState Preset.mainnet fork}

/-- A relation that each stage before `stage` keeps holds from `s` to each state before `stage`. -/
theorem Before.of_edges {stage : EpochStage}
    (K : BeaconState Preset.mainnet fork → BeaconState Preset.mainnet fork → Prop) (refl : ∀ a, K a a)
    (trans : ∀ {a b c}, K a b → K b c → K a c)
    (step : ∀ k ∈ EpochStage.stagesBefore stage, ∀ a b, EpochStage.Edge config SignatureChecks.bls k a b → K a b) :
    Before config s stage (K s) := fun _ trace =>
  trace.transport K refl trans fun k member a b ok => step k member a b (EpochStage.action_cases.mp ok)

theorem slashings_before : Before config s .slashings fun t => t.slashings = s.slashings :=
  Before.of_edges (fun a b => b.slashings = a.slashings) (fun _ => rfl) (fun one two => two.trans one)
    fun _ member _ _ edge =>
      (edge.slashingsHistory ⟨ne_of_mem_of_not_mem member (by decide), ne_of_mem_of_not_mem member (by decide)⟩).1

theorem slashedBalanceSum_before :
    Before config s .slashings fun t => slashedBalanceSum t = slashedBalanceSum s := fun t trace => by
  have kept : t.slashings = s.slashings := slashings_before t trace
  simp only [slashedBalanceSum, kept]

/-- The effective balances and the registry size stay as they are until the slashings. -/
theorem effective_before : Before config s .slashings fun t =>
    t.validators.data.size = s.validators.data.size ∧ ∀ i, effectiveAt ⟨fork, t⟩ i = effectiveAt ⟨fork, s⟩ i :=
  Before.of_edges
    (fun a b => b.validators.data.size = a.validators.data.size ∧ ∀ i, effectiveAt ⟨fork, b⟩ i = effectiveAt ⟨fork, a⟩ i)
    (fun _ => ⟨rfl, fun _ => rfl⟩) (fun one two => ⟨two.1.trans one.1, fun i => (two.2 i).trans (one.2 i)⟩)
    fun k member a b edge => by
      by_cases registry : k = .registry
      · subst registry
        have size : b.validators.data.size = a.validators.data.size := (sameSizes_processRegistryUpdates edge).1
        refine ⟨size, fun i => ?_⟩
        by_cases inside : i < a.validators.data.size
        · exact effectiveKept_registry edge i inside
        · simp [effectiveAt, Array.getElem?_eq_none (Nat.le_of_not_lt inside),
            Array.getElem?_eq_none (size ▸ Nat.le_of_not_lt inside)]
      · have same : b.validators = a.validators :=
          edge.validators_eq ⟨registry, ne_of_mem_of_not_mem member (by decide), ne_of_mem_of_not_mem member (by decide)⟩
        exact ⟨by rw [same], fun i => by simp [effectiveAt, same]⟩

/-- The effective balance bound in the `slashings` field of `EpochNeeds`, from the state before the epoch. -/
theorem effective_le_before {bound : Nat} (le : ∀ x ∈ s.validators.data, x.effectiveBalance.toNat ≤ bound) :
    Before config s .slashings fun t => ∀ x ∈ t.validators.data, x.effectiveBalance.toNat ≤ bound :=
  fun t trace x member => by
    obtain ⟨size, same⟩ := effective_before t trace
    obtain ⟨i, inside, rfl⟩ := Array.mem_iff_getElem.mp member
    have inside' : i < s.validators.data.size := size ▸ inside
    have eq := same i
    simp only [effectiveAt, Array.getElem?_eq_getElem inside, Array.getElem?_eq_getElem inside', Option.map_some,
      Option.getD_some] at eq
    rw [eq]
    exact le _ (Array.getElem_mem inside')

/-- The `slashings` field of `EpochNeeds`, from the state before the epoch. -/
theorem slashings_field {multiplier : Nat} (fits : slashedBalanceSum s * multiplier < 2 ^ 64)
    (le : ∀ x ∈ s.validators.data, x.effectiveBalance.toNat ≤ 2 ^ 42) :
    Before config s .slashings fun t =>
      slashedBalanceSum t * multiplier < 2 ^ 64 ∧ ∀ x ∈ t.validators.data, x.effectiveBalance.toNat ≤ 2 ^ 42 :=
  fun t trace => ⟨by rw [slashedBalanceSum_before t trace]; exact fits, effective_le_before le t trace⟩

theorem historicalSummaries_before :
    Before config s .history fun t => t.historicalSummaries = s.historicalSummaries :=
  Before.of_edges (fun a b => b.historicalSummaries = a.historicalSummaries) (fun _ => rfl)
    (fun one two => two.trans one) fun k member a b edge => by
      by_cases reset : k = .slashingsReset
      · subst reset
        obtain ⟨_, _, _, _, rfl⟩ := processSlashingsReset_eq edge
        rfl
      · exact (edge.slashingsHistory ⟨reset, ne_of_mem_of_not_mem member (by decide)⟩).2.2

/-- The `history` field of `EpochNeeds`, from room in the summaries before the epoch. -/
theorem history_before
    (room : ∀ capella, (s.historicalSummaries capella).data.size < Preset.mainnet.HISTORICAL_ROOTS_LIMIT.toNat) :
    Before config s .history fun t =>
      ∀ capella, (t.historicalSummaries capella).data.size < Preset.mainnet.HISTORICAL_ROOTS_LIMIT.toNat :=
  fun t trace capella => by
    rw [historicalSummaries_before t trace]
    exact room capella

/-- A step that keeps activity and the effective balances, and does not shrink the registry. -/
def TotalKept (a b : BeaconState Preset.mainnet fork) : Prop :=
  ActiveStep a b ∧ a.validators.data.size ≤ b.validators.data.size ∧ EffectiveKept a b

theorem TotalKept.refl (a : BeaconState Preset.mainnet fork) : TotalKept a a :=
  ⟨ActiveStep.refl a, Nat.le_refl _, EffectiveKept.refl a⟩

theorem TotalKept.trans {a b c : BeaconState Preset.mainnet fork} (one : TotalKept a b) (two : TotalKept b c) :
    TotalKept a c :=
  ⟨one.1.trans two.1, Nat.le_trans one.2.1 two.2.1, one.2.2.trans two.2.2 one.2.1⟩

theorem TotalKept.of_validators {a b : BeaconState Preset.mainnet fork} (validators : b.validators = a.validators)
    (slot : b.slot = a.slot) : TotalKept a b :=
  ⟨ActiveStep.of_validators (by rw [validators]) slot, by rw [validators],
    fun i _ => by simp [effectiveAt, validators]⟩

theorem TotalKept.total {a b : BeaconState Preset.mainnet fork} (kept : TotalKept a b) :
    getTotalActiveBalance b = getTotalActiveBalance a :=
  DirectSafety.total_active_congr (kept.1.2.mono (getCurrentEpoch_le_activityFixedEpoch a))
    (by simp only [getCurrentEpoch, kept.1.1]) kept.2.2

/-- Each stage before the effective balance updates keeps activity and the effective balances. -/
theorem totalKept_edge {k : EpochStage} (member : k ∈ EpochStage.stagesBefore .effectiveBalances)
    {a b : BeaconState Preset.mainnet fork} (edge : EpochStage.Edge config SignatureChecks.bls k a b) :
    TotalKept a b := by
  by_cases registry : k = .registry
  · subst registry
    have keeps := stepKeeps_processRegistryUpdates edge
    exact ⟨keeps.2, keeps.1, effectiveKept_registry edge⟩
  by_cases deposits : k = .pendingDeposits
  · subst deposits
    simp only [EpochStage.Edge] at edge
    split at edge
    · refine ⟨?_, (registryLifecycle_processPendingDeposits edge).size_le, fun i inside => ?_⟩
      · refine processPendingDeposits_of ActiveStep ActiveStep.refl (fun one two => one.trans two) ?_
          (fun _ _ _ => ActiveStep.of_validators rfl rfl) edge
        intro _ _ _ step
        rcases applyPendingDeposit_cases step with rfl | ⟨_, raised⟩ | ⟨_, added⟩
        · exact ActiveStep.refl _
        · exact activeStep_increaseBalance raised
        · exact activeStep_addValidatorToRegistry added
      · have found := processPendingDeposits_getElem? edge i _ (Array.getElem?_eq_getElem inside)
        simp [effectiveAt, found, Array.getElem?_eq_getElem inside]
    · exact edge ▸ TotalKept.refl _
  · exact TotalKept.of_validators
      (edge.validators_eq ⟨registry, deposits, ne_of_mem_of_not_mem member (by decide)⟩) edge.slot_eq

/-- The `total` field of `EpochNeeds`. -/
theorem total_before : ∀ stage ∈ EpochStage.stagesBefore .effectiveBalances,
    Before config s stage fun t => getTotalActiveBalance t = getTotalActiveBalance s := fun stage early =>
  have earlier : ∀ k ∈ EpochStage.stagesBefore stage, k ∈ EpochStage.stagesBefore .effectiveBalances := by
    intro k member
    cases stage <;> first
      | exact absurd early (by decide)
      | (cases k <;> first | exact absurd member (by decide) | decide)
  fun t trace =>
    (Before.of_edges TotalKept TotalKept.refl (fun one two => one.trans two)
      (fun k member _ _ edge => totalKept_edge (earlier k member) edge) t trace).total

section Sizes

open Uint64 EpochStage EpochTrace

variable {preset : Preset} {checks : SignatureChecks} {fork : Base.Fork}

/-- The facts of the shape other than the caps, which each stage of an epoch keeps. -/
structure Sized (state : BeaconState preset fork) : Prop where
  balancesMatch : BalancesMatch state
  participationMatches : ParticipationMatches state
  inactivityScoresMatch : InactivityScoresMatch state
  inside : ConsolidationsInside state

theorem Sized.of_shaped {s : BeaconState preset fork} (shaped : Consensus.Shaped s) : Sized s :=
  ⟨shaped.balancesMatch, shaped.participationMatches, shaped.inactivityScoresMatch, shaped.inside⟩

/-- A step that keeps the registry, the queue of consolidations and the sizes keeps the facts. -/
theorem Sized.of_kept {s t : BeaconState preset fork} (sized : Sized s)
    (validators : t.validators = s.validators)
    (balances : BalancesMatch s → BalancesMatch t)
    (participation : ParticipationMatches s → ParticipationMatches t)
    (scores : InactivityScoresMatch s → InactivityScoresMatch t)
    (consolidations : t.pendingConsolidations = s.pendingConsolidations) : Sized t := by
  refine ⟨balances sized.balancesMatch, participation sized.participationMatches,
    scores sized.inactivityScoresMatch, ?_⟩
  unfold ConsolidationsInside
  rw [validators, consolidations]
  exact sized.inside

/-- A step that keeps every list that the facts read keeps the facts. -/
theorem Sized.of_eq {s t : BeaconState preset fork} (sized : Sized s)
    (validators : t.validators = s.validators := by rfl)
    (balances : t.balances = s.balances := by rfl)
    (previous : t.previousEpochParticipation = s.previousEpochParticipation := by rfl)
    (current : t.currentEpochParticipation = s.currentEpochParticipation := by rfl)
    (scores : t.inactivityScores = s.inactivityScores := by rfl)
    (consolidations : t.pendingConsolidations = s.pendingConsolidations := by rfl) :
    Sized t :=
  sized.of_kept validators
    (fun matched => by unfold BalancesMatch; rw [validators, balances]; exact matched)
    (fun sized altair => by rw [validators, previous, current]; exact sized altair)
    (fun scored altair => by rw [validators, scores]; exact scored altair) consolidations

/-- One stage of the epoch keeps the facts other than the caps. -/
theorem Sized.of_action {stage : EpochStage} {s t : BeaconState preset fork}
    (computed : action config checks stage s = .ok t) (shaped : Sized s) : Sized t := by
  have edge := action_cases.mp computed
  cases stage <;> simp only [Edge] at edge
  case justification =>
    rw [processJustificationAndFinalization_eq edge]
    exact shaped.of_eq
  case inactivity =>
    split at edge
    · have sizes := processInactivityUpdates_sizes edge
      rw [processInactivityUpdates_frame edge]
      refine shaped.of_kept rfl id id (fun scored altair => ?_) rfl
      rw [← scored altair]
      exact sizes.2
    · subst edge
      exact shaped
  case rewards =>
    have matched := (mutatorEpochFrameLaws.toEpochStepLaws.epochEdge (stage := .rewards)
      ⟨nofun, nofun, nofun, nofun⟩ computed).toEpochFrame.toFrame.balancesMatch
    rw [processRewardsAndPenalties_frame edge] at matched ⊢
    exact shaped.of_kept rfl matched id id rfl
  case registry =>
    have sizes := sameSizes_processRegistryUpdates edge
    obtain ⟨-, consolidations⟩ := processRegistryUpdates_kept edge
    obtain ⟨-, previous, current, scores, -⟩ := processRegistryUpdates_fields edge
    have balances := processRegistryUpdates_balances edge
    refine ⟨?_, ?_, ?_, ?_⟩
    · unfold BalancesMatch
      rw [balances, sizes.1]
      exact shaped.balancesMatch
    · intro altair
      rw [previous, current, sizes.1]
      exact shaped.participationMatches altair
    · intro altair
      rw [scores, sizes.1]
      exact shaped.inactivityScoresMatch altair
    · intro electra
      rw [consolidations, sizes.1]
      exact shaped.inside electra
  case slashings =>
    have matched := (mutatorEpochFrameLaws.toEpochStepLaws.epochEdge (stage := .slashings)
      ⟨nofun, nofun, nofun, nofun⟩ computed).toEpochFrame.toFrame.balancesMatch
    rw [processSlashings_frame edge] at matched ⊢
    exact shaped.of_kept rfl matched id id rfl
  case eth1Reset =>
    split at edge
    · rw [processEth1DataReset_frame edge]
      exact shaped.of_eq
    · subst edge
      exact shaped
  -- A deposit appends one entry to each list.
  case pendingDeposits =>
    split at edge
    · have frame := frame_processPendingDeposits edge
      have flags := processPendingDeposits_matches edge shaped.participationMatches
        shaped.inactivityScoresMatch
      refine ⟨balancesMatch_processPendingDeposits edge shaped.balancesMatch, flags.1, flags.2, ?_⟩
      intro electra consolidation member
      rw [processPendingDeposits_pendingConsolidations edge] at member
      have held := shaped.inside electra consolidation member
      exact ⟨Nat.lt_of_lt_of_le held.1 frame.registryGrows,
        Nat.lt_of_lt_of_le held.2 frame.registryGrows⟩
    · subst edge
      exact shaped
  case pendingConsolidations =>
    split at edge
    · have matched := (mutatorEpochFrameLaws.toEpochStepLaws.epochEdge
        (stage := .pendingConsolidations) ⟨nofun, nofun, nofun, nofun⟩
          computed).toEpochFrame.toFrame.balancesMatch
          shaped.balancesMatch
      obtain ⟨validators, previous, current, scores, -⟩ := processPendingConsolidations_fields edge
      obtain ⟨_, -, -, queue⟩ := processPendingConsolidations_pass edge
      refine ⟨matched, ?_, ?_, ?_⟩
      · intro altair
        rw [previous, current, validators]
        exact shaped.participationMatches altair
      · intro altair
        rw [scores, validators]
        exact shaped.inactivityScoresMatch altair
      · intro electra' consolidation member
        rw [validators]
        have listed : consolidation ∈ (t.pendingConsolidations electra').data.toList :=
          Array.mem_toList_iff.mpr member
        rw [queue] at listed
        exact shaped.inside electra' consolidation
          (Array.mem_toList_iff.mp (List.mem_of_mem_drop listed))
    · subst edge
      exact shaped
  case payments =>
    split at edge
    · rw [processBuilderPendingPayments_eq edge]
      exact shaped.of_eq
    · subst edge
      exact shaped
  case effectiveBalances =>
    have sizes := sameSizes_processEffectiveBalanceUpdates edge
    have frame := processEffectiveBalanceUpdates_frame edge
    refine ⟨?_, ?_, ?_, ?_⟩
    · unfold BalancesMatch
      rw [sizes.1, sizes.2]
      exact shaped.balancesMatch
    · intro altair
      rw [frame, sizes.1]
      exact shaped.participationMatches altair
    · intro altair
      rw [frame, sizes.1]
      exact shaped.inactivityScoresMatch altair
    · intro electra
      rw [frame, sizes.1]
      exact shaped.inside electra
  case slashingsReset =>
    obtain ⟨_, _, _, _, rfl⟩ := processSlashingsReset_eq edge
    exact shaped.of_eq
  case randaoReset =>
    obtain ⟨_, _, _, _, _, _, rfl⟩ := processRandaoMixesReset_eq edge
    exact shaped.of_eq
  case history =>
    split at edge
    · unfold processHistoricalSummariesUpdate at edge
      simp only [bind, Except.bind, pure, Except.pure] at edge
      repeat' (split at edge <;> try cases edge)
      all_goals exact shaped.of_eq
    · unfold processHistoricalRootsUpdate at edge
      simp only [bind, Except.bind, pure, Except.pure] at edge
      repeat' (split at edge <;> try cases edge)
      all_goals exact shaped.of_eq
  -- The rotation of the flags writes a fresh list of the registry size.
  case participation =>
    split at edge
    · rename_i altair
      subst edge
      refine ⟨shaped.balancesMatch, fun _ => ⟨?_, ?_⟩, shaped.inactivityScoresMatch,
        shaped.inside⟩
      · exact (shaped.participationMatches altair).2
      · simp [processParticipationFlagUpdates]
    · rename_i early
      obtain ⟨u, computed, _, _, restored⟩ :=
        processParticipationRecordUpdates_eq (state := s) (Nat.lt_of_not_le early)
      obtain rfl := Except.ok.inj (computed.symm.trans edge)
      exact shaped.of_kept (congrArg (·.validators) restored)
        (fun _ => by unfold BalancesMatch; rw [← restored] at shaped; exact shaped.balancesMatch)
        (fun _ altair => absurd altair early) (fun _ altair => absurd altair early)
        (congrArg (·.pendingConsolidations) restored)
  case syncCommittees =>
    split at edge
    · unfold processSyncCommitteeUpdates at edge
      simp only [bind, Except.bind, pure, Except.pure] at edge
      repeat' (split at edge <;> try cases edge)
      all_goals exact shaped.of_eq
    · subst edge
      exact shaped
  case proposerLookahead =>
    split at edge
    · simp only [processProposerLookahead, bind_ok_iff, pure, Except.pure,
        Except.ok.injEq] at edge
      obtain ⟨_, _, _, _, rfl⟩ := edge
      exact shaped.of_eq
    · subst edge
      exact shaped
  case ptcWindow =>
    split at edge
    · simp only [processPtcWindow, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at edge
      obtain ⟨_, _, _, _, rfl⟩ := edge
      exact shaped.of_eq
    · subst edge
      exact shaped

end Sizes

/-- The shape the steps read holds before each stage, given a bound on the registry there. -/
theorem shaped_before (shaped : Consensus.Shaped s) (keys : (validatorKeys s).Nodup)
    (count : ∀ stage, Before config s stage fun t => t.validators.data.size < 2 ^ 32) :
    ∀ stage, Before config s stage Shaped := fun stage t trace => by
  have kept : Sized t ∧ (validatorKeys t).Nodup :=
    trace.transport (fun a b => Sized a ∧ (validatorKeys a).Nodup → Sized b ∧ (validatorKeys b).Nodup)
      (fun _ => id) (fun one two held => two (one held))
      (fun k _ a b ok held => by
        refine ⟨held.1.of_action ok, ?_⟩
        have edge := EpochStage.action_cases.mp ok
        by_cases justification : k = .justification
        · subst justification
          have same : b.validators = a.validators := edge.validators_eq ⟨nofun, nofun, nofun⟩
          simp only [validatorKeys, same]
          exact held.2
        · exact (edge.frame justification).pubkeysDistinct held.2)
      ⟨Sized.of_shaped shaped, keys⟩
  exact ⟨count stage t trace, kept.1.balancesMatch, kept.1.participationMatches, kept.1.inactivityScoresMatch, kept.2⟩

/-- No stage of an epoch raises the validators plus the pending deposits. -/
theorem registryLoad_edge {k : EpochStage} {a b : BeaconState Preset.mainnet fork}
    (edge : EpochStage.Edge config SignatureChecks.bls k a b) : registryLoad b ≤ registryLoad a := by
  by_cases ordinary : k ≠ .justification ∧ k ≠ .payments ∧ k ≠ .participation ∧ k ≠ .pendingDeposits
  · exact Nat.le_of_eq (loadKeptLaws.epochEdge ordinary (EpochStage.action_cases.mpr edge)).registryLoad_eq
  cases k <;> simp only [EpochStage.Edge] at edge
  case justification => exact Nat.le_of_eq (loadKept_justification edge).registryLoad_eq
  case payments =>
    split at edge
    · exact Nat.le_of_eq (loadKept_builderPayments edge).registryLoad_eq
    · exact edge ▸ Nat.le_refl _
  case participation =>
    split at edge
    · subst edge
      exact Nat.le_refl _
    · rename_i early
      obtain ⟨u, computed, _, _, restored⟩ :=
        processParticipationRecordUpdates_eq (state := a) (Nat.lt_of_not_le early)
      obtain rfl := Except.ok.inj (computed.symm.trans edge)
      rw [← restored]
      exact Nat.le_refl _
  case pendingDeposits =>
    split at edge
    · exact processPendingDeposits_registryLoad_le edge
    · exact edge ▸ Nat.le_refl _
  all_goals exact (ordinary ⟨nofun, nofun, nofun, nofun⟩).elim

/-- The registry bound before each stage, from the validators plus the pending deposits at the start. -/
theorem count_before (load : registryLoad s < 2 ^ 32) :
    ∀ stage, Before config s stage fun t => t.validators.data.size < 2 ^ 32 := fun stage t trace => by
  have le : registryLoad t ≤ registryLoad s :=
    Before.of_edges (stage := stage) (fun a b => registryLoad b ≤ registryLoad a) (fun _ => Nat.le_refl _)
      (fun one two => Nat.le_trans two one) (fun _ _ _ _ edge => registryLoad_edge edge) t trace
  have : t.validators.data.size ≤ registryLoad t := Nat.le_add_right _ _
  omega

/-- The inactivity field of EpochNeeds, from the checkpoints and the scores before the epoch. -/
theorem inactivity_before (ordered : CheckpointsOrdered s) (settled : JustifiedSettled s)
    (biased : ∀ altair, ∀ score ∈ (s.inactivityScores altair).data,
      score.toNat + config.INACTIVITY_SCORE_BIAS.toNat < 2 ^ 64) :
    Before config s .inactivity fun t => FinalizedSettled t ∧
      ∀ altair, ∀ score ∈ (t.inactivityScores altair).data, score.toNat + config.INACTIVITY_SCORE_BIAS.toNat < 2 ^ 64 :=
  fun t trace => by
    have justified : EpochTrace (EpochAction config) [.justification] s t := trace
    cases justified
    rename_i u ok rest
    cases rest
    have edge : processJustificationAndFinalization s = .ok t := EpochStage.action_cases.mp ok
    refine ⟨processJustificationAndFinalization_finalizedSettled ordered settled edge, ?_⟩
    have scores : t.inactivityScores = s.inactivityScores := by
      rw [processJustificationAndFinalization_eq edge]
    rw [scores]
    exact biased

theorem sized_before (shaped : Consensus.Shaped s) : ∀ stage, Before config s stage Sized := fun _ _ trace =>
  trace.transport (fun a b => Sized a → Sized b) (fun _ => id) (fun one two held => two (one held))
    (fun _ _ _ _ ok held => held.of_action ok) (Sized.of_shaped shaped)

/-- The consolidations field of EpochNeeds, given the balances fit before the stage. -/
theorem consolidations_before (shaped : Consensus.Shaped s)
    (queue : ∀ electra, (s.pendingConsolidations electra).data.size < 2 ^ 64)
    (supply : Before config s .pendingConsolidations fun t => balanceSum t < 2 ^ 64) :
    Before config s .pendingConsolidations ConsolidationsReady := fun t trace => by
  have same : SamePendingQueue s t :=
    Before.of_edges SamePendingQueue (fun _ => rfl) (fun one two => two.trans one)
      (fun _ member _ _ edge => edge.samePendingQueue (ne_of_mem_of_not_mem member (by decide))) t trace
  refine ⟨supply t trace, fun electra => ⟨?_, (sized_before shaped _ t trace).inside electra⟩⟩
  have := queue electra
  rwa [← same] at this

/-- The deposits field of EpochNeeds, given the balances and the pending amounts fit before the stage. -/
theorem deposits_before (load : registryLoad s < 2 ^ 32)
    (funded : Before config s .pendingDeposits fun t =>
      ∀ electra : .pectra ≤ fork, balanceSum t + pendingAmount (t.pendingDeposits electra).data.toList < 2 ^ 64) :
    Before config s .pendingDeposits DepositsReady := fun t trace electra => by
  have le : registryLoad t ≤ registryLoad s :=
    Before.of_edges (fun a b => registryLoad b ≤ registryLoad a) (fun _ => Nat.le_refl _)
      (fun one two => Nat.le_trans two one) (fun _ _ _ _ edge => registryLoad_edge edge) t trace
  refine ⟨?_, funded t trace electra⟩
  simp only [registryLoad, electra, ↓reduceDIte] at le load
  omega

/-- The balances plus the pending deposits, before each stage from the registry updates on.

Only the rewards raise them, by at most `issuanceBound`. -/
theorem supply_before (altair : .altair ≤ fork) (within : s.RegistryWithinLimit) (matched : ParticipationMatches s)
    (small : effectiveBalanceSum s < 2 ^ 64) {total : Gwei} (active : getTotalActiveBalance s = .ok total) {stage : EpochStage}
    (late : stage ∈ ([.registry, .slashings, .eth1Reset, .pendingDeposits, .pendingConsolidations, .payments, .effectiveBalances] : List EpochStage)) :
    Before config s stage fun t =>
      balanceSum t + pendingDepositSum t ≤
        balanceSum s + pendingDepositSum s + issuanceBound (effectiveBalanceSum s) total.toNat := by
  obtain ⟨rest, cut, allowed⟩ : ∃ rest, EpochStage.stagesBefore stage = [.justification, .inactivity, .rewards] ++ rest ∧
      ∀ k ∈ rest, k ∈ ([.registry, .slashings, .eth1Reset, .pendingDeposits, .pendingConsolidations, .payments, .effectiveBalances] : List EpochStage) := by
    cases stage <;> first | exact absurd late (by decide) | exact ⟨_, rfl, by decide⟩
  intro t trace
  have whole : EpochTrace (EpochAction config) ([.justification, .inactivity, .rewards] ++ rest) s t := cut ▸ trace
  obtain ⟨m, head, tail⟩ := EpochTrace.append_iff.mp whole
  have raised := supply_le_of_votes altair within matched small active head
  have lowered := tail.transport
    (fun a b => balanceSum b + pendingDepositSum b ≤ balanceSum a + pendingDepositSum a)
    (fun _ => Nat.le_refl _) (fun one two => Nat.le_trans two one)
    (fun k member _ _ ok => supply_le_of_action (allowed k member) ok)
  omega

theorem effectiveBalanceSum_congr {a b : BeaconState Preset.mainnet fork}
    (size : b.validators.data.size = a.validators.data.size)
    (same : ∀ i, effectiveAt ⟨fork, b⟩ i = effectiveAt ⟨fork, a⟩ i) :
    effectiveBalanceSum b = effectiveBalanceSum a := by
  unfold effectiveBalanceSum
  congr 1
  refine List.ext_getElem (by simp [size]) fun i inB inA => ?_
  simp only [List.length_map, Array.length_toList] at inB inA
  have eq := same i
  simp only [effectiveAt, Array.getElem?_eq_getElem inB, Array.getElem?_eq_getElem inA, Option.map_some,
    Option.getD_some] at eq
  simpa using eq

/-- No stage before the effective balance updates raises the effective balances plus the pending deposits. -/
theorem effectiveSupply_edge {k : EpochStage} (member : k ∈ EpochStage.stagesBefore .effectiveBalances)
    {a b : BeaconState Preset.mainnet fork} (edge : EpochStage.Edge config SignatureChecks.bls k a b) :
    effectiveBalanceSum b + pendingDepositSum b ≤ effectiveBalanceSum a + pendingDepositSum a := by
  by_cases deposits : k = .pendingDeposits
  · subst deposits
    simp only [EpochStage.Edge] at edge
    split at edge
    · exact processPendingDeposits_effectiveSupply_le edge
    · exact edge ▸ Nat.le_refl _
  have pending : pendingDepositSum b = pendingDepositSum a := by
    by_cases ordinary : k ≠ .justification ∧ k ≠ .payments ∧ k ≠ .participation ∧ k ≠ .pendingDeposits
    · exact pendingDepositSum_eq_of_pendingDeposits
        (loadKeptLaws.epochEdge ordinary (EpochStage.action_cases.mpr edge)).2
    cases k <;> simp only [EpochStage.Edge] at edge
    case justification => exact pendingDepositSum_eq_of_pendingDeposits (loadKept_justification edge).2
    case payments =>
      split at edge
      · exact pendingDepositSum_eq_of_pendingDeposits (loadKept_builderPayments edge).2
      · exact edge ▸ rfl
    case participation => exact absurd member (by decide)
    case pendingDeposits => exact absurd rfl deposits
    all_goals exact (ordinary ⟨nofun, nofun, nofun, nofun⟩).elim
  have kept := totalKept_edge member edge
  have effective : effectiveBalanceSum b = effectiveBalanceSum a := by
    by_cases registry : k = .registry
    · subst registry
      have size : b.validators.data.size = a.validators.data.size := (sameSizes_processRegistryUpdates edge).1
      refine effectiveBalanceSum_congr size fun i => ?_
      by_cases inside : i < a.validators.data.size
      · exact kept.2.2 i inside
      · simp [effectiveAt, Array.getElem?_eq_none (Nat.le_of_not_lt inside),
          Array.getElem?_eq_none (size ▸ Nat.le_of_not_lt inside)]
    · have same : b.validators = a.validators :=
        edge.validators_eq ⟨registry, deposits, ne_of_mem_of_not_mem member (by decide)⟩
      simp only [effectiveBalanceSum, same]
  omega

theorem effectiveSupply_before : Before config s .effectiveBalances fun t =>
    effectiveBalanceSum t + pendingDepositSum t ≤ effectiveBalanceSum s + pendingDepositSum s :=
  Before.of_edges (fun a b => effectiveBalanceSum b + pendingDepositSum b ≤ effectiveBalanceSum a + pendingDepositSum a)
    (fun _ => Nat.le_refl _) (fun one two => Nat.le_trans two one)
    fun _ member _ _ edge => effectiveSupply_edge member edge

/-- Each stage of an epoch keeps the slot, and activity up to the fixed epoch. -/
theorem activeStep_edge {k : EpochStage} {a b : BeaconState Preset.mainnet fork}
    (edge : EpochStage.Edge config SignatureChecks.bls k a b) : ActiveStep a b := by
  by_cases early : k ∈ EpochStage.stagesBefore .effectiveBalances
  · exact (totalKept_edge early edge).1
  by_cases updates : k = .effectiveBalances
  · subst updates
    exact activeStep_processEffectiveBalanceUpdates edge
  · have same : b.validators = a.validators := by
      refine edge.validators_eq ⟨?_, ?_, updates⟩ <;>
        · rintro rfl
          exact early (by decide)
    exact ActiveStep.of_validators (by rw [same]) edge.slot_eq

/-- The active validators of an epoch up to two ahead stay as they are through the stages. -/
theorem active_before {stage : EpochStage} {ahead : UInt64} (near : ahead.toNat ≤ 2) :
    Before config s stage fun t =>
      getCurrentEpoch t = getCurrentEpoch s ∧
        getActiveValidatorIndicesChecked t (getCurrentEpoch s + ahead) =
          getActiveValidatorIndicesChecked s (getCurrentEpoch s + ahead) := fun t trace => by
  have kept : ActiveStep s t :=
    Before.of_edges ActiveStep ActiveStep.refl (fun one two => one.trans two)
      (fun _ _ _ _ edge => activeStep_edge edge) t trace
  refine ⟨by simp only [getCurrentEpoch, kept.1], kept.2.getActiveValidatorIndicesChecked_eq ?_⟩
  rw [UInt64.le_iff_toNat_le, activityFixedEpoch_toNat, UInt64.toNat_add]
  have lookahead : Preset.mainnet.MAX_SEED_LOOKAHEAD.toNat = 4 := rfl
  have := (getCurrentEpoch s).toNat_lt
  rw [lookahead]
  omega

end LeanLh.Spec
