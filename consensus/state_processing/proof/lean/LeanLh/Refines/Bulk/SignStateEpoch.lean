module

public import LeanLh.Refines.Bulk.SignStateDefs
public import LeanLh.Refines.Slots.Availability
public import EthLib.Consensus.Proofs.Transition.EpochUpdates

/-!
# The epoch transition reads the state roots only for a historical summary

Each theorem but the ones at the end says that a step commutes with a write of the state roots and of the summaries. The
proofs are the ones of `Slots/Availability.lean`.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk.Roots

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.Spec
open Availability (foldlM_map)

variable {fork : Base.Fork} (a : RootedVector Root Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT.toNat)
  (b : Since .shapella fork (SszList HistoricalSummary Preset.mainnet.HISTORICAL_ROOTS_LIMIT.toNat))
  (s : BeaconState Preset.mainnet fork) (config : Config) (checks : SignatureChecks)

macro "roots_frame" "[" ls:Lean.Parser.Tactic.simpLemma,* "]" : tactic =>
  `(tactic| (simp only [map_bind_except, map_pure_except, map_ite_except, map_dite_except, bind_map_except,
    liftAccessor_map, $ls,*] <;> rfl))

theorem weigh (x y z : Gwei) :
    weighJustificationAndFinalization (withRoots a b s) x y z = (weighJustificationAndFinalization s x y z).map (withRoots a b) := by
  unfold weighJustificationAndFinalization
  roots_frame []

theorem justification :
    processJustificationAndFinalization (withRoots a b s) = (processJustificationAndFinalization s).map (withRoots a b) := by
  unfold processJustificationAndFinalization processJustificationAndFinalizationAltair
  roots_frame [weigh]

theorem inactivity (altair : .altair ≤ fork) :
    processInactivityUpdates config (withRoots a b s) altair = (processInactivityUpdates config s altair).map (withRoots a b) := by
  unfold processInactivityUpdates
  roots_frame []

theorem setBalance (i : ValidatorIndex) (amount : Gwei) :
    (withRoots a b s).setBalance i amount = (s.setBalance i amount).map (withRoots a b) := by
  unfold BeaconState.setBalance
  roots_frame []

theorem increase (i : ValidatorIndex) (amount : Gwei) :
    increaseBalance (withRoots a b s) i amount = (increaseBalance s i amount).map (withRoots a b) := by
  unfold increaseBalance
  roots_frame [setBalance]

theorem decrease (i : ValidatorIndex) (amount : Gwei) :
    decreaseBalance (withRoots a b s) i amount = (decreaseBalance s i amount).map (withRoots a b) := by
  unfold decreaseBalance
  roots_frame [setBalance]

theorem deltas (x y : Array Gwei) (i : Nat) :
    applyDeltas x y (withRoots a b s) i = (applyDeltas x y s i).map (withRoots a b) := by
  unfold applyDeltas
  roots_frame [increase, decrease, ← liftAccessor_map]

theorem allDeltas (x : Array Gwei × Array Gwei) :
    applyAllDeltas (withRoots a b s) x = (applyAllDeltas s x).map (withRoots a b) :=
  foldlM_map (withRoots a b) (deltas a b · _ _) _ s

theorem rewards : processRewardsAndPenalties config (withRoots a b s) = (processRewardsAndPenalties config s).map (withRoots a b) := by
  unfold processRewardsAndPenalties
  roots_frame [allDeltas, foldlM_map (withRoots a b) (allDeltas a b)]

theorem setValidator (i : ValidatorIndex) (v : Validator) :
    (withRoots a b s).setValidator i v = (s.setValidator i v).map (withRoots a b) := by
  unfold BeaconState.setValidator
  roots_frame []

theorem setValidatorAt (i : Nat) (v : Validator) :
    (withRoots a b s).setValidatorAt i v = (s.setValidatorAt i v).map (withRoots a b) := by
  unfold BeaconState.setValidatorAt
  roots_frame []

theorem exitEpoch (electra : .pectra ≤ fork) (amount : Gwei) :
    computeExitEpochAndUpdateChurn config (withRoots a b s) electra amount =
      (computeExitEpochAndUpdateChurn config s electra amount).map (fun p => (withRoots a b p.1, p.2)) := by
  unfold computeExitEpochAndUpdateChurn
  roots_frame []

theorem exits (amount : Gwei) :
    exitEpochAndUpdateChurnAtFork config (withRoots a b s) amount = (exitEpochAndUpdateChurnAtFork config s amount).map (fun p => (withRoots a b p.1, p.2)) := by
  unfold exitEpochAndUpdateChurnAtFork
  split
  · exact exitEpoch a b s config _ amount
  · roots_frame []

theorem initiateExit (i : ValidatorIndex) :
    initiateValidatorExit config (withRoots a b s) i = (initiateValidatorExit config s i).map (withRoots a b) := by
  unfold initiateValidatorExit
  roots_frame [exits, setValidator]

theorem registryEntry (epoch : Epoch) (i : Nat) :
    updateRegistryEntryElectra config epoch (withRoots a b s) i =
      (updateRegistryEntryElectra config epoch s i).map (withRoots a b) := by
  unfold updateRegistryEntryElectra
  roots_frame [initiateExit, setValidatorAt]

theorem registryLoop (epoch : Epoch) (xs : List Nat) :
    xs.foldlM (updateRegistryEntryElectra config epoch) (withRoots a b s) =
      (xs.foldlM (updateRegistryEntryElectra config epoch) s).map (withRoots a b) :=
  foldlM_map (withRoots a b) (registryEntry a b · config epoch) xs s

theorem registry (electra : .pectra ≤ fork) :
    processRegistryUpdates config (withRoots a b s) = (processRegistryUpdates config s).map (withRoots a b) := by
  unfold processRegistryUpdates
  simp only [electra, ↓reduceIte]
  roots_frame [registryLoop]

theorem slashingPenalty (perIncrement : Gwei) (i : Nat) :
    applySlashingPenaltyElectra (withRoots a b s) perIncrement i =
      (applySlashingPenaltyElectra s perIncrement i).map (withRoots a b) := by
  unfold applySlashingPenaltyElectra
  roots_frame [decrease]

theorem slashingLoop (perIncrement : Gwei) (xs : List Nat) :
    xs.foldlM (applySlashingPenaltyElectra · perIncrement ·) (withRoots a b s) =
      (xs.foldlM (applySlashingPenaltyElectra · perIncrement ·) s).map (withRoots a b) :=
  foldlM_map (withRoots a b) (slashingPenalty a b · perIncrement) xs s

theorem slashings (electra : .pectra ≤ fork) :
    processSlashings (withRoots a b s) = (processSlashings s).map (withRoots a b) := by
  unfold processSlashings
  simp only [electra, ↓reduceIte]
  roots_frame [slashingLoop]

theorem eth1Reset (before : fork < .hegota) :
    processEth1DataReset before (withRoots a b s) = (processEth1DataReset before s).map (withRoots a b) := by
  unfold processEth1DataReset
  roots_frame []

theorem addValidator (altair : .altair ≤ fork) (key : Cryptography.Bls.BLSPubkey) (credentials : Bytes32) (amount : Gwei) :
    addValidatorToRegistry (withRoots a b s) key credentials amount =
      (addValidatorToRegistry s key credentials amount).map (withRoots a b) := by
  have run : ∀ t : BeaconState Preset.mainnet fork, addValidatorToRegistry t key credentials amount =
      addValidatorToRegistryAltair t altair key credentials amount := fun t => dite_eq_left altair
  rw [run, run]
  unfold addValidatorToRegistryAltair
  refine Eq.trans (congrArg liftAccessor ?_) (liftAccessor_map (withRoots a b) _)
  roots_frame []

theorem deposit (altair : .altair ≤ fork) (d : PendingDeposit) :
    applyPendingDeposit config checks (withRoots a b s) d = (applyPendingDeposit config checks s d).map (withRoots a b) := by
  unfold applyPendingDeposit
  have same : (withRoots a b s).validators = s.validators := rfl
  rw [same]
  cases s.validators.data.findIdx? (·.pubkey == d.pubkey) with
  | none => roots_frame [addValidator a b _ altair]
  | some i =>
    refine Eq.trans (congrArg liftAccessor ?_) (liftAccessor_map (withRoots a b) _)
    roots_frame [increase]

/-- A pass over the pending deposits, with other roots. -/
def passWith {n : Nat} {postponed : Array PendingDeposit}
    (p : { pass : PendingDepositsPass Preset.mainnet fork // pass.rest.length + pass.postponed.size ≤ n + postponed.size }) :
    { pass : PendingDepositsPass Preset.mainnet fork // pass.rest.length + pass.postponed.size ≤ n + postponed.size } :=
  ⟨{ p.1 with state := withRoots a b p.1.state }, p.2⟩

theorem pass (altair : .altair ≤ fork) (stop : PendingDeposit → Bool) (nextEpoch : Epoch) (available processed : Gwei)
    (count : Nat) (postponed : Array PendingDeposit) (deposits : List PendingDeposit) :
    passPendingDeposits config checks stop nextEpoch available (withRoots a b s) processed count postponed deposits =
      (passPendingDeposits config checks stop nextEpoch available s processed count postponed deposits).map (passWith a b) := by
  induction deposits generalizing s processed count postponed with
  | nil => rfl
  | cons d rest ih =>
    unfold passPendingDeposits
    roots_frame [deposit a b _ config checks altair, ih]

theorem deposits (electra : .pectra ≤ fork) :
    processPendingDeposits config checks (withRoots a b s) electra =
      (processPendingDeposits config checks s electra).map (withRoots a b) := by
  unfold processPendingDeposits
  roots_frame [pass a b _ config checks (Nat.le_trans (by decide) electra)]

theorem consolidationPass (nextEpoch : Epoch) (xs : List PendingConsolidation) :
    passPendingConsolidations nextEpoch (withRoots a b s) xs =
      (passPendingConsolidations nextEpoch s xs).map (fun p => (withRoots a b p.1, p.2)) := by
  induction xs generalizing s with
  | nil => rfl
  | cons x rest ih =>
    unfold passPendingConsolidations
    roots_frame [increase, decrease, ih]

theorem consolidations (electra : .pectra ≤ fork) :
    processPendingConsolidations (withRoots a b s) electra = (processPendingConsolidations s electra).map (withRoots a b) := by
  unfold processPendingConsolidations
  roots_frame [consolidationPass]

theorem pendingBalances :
    processPendingBalances config checks (withRoots a b s) = (processPendingBalances config checks s).map (withRoots a b) := by
  unfold processPendingBalances
  roots_frame [deposits, consolidations]

theorem builderPayments (gloas : .glamsterdam ≤ fork) :
    processBuilderPendingPayments (withRoots a b s) gloas = (processBuilderPendingPayments s gloas).map (withRoots a b) := by
  unfold processBuilderPendingPayments
  roots_frame []

theorem effectiveBalance (i : Nat) :
    updateEffectiveBalance (withRoots a b s) i = (updateEffectiveBalance s i).map (withRoots a b) := by
  unfold updateEffectiveBalance
  roots_frame [setValidatorAt]

theorem effectiveBalances :
    processEffectiveBalanceUpdates (withRoots a b s) = (processEffectiveBalanceUpdates s).map (withRoots a b) :=
  foldlM_map (withRoots a b) (effectiveBalance a b) _ s

theorem slashingsReset : processSlashingsReset (withRoots a b s) = (processSlashingsReset s).map (withRoots a b) := by
  unfold processSlashingsReset
  roots_frame []

theorem randaoReset : processRandaoMixesReset (withRoots a b s) = (processRandaoMixesReset s).map (withRoots a b) := by
  unfold processRandaoMixesReset
  roots_frame []

theorem syncCommittees (altair : .altair ≤ fork) :
    processSyncCommitteeUpdates (withRoots a b s) altair = (processSyncCommitteeUpdates s altair).map (withRoots a b) := by
  unfold processSyncCommitteeUpdates
  roots_frame []

theorem lookahead (fulu : .fusaka ≤ fork) :
    processProposerLookahead (withRoots a b s) fulu = (processProposerLookahead s fulu).map (withRoots a b) := by
  unfold processProposerLookahead
  roots_frame []

theorem window (gloas : .glamsterdam ≤ fork) :
    processPtcWindow (withRoots a b s) gloas = (processPtcWindow s gloas).map (withRoots a b) := by
  unfold processPtcWindow
  roots_frame []

theorem availability :
    processNextPayloadAvailability (withRoots a b s) = (processNextPayloadAvailability s).map (withRoots a b) := by
  unfold processNextPayloadAvailability unsetNextPayloadAvailability
  by_cases gloas : .glamsterdam ≤ fork
  · simp only [gloas, ↓reduceDIte, ← liftAccessor_map, map_bind_except]; rfl
  · simp only [gloas, ↓reduceDIte]; rfl

end LeanLh.Refines.Bulk.Roots

namespace LeanLh.Refines.Bulk

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.Spec

variable {fork : Base.Fork} {s t : BeaconState Preset.mainnet fork} (config : Config) (checks : SignatureChecks)

/-- The summary of the state roots can differ. The number of summaries does not. -/
theorem SameButRoots.summary (same : SameButRoots s t) (capella : .shapella ≤ fork) :
    SameOutcome SameButRoots (processHistoricalSummariesUpdate s capella) (processHistoricalSummariesUpdate t capella) := by
  obtain ⟨rest, count⟩ := same
  have count := count capella
  revert rest count
  generalize t.stateRoots = a
  generalize t.historicalSummaries = b
  rintro rfl count
  have : NeZero Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT.toNat := ⟨by decide⟩
  obtain ⟨blocks, blocksOk⟩ := SszType.hashTreeRoot_total (SszType.sized_of_countsBounded rfl s.blockRoots)
  obtain ⟨one, oneOk⟩ := SszType.hashTreeRoot_total (SszType.sized_of_countsBounded rfl s.stateRoots)
  obtain ⟨two, twoOk⟩ := SszType.hashTreeRoot_total (SszType.sized_of_countsBounded rfl a)
  unfold processHistoricalSummariesUpdate
  refine SameOutcome.bind (R := Eq) (SameOutcome.refl (fun _ => rfl) (liftAccessor (liftArith (addChecked (getCurrentEpoch s) 1)))) ?_
  rintro next _ rfl
  split
  · simp only [blocksOk, oneOk, twoOk, liftSsz, Except.mapError]
    show SameOutcome _ (if fits : _ then _ else _) (if fits : _ then _ else _)
    by_cases room : (s.historicalSummaries capella).data.size < Preset.mainnet.HISTORICAL_ROOTS_LIMIT.toNat
    · rw [dite_eq_left room, dite_eq_left (by rw [count]; exact room)]
      exact ⟨rfl, fun _ => by simp only [Array.size_push, count]⟩
    · rw [dite_eq_right room, dite_eq_right (by rw [count]; exact room)]
      exact rfl
  · exact ⟨rfl, fun _ => count⟩

/-- The epoch transition keeps the relation, from Fulu on. -/
theorem SameButRoots.epoch (same : SameButRoots s t) (fulu : .fusaka ≤ fork) :
    SameOutcome SameButRoots (processEpoch config checks s) (processEpoch config checks t) := by
  have altair : .altair ≤ fork := Nat.le_trans (by decide) fulu
  have electra : .pectra ≤ fork := Nat.le_trans (by decide) fulu
  have capella : .shapella ≤ fork := Nat.le_trans (by decide) fulu
  unfold processEpoch
  rw [dite_eq_left altair, dite_eq_left altair]
  unfold processEpochAltair
  simp only [capella, fulu, ↓reduceDIte]
  refine (IgnoresRoots.same (step := processJustificationAndFinalization) (fun a b s => Roots.justification a b s) same).bind fun _ _ same => ?_
  refine (IgnoresRoots.same (step := (processInactivityUpdates config · altair)) (fun a b s => Roots.inactivity a b s config altair) same).bind fun _ _ same => ?_
  refine (IgnoresRoots.same (step := processRewardsAndPenalties config) (fun a b s => Roots.rewards a b s config) same).bind fun _ _ same => ?_
  refine (IgnoresRoots.same (step := processRegistryUpdates config) (fun a b s => Roots.registry a b s config electra) same).bind fun _ _ same => ?_
  refine (IgnoresRoots.same (step := processSlashings) (fun a b s => Roots.slashings a b s electra) same).bind fun _ _ same => ?_
  refine SameOutcome.bind (R := SameButRoots) ?_ fun _ _ same => ?_
  · by_cases before : fork < .hegota
    · rw [dite_eq_left before, dite_eq_left before]
      exact IgnoresRoots.same (step := processEth1DataReset before) (fun a b s => Roots.eth1Reset a b s before) same
    · rw [dite_eq_right before, dite_eq_right before]; exact same
  refine (IgnoresRoots.same (step := processPendingBalances config checks) (fun a b s => Roots.pendingBalances a b s config checks) same).bind fun _ _ same => ?_
  refine SameOutcome.bind (R := SameButRoots) ?_ fun _ _ same => ?_
  · by_cases gloas : .glamsterdam ≤ fork
    · simp only [gloas, ↓reduceDIte]
      exact IgnoresRoots.same (step := fun s => liftAccessor (processBuilderPendingPayments s gloas))
        (fun a b s => (congrArg liftAccessor (Roots.builderPayments a b s _)).trans (liftAccessor_map _ _)) same
    · simp only [gloas, ↓reduceDIte]; exact same
  refine (IgnoresRoots.same (step := processEffectiveBalanceUpdates) (fun a b s => Roots.effectiveBalances a b s) same).bind fun _ _ same => ?_
  refine (IgnoresRoots.same (step := processSlashingsReset) (fun a b s => Roots.slashingsReset a b s) same).bind fun _ _ same => ?_
  refine (IgnoresRoots.same (step := processRandaoMixesReset) (fun a b s => Roots.randaoReset a b s) same).bind fun _ _ same => ?_
  refine (same.summary capella).bind fun s t same => ?_
  have flags : SameButRoots (processParticipationFlagUpdates s altair) (processParticipationFlagUpdates t altair) :=
    IgnoresRoots.same (IgnoresRoots.of_pure (g := (processParticipationFlagUpdates · altair)) fun _ _ _ => rfl) same
  refine (IgnoresRoots.same (step := (processSyncCommitteeUpdates · altair)) (fun a b s => Roots.syncCommittees a b s altair) flags).bind fun _ _ same => ?_
  refine SameOutcome.bind (R := SameButRoots) ?_ fun _ _ same => ?_
  · exact IgnoresRoots.same (step := fun s => liftAccessor (processProposerLookahead s fulu))
      (fun a b s => (congrArg liftAccessor (Roots.lookahead a b s _)).trans (liftAccessor_map _ _)) same
  by_cases gloas : .glamsterdam ≤ fork
  · simp only [gloas, ↓reduceDIte]
    exact IgnoresRoots.same (step := fun s => liftAccessor (processPtcWindow s gloas))
      (fun a b s => (congrArg liftAccessor (Roots.window a b s _)).trans (liftAccessor_map _ _)) same
  · simp only [gloas, ↓reduceDIte]; exact same

end LeanLh.Refines.Bulk
