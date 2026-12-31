module

public import LeanLh.Spec.HeaderFrame
public import EthLib.Consensus.Transition.StateTransition

/-!
# The epoch transition does not read the availability of the payloads

The spec clears the bit of the next slot before the epoch transition, and Lighthouse after it. Each theorem here
says that a step commutes with a write of `executionPayloadAvailability`.
-/

@[expose] public section

namespace LeanLh.Refines.Availability

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.Spec

variable {fork : Base.Fork} (a : Since .glamsterdam fork (ExecutionPayloadAvailability Preset.mainnet))
  (s : BeaconState Preset.mainnet fork) (config : Config) (checks : SignatureChecks)

/-- The state with another availability of the payloads. -/
def withAvail (s : BeaconState Preset.mainnet fork) : BeaconState Preset.mainnet fork :=
  { s with executionPayloadAvailability := a }

theorem liftArith_map {α β : Type} (f : α → β) (x : Except ArithError α) :
    liftArith (Except.map f x) = Except.map f (liftArith x) := by
  cases x <;> rfl

/-- A loop commutes when each step does. -/
theorem foldlM_map {α ε : Type} {σ : Type} (g : σ → σ) {step : σ → α → Except ε σ}
    (one : ∀ s x, step (g s) x = (step s x).map g) (xs : List α) (s : σ) :
    xs.foldlM step (g s) = (xs.foldlM step s).map g := by
  induction xs generalizing s with
  | nil => rfl
  | cons x xs ih =>
    simp only [List.foldlM_cons, one, bind_map_except, map_bind_except]
    exact bind_congr fun t => ih t

macro "avail_frame" "[" ls:Lean.Parser.Tactic.simpLemma,* "]" : tactic =>
  `(tactic| (simp only [map_bind_except, map_pure_except, map_ite_except, map_dite_except, bind_map_except,
    liftAccessor_map, $ls,*] <;> rfl))

theorem weigh (x y z : Gwei) :
    weighJustificationAndFinalization (withAvail a s) x y z = (weighJustificationAndFinalization s x y z).map (withAvail a) := by
  unfold weighJustificationAndFinalization
  avail_frame []

theorem justification :
    processJustificationAndFinalization (withAvail a s) = (processJustificationAndFinalization s).map (withAvail a) := by
  unfold processJustificationAndFinalization processJustificationAndFinalizationAltair
  avail_frame [weigh]

theorem inactivity (altair : .altair ≤ fork) :
    processInactivityUpdates config (withAvail a s) altair = (processInactivityUpdates config s altair).map (withAvail a) := by
  unfold processInactivityUpdates
  avail_frame []

theorem setBalance (i : ValidatorIndex) (b : Gwei) :
    (withAvail a s).setBalance i b = (s.setBalance i b).map (withAvail a) := by
  unfold BeaconState.setBalance
  avail_frame []

theorem increase (i : ValidatorIndex) (b : Gwei) :
    increaseBalance (withAvail a s) i b = (increaseBalance s i b).map (withAvail a) := by
  unfold increaseBalance
  avail_frame [setBalance]

theorem decrease (i : ValidatorIndex) (b : Gwei) :
    decreaseBalance (withAvail a s) i b = (decreaseBalance s i b).map (withAvail a) := by
  unfold decreaseBalance
  avail_frame [setBalance]

theorem deltas (x y : Array Gwei) (i : Nat) :
    applyDeltas x y (withAvail a s) i = (applyDeltas x y s i).map (withAvail a) := by
  unfold applyDeltas
  avail_frame [increase, decrease, ← liftAccessor_map]

theorem allDeltas (x : Array Gwei × Array Gwei) :
    applyAllDeltas (withAvail a s) x = (applyAllDeltas s x).map (withAvail a) :=
  foldlM_map (withAvail a) (deltas a · _ _) _ s

theorem rewards : processRewardsAndPenalties config (withAvail a s) = (processRewardsAndPenalties config s).map (withAvail a) := by
  unfold processRewardsAndPenalties
  avail_frame [allDeltas, foldlM_map (withAvail a) (allDeltas a)]

theorem setValidator (i : ValidatorIndex) (v : Validator) :
    (withAvail a s).setValidator i v = (s.setValidator i v).map (withAvail a) := by
  unfold BeaconState.setValidator
  avail_frame []

theorem setValidatorAt (i : Nat) (v : Validator) :
    (withAvail a s).setValidatorAt i v = (s.setValidatorAt i v).map (withAvail a) := by
  unfold BeaconState.setValidatorAt
  avail_frame []

theorem exitEpoch (electra : .pectra ≤ fork) (b : Gwei) :
    computeExitEpochAndUpdateChurn config (withAvail a s) electra b =
      (computeExitEpochAndUpdateChurn config s electra b).map (fun p => (withAvail a p.1, p.2)) := by
  unfold computeExitEpochAndUpdateChurn
  avail_frame []

theorem exits (b : Gwei) :
    exitEpochAndUpdateChurnAtFork config (withAvail a s) b = (exitEpochAndUpdateChurnAtFork config s b).map (fun p => (withAvail a p.1, p.2)) := by
  unfold exitEpochAndUpdateChurnAtFork
  split
  · exact exitEpoch a s config _ b
  · avail_frame []

theorem initiateExit (i : ValidatorIndex) :
    initiateValidatorExit config (withAvail a s) i = (initiateValidatorExit config s i).map (withAvail a) := by
  unfold initiateValidatorExit
  avail_frame [exits, setValidator]

theorem registryEntry (epoch : Epoch) (i : Nat) :
    updateRegistryEntryElectra config epoch (withAvail a s) i =
      (updateRegistryEntryElectra config epoch s i).map (withAvail a) := by
  unfold updateRegistryEntryElectra
  avail_frame [initiateExit, setValidatorAt]

theorem registryLoop (epoch : Epoch) (xs : List Nat) :
    xs.foldlM (updateRegistryEntryElectra config epoch) (withAvail a s) =
      (xs.foldlM (updateRegistryEntryElectra config epoch) s).map (withAvail a) :=
  foldlM_map (withAvail a) (registryEntry a · config epoch) xs s

theorem registry (electra : .pectra ≤ fork) :
    processRegistryUpdates config (withAvail a s) = (processRegistryUpdates config s).map (withAvail a) := by
  unfold processRegistryUpdates
  simp only [electra, ↓reduceIte]
  avail_frame [registryLoop]

theorem slashingPenalty (perIncrement : Gwei) (i : Nat) :
    applySlashingPenaltyElectra (withAvail a s) perIncrement i =
      (applySlashingPenaltyElectra s perIncrement i).map (withAvail a) := by
  unfold applySlashingPenaltyElectra
  avail_frame [decrease]

theorem slashingLoop (perIncrement : Gwei) (xs : List Nat) :
    xs.foldlM (applySlashingPenaltyElectra · perIncrement ·) (withAvail a s) =
      (xs.foldlM (applySlashingPenaltyElectra · perIncrement ·) s).map (withAvail a) :=
  foldlM_map (withAvail a) (slashingPenalty a · perIncrement) xs s

theorem slashings (electra : .pectra ≤ fork) :
    processSlashings (withAvail a s) = (processSlashings s).map (withAvail a) := by
  unfold processSlashings
  simp only [electra, ↓reduceIte]
  avail_frame [slashingLoop]

theorem eth1Reset (before : fork < .hegota) :
    processEth1DataReset before (withAvail a s) = (processEth1DataReset before s).map (withAvail a) := by
  unfold processEth1DataReset
  avail_frame []

theorem addValidator (altair : .altair ≤ fork) (key : Cryptography.Bls.BLSPubkey) (credentials : Bytes32) (amount : Gwei) :
    addValidatorToRegistry (withAvail a s) key credentials amount =
      (addValidatorToRegistry s key credentials amount).map (withAvail a) := by
  have run : ∀ t : BeaconState Preset.mainnet fork, addValidatorToRegistry t key credentials amount =
      addValidatorToRegistryAltair t altair key credentials amount := fun t => dite_eq_left altair
  rw [run, run]
  unfold addValidatorToRegistryAltair
  refine Eq.trans (congrArg liftAccessor ?_) (liftAccessor_map (withAvail a) _)
  avail_frame []

theorem deposit (altair : .altair ≤ fork) (d : PendingDeposit) :
    applyPendingDeposit config checks (withAvail a s) d = (applyPendingDeposit config checks s d).map (withAvail a) := by
  unfold applyPendingDeposit
  have same : (withAvail a s).validators = s.validators := rfl
  rw [same]
  cases s.validators.data.findIdx? (·.pubkey == d.pubkey) with
  | none => avail_frame [addValidator a _ altair]
  | some i =>
    refine Eq.trans (congrArg liftAccessor ?_) (liftAccessor_map (withAvail a) _)
    avail_frame [increase]

/-- A pass over the pending deposits, with another availability. -/
def passWith {n : Nat} {postponed : Array PendingDeposit}
    (p : { pass : PendingDepositsPass Preset.mainnet fork // pass.rest.length + pass.postponed.size ≤ n + postponed.size }) :
    { pass : PendingDepositsPass Preset.mainnet fork // pass.rest.length + pass.postponed.size ≤ n + postponed.size } :=
  ⟨{ p.1 with state := withAvail a p.1.state }, p.2⟩

theorem pass (altair : .altair ≤ fork) (stop : PendingDeposit → Bool) (nextEpoch : Epoch) (available processed : Gwei)
    (count : Nat) (postponed : Array PendingDeposit) (deposits : List PendingDeposit) :
    passPendingDeposits config checks stop nextEpoch available (withAvail a s) processed count postponed deposits =
      (passPendingDeposits config checks stop nextEpoch available s processed count postponed deposits).map (passWith a) := by
  induction deposits generalizing s processed count postponed with
  | nil => rfl
  | cons d rest ih =>
    unfold passPendingDeposits
    avail_frame [deposit a _ config checks altair, ih]

theorem deposits (electra : .pectra ≤ fork) :
    processPendingDeposits config checks (withAvail a s) electra =
      (processPendingDeposits config checks s electra).map (withAvail a) := by
  unfold processPendingDeposits
  avail_frame [pass a _ config checks (Nat.le_trans (by decide) electra)]

theorem consolidationPass (nextEpoch : Epoch) (xs : List PendingConsolidation) :
    passPendingConsolidations nextEpoch (withAvail a s) xs =
      (passPendingConsolidations nextEpoch s xs).map (fun p => (withAvail a p.1, p.2)) := by
  induction xs generalizing s with
  | nil => rfl
  | cons x rest ih =>
    unfold passPendingConsolidations
    avail_frame [increase, decrease, ih]

theorem consolidations (electra : .pectra ≤ fork) :
    processPendingConsolidations (withAvail a s) electra = (processPendingConsolidations s electra).map (withAvail a) := by
  unfold processPendingConsolidations
  avail_frame [consolidationPass]

theorem pendingBalances :
    processPendingBalances config checks (withAvail a s) = (processPendingBalances config checks s).map (withAvail a) := by
  unfold processPendingBalances
  avail_frame [deposits, consolidations]

theorem builderPayments (gloas : .glamsterdam ≤ fork) :
    processBuilderPendingPayments (withAvail a s) gloas = (processBuilderPendingPayments s gloas).map (withAvail a) := by
  unfold processBuilderPendingPayments
  avail_frame []

theorem effectiveBalance (i : Nat) :
    updateEffectiveBalance (withAvail a s) i = (updateEffectiveBalance s i).map (withAvail a) := by
  unfold updateEffectiveBalance
  avail_frame [setValidatorAt]

theorem effectiveBalances :
    processEffectiveBalanceUpdates (withAvail a s) = (processEffectiveBalanceUpdates s).map (withAvail a) :=
  foldlM_map (withAvail a) (effectiveBalance a) _ s

theorem slashingsReset : processSlashingsReset (withAvail a s) = (processSlashingsReset s).map (withAvail a) := by
  unfold processSlashingsReset
  avail_frame []

theorem randaoReset : processRandaoMixesReset (withAvail a s) = (processRandaoMixesReset s).map (withAvail a) := by
  unfold processRandaoMixesReset
  avail_frame []

theorem summaries (capella : .shapella ≤ fork) :
    processHistoricalSummariesUpdate (withAvail a s) capella =
      (processHistoricalSummariesUpdate s capella).map (withAvail a) := by
  unfold processHistoricalSummariesUpdate
  avail_frame []

theorem syncCommittees (altair : .altair ≤ fork) :
    processSyncCommitteeUpdates (withAvail a s) altair = (processSyncCommitteeUpdates s altair).map (withAvail a) := by
  unfold processSyncCommitteeUpdates
  avail_frame []

theorem lookahead (fulu : .fusaka ≤ fork) :
    processProposerLookahead (withAvail a s) fulu = (processProposerLookahead s fulu).map (withAvail a) := by
  unfold processProposerLookahead
  avail_frame []

theorem window (gloas : .glamsterdam ≤ fork) :
    processPtcWindow (withAvail a s) gloas = (processPtcWindow s gloas).map (withAvail a) := by
  unfold processPtcWindow
  avail_frame []

/-- The epoch transition of Gloas keeps the availability of the payloads, and does not read it. -/
theorem epoch (gloas : .glamsterdam ≤ fork) :
    processEpoch config checks (withAvail a s) = (processEpoch config checks s).map (withAvail a) := by
  have altair : .altair ≤ fork := Nat.le_trans (by decide) gloas
  have electra : .pectra ≤ fork := Nat.le_trans (by decide) gloas
  have capella : .shapella ≤ fork := Nat.le_trans (by decide) gloas
  have fulu : .fusaka ≤ fork := Nat.le_trans (by decide) gloas
  have flags : ∀ t : BeaconState Preset.mainnet fork,
      processParticipationFlagUpdates (withAvail a t) altair = withAvail a (processParticipationFlagUpdates t altair) :=
    fun _ => rfl
  unfold processEpoch processEpochAltair
  by_cases before : fork < .hegota
  all_goals
    simp only [altair, capella, fulu, gloas, before, ↓reduceDIte, map_bind_except, bind_map_except, liftAccessor_map,
      justification, inactivity, rewards, registry a _ config electra, slashings a _ electra, eth1Reset, pendingBalances,
      builderPayments, effectiveBalances, slashingsReset, randaoReset, summaries, flags, syncCommittees, lookahead,
      window, pure_bind]

end LeanLh.Refines.Availability
