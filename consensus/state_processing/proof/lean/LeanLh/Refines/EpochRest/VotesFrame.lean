module

public import LeanLh.Spec.HeaderFrame
public import LeanLh.Refines.EpochRest.Resets

/-!
# The passes over the queues do not read the votes on the deposit contract

The spec resets the votes before the pending deposits, and Lighthouse after them. Each theorem here states that a pass
commutes with a change of the votes.
-/

@[expose] public section

namespace LeanLh.Refines.EpochRest

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.Spec

variable {fork : Fork} {config : Config} {checks : SignatureChecks}

/-- The state `s` with the votes of the state `votes`. -/
def withVotes (votes s : BeaconState Preset.mainnet fork) : BeaconState Preset.mainnet fork :=
  { s with eth1DataVotes := votes.eth1DataVotes }

variable (votes s : BeaconState Preset.mainnet fork)

theorem setBalance_votes (i : ValidatorIndex) (b : Gwei) :
    (withVotes votes s).setBalance i b = (s.setBalance i b).map (withVotes votes) := by
  unfold BeaconState.setBalance
  header_frame []

theorem increaseBalance_votes (i : ValidatorIndex) (b : Gwei) :
    increaseBalance (withVotes votes s) i b = (increaseBalance s i b).map (withVotes votes) := by
  unfold increaseBalance
  header_frame [setBalance_votes]

theorem decreaseBalance_votes (i : ValidatorIndex) (b : Gwei) :
    decreaseBalance (withVotes votes s) i b = (decreaseBalance s i b).map (withVotes votes) := by
  unfold decreaseBalance
  header_frame [setBalance_votes]

theorem setValidatorAt_votes (i : Nat) (x : Validator) :
    (withVotes votes s).setValidatorAt i x = (s.setValidatorAt i x).map (withVotes votes) := by
  unfold BeaconState.setValidatorAt
  header_frame []

theorem updateEffectiveBalance_votes (i : Nat) :
    updateEffectiveBalance (withVotes votes s) i = (updateEffectiveBalance s i).map (withVotes votes) := by
  have validator : getValidatorAt (withVotes votes s) i = getValidatorAt s i := rfl
  have balance : getBalanceAt (withVotes votes s) i = getBalanceAt s i := rfl
  simp only [updateEffectiveBalance, validator, balance, setValidatorAt_votes, map_bind_except, liftAccessor_map]

theorem foldlM_votes {α ε : Type} (step : BeaconState Preset.mainnet fork → α → Except ε (BeaconState Preset.mainnet fork))
    (frame : ∀ s a, step (withVotes votes s) a = (step s a).map (withVotes votes)) (xs : List α) :
    ∀ s, xs.foldlM step (withVotes votes s) = (xs.foldlM step s).map (withVotes votes) := by
  induction xs with
  | nil => intro s; rfl
  | cons a xs ih =>
    intro s
    rw [List.foldlM_cons, List.foldlM_cons, frame]
    cases step s a with
    | error _ => rfl
    | ok next => exact ih next

theorem processEffectiveBalanceUpdates_votes :
    processEffectiveBalanceUpdates (withVotes votes s) = (processEffectiveBalanceUpdates s).map (withVotes votes) :=
  foldlM_votes votes _ (updateEffectiveBalance_votes votes) _ s

theorem processBuilderPendingPayments_votes (gloas : .glamsterdam ≤ fork) :
    processBuilderPendingPayments (withVotes votes s) gloas = (processBuilderPendingPayments s gloas).map (withVotes votes) := by
  unfold processBuilderPendingPayments
  header_frame []

theorem passPendingConsolidations_votes (next : Epoch) (queue : List PendingConsolidation) :
    ∀ s, passPendingConsolidations next (withVotes votes s) queue =
      (passPendingConsolidations next s queue).map fun p => (withVotes votes p.1, p.2) := by
  induction queue with
  | nil => intro s; rfl
  | cons c rest ih =>
    intro s
    unfold passPendingConsolidations
    header_frame [decreaseBalance_votes, increaseBalance_votes, ih]

theorem processPendingConsolidations_votes (electra : .pectra ≤ fork) :
    processPendingConsolidations (withVotes votes s) electra = (processPendingConsolidations s electra).map (withVotes votes) := by
  unfold processPendingConsolidations
  header_frame [passPendingConsolidations_votes]

theorem addValidatorToRegistry_votes (altair : .altair ≤ fork) (key : _) (credentials : Bytes32) (amount : Gwei) :
    addValidatorToRegistry (withVotes votes s) key credentials amount =
      (addValidatorToRegistry s key credentials amount).map (withVotes votes) := by
  simp only [addValidatorToRegistry, altair, ↓reduceDIte]
  unfold addValidatorToRegistryAltair
  rw [← liftAccessor_map]
  header_frame []

theorem applyPendingDeposit_votes (altair : .altair ≤ fork) (d : PendingDeposit) :
    applyPendingDeposit config checks (withVotes votes s) d = (applyPendingDeposit config checks s d).map (withVotes votes) := by
  have validators : (withVotes votes s).validators = s.validators := rfl
  unfold applyPendingDeposit
  rw [validators]
  cases s.validators.data.findIdx? (·.pubkey == d.pubkey) with
  | none => header_frame [addValidatorToRegistry_votes votes s altair]
  | some i =>
    dsimp only
    rw [← liftAccessor_map]
    header_frame [increaseBalance_votes]

def passVotes (p : PendingDepositsPass Preset.mainnet fork) : PendingDepositsPass Preset.mainnet fork :=
  { p with state := withVotes votes p.state }

/-- The pass over the deposits. -/
theorem passPendingDeposits_votes (altair : .altair ≤ fork) (stop : PendingDeposit → Bool) (next : Epoch) (available : Gwei)
    (queue : List PendingDeposit) : ∀ s processed count postponed,
    (passPendingDeposits config checks stop next available (withVotes votes s) processed count postponed queue).map
        (fun p => p.1) =
      (passPendingDeposits config checks stop next available s processed count postponed queue).map
        fun p => passVotes votes p.1 := by
  induction queue with
  | nil => intro s processed count postponed; rfl
  | cons d rest ih =>
    intro s processed count postponed
    have status : depositTargetStatus (withVotes votes s) next d.pubkey = depositTargetStatus s next d.pubkey := rfl
    unfold passPendingDeposits
    by_cases ends : (stop d || decide (Preset.mainnet.MAX_PENDING_DEPOSITS_PER_EPOCH.toNat ≤ count)) = true
    · simp only [ends, ↓reduceIte]; rfl
    simp only [ends, Bool.false_eq_true, ↓reduceIte, status, applyPendingDeposit_votes votes _ altair]
    cases liftAccessor (depositTargetStatus s next d.pubkey) with
    | error _ => rfl
    | ok flags =>
      obtain ⟨exited, withdrawn⟩ := flags
      simp only [bind, Except.bind]
      cases withdrawn with
      | true =>
        simp only [↓reduceIte]
        cases applyPendingDeposit config checks s d with
        | error _ => rfl
        | ok after =>
          simp only [Except.map]
          have same := ih after processed (count + 1) postponed
          revert same
          generalize passPendingDeposits config checks stop next available (withVotes votes after) _ _ _ rest = x
          generalize passPendingDeposits config checks stop next available after _ _ _ rest = y
          intro same
          cases x <;> cases y <;> exact same
      | false =>
        cases exited with
        | true =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          have same := ih s processed (count + 1) (postponed.push d)
          revert same
          generalize passPendingDeposits config checks stop next available (withVotes votes s) _ _ _ rest = x
          generalize passPendingDeposits config checks stop next available s _ _ _ rest = y
          intro same
          cases x <;> cases y <;> exact same
        | false =>
          simp only [Bool.false_eq_true, ↓reduceIte]
          cases liftAccessor (liftArith (addChecked processed d.amount)) with
          | error _ => rfl
          | ok total =>
            dsimp only
            by_cases more : available < total
            · simp only [more, ↓reduceIte]; rfl
            simp only [more, ↓reduceIte]
            cases applyPendingDeposit config checks s d with
            | error _ => rfl
            | ok after =>
              simp only [Except.map]
              have same := ih after total (count + 1) postponed
              revert same
              generalize passPendingDeposits config checks stop next available (withVotes votes after) _ _ _ rest = x
              generalize passPendingDeposits config checks stop next available after _ _ _ rest = y
              intro same
              cases x <;> cases y <;> exact same

theorem processPendingDeposits_votes (electra : .pectra ≤ fork) :
    processPendingDeposits config checks (withVotes votes s) electra =
      (processPendingDeposits config checks s electra).map (withVotes votes) := by
  have altair : Fork.altair ≤ fork := Nat.le_trans (by decide) electra
  have epoch : getCurrentEpoch (withVotes votes s) = getCurrentEpoch s := rfl
  have churn : depositChurnLimitAtFork config (withVotes votes s) = depositChurnLimitAtFork config s := rfl
  have carried : (withVotes votes s).depositBalanceToConsume = s.depositBalanceToConsume := rfl
  have finalized : (withVotes votes s).finalizedCheckpoint = s.finalizedCheckpoint := rfl
  have waits : depositWaits (withVotes votes s) = depositWaits s := rfl
  unfold processPendingDeposits
  simp only [map_bind_except, epoch, churn, carried, finalized, waits]
  congr 1; funext next
  congr 1; funext limit
  congr 1; funext available
  congr 1; funext slot
  have pass : (passPendingDeposits config checks (depositWaits s slot) next available (withVotes votes s) 0 0 #[]
      ((withVotes votes s).pendingDeposits electra).data.toList).map (fun p => p.1) = _ :=
    passPendingDeposits_votes votes altair (depositWaits s slot) next available (s.pendingDeposits electra).data.toList
      s 0 0 #[]
  revert pass
  cases passPendingDeposits config checks (depositWaits s slot) next available (withVotes votes s) 0 0 #[]
      ((withVotes votes s).pendingDeposits electra).data.toList with
  | error _ =>
    cases passPendingDeposits config checks (depositWaits s slot) next available s 0 0 #[]
        (s.pendingDeposits electra).data.toList with
    | error _ => intro same; obtain rfl := Except.error.inj same; rfl
    | ok _ => intro same; cases same
  | ok p =>
    cases passPendingDeposits config checks (depositWaits s slot) next available s 0 0 #[]
        (s.pendingDeposits electra).data.toList with
    | error _ => intro same; cases same
    | ok q =>
      intro same
      obtain ⟨p, inside⟩ := p
      obtain rfl : p = passVotes votes q.1 := Except.ok.inj same
      show (if q.1.churnReached = true then _ else _) = Except.map _ (if q.1.churnReached = true then _ else _)
      split
      · show (liftAccessor (liftArith (subChecked available q.1.processed)) >>= _) = Except.map _ (_ >>= _)
        cases liftAccessor (liftArith (subChecked available q.1.processed)) <;> rfl
      · rfl

end LeanLh.Refines.EpochRest
