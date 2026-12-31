module

public import LeanLh.Refines.EpochQueues.Plan

/-!
# `processPendingDeposits` follows the plan

The spec takes the deposits one at a time. Lighthouse adds all the credits to existing validators
first, then handles the deposits to new keys in order. Both give the same state, because a credit to
an existing validator commutes with every other deposit.
-/

@[expose] public section

namespace LeanLh.Refines

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open Cryptography.Bls
open Serialization.Ssz (ForkList)

variable {preset : Preset} {fork : Base.Fork} {config : Config} {checks : SignatureChecks}

/-! ## Credits to many validators at once -/

/-- A list of balances with an amount added to each. -/
def creditList {switch : Base.Fork} {limit : Nat} {later : Option Nat} (credits : Nat → Nat)
    (balances : ForkList switch fork Gwei limit later) : ForkList switch fork Gwei limit later :=
  ⟨balances.data.mapIdx fun i b => b + (credits i).toUInt64,
    by simpa using balances.bound⟩

/-- The state with an amount added to each balance. -/
def creditAll (credits : Nat → Nat) (state : BeaconState preset fork) : BeaconState preset fork :=
  { state with balances := creditList credits state.balances }

/-- An amount for one index. -/
def creditOne (index amount : Nat) : Nat → Nat := fun i => if i = index then amount else 0

theorem creditAll_zero (state : BeaconState preset fork) :
    creditAll (fun _ => 0) state = state := by
  have same : creditList (fun _ => 0) state.balances = state.balances := by
    unfold creditList
    congr 1
    apply Array.ext <;> simp
  unfold creditAll
  rw [same]

/-- Credits add up, in any order. -/
theorem creditAll_creditAll (first second : Nat → Nat) (state : BeaconState preset fork) :
    creditAll second (creditAll first state) = creditAll (fun i => first i + second i) state := by
  have same : creditList second (creditList first state.balances) =
      creditList (fun i => first i + second i) state.balances := by
    unfold creditList
    congr 1
    apply Array.ext
    · simp
    · intro i _ _
      simp [UInt64.add_assoc]
  unfold creditAll
  simp only [same]

theorem creditAll_comm (first second : Nat → Nat) (state : BeaconState preset fork) :
    creditAll second (creditAll first state) = creditAll first (creditAll second state) := by
  rw [creditAll_creditAll, creditAll_creditAll]
  congr 1
  funext i
  exact Nat.add_comm _ _

theorem creditAll_balances_size (credits : Nat → Nat) (state : BeaconState preset fork) :
    (creditAll credits state).balances.data.size = state.balances.data.size := by
  simp [creditAll, creditList]

/-- A checked increase that fits is a credit. -/
theorem increaseBalance_eq_creditAll (state : BeaconState preset fork) {index : Nat}
    {amount : Gwei} (small : index < 2 ^ 64) (inside : index < state.balances.data.size)
    (fits : (state.balances.data.getD index 0).toNat + amount.toNat < 2 ^ 64) :
    increaseBalance state index.toUInt64 amount =
      .ok (creditAll (creditOne index amount.toNat) state) := by
  have position : index.toUInt64.toNat = index := by simp; omega
  have read : state.balances.data.getD index 0 = state.balances.data[index] := by
    simp [Array.getD, inside]
  rw [read] at fits
  refine increaseBalance_eq_ok_iff.mpr ⟨by rw [position]; exact inside, ?_, ?_⟩
  · simpa only [position] using fits
  · have same : creditList (creditOne index amount.toNat) state.balances =
        ⟨state.balances.data.set index (state.balances.data[index] + amount) inside, by
          simpa using state.balances.bound⟩ := by
      unfold creditList
      congr 1
      apply Array.ext
      · simp
      · intro i _ _
        by_cases hit : index = i
        · subst hit; simp [creditOne]
        · simp [creditOne, hit, Ne.symm hit, Array.getElem_set]
    unfold creditAll
    rw [same]
    simp only [position]
    rfl

/-! ## A credit commutes with a deposit to another validator -/

theorem setOrAppendList_credit {switch : Base.Fork} {limit : Nat} {later : Option Nat} {credits : Nat → Nat}
    (balances : ForkList switch fork Gwei limit later) {index : UInt64} (value : Gwei)
    (other : credits index.toNat = 0) :
    setOrAppendList (creditList credits balances) index value =
      (setOrAppendList balances index value).map (creditList credits) := by
  have size : (creditList credits balances).data.size = balances.data.size := by simp [creditList]
  unfold setOrAppendList appendWithinLimit
  simp only [size]
  split
  · next last =>
    split
    · simp only [Except.map]
      congr 1
      unfold creditList
      congr 1
      rw [last] at other
      simp [Array.mapIdx_push, other]
    · rfl
  · split
    · simp only [Except.map]
      congr 1
      unfold creditList
      congr 1
      apply Array.ext
      · simp
      · intro i _ _
        by_cases hit : index.toNat = i
        · subst hit; simp [other]
        · simp [hit, Array.getElem_set]
    · rfl

theorem increaseBalance_credit {credits : Nat → Nat} (state : BeaconState preset fork)
    {index : ValidatorIndex} (amount : Gwei) (other : credits index.toNat = 0) :
    increaseBalance (creditAll credits state) index amount =
      (increaseBalance state index amount).map (creditAll credits) := by
  by_cases inside : index.toNat < state.balances.data.size
  · have read : (creditAll credits state).balances.data[index.toNat]? =
        some state.balances.data[index.toNat] := by
      simp [creditAll, creditList, inside, other]
    unfold increaseBalance getBalance
    simp only [read, Array.getElem?_eq_getElem inside, bind, Except.bind]
    cases liftArith (addChecked state.balances.data[index.toNat] amount) with
    | error _ => rfl
    | ok balance =>
      simp only [BeaconState.setBalance, creditAll_balances_size, inside, dite_eq_left, Except.map]
      congr 1
      have same : (⟨(creditList credits state.balances).data.set index.toNat balance
            (by simpa [creditList] using inside), by
              simpa [creditList] using state.balances.bound⟩ : Balances preset fork) =
          creditList credits ⟨state.balances.data.set index.toNat balance inside, by
            simpa using state.balances.bound⟩ := by
        unfold creditList
        congr 1
        apply Array.ext
        · simp
        · intro i _ _
          by_cases hit : index.toNat = i
          · subst hit; simp [other]
          · simp [hit, Array.getElem_set]
      unfold creditAll BeaconState.putBalance
      simp only
      rw [same]
  · have outside : (creditAll credits state).balances.data[index.toNat]? = none := by
      simp [creditAll, creditList]; omega
    unfold increaseBalance getBalance
    rw [outside, Array.getElem?_eq_none (by omega)]
    rfl

theorem addValidatorToRegistry_credit {credits : Nat → Nat} (state : BeaconState preset fork)
    (altair : .altair ≤ fork) (key : BLSPubkey) (credentials : Bytes32) (amount : Gwei)
    (other : credits state.validators.data.size = 0) :
    addValidatorToRegistry (creditAll credits state) key credentials amount =
      (addValidatorToRegistry state key credentials amount).map (creditAll credits) := by
  unfold addValidatorToRegistry
  simp only [altair, dite_eq_left]
  unfold addValidatorToRegistryAltair
  have count : getIndexForNewValidator (creditAll credits state) = getIndexForNewValidator state :=
    rfl
  rw [count]
  cases found : getIndexForNewValidator state with
  | error _ => rfl
  | ok index =>
    have last := (getIndexForNewValidator_ok_iff.mp found).2
    have commute := setOrAppendList_credit (credits := credits) state.balances (index := index)
      amount (by rw [last]; exact other)
    have balances : (creditAll credits state).balances = creditList credits state.balances := rfl
    have validators : (creditAll credits state).validators = state.validators := rfl
    simp only [bind, Except.bind, balances, commute, validators]
    cases liftArith (getValidatorFromDeposit preset fork key credentials amount) with
    | error _ => rfl
    | ok validator =>
    simp only
    cases setOrAppendRooted state.validators index validator with
    | error _ => rfl
    | ok _ =>
      cases setOrAppendList state.balances index amount with
      | error _ => rfl
      | ok _ =>
        simp only [Except.map]
        have previous : (creditAll credits state).previousEpochParticipation =
          state.previousEpochParticipation := rfl
        have current : (creditAll credits state).currentEpochParticipation =
          state.currentEpochParticipation := rfl
        have scores : (creditAll credits state).inactivityScores = state.inactivityScores := rfl
        rw [previous, current, scores]
        cases setOrAppendList (state.previousEpochParticipation altair) index 0 with
        | error _ => rfl
        | ok _ =>
          cases setOrAppendList (state.currentEpochParticipation altair) index 0 with
          | error _ => rfl
          | ok _ =>
            cases setOrAppendList (state.inactivityScores altair) index 0 with
            | error _ => rfl
            | ok _ => rfl

/-- Credits to the first `size` validators commute with a deposit to a later one or a new key. -/
theorem applyPendingDeposit_credit {credits : Nat → Nat} (state : BeaconState preset fork)
    (altair : .altair ≤ fork) (deposit : PendingDeposit) {size : Nat}
    (outside : ∀ i, size ≤ i → credits i = 0) (grown : size ≤ state.validators.data.size)
    (later : ∀ i, state.validators.data.findIdx? (·.pubkey == deposit.pubkey) = some i → size ≤ i) :
    applyPendingDeposit config checks (creditAll credits state) deposit =
      (applyPendingDeposit config checks state deposit).map (creditAll credits) := by
  unfold applyPendingDeposit
  have validators : (creditAll credits state).validators = state.validators := rfl
  rw [validators]
  cases found : state.validators.data.findIdx? (·.pubkey == deposit.pubkey) with
  | none =>
    simp only
    cases isValidDepositSignature config checks deposit.pubkey deposit.withdrawalCredentials
      deposit.amount deposit.signature with
    | error _ => rfl
    | ok valid =>
      cases valid with
      | false => rfl
      | true => exact addValidatorToRegistry_credit state altair _ _ _ (outside _ grown)
  | some position =>
    simp only
    cases converted : ofNatChecked position with
    | error _ => rfl
    | ok index =>
      have value : index.toNat = position := (ofNatChecked_ok_iff.mp converted).2
      have commute := increaseBalance_credit (credits := credits) state (index := index)
        deposit.amount (outside _ (by rw [value]; exact later _ found))
      simp only [liftArith, Except.mapError, bind, Except.bind, commute]
      cases increaseBalance state index deposit.amount <;> rfl

/-! ## The new queue may be written before the deposits to new keys

Lighthouse writes the queue and the churn first. A deposit reads neither of them. -/

/-- The state with a new queue and a new churn that carries over. -/
def withQueue (queue : .pectra ≤ fork → PendingDeposits preset fork)
    (carried : .pectra ≤ fork → Gwei) (state : BeaconState preset fork) : BeaconState preset fork :=
  { state with pendingDeposits := queue, depositBalanceToConsume := carried }

theorem applyPendingDeposit_withQueue (queue : .pectra ≤ fork → PendingDeposits preset fork)
    (carried : .pectra ≤ fork → Gwei) (state : BeaconState preset fork) (altair : .altair ≤ fork)
    (deposit : PendingDeposit) :
    applyPendingDeposit config checks (withQueue queue carried state) deposit =
      (applyPendingDeposit config checks state deposit).map (withQueue queue carried) := by
  unfold applyPendingDeposit
  have validators : (withQueue queue carried state).validators = state.validators := rfl
  have balances : (withQueue queue carried state).balances = state.balances := rfl
  rw [validators]
  cases state.validators.data.findIdx? (·.pubkey == deposit.pubkey) with
  | none =>
    simp only
    cases isValidDepositSignature config checks deposit.pubkey deposit.withdrawalCredentials
      deposit.amount deposit.signature with
    | error _ => rfl
    | ok valid =>
      cases valid with
      | false => rfl
      | true =>
        simp only [bind, Except.bind, ite_true, addValidatorToRegistry, altair, dite_eq_left,
          addValidatorToRegistryAltair]
        have count : getIndexForNewValidator (withQueue queue carried state) =
          getIndexForNewValidator state := rfl
        have previous : (withQueue queue carried state).previousEpochParticipation =
          state.previousEpochParticipation := rfl
        have current : (withQueue queue carried state).currentEpochParticipation =
          state.currentEpochParticipation := rfl
        have scores : (withQueue queue carried state).inactivityScores =
          state.inactivityScores := rfl
        rw [count, validators, balances, previous, current, scores]
        cases getIndexForNewValidator state with
        | error _ => rfl
        | ok index =>
          simp only
          cases liftArith (getValidatorFromDeposit preset fork deposit.pubkey deposit.withdrawalCredentials
            deposit.amount) with
          | error _ => rfl
          | ok validator =>
          simp only
          cases setOrAppendRooted state.validators index validator with
          | error _ => rfl
          | ok _ =>
            simp only
            cases setOrAppendList state.balances index deposit.amount with
            | error _ => rfl
            | ok _ =>
              simp only
              cases setOrAppendList (state.previousEpochParticipation altair) index 0 with
              | error _ => rfl
              | ok _ =>
                simp only
                cases setOrAppendList (state.currentEpochParticipation altair) index 0 with
                | error _ => rfl
                | ok _ =>
                  simp only
                  cases setOrAppendList (state.inactivityScores altair) index 0 <;> rfl
  | some position =>
    simp only
    cases ofNatChecked position with
    | error _ => rfl
    | ok index =>
      simp only [liftArith, Except.mapError, bind, Except.bind, increaseBalance, getBalance,
        BeaconState.setBalance, balances]
      cases state.balances.data[index.toNat]? with
      | none => rfl
      | some balance =>
        simp only
        cases addChecked balance deposit.amount with
        | error _ => rfl
        | ok _ => simp only; split <;> rfl

theorem foldlM_applyPendingDeposit_withQueue
    (queue : .pectra ≤ fork → PendingDeposits preset fork) (carried : .pectra ≤ fork → Gwei)
    (altair : .altair ≤ fork) (deposits : List PendingDeposit) :
    ∀ state : BeaconState preset fork,
      deposits.foldlM (applyPendingDeposit config checks) (withQueue queue carried state) =
        (deposits.foldlM (applyPendingDeposit config checks) state).map
          (withQueue queue carried) := by
  induction deposits with
  | nil => intro _; rfl
  | cons d rest ih =>
    intro state
    rw [List.foldlM_cons, List.foldlM_cons,
      applyPendingDeposit_withQueue queue carried state altair]
    cases applyPendingDeposit config checks state d with
    | error _ => rfl
    | ok next => exact ih next

/-! ## The registry during the pass -/

/-- The first `size` validators stay as the targets describe them, and every other validator has a
key without a target. This holds at the start of the pass and after each deposit. -/
structure Sees (target : BLSPubkey → Option DepositTarget) (size : Nat) (nextEpoch : Epoch)
    (state : BeaconState preset fork) : Prop where
  small : size < 2 ^ 64
  inside : ∀ key t, target key = some t → t.index < size
  validators : size ≤ state.validators.data.size
  balances : size ≤ state.balances.data.size
  known : ∀ key t, target key = some t →
    state.validators.data.findIdx? (·.pubkey == key) = some t.index
  fresh : ∀ key i, target key = none →
    state.validators.data.findIdx? (·.pubkey == key) = some i → size ≤ i
  status : ∀ key, depositTargetStatus state nextEpoch key = .ok (match target key with
    | some t => (t.exits, t.withdrawn)
    | none => (false, false))

variable {target : BLSPubkey → Option DepositTarget} {size : Nat} {nextEpoch : Epoch}
  {state after : BeaconState preset fork}

theorem setOrAppendList_size_le {switch : Base.Fork} {α : Type} {limit : Nat} {later : Option Nat}
    {list next : ForkList switch fork α limit later} {index : UInt64} {value : α}
    (ok : setOrAppendList list index value = .ok next) : list.data.size ≤ next.data.size := by
  unfold setOrAppendList appendWithinLimit at ok
  split at ok
  · split at ok <;> cases ok
    simp
  · split at ok <;> cases ok
    simp

theorem addValidatorToRegistry_balances_size_le {key : BLSPubkey} {credentials : Bytes32}
    {amount : Gwei} (ok : addValidatorToRegistry state key credentials amount = .ok after) :
    state.balances.data.size ≤ after.balances.data.size := by
  unfold addValidatorToRegistry at ok
  split at ok
  · simp only [addValidatorToRegistryAltair, liftAccessor_ok, bind_ok_iff, pure, Except.pure,
      Except.ok.injEq] at ok
    obtain ⟨_, _, _, _, _, _, _, balancesOk, _, _, _, _, _, _, rfl⟩ := ok
    exact setOrAppendList_size_le balancesOk
  · obtain ⟨_, -, ok⟩ := bind_ok_iff.mp ok
    split at ok <;> cases ok
    simp

/-- A deposit keeps what the targets describe. -/
theorem Sees.step (sees : Sees target size nextEpoch state) {deposit : PendingDeposit}
    (ok : applyPendingDeposit config checks state deposit = .ok after) :
    Sees target size nextEpoch after := by
  have status := depositTargetStatus_applyPendingDeposit ok
  rcases applyPendingDeposit_cases ok with rfl | ⟨_, raised⟩ | ⟨_, added⟩
  · exact sees
  · have same := increaseBalance_validators raised
    exact ⟨sees.small, sees.inside, by rw [same]; exact sees.validators,
      by rw [(sameSizes_increaseBalance raised).2]; exact sees.balances,
      by rw [same]; exact sees.known, by rw [same]; exact sees.fresh,
      by rw [status]; exact sees.status⟩
  · have pushed := addValidatorToRegistry_validators_eq_push added
    refine ⟨sees.small, sees.inside, ?_, ?_, ?_, ?_, by rw [status]; exact sees.status⟩
    · rw [pushed, Array.size_push]
      exact Nat.le_succ_of_le sees.validators
    · exact Nat.le_trans sees.balances (addValidatorToRegistry_balances_size_le added)
    · intro key t read
      rw [pushed, Array.findIdx?_push, sees.known key t read]
      rfl
    · intro key i read found
      rw [pushed, Array.findIdx?_push] at found
      cases before : state.validators.data.findIdx? (·.pubkey == key) with
      | some j =>
        rw [before] at found
        obtain rfl : j = i := by simpa using found
        exact sees.fresh key _ read before
      | none =>
        rw [before] at found
        have := sees.validators
        simp only [Option.none_or] at found
        split at found
        · simp at found; omega
        · cases found

/-- Deposits to new keys commute with the credits to all validators of the registry. -/
theorem foldlM_applyPendingDeposit_credit {credits : Nat → Nat} (altair : .altair ≤ fork)
    (outside : ∀ i, size ≤ i → credits i = 0) (deposits : List PendingDeposit) :
    ∀ state : BeaconState preset fork, Sees target size nextEpoch state →
      (∀ d ∈ deposits, target d.pubkey = none) →
      deposits.foldlM (applyPendingDeposit config checks) (creditAll credits state) =
        (deposits.foldlM (applyPendingDeposit config checks) state).map (creditAll credits) := by
  induction deposits with
  | nil => intro _ _ _; rfl
  | cons d rest ih =>
    intro state sees new
    rw [List.foldlM_cons, List.foldlM_cons, applyPendingDeposit_credit state altair d outside
      sees.validators fun i => sees.fresh _ i (new d List.mem_cons_self)]
    cases ok : applyPendingDeposit config checks state d with
    | error _ => rfl
    | ok next => exact ih next (sees.step ok) fun x member => new x (List.mem_cons_of_mem _ member)

/-! ## One step of the pass -/

/-- The result of a pass, without the bound on its length. -/
abbrev passResult (config : Config) (checks : SignatureChecks) (waits : PendingDeposit → Bool)
    (nextEpoch : Epoch) (available : Gwei) (state : BeaconState preset fork) (processed : Gwei)
    (count : Nat) (postponed : Array PendingDeposit) (deposits : List PendingDeposit) :
    Except TransitionError (PendingDepositsPass preset fork) :=
  (passPendingDeposits config checks waits nextEpoch available state processed count postponed
    deposits).map Subtype.val

variable {waits : PendingDeposit → Bool} {available processed : Gwei} {count : Nat}
  {postponed : Array PendingDeposit} {deposit : PendingDeposit} {rest : List PendingDeposit}

theorem pass_waits
    (stop : (waits deposit || preset.MAX_PENDING_DEPOSITS_PER_EPOCH.toNat ≤ count) = true) :
    passResult config checks waits nextEpoch available state processed count postponed
      (deposit :: rest) = .ok ⟨state, deposit :: rest, postponed, processed, false⟩ := by
  unfold passResult passPendingDeposits
  rw [ite_eq_left stop]
  rfl

theorem pass_withdrawn {exits : Bool}
    (go : (waits deposit || preset.MAX_PENDING_DEPOSITS_PER_EPOCH.toNat ≤ count) = false)
    (status : depositTargetStatus state nextEpoch deposit.pubkey = .ok (exits, true)) :
    passResult config checks waits nextEpoch available state processed count postponed
      (deposit :: rest) = (applyPendingDeposit config checks state deposit).bind fun next =>
        passResult config checks waits nextEpoch available next processed (count + 1) postponed
          rest := by
  unfold passResult
  rw [passPendingDeposits.eq_def]
  simp only [go, status, liftAccessor, Except.mapError, bind, Except.bind, ite_true,
    Bool.false_eq_true, ite_false]
  cases applyPendingDeposit config checks state deposit with
  | error _ => rfl
  | ok next =>
    simp only
    cases passPendingDeposits config checks waits nextEpoch available next processed (count + 1)
      postponed rest <;> rfl

theorem pass_exits
    (go : (waits deposit || preset.MAX_PENDING_DEPOSITS_PER_EPOCH.toNat ≤ count) = false)
    (status : depositTargetStatus state nextEpoch deposit.pubkey = .ok (true, false)) :
    passResult config checks waits nextEpoch available state processed count postponed
      (deposit :: rest) = passResult config checks waits nextEpoch available state processed
        (count + 1) (postponed.push deposit) rest := by
  unfold passResult
  rw [passPendingDeposits.eq_def]
  simp only [go, status, liftAccessor, Except.mapError, bind, Except.bind, ite_true,
    Bool.false_eq_true, ite_false]
  cases passPendingDeposits config checks waits nextEpoch available state processed (count + 1)
    (postponed.push deposit) rest <;> rfl

theorem pass_churn
    (go : (waits deposit || preset.MAX_PENDING_DEPOSITS_PER_EPOCH.toNat ≤ count) = false)
    (status : depositTargetStatus state nextEpoch deposit.pubkey = .ok (false, false))
    (fits : processed.toNat + deposit.amount.toNat < 2 ^ 64) :
    passResult config checks waits nextEpoch available state processed count postponed
      (deposit :: rest) =
        if available.toNat < processed.toNat + deposit.amount.toNat then
          .ok ⟨state, deposit :: rest, postponed, processed, true⟩
        else (applyPendingDeposit config checks state deposit).bind fun next =>
          passResult config checks waits nextEpoch available next (processed + deposit.amount)
            (count + 1) postponed rest := by
  have sum : addChecked processed deposit.amount = .ok (processed + deposit.amount) :=
    ite_eq_left fits
  have compare : available < processed + deposit.amount ↔
      available.toNat < processed.toNat + deposit.amount.toNat := by
    rw [UInt64.lt_iff_toNat_lt, UInt64.toNat_add, Nat.mod_eq_of_lt fits]
  unfold passResult
  rw [passPendingDeposits.eq_def]
  simp only [go, status, sum, compare, liftAccessor, liftArith, Except.mapError, bind,
    Except.bind, Bool.false_eq_true, ite_false]
  split
  · rfl
  · cases applyPendingDeposit config checks state deposit with
    | error _ => rfl
    | ok next =>
      simp only
      cases passPendingDeposits config checks waits nextEpoch available next
        (processed + deposit.amount) (count + 1) postponed rest <;> rfl

/-! ## The whole pass -/

/-- A deposit to a known key is a credit. -/
theorem applyPendingDeposit_known (sees : Sees target size nextEpoch state)
    {t : DepositTarget} (read : target deposit.pubkey = some t)
    (fits : (state.balances.data.getD t.index 0).toNat + deposit.amount.toNat < 2 ^ 64) :
    applyPendingDeposit config checks state deposit =
      .ok (creditAll (creditOne t.index deposit.amount.toNat) state) := by
  have inside := sees.inside _ _ read
  have small := Nat.lt_trans inside sees.small
  unfold applyPendingDeposit
  simp only [sees.known _ _ read, ofNatChecked_of_lt small, liftArith, liftAccessor,
    Except.mapError, bind, Except.bind]
  rw [increaseBalance_eq_creditAll state small (Nat.lt_of_lt_of_le inside sees.balances) fits]

theorem creditAll_getD {credits : Nat → Nat} {i : Nat} (inside : i < state.balances.data.size)
    (fits : (state.balances.data.getD i 0).toNat + credits i < 2 ^ 64) :
    ((creditAll credits state).balances.data.getD i 0).toNat =
      (state.balances.data.getD i 0).toNat + credits i := by
  have read : state.balances.data.getD i 0 = state.balances.data[i] := by simp [Array.getD, inside]
  have after : (creditAll credits state).balances.data.getD i 0 =
      state.balances.data[i] + (credits i).toUInt64 := by
    simp [creditAll, creditList, inside]
  rw [read] at fits
  rw [after, read, UInt64.toNat_add, toNat_toUInt64 (by omega), Nat.mod_eq_of_lt fits]

theorem setOrAppendList_getD {switch : Base.Fork} {limit : Nat} {later : Option Nat}
    {list next : ForkList switch fork Gwei limit later} {index : UInt64} {value : Gwei} {i : Nat}
    (ok : setOrAppendList list index value = .ok next) (other : i ≠ index.toNat)
    (inside : i < list.data.size) : next.data.getD i 0 = list.data.getD i 0 := by
  unfold setOrAppendList appendWithinLimit at ok
  split at ok
  · split at ok <;> cases ok
    simp [Array.getElem?_push, inside, Nat.ne_of_lt inside]
  · split at ok <;> cases ok
    simp [inside, Ne.symm other]

theorem addValidatorToRegistry_getD {key : BLSPubkey} {credentials : Bytes32} {amount : Gwei}
    (ok : addValidatorToRegistry state key credentials amount = .ok after) {i : Nat}
    (old : i < state.validators.data.size) (inside : i < state.balances.data.size) :
    after.balances.data.getD i 0 = state.balances.data.getD i 0 := by
  unfold addValidatorToRegistry at ok
  split at ok
  · simp only [addValidatorToRegistryAltair, liftAccessor_ok, bind_ok_iff, pure, Except.pure,
      Except.ok.injEq] at ok
    obtain ⟨index, indexOk, _, _, _, _, _, balancesOk, _, _, _, _, _, _, rfl⟩ := ok
    have last := (getIndexForNewValidator_ok_iff.mp indexOk).2
    exact setOrAppendList_getD balancesOk (by omega) inside
  · obtain ⟨_, -, ok⟩ := bind_ok_iff.mp ok
    split at ok <;> cases ok
    simp [Array.getElem?_push, inside, Nat.ne_of_lt inside]

/-- A deposit to a new key keeps the balances of the registry. -/
theorem applyPendingDeposit_new_getD (sees : Sees target size nextEpoch state)
    (new : target deposit.pubkey = none)
    (ok : applyPendingDeposit config checks state deposit = .ok after) {i : Nat}
    (inside : i < size) : after.balances.data.getD i 0 = state.balances.data.getD i 0 := by
  unfold applyPendingDeposit at ok
  split at ok
  · simp only [bind_ok_iff] at ok
    obtain ⟨valid, -, ok⟩ := ok
    split at ok
    · exact addValidatorToRegistry_getD ok (Nat.lt_of_lt_of_le inside sees.validators)
        (Nat.lt_of_lt_of_le inside sees.balances)
    · cases ok; rfl
  · next position found =>
    have late := sees.fresh _ _ new found
    simp only [liftAccessor_ok, bind_ok_iff, liftArith, mapError_ok_iff] at ok
    obtain ⟨index, converted, raised⟩ := ok
    have value := (ofNatChecked_ok_iff.mp converted).2
    obtain ⟨_, _, rfl⟩ := increaseBalance_eq_ok_iff.mp raised
    have other : index.toNat ≠ i := by omega
    simp [BeaconState.putBalance, other]

/-- The spec's pass gives the state of the plan: the credits to the registry, then the deposits to
new keys in order. If one of those fails, both sides fail with the same error. -/
theorem passResult_eq (altair : .altair ≤ fork) (deposits : List PendingDeposit) :
    ∀ (state : BeaconState preset fork) (processed : Gwei) (count : Nat)
      (postponed : Array PendingDeposit),
      Sees target size nextEpoch state → processed ≤ available →
      processed.toNat + pendingAmount deposits < 2 ^ 64 →
      let plan := depositPlan target waits preset.MAX_PENDING_DEPOSITS_PER_EPOCH.toNat
        available.toNat processed.toNat count deposits
      (∀ i < size, (state.balances.data.getD i 0).toNat + plan.credits i < 2 ^ 64) →
      passResult config checks waits nextEpoch available state processed count postponed deposits =
        (plan.created.foldlM (applyPendingDeposit config checks)
          (creditAll plan.credits state)).map fun next =>
            ⟨next, deposits.drop plan.next, postponed ++ plan.postponed.toArray,
              plan.processed.toUInt64, plan.churnReached⟩ := by
  induction deposits with
  | nil =>
    intro state processed count postponed _ _ _ plan _
    unfold plan
    simp only [depositPlan, DepositPlan.stop, creditAll_zero, List.foldlM_nil, pure, Except.pure,
      Except.map]
    simp [passResult, passPendingDeposits, pure, Except.pure, Except.map]
  | cons d rest ih =>
    intro state processed count postponed sees within amounts plan fits
    have split : pendingAmount (d :: rest) = d.amount.toNat + pendingAmount rest := by simp [pendingAmount]
    rw [split] at amounts
    have used : processed.toNat ≤ available.toNat := within
    have status := sees.status d.pubkey
    unfold plan at fits ⊢
    clear plan
    unfold depositPlan at fits ⊢
    cases stop : waits d || preset.MAX_PENDING_DEPOSITS_PER_EPOCH.toNat ≤ count with
    | true =>
      rw [pass_waits stop, ite_eq_left rfl]
      simp [DepositPlan.stop, creditAll_zero, pure, Except.pure, Except.map]
    | false =>
      simp only [stop, Bool.false_eq_true, ite_false] at fits ⊢
      cases read : target d.pubkey with
      | none =>
        simp only [read] at status fits ⊢
        rw [pass_churn stop status (by omega)]
        split
        · simp [DepositPlan.stop, creditAll_zero, pure, Except.pure, Except.map]
        · next room' =>
          rw [ite_eq_right room'] at fits
          have sum : (processed + d.amount).toNat = processed.toNat + d.amount.toNat := by
            rw [UInt64.toNat_add, Nat.mod_eq_of_lt (by omega)]
          have outside : ∀ i, size ≤ i → (depositPlan target waits
              preset.MAX_PENDING_DEPOSITS_PER_EPOCH.toNat available.toNat
              (processed.toNat + d.amount.toNat) (count + 1) rest).credits i = 0 :=
            fun i late => depositPlan_credits_outside sees.inside late _ _ _
          simp only [DepositPlan.create, List.foldlM_cons] at fits ⊢
          rw [applyPendingDeposit_credit state altair d outside sees.validators
            fun i => sees.fresh _ i read]
          cases ok : applyPendingDeposit config checks state d with
          | error _ => rfl
          | ok next =>
            have := ih next (processed + d.amount) (count + 1) postponed (sees.step ok)
              (UInt64.le_iff_toNat_le.mpr (by omega)) (by omega)
            rw [sum] at this
            refine (this fun i inside => ?_).trans ?_
            · rw [applyPendingDeposit_new_getD sees read ok inside]
              exact fits i inside
            · rfl
      | some t =>
        obtain ⟨index, exits, withdrawn⟩ := t
        have inside : index < size := sees.inside _ _ read
        -- A credit now and the rest of the plan later is the plan as a whole.
        have credited : ∀ (plan : DepositPlan) (processed' : Gwei),
            depositPlan target waits preset.MAX_PENDING_DEPOSITS_PER_EPOCH.toNat available.toNat
              processed'.toNat (count + 1) rest = plan → processed' ≤ available →
            processed'.toNat + pendingAmount rest < 2 ^ 64 →
            (∀ i < size, (state.balances.data.getD i 0).toNat +
              (plan.credit index d.amount.toNat).credits i < 2 ^ 64) →
            ((applyPendingDeposit config checks state d).bind fun next =>
              passResult config checks waits nextEpoch available next processed' (count + 1)
                postponed rest) =
              ((plan.credit index d.amount.toNat).created.foldlM
                (applyPendingDeposit config checks)
                (creditAll (plan.credit index d.amount.toNat).credits state)).map fun next =>
                  ⟨next, (d :: rest).drop (plan.credit index d.amount.toNat).next,
                    postponed ++ (plan.credit index d.amount.toNat).postponed.toArray,
                    (plan.credit index d.amount.toNat).processed.toUInt64,
                    (plan.credit index d.amount.toNat).churnReached⟩ := by
          intro plan processed' eq within' later fits'
          have one : (state.balances.data.getD index 0).toNat + d.amount.toNat < 2 ^ 64 := by
            have := fits' index inside
            simp only [DepositPlan.credit, ite_true] at this
            omega
          have known :=
            applyPendingDeposit_known (config := config) (checks := checks) sees read one
          rw [known]
          simp only [Except.bind]
          have := ih (creditAll (creditOne index d.amount.toNat) state) processed' (count + 1)
            postponed (sees.step known) within' later
          rw [eq] at this
          refine (this fun i inside' => ?_).trans ?_
          · have fit := fits' i inside'
            simp only [DepositPlan.credit] at fit
            rw [creditAll_getD (Nat.lt_of_lt_of_le inside' sees.balances)
              (by unfold creditOne; omega)]
            unfold creditOne
            omega
          · rw [creditAll_creditAll]
            rfl
        cases withdrawn with
        | true =>
          simp only [read] at status fits ⊢
          rw [pass_withdrawn stop status]
          exact credited _ processed rfl within (by omega) fits
        | false =>
          cases exits with
          | true =>
            simp only [read] at status fits ⊢
            rw [pass_exits stop status]
            have := ih state processed (count + 1) (postponed.push d) sees within (by omega) fits
            rw [this]
            simp [DepositPlan.postpone]
          | false =>
            simp only [read] at status fits ⊢
            rw [pass_churn stop status (by omega)]
            split
            · simp [DepositPlan.stop, creditAll_zero, pure, Except.pure, Except.map]
            · next room' =>
              rw [ite_eq_right room'] at fits
              have sum : (processed + d.amount).toNat = processed.toNat + d.amount.toNat := by
                rw [UInt64.toNat_add, Nat.mod_eq_of_lt (by omega)]
              exact credited _ (processed + d.amount) (by rw [sum])
                (UInt64.le_iff_toNat_le.mpr (by omega)) (by omega) fits

/-! ## `processPendingDeposits` -/

/-- The targets that the spec reads: a validator exits when its exit epoch is set, and it is
withdrawn when its withdrawable epoch is before the next epoch. -/
def specTarget (state : BeaconState preset fork) : BLSPubkey → Option DepositTarget :=
  depositTarget (fun v => v.exitEpoch < FAR_FUTURE_EPOCH)
    (fun v => v.withdrawableEpoch < getCurrentEpoch state + 1) state.validators.data

/-- At the start of the step, the targets describe the registry. -/
theorem Sees.start (matched : BalancesMatch state) (small : state.validators.data.size < 2 ^ 64) :
    Sees (specTarget state) state.validators.data.size (getCurrentEpoch state + 1) state := by
  have found : ∀ key t, specTarget state key = some t →
      state.validators.data.findIdx? (·.pubkey == key) = some t.index := by
    intro key t read
    unfold specTarget depositTarget at read
    obtain ⟨i, index, entry⟩ := Option.bind_eq_some_iff.mp read
    obtain ⟨v, -, rfl⟩ := Option.map_eq_some_iff.mp entry
    exact index
  refine ⟨small, ?_, Nat.le_refl _, Nat.le_of_eq matched.symm, found, ?_, ?_⟩
  · intro key t read
    exact (Array.findIdx?_eq_some_iff_getElem.mp (found key t read)).1
  · intro key i none index
    obtain ⟨inside, -⟩ := Array.findIdx?_eq_some_iff_getElem.mp index
    simp [specTarget, depositTarget, index, inside] at none
  · intro key
    unfold specTarget depositTarget depositTargetStatus getValidator
    cases index : state.validators.data.findIdx? (·.pubkey == key) with
    | none => rfl
    | some i =>
      obtain ⟨inside, -⟩ := Array.findIdx?_eq_some_iff_getElem.mp index
      have converted := ofNatChecked_of_lt (Nat.lt_trans inside small)
      simp only [liftArith, converted, Except.mapError, bind, Except.bind,
        getElem?_toNat_eq_of_ofNatChecked converted, Array.getElem?_eq_getElem inside,
        Option.bind_some, Option.map_some, pure, Except.pure]

/-- What the step reads from the state, and the bounds under which nothing overflows. -/
structure DepositInputs (config : Config) (state : BeaconState preset fork)
    (electra : .pectra ≤ fork) (churn : Gwei) (finalizedSlot : Slot) : Prop where
  balances : BalancesMatch state
  registry : state.validators.data.size < 2 ^ 64
  nextEpoch : (getCurrentEpoch state).toNat + 1 < 2 ^ 64
  churnLimit : depositChurnLimitAtFork config state = .ok churn
  finality : computeStartSlotAtEpoch preset state.finalizedCheckpoint.epoch = .ok finalizedSlot
  available : (state.depositBalanceToConsume electra).toNat + churn.toNat < 2 ^ 64
  /-- All the pending deposits together fit. -/
  amounts : pendingAmount (state.pendingDeposits electra).data.toList < 2 ^ 64

/-- The plan of the spec for a state. -/
def specPlan (state : BeaconState preset fork) (electra : .pectra ≤ fork) (churn : Gwei)
    (finalizedSlot : Slot) : DepositPlan :=
  depositPlan (specTarget state) (depositWaits state finalizedSlot)
    preset.MAX_PENDING_DEPOSITS_PER_EPOCH.toNat
    ((state.depositBalanceToConsume electra).toNat + churn.toNat) 0 0
    (state.pendingDeposits electra).data.toList

/-- The queue after a plan: what it did not take, then what it postponed. -/
def DepositPlan.queueAfter (plan : DepositPlan) (queue : PendingDeposits preset fork)
    (short : (queue.data.toList.drop plan.next).length + plan.postponed.length ≤
      queue.data.toList.length) : PendingDeposits preset fork :=
  ⟨(queue.data.toList.drop plan.next).toArray ++ plan.postponed.toArray,
    Serialization.Ssz.withinBound_of_le (by simpa using short) queue.bound⟩

/-- From Fulu a deposit waits only for finality. -/
theorem depositWaits_of_fulu (fulu : .fusaka ≤ fork) (finalizedSlot : Slot)
    (deposit : PendingDeposit) :
    depositWaits state finalizedSlot deposit = decide (finalizedSlot < deposit.slot) := by
  have no : ¬ (Base.Fork.pectra ≤ fork ∧ fork < .fusaka) := fun h => Nat.not_le_of_lt h.2 fulu
  simp [depositWaits, bridgeDepositsPending, no]

/-- `processPendingDeposits` follows the plan. It credits the registry at once, then takes the
deposits to new keys in order, then writes the new queue and the churn that carries over.

If a deposit to a new key fails, both sides fail with the same error. -/
theorem processPendingDeposits_eq {electra : .pectra ≤ fork} {churn : Gwei} {finalizedSlot : Slot}
    (inputs : DepositInputs config state electra churn finalizedSlot)
    (fits : ∀ i < state.validators.data.size, (state.balances.data.getD i 0).toNat +
      (specPlan state electra churn finalizedSlot).credits i < 2 ^ 64) :
    processPendingDeposits config checks state electra =
      ((specPlan state electra churn finalizedSlot).created.foldlM
        (applyPendingDeposit config checks)
        (creditAll (specPlan state electra churn finalizedSlot).credits state)).map fun next =>
          { next with
            pendingDeposits := fun _ => (specPlan state electra churn finalizedSlot).queueAfter
              (state.pendingDeposits electra) (depositPlan_postponed_length_le _ _ _)
            depositBalanceToConsume := fun _ =>
              ((specPlan state electra churn finalizedSlot).carried
                ((state.depositBalanceToConsume electra).toNat + churn.toNat)).toUInt64 } := by
  have altair : .altair ≤ fork := Nat.le_trans (by decide) electra
  have epoch : addChecked (getCurrentEpoch state) 1 = .ok (getCurrentEpoch state + 1) :=
    ite_eq_left inputs.nextEpoch
  have sum : addChecked (state.depositBalanceToConsume electra) churn =
      .ok (state.depositBalanceToConsume electra + churn) := ite_eq_left inputs.available
  have available : (state.depositBalanceToConsume electra + churn).toNat =
      (state.depositBalanceToConsume electra).toNat + churn.toNat := by
    rw [UInt64.toNat_add, Nat.mod_eq_of_lt inputs.available]
  have pass := passResult_eq (config := config) (checks := checks)
    (waits := depositWaits state finalizedSlot)
    (available := state.depositBalanceToConsume electra + churn) altair
    (state.pendingDeposits electra).data.toList state 0 0 #[]
    (Sees.start inputs.balances inputs.registry) (UInt64.zero_le)
    (by simpa using inputs.amounts)
  rw [available] at pass
  have pass := pass fits
  have bound : (specPlan state electra churn finalizedSlot).processed ≤
      (state.depositBalanceToConsume electra).toNat + churn.toNat :=
    depositPlan_processed_le _ _ _ (Nat.zero_le _)
  change _ = Except.map _ (List.foldlM (applyPendingDeposit config checks)
    (creditAll (specPlan state electra churn finalizedSlot).credits state)
    (specPlan state electra churn finalizedSlot).created) at pass
  unfold processPendingDeposits
  simp only [epoch, inputs.churnLimit, sum, inputs.finality, liftAccessor, liftArith,
    Except.mapError, bind, Except.bind]
  unfold passResult at pass
  cases run : passPendingDeposits config checks (depositWaits state finalizedSlot)
      (getCurrentEpoch state + 1) (state.depositBalanceToConsume electra + churn) state 0 0 #[]
      (state.pendingDeposits electra).data.toList with
  | error e =>
    rw [run] at pass
    cases folded : (specPlan state electra churn finalizedSlot).created.foldlM
        (applyPendingDeposit config checks)
        (creditAll (specPlan state electra churn finalizedSlot).credits state) with
    | error e' =>
      rw [folded] at pass
      simp only [Except.map, Except.error.injEq] at pass ⊢
      exact pass
    | ok next => rw [folded] at pass; cases pass
  | ok result =>
    rw [run] at pass
    obtain ⟨result, short⟩ := result
    cases folded : (specPlan state electra churn finalizedSlot).created.foldlM
        (applyPendingDeposit config checks)
        (creditAll (specPlan state electra churn finalizedSlot).credits state) with
    | error e' => rw [folded] at pass; cases pass
    | ok next =>
      rw [folded] at pass
      simp only [Except.map, Except.ok.injEq] at pass
      have used : result.processed.toNat =
          (specPlan state electra churn finalizedSlot).processed := by
        rw [pass]
        exact toNat_toUInt64 (Nat.lt_of_le_of_lt bound inputs.available)
      have reached : result.churnReached =
        (specPlan state electra churn finalizedSlot).churnReached := by rw [pass]; rfl
      have queue : ∀ fits, (⟨result.rest.toArray ++ result.postponed, fits⟩ :
          PendingDeposits preset fork) = (specPlan state electra churn finalizedSlot).queueAfter
            (state.pendingDeposits electra) (depositPlan_postponed_length_le _ _ _) := by
        intro _
        unfold DepositPlan.queueAfter
        congr 1
        rw [pass]
        simp [specPlan]
      have ends : result.state = next := by rw [pass]
      clear pass
      simp only [reached, queue, ends, Except.map]
      cases stopped : (specPlan state electra churn finalizedSlot).churnReached with
      | true =>
        have small : result.processed ≤ state.depositBalanceToConsume electra + churn :=
          UInt64.le_iff_toNat_le.mpr (by rw [used, available]; exact bound)
        have left : subChecked (state.depositBalanceToConsume electra + churn) result.processed =
            .ok (((specPlan state electra churn finalizedSlot).carried
              ((state.depositBalanceToConsume electra).toNat + churn.toNat)).toUInt64) := by
          refine subChecked_ok_iff.mpr ⟨small, ?_⟩
          have fit := inputs.available
          simp only [DepositPlan.carried, stopped, ite_true]
          rw [toNat_toUInt64 (by omega), available, used]
        simp only [ite_true, left]
        rfl
      | false =>
        have none : ((specPlan state electra churn finalizedSlot).carried
            ((state.depositBalanceToConsume electra).toNat + churn.toNat)).toUInt64 = 0 := by
          simp [DepositPlan.carried, stopped]
        simp only [Bool.false_eq_true, ite_false, none]
        rfl

end LeanLh.Refines
