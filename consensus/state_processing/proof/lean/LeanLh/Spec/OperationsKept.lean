module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.ExecutionRequests
public import LeanLh.Spec.Lemmas
public import EthLib.Base.Proofs.ByteOrder
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Containers.Misc
public import EthLib.Consensus.Proofs.Participation
public import EthLib.Consensus.Proofs.Shuffle
public import EthLib.Consensus.Proofs.ShufflePermutation
public import EthLib.Consensus.Proofs.Signing
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.AttesterSlashingEpoch
public import EthLib.Consensus.Proofs.Transition.BalanceNotRaisedBlock
public import EthLib.Consensus.Proofs.Transition.Block
public import EthLib.Consensus.Proofs.Transition.BlockLedger
public import EthLib.Consensus.Proofs.Transition.BuilderPayments
public import EthLib.Consensus.Proofs.Transition.EffectiveKept
public import EthLib.Consensus.Proofs.Transition.EpochDecomposition
public import EthLib.Consensus.Proofs.Transition.EpochJustification
public import EthLib.Consensus.Proofs.Transition.EpochParticipation
public import EthLib.Consensus.Proofs.Transition.EpochPending
public import EthLib.Consensus.Proofs.Transition.EpochReads
public import EthLib.Consensus.Proofs.Transition.EpochUpdates
public import EthLib.Consensus.Proofs.Transition.FfgStake
public import EthLib.Consensus.Proofs.Transition.ForkBoundary
public import EthLib.Consensus.Proofs.Transition.InactivityLeakVoter
public import EthLib.Consensus.Proofs.Transition.Invariants
public import EthLib.Consensus.Proofs.Transition.Operations
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.Requests
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.SyncAggregate
public import EthLib.Consensus.Proofs.Transition.Totality.Bound
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.PotentialSteps
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proofs.Transition.Totality.SlashValidator
public import EthLib.Consensus.Proofs.Transition.Upgrade
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# What the exits and the BLS changes of a block keep

Both folds are a `RequestStep`: the slot, the registry size, the active sets, the effective balances and the keys stay.
The execution requests read those of the state the two folds leave.

Source: `Refines/OperationsKept.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

variable {fork : Fork}

theorem requestStep_exits {config : Config} {checks : SignatureChecks} {exits : List SignedVoluntaryExit}
    {s t : BeaconState Preset.mainnet fork} (h : exits.foldlM (processVoluntaryExit config checks) s = .ok t) :
    RequestStep s t :=
  foldlM_ok_invariant (RequestStep s)
    (fun _ _ _ before ok => before.trans (requestStep_initiate (processVoluntaryExit_initiates ok)))
    (RequestStep.refl s) h

theorem requestStep_blsChange {config : Config} {checks : SignatureChecks} {signed : SignedBLSToExecutionChange}
    {s t : BeaconState Preset.mainnet fork} (h : processBlsToExecutionChange config checks s signed = .ok t) :
    RequestStep s t := by
  obtain ⟨run, rfl⟩ := processBlsToExecutionChange_ok h
  obtain ⟨inside, hset⟩ := setValidator_ok run.nextOk
  have hfound := getValidator_eq_ok_iff.1 run.validatorOk
  have hold : s.validators.data[signed.message.validatorIndex.toNat] = run.validator := by
    rw [Array.getElem?_eq_getElem inside] at hfound
    exact Option.some.inj hfound
  show RequestStep s run.next
  rw [hset]
  refine requestStep_put s _ inside _ ?_ ?_ (fun e _ => ?_)
  · rw [hold]
  · rw [hold]
  · rw [hold]
    unfold isActiveValidator
    rfl

theorem requestStep_blsChanges {config : Config} {checks : SignatureChecks}
    {changes : List SignedBLSToExecutionChange} {s t : BeaconState Preset.mainnet fork}
    (h : changes.foldlM (processBlsToExecutionChange config checks) s = .ok t) : RequestStep s t :=
  foldlM_ok_invariant (RequestStep s) (fun _ _ _ before ok => before.trans (requestStep_blsChange ok))
    (RequestStep.refl s) h

theorem pendingDeposits_exits {config : Config} {checks : SignatureChecks} {exits : List SignedVoluntaryExit}
    {s t : BeaconState Preset.mainnet fork} (h : exits.foldlM (processVoluntaryExit config checks) s = .ok t) :
    t.pendingDeposits = s.pendingDeposits :=
  foldlM_ok_invariant (fun u => u.pendingDeposits = s.pendingDeposits)
    (fun _ _ _ held ok => (pendingDeposits_initiate (processVoluntaryExit_initiates ok)).trans held) rfl h

theorem pendingDeposits_blsChanges {config : Config} {checks : SignatureChecks}
    {changes : List SignedBLSToExecutionChange} {s t : BeaconState Preset.mainnet fork}
    (h : changes.foldlM (processBlsToExecutionChange config checks) s = .ok t) :
    t.pendingDeposits = s.pendingDeposits :=
  foldlM_ok_invariant (fun u => u.pendingDeposits = s.pendingDeposits)
    (fun u _ _ held ok => by
      obtain ⟨run, rfl⟩ := processBlsToExecutionChange_ok ok
      obtain ⟨_, hset⟩ := setValidator_ok run.nextOk
      show run.next.pendingDeposits = _
      rw [hset]
      exact held) rfl h

/-- Each balance leaves `2 ^ 59` of room below `2 ^ 64`. -/
def BalancesRoom (t : BeaconState Preset.mainnet fork) : Prop :=
  ∀ b ∈ t.balances.data.toList, b.toNat + 2 ^ 59 < 2 ^ 64

theorem BalancesRoom.of_ledger_sized {s t : BeaconState Preset.mainnet fork} {conv : Finset ValidatorIndex}
    {slash : ValidatorIndex → Nat} (hsize : t.balances.data.size < 2 ^ 64) (h : BlockLedger.Ledger s t ∅ conv 0 0 slash)
    (hs : BalancesRoom s) : BalancesRoom t := by
  intro b hb
  obtain ⟨i, hi, rfl⟩ := List.getElem_of_mem hb
  have hi' : i < t.balances.data.size := by simpa using hi
  have hlim : i < 2 ^ 64 := by omega
  have up := h.up (UInt64.ofNat i)
  rw [UInt64.toNat_ofNat_of_lt' hlim] at up
  have ht : actualBalanceAt ⟨fork, t⟩ i = (t.balances.data[i]'hi').toNat := by
    simp [actualBalanceAt, Array.getElem?_eq_getElem hi']
  rw [ht] at up
  simp only [Pi.zero_apply, Nat.add_zero] at up
  show (t.balances.data[i]'hi').toNat + 2 ^ 59 < 2 ^ 64
  cases hsi : s.balances.data[i]? with
  | none =>
    have : actualBalanceAt ⟨fork, s⟩ i = 0 := by simp [actualBalanceAt, hsi]
    omega
  | some b0 =>
    have h0 : actualBalanceAt ⟨fork, s⟩ i = b0.toNat := by simp [actualBalanceAt, hsi]
    have := hs b0 (Array.mem_toList_iff.2 (Array.mem_of_getElem? hsi))
    omega

theorem BalancesRoom.of_ledger {s t : BeaconState Preset.mainnet fork} {conv : Finset ValidatorIndex}
    {slash : ValidatorIndex → Nat} (before : fork < .glamsterdam) (h : BlockLedger.Ledger s t ∅ conv 0 0 slash) (hs : BalancesRoom s) :
    BalancesRoom t := by
  refine BalancesRoom.of_ledger_sized ?_ h hs
  have := t.balances.size_le before
  have h40 : Preset.mainnet.VALIDATOR_REGISTRY_LIMIT.toNat < 2 ^ 64 := by decide
  omega

theorem balancesSize_exits {config : Config} {checks : SignatureChecks} {exits : List SignedVoluntaryExit}
    {s t : BeaconState Preset.mainnet fork} (h : exits.foldlM (processVoluntaryExit config checks) s = .ok t) :
    t.balances.data.size = s.balances.data.size :=
  foldlM_ok_invariant (fun u => u.balances.data.size = s.balances.data.size)
    (fun _ _ _ held ok => (sameSizes_processVoluntaryExit ok).2.trans held) rfl h

theorem balancesSize_blsChanges {config : Config} {checks : SignatureChecks}
    {changes : List SignedBLSToExecutionChange} {s t : BeaconState Preset.mainnet fork}
    (h : changes.foldlM (processBlsToExecutionChange config checks) s = .ok t) :
    t.balances.data.size = s.balances.data.size :=
  foldlM_ok_invariant (fun u => u.balances.data.size = s.balances.data.size)
    (fun _ _ _ held ok => (sameSizes_processBlsToExecutionChange ok).2.trans held) rfl h

/-- `balancesRoom_exits` at any fork, given a bound on the number of balances. -/
theorem balancesRoom_exits_sized {config : Config} {checks : SignatureChecks} {exits : List SignedVoluntaryExit}
    {s t : BeaconState Preset.mainnet fork} (h : exits.foldlM (processVoluntaryExit config checks) s = .ok t)
    (hsize : s.balances.data.size < 2 ^ 64) (hs : BalancesRoom s) : BalancesRoom t :=
  (foldlM_ok_invariant (fun u => BalancesRoom u ∧ u.balances.data.size = s.balances.data.size)
    (fun _ _ _ held ok =>
      have sized := (sameSizes_processVoluntaryExit ok).2.trans held.2
      ⟨BalancesRoom.of_ledger_sized (by rw [sized]; exact hsize) (BlockLedger.ledger_processVoluntaryExit ok) held.1,
        sized⟩) ⟨hs, rfl⟩ h).1

/-- `balancesRoom_blsChanges` at any fork, given a bound on the number of balances. -/
theorem balancesRoom_blsChanges_sized {config : Config} {checks : SignatureChecks}
    {body : BeaconBlockBody Preset.mainnet fork} (capella : .shapella ≤ fork) {s t : BeaconState Preset.mainnet fork}
    (h : (body.blsToExecutionChanges capella).data.toList.foldlM (processBlsToExecutionChange config checks) s =
      .ok t) (hsize : s.balances.data.size < 2 ^ 64) (hs : BalancesRoom s) : BalancesRoom t := by
  refine BalancesRoom.of_ledger_sized (by rw [balancesSize_blsChanges h]; exact hsize)
    (BlockLedger.ledger_processBlsToExecutionChanges (config := config) (checks := checks) (body := body) ?_) hs
  unfold processBlsToExecutionChanges
  rw [dite_eq_left capella, ← Array.foldlM_toList]
  exact h

theorem balancesRoom_exits {config : Config} {checks : SignatureChecks} {exits : List SignedVoluntaryExit}
    {s t : BeaconState Preset.mainnet fork} (h : exits.foldlM (processVoluntaryExit config checks) s = .ok t)
    (before : fork < .glamsterdam) (hs : BalancesRoom s) : BalancesRoom t :=
  foldlM_ok_invariant BalancesRoom
    (fun _ _ _ held ok => BalancesRoom.of_ledger before (BlockLedger.ledger_processVoluntaryExit ok) held) hs h

theorem balancesRoom_blsChanges {config : Config} {checks : SignatureChecks}
    {body : BeaconBlockBody Preset.mainnet fork} (capella : .shapella ≤ fork) {s t : BeaconState Preset.mainnet fork}
    (h : (body.blsToExecutionChanges capella).data.toList.foldlM (processBlsToExecutionChange config checks) s =
      .ok t) (before : fork < .glamsterdam) (hs : BalancesRoom s) : BalancesRoom t := by
  refine BalancesRoom.of_ledger before (BlockLedger.ledger_processBlsToExecutionChanges (config := config)
    (checks := checks) (body := body) ?_) hs
  unfold processBlsToExecutionChanges
  rw [dite_eq_left capella, ← Array.foldlM_toList]
  exact h

theorem balancesRoom_requests {config : Config} {body : BeaconBlockBody Preset.mainnet fork}
    {electra : .pectra ≤ fork ∧ fork < .glamsterdam} {s t : BeaconState Preset.mainnet fork}
    (h : processExecutionRequests config s body electra = .ok t) (hs : BalancesRoom s) : BalancesRoom t := by
  obtain ⟨conv, ledger, -⟩ := BlockLedger.ledger_processExecutionRequests h
  exact BalancesRoom.of_ledger electra.2 ledger hs

end LeanLh.Spec
