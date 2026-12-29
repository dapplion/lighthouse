module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.EffectiveBalance
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.ExecutionRequests
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.OperationsKept
public import LeanLh.Spec.Shuffling
public import LeanLh.Spec.SlashValidator
public import LeanLh.Spec.TargetTotal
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
public import EthLib.Consensus.Proofs.Transition.ParticipationFrames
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
public import EthLib.Consensus.Proofs.Transition.Totality.SupplyBlock
public import EthLib.Consensus.Proofs.Transition.Upgrade
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# The target weight across exits, credential changes and requests

`CacheStep` lists what the sums of an epoch read.

Source: `Refines/TargetKept.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

variable {fork : Fork}

/-- The registry does not shrink, and each slashed flag of the first state stays. -/
def SlashedSame (s t : BeaconState Preset.mainnet fork) : Prop :=
  s.validators.data.size ≤ t.validators.data.size ∧
    ∀ p < s.validators.data.size, slashedFlagAt t p = slashedFlagAt s p

namespace SlashedSame

variable {s t u : BeaconState Preset.mainnet fork}

theorem refl (s : BeaconState Preset.mainnet fork) : SlashedSame s s :=
  ⟨Nat.le_refl _, fun _ _ => rfl⟩

theorem trans (one : SlashedSame s t) (two : SlashedSame t u) : SlashedSame s u :=
  ⟨Nat.le_trans one.1 two.1, fun p hp => (two.2 p (Nat.lt_of_lt_of_le hp one.1)).trans (one.2 p hp)⟩

theorem of_flags (grows : s.validators.data.size ≤ t.validators.data.size)
    (flags : ∀ p, slashedFlagAt t p = slashedFlagAt s p) : SlashedSame s t :=
  ⟨grows, fun p _ => flags p⟩

theorem of_validators (same : t.validators.data = s.validators.data := by rfl) : SlashedSame s t :=
  ⟨by rw [same], fun p _ => by simp only [slashedFlagAt, same]⟩

theorem of_push {x : Validator} (added : t.validators.data = s.validators.data.push x) : SlashedSame s t := by
  refine ⟨by rw [added, Array.size_push]; omega, fun p hp => ?_⟩
  simp only [slashedFlagAt, added, Array.getElem?_push]
  rw [ite_eq_right (Nat.ne_of_lt hp)]

theorem laws : EpochFrameLaws (preset := Preset.mainnet) (fork := fork) SlashedSame where
  refl := refl
  trans := trans
  setValidatorAt := fun set found key flag le whole =>
    of_flags (frame_setValidatorAt_of_whole set found key (fun marked => flag.trans marked) le whole).registryGrows
      (slashedFlagAt_setValidatorAt found set flag)
  increaseBalance := fun ok => of_validators (congrArg (·.data) (increaseBalance_validators ok))
  decreaseBalance := fun ok => of_validators (congrArg (·.data) (decreaseBalance_validators ok))
  initiateValidatorExit := fun ok =>
    of_flags (frame_initiateValidatorExit ok).registryGrows (slashedFlagAt_initiateValidatorExit ok)
  addValidatorToRegistry := fun added _ => of_push (addValidatorToRegistry_validators_eq_push added)
  eth1DataVotes _ _ := of_validators
  inactivityScores _ _ := of_validators
  slashings _ _ := of_validators
  randaoMixes _ _ := of_validators
  historicalRoots _ _ := of_validators
  historicalSummaries _ _ := of_validators
  participationRecords _ := of_validators
  pendingDeposits _ _ _ := of_validators
  pendingConsolidations _ _ := of_validators
  syncCommittees _ _ _ := of_validators
  proposerLookahead _ _ := of_validators
  ptcWindow _ _ := of_validators

end SlashedSame

/-- What the cached sums of the epoch read, kept across a step. -/
structure CacheStep (s t : BeaconState Preset.mainnet fork) : Prop where
  step : RequestStep s t
  slashed : SlashedSame s t
  flags : ParticipationKept s t

theorem CacheStep.refl (s : BeaconState Preset.mainnet fork) : CacheStep s s :=
  ⟨RequestStep.refl s, SlashedSame.refl s, ParticipationKept.refl s⟩

theorem CacheStep.trans {s t u : BeaconState Preset.mainnet fork} (one : CacheStep s t) (two : CacheStep t u) :
    CacheStep s u :=
  ⟨one.step.trans two.step, one.slashed.trans two.slashed, one.flags.trans two.flags⟩

theorem cacheStep_initiate {config : Config} {s t : BeaconState Preset.mainnet fork} {idx : ValidatorIndex}
    (h : initiateValidatorExit config s idx = .ok t) : CacheStep s t :=
  ⟨requestStep_initiate h, SlashedSame.laws.initiateValidatorExit h, flags_exit h⟩

theorem cacheStep_exits {config : Config} {checks : SignatureChecks} {exits : List SignedVoluntaryExit}
    {s t : BeaconState Preset.mainnet fork} (h : exits.foldlM (processVoluntaryExit config checks) s = .ok t) :
    CacheStep s t :=
  foldlM_ok_invariant (CacheStep s)
    (fun _ _ _ before ok => before.trans (cacheStep_initiate (processVoluntaryExit_initiates ok)))
    (CacheStep.refl s) h

theorem cacheStep_blsChange {config : Config} {checks : SignatureChecks} {signed : SignedBLSToExecutionChange}
    {s t : BeaconState Preset.mainnet fork} (h : processBlsToExecutionChange config checks s signed = .ok t) :
    CacheStep s t := by
  refine ⟨requestStep_blsChange h, ?_, ?_⟩
  all_goals
    obtain ⟨run, rfl⟩ := processBlsToExecutionChange_ok h
    obtain ⟨inside, hset⟩ := setValidator_ok run.nextOk
    have hfound := getValidator_eq_ok_iff.1 run.validatorOk
    have hold : s.validators.data[signed.message.validatorIndex.toNat] = run.validator := by
      rw [Array.getElem?_eq_getElem inside] at hfound
      exact Option.some.inj hfound
  · show SlashedSame s run.next
    rw [hset]
    refine SlashedSame.of_flags (by simp [BeaconState.putValidator]) (fun p => ?_)
    simp only [slashedFlagAt, BeaconState.putValidator, RootedForkList.data_set, Array.getElem?_set]
    split
    · rename_i equal
      rw [← equal, Array.getElem?_eq_getElem inside, Option.map_some, Option.map_some, hold]
    · rfl
  · show ParticipationKept s run.next
    rw [hset]
    exact ⟨rfl, rfl⟩

theorem cacheStep_blsChanges {config : Config} {checks : SignatureChecks}
    {changes : List SignedBLSToExecutionChange} {s t : BeaconState Preset.mainnet fork}
    (h : changes.foldlM (processBlsToExecutionChange config checks) s = .ok t) : CacheStep s t :=
  foldlM_ok_invariant (CacheStep s) (fun _ _ _ before ok => before.trans (cacheStep_blsChange ok))
    (CacheStep.refl s) h

theorem cacheStep_requests {config : Config} {body : BeaconBlockBody Preset.mainnet fork}
    {electra : .pectra ≤ fork ∧ fork < .glamsterdam} {s t : BeaconState Preset.mainnet fork}
    (h : processExecutionRequests config s body electra = .ok t) (hst : RequestStep s t) : CacheStep s t :=
  ⟨hst, SlashedSame.laws.processExecutionRequests
    (fun _ same => SlashedSame.of_validators (congrArg (·.data) same)) h, flags_processExecutionRequests h⟩

theorem rawTarget_step {s t : BeaconState Preset.mainnet fork} (h : CacheStep s t) (flags : Array ParticipationFlags)
    {ep : Epoch} (hle : ep ≤ getCurrentEpoch s) : rawTarget t flags ep = rawTarget s flags ep := by
  unfold rawTarget
  rw [h.step.size]
  refine rangeSum_congr fun i hi => ?_
  have hi' : i < t.validators.data.size := by rw [h.step.size]; exact hi
  have ha := h.step.active ep hle i
  have hs := h.slashed.2 i hi
  have he := h.step.effective i
  simp only [isActiveAt, slashedFlagAt, effectiveAt, Array.getElem?_eq_getElem hi,
    Array.getElem?_eq_getElem hi', Option.map_some, Option.getD_some, Option.some.injEq] at ha hs he
  simp only [inTarget, Consensus.balanceAt, Array.getElem?_eq_getElem hi, Array.getElem?_eq_getElem hi',
    Option.map_some, Option.getD_some]
  rw [ha, hs, he]

end LeanLh.Spec
