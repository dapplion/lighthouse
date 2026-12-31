module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.BodyGloasNeeds
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.ExecutionRequests
public import LeanLh.Spec.HeaderFrame
public import LeanLh.Spec.HeaderOrder
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.ParentPayloadFrame
public import LeanLh.Spec.PayloadStageGloasCache
public import LeanLh.Spec.QueuesFit
public import LeanLh.Spec.SlashValidator
public import LeanLh.Spec.StageScoresKept
public import LeanLh.Spec.TargetKept
public import LeanLh.Spec.Transition
public import EthLib.Base.Proofs.ByteOrder
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Containers.Bid
public import EthLib.Consensus.Proofs.Containers.Misc
public import EthLib.Consensus.Proofs.Containers.State
public import EthLib.Consensus.Proofs.ForkSchedule
public import EthLib.Consensus.Proofs.Participation
public import EthLib.Consensus.Proofs.Shuffle
public import EthLib.Consensus.Proofs.ShufflePermutation
public import EthLib.Consensus.Proofs.Signing
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.AttesterSlashingEpoch
public import EthLib.Consensus.Proofs.Transition.BalanceNotRaisedBlock
public import EthLib.Consensus.Proofs.Transition.Block
public import EthLib.Consensus.Proofs.Transition.BlockLedger
public import EthLib.Consensus.Proofs.Transition.BuilderDebtWithdrawals
public import EthLib.Consensus.Proofs.Transition.BuilderPayments
public import EthLib.Consensus.Proofs.Transition.BuilderRequests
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
public import EthLib.Consensus.Proofs.Transition.PartialWithdrawalQueue
public import EthLib.Consensus.Proofs.Transition.ParticipationFrames
public import EthLib.Consensus.Proofs.Transition.PayloadInputs
public import EthLib.Consensus.Proofs.Transition.ProposerLookahead
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.Requests
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.SyncAggregate
public import EthLib.Consensus.Proofs.Transition.Totality.Bound
public import EthLib.Consensus.Proofs.Transition.Totality.ChainBlock
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.PotentialSteps
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proofs.Transition.Totality.Shape
public import EthLib.Consensus.Proofs.Transition.Totality.SlashValidator
public import EthLib.Consensus.Proofs.Transition.Totality.SupplyBlock
public import EthLib.Consensus.Proofs.Transition.Upgrade
public import EthLib.Consensus.Proofs.Transition.Withdrawals
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.BuilderRequests
public import EthLib.Consensus.Transition.ParentPayload
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# What the operations of a Gloas block need, after the payload stage

The payload of the parent can start exits, so the registry changes before the operations.
`StageToOperations` lists what stays.

Source: `Refines/OperationsNeedsGloas.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

variable {fork : Fork}

structure StageToOperations (s t' : BeaconState Preset.mainnet fork) : Prop where
  kept : StageKept s t'
  step : RequestStep s t'
  mixes : MixesKeptBut (getCurrentEpoch s) s t'
  slashed : SlashedFlagsKept s t'
  participation : ParticipationKept s t'
  scores : ScoresKept s t'
  down : ∀ index, BalanceDown index s t'

theorem stageToOperations_gloas {config : Config} {checks late : SignatureChecks}
    {engine : ExecutionEngine Preset.mainnet fork}
    {s t u t0 t' : BeaconState Preset.mainnet fork} {block : BeaconBlock Preset.mainnet fork}
    {gloas : .glamsterdam ≤ fork} {parentSlot : Consensus.Slot} {bellatrix : .bellatrix ≤ fork}
    (hhdr : processBlockHeader s block = .ok t) (hst : RequestStep t u)
    (ok0 : processParentExecutionPayloadAt config checks t gloas block.body parentSlot = .ok u)
    (ok1 : processBlockExecution config late engine u block.body bellatrix = .ok t0)
    (ht' : ∃ mixes votes vote, t' = { t0 with randaoMixes := mixes, eth1DataVotes := votes, eth1Data := vote } ∧
      MixesKeptBut (getCurrentEpoch t0) t0 t') :
    StageToOperations s t' := by
  have stage := stageKept_gloas hhdr hst ok0 ok1
  obtain ⟨hdr, ht⟩ := processBlockHeader_ok_shape hhdr
  obtain ⟨mixes, votes, vote, ht', hmix⟩ := ht'
  have vals1 := processBlockExecution_validators ok1
  have valsT : t.validators = s.validators := by rw [ht]
  have vals' : t'.validators = t0.validators := by rw [ht']
  have flags0 := parentPayload_flags_at ok0
  have scores0 := scoresKept_parentPayloadAt ok0
  have flags1 := participationKept_blockExecution ok1
  have scores1 := scoresKept_blockExecution ok1
  have run := (processParentExecutionPayloadAt_ok ok0 { t.latestBlockHeader with slot := parentSlot } rfl).1
  have fixed0 := (down_processParentExecutionPayload (index := 0) run).2
  have fixed1 := (down_processBlockExecution (index := 0) ok1).2
  have hstS : RequestStep s u := by
    rw [ht] at hst
    exact ⟨hst.slot, hst.size, hst.active, hst.effective, hst.keys⟩
  refine ⟨⟨?_, ?_, ?_, ?_, ?_, ?_⟩, ?_, ?_, ?_, ⟨?_, ?_⟩, ⟨?_, ?_⟩, ?_⟩
  · rw [ht']; exact stage.slot
  · rw [ht']; exact stage.proposerLookahead
  · rw [ht']; exact stage.currentSyncCommittee
  · rw [vals']; exact stage.size
  · unfold validatorKeys
    rw [vals']
    exact stage.keys
  · intro h
    have := stage.balancesMatch h
    unfold BalancesMatch at this ⊢
    rw [ht']
    exact this
  · refine hstS.congr ?_ (vals'.trans vals1)
    rw [ht']
    exact fixed1.1
  · intro epoch hne
    have hslot0 : t0.slot = s.slot := stage.slot
    have he : getCurrentEpoch t0 = getCurrentEpoch s := by unfold getCurrentEpoch; rw [hslot0]
    have hm : t0.randaoMixes = s.randaoMixes := by
      rw [fixed1.2.2.2.1]
      have := fixed0.2.2.2.1
      rw [ht] at this
      exact this
    rw [hmix epoch (by rw [he]; exact hne), hm]
  · intro position
    have e1 := flags0.2 position
    unfold slashedFlagAt at e1 ⊢
    rw [vals', vals1, e1, valsT]
  · rw [ht']
    show t0.previousEpochParticipation = _
    rw [flags1.1, flags0.1.1, ht]
  · rw [ht']
    show t0.currentEpochParticipation = _
    rw [flags1.2, flags0.1.2, ht]
  · rw [ht']
    show t0.slashings = _
    rw [scores1.1, scores0.1, ht]
  · rw [ht']
    show t0.inactivityScores = _
    rw [scores1.2, scores0.2, ht]
  · intro index earlier hearlier
    have d0 := (down_processParentExecutionPayload (index := index) run).1
    have d1 := (down_processBlockExecution (index := index) ok1).1
    have hb : t.balances = s.balances := by rw [ht]
    obtain ⟨mid, hmid, hle0⟩ := d0 earlier (by rw [← hearlier]; show t.balances.data[index]? = _; rw [hb])
    obtain ⟨later, hlater, hle1⟩ := d1 mid hmid
    refine ⟨later, ?_, UInt64.le_trans hle1 hle0⟩
    rw [ht']
    exact hlater

theorem StageToOperations.unslashedSum_eq {s t' : BeaconState Preset.mainnet fork} (h : StageToOperations s t') :
    unslashedSum t' = unslashedSum s := by
  have term : unslashedTerm t' = unslashedTerm s := by
    funext j
    have eff := h.step.effective j
    have flag := h.slashed j
    unfold effectiveAt at eff
    unfold slashedFlagAt at flag
    unfold unslashedTerm
    simp only at eff
    rcases h1 : t'.validators.data[j]? with _ | a <;> rcases h2 : s.validators.data[j]? with _ | b <;>
      simp only [h1, h2, Option.map_some, Option.map_none, Option.getD_some, Option.getD_none, reduceCtorEq,
        Option.some.injEq] at eff flag ⊢
    rw [flag, eff]
  unfold unslashedSum
  rw [term, h.kept.size]

/-- `SlashFits` on the state the operations start from, from the state before the block. -/
theorem SlashFits.after_gloas_stage {s t' : BeaconState Preset.mainnet fork} (hfits : SlashFits s)
    (hmatch : BalancesMatch s) (h : StageToOperations s t') : SlashFits t' := by
  have hm' := h.kept.balancesMatch hmatch
  unfold BalancesMatch at hmatch hm'
  refine ⟨fun b hb => ?_, fun x hx => ?_⟩
  · obtain ⟨i, hi, rfl⟩ := List.getElem_of_mem hb
    simp only [Array.length_toList] at hi
    have hi' : i < s.balances.data.size := by rw [hmatch, ← h.kept.size, ← hm']; exact hi
    obtain ⟨later, hlater, hle⟩ := h.down i s.balances.data[i] (Array.getElem?_eq_getElem hi')
    rw [Array.getElem?_eq_getElem hi] at hlater
    have same := Option.some.inj hlater
    have := hfits.1 s.balances.data[i] (by simp)
    rw [h.unslashedSum_eq]
    simp only [Array.getElem_toList, same]
    have := UInt64.le_iff_toNat_le.1 hle
    omega
  · rw [h.scores.1] at hx
    rw [h.unslashedSum_eq]
    exact hfits.2 x hx

/-- The execution part of a block does not lengthen the queue of partial withdrawals. -/
theorem partials_blockExecution_le {config : Config} {checks : SignatureChecks}
    {engine : ExecutionEngine Preset.mainnet fork} {s t : BeaconState Preset.mainnet fork}
    {body : BeaconBlockBody Preset.mainnet fork} {bellatrix : .bellatrix ≤ fork} (electra : .pectra ≤ fork)
    (ok1 : processBlockExecution config checks engine s body bellatrix = .ok t) :
    (t.pendingPartialWithdrawals electra).data.size ≤ (s.pendingPartialWithdrawals electra).data.size := by
  rcases blockExecution_departureQueues electra ok1 with ⟨-, expected, -, h⟩ | ⟨-, -, h⟩
  · have h5 := congrArg (fun q => q.2.2.2.2) h
    simp only [departureQueues] at h5
    have hl := congrArg List.length
      (updatePendingPartialWithdrawals_toList s electra expected.processedPartialWithdrawalsCount)
    rw [← h5] at hl
    simp only [Array.length_toList, List.length_drop] at hl
    omega
  · have h5 := congrArg (fun q => q.2.2.2.2) h
    simp only [departureQueues] at h5
    rw [h5]

/-- The queue of partial withdrawals still fits at the start of the operations of a Gloas block. -/
theorem partials_after_gloas_stage {config : Config} {checks late : SignatureChecks}
    {engine : ExecutionEngine Preset.mainnet fork}
    {s t u t0 t' : BeaconState Preset.mainnet fork} {block : BeaconBlock Preset.mainnet fork}
    {gloas : .glamsterdam ≤ fork} {parentSlot : Consensus.Slot} {bellatrix : .bellatrix ≤ fork}
    (hhdr : processBlockHeader s block = .ok t)
    (ok0 : processParentExecutionPayloadAt config checks t gloas block.body parentSlot = .ok u)
    (ok1 : processBlockExecution config late engine u block.body bellatrix = .ok t0)
    (ht' : ∃ mixes votes vote, t' = { t0 with randaoMixes := mixes, eth1DataVotes := votes, eth1Data := vote } ∧
      MixesKeptBut (getCurrentEpoch t0) t0 t')
    (hfit : QueuesFit s (Nat.le_trans (by decide) gloas)) :
    (t'.pendingPartialWithdrawals (Nat.le_trans (by decide) gloas)).data.size ≤ 2 ^ 27 := by
  obtain ⟨hdr, ht⟩ := processBlockHeader_ok_shape hhdr
  obtain ⟨mixes, votes, vote, ht', -⟩ := ht'
  have fitT : QueuesFit t (Nat.le_trans (by decide) gloas) := by rw [ht]; exact hfit
  have fitU := (parentPayloadFrame_at ok0).fit fitT
  have le := partials_blockExecution_le (Nat.le_trans (by decide) gloas) ok1
  have h1 := fitU.1
  rw [ht']
  show (t0.pendingPartialWithdrawals _).data.size ≤ _
  omega

end LeanLh.Spec
