module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.BlockFulu
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.EpochStages
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.OperationsRefines
public import LeanLh.Spec.SlashValidator
public import LeanLh.Spec.Withdrawals
public import EthLib.Base.Proofs.ByteOrder
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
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
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# A block after its slots, and what the steps before the operations keep

`FuluRoom` says that no step of a Fulu block after its header has an arithmetic error.
`KeptToOperations` lists the fields that the header, the payload, the reveal and the vote keep.

Source: `Refines/Transition.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

/-- The spec that `transition` runs against: the slots, the header, the rest of the block, then the root.
`rest` takes the state before the header, which gives the slot of the parent block. -/
def blockAfterSlots {fork bf : Fork} (config : Config) (s : BeaconState Preset.mainnet fork)
    (block : BeaconBlock Preset.mainnet bf)
    (rest : BeaconState Preset.mainnet bf → BeaconState Preset.mainnet bf →
      Except TransitionError (BeaconState Preset.mainnet bf)) :
    Except TransitionError (BeaconState Preset.mainnet bf × Root) :=
  processSlotsAcross config .bls ⟨fork, s⟩ block.slot >>= fun adv =>
    (if h : adv.fork = bf then
      processBlockHeader (h ▸ adv.state) block >>= fun t => pure ((h ▸ adv.state : BeaconState Preset.mainnet bf), t)
    else throw (.blockForkMismatch bf adv.fork)) >>= fun c =>
    rest c.1 c.2 >>= fun d => liftSsz (SszType.hashTreeRoot d) >>= fun r => pure (d, r)

/-- The steps of a Fulu block after its header, under the signature checks `checks`.
`st` is the state before the header. -/
def fuluRestWith {bf : Fork} (config : Config) (checks : SignatureChecks) (engine : ExecutionEngine Preset.mainnet bf)
    (block : BeaconBlock Preset.mainnet bf) (fulu : .fusaka ≤ bf) (before : bf < .glamsterdam)
    (st t : BeaconState Preset.mainnet bf) : Except TransitionError (BeaconState Preset.mainnet bf) :=
  processBlockExecution config checks engine t block.body (Nat.le_trans (by decide) fulu) >>= fun t0 =>
    processRandao config checks t0 block.body >>= fun t1 =>
    processEth1Data (Nat.lt_trans before (by decide)) t1 block.body >>= fun t2 =>
    processOperations config checks t2 block.body st.latestBlockHeader.slot >>= fun t3 =>
    processSyncAggregate config checks t3 (Nat.le_trans (by decide) fulu)
      (block.body.syncAggregate (Nat.le_trans (by decide) fulu))

/-- The steps of a Fulu block after its header. `st` is the state before the header. -/
def fuluRest {bf : Fork} (config : Config) (engine : ExecutionEngine Preset.mainnet bf)
    (block : BeaconBlock Preset.mainnet bf) (fulu : .fusaka ≤ bf) (before : bf < .glamsterdam)
    (st t : BeaconState Preset.mainnet bf) : Except TransitionError (BeaconState Preset.mainnet bf) :=
  processBlockExecution config .acceptAll engine t block.body (Nat.le_trans (by decide) fulu) >>= fun t0 =>
    processRandao config .acceptAll t0 block.body >>= fun t1 =>
    processEth1Data (Nat.lt_trans before (by decide)) t1 block.body >>= fun t2 =>
    processOperations config .acceptAll t2 block.body st.latestBlockHeader.slot >>= fun t3 =>
    processSyncAggregate config .acceptAll t3 (Nat.le_trans (by decide) fulu)
      (block.body.syncAggregate (Nat.le_trans (by decide) fulu))

/-- The spec's arithmetic succeeds at each step of a Fulu block after its header.

`st` is the state before the header and `t` the state after it.
Each field speaks of the states the spec reaches before that step, with every signature accepted. -/
structure FuluRoom {bf : Fork} (config : Config) (engine : ExecutionEngine Preset.mainnet bf)
    (block : BeaconBlock Preset.mainnet bf) (fulu : .fusaka ≤ bf) (before : bf < .glamsterdam)
    (st t : BeaconState Preset.mainnet bf) : Prop where
  withdrawn : ∀ exp, getExpectedWithdrawals t (Nat.le_trans (by decide) fulu) = .ok exp →
    ∃ after, applyExpectedWithdrawals t (Nat.le_trans (by decide) fulu) exp = .ok after
  voted : ∀ u, processBlockExecution config .acceptAll engine t block.body (Nat.le_trans (by decide) fulu) >>=
      (fun t => processRandao config .acceptAll t block.body) = .ok u →
    ∃ after, processEth1Data (Nat.lt_trans before (by decide)) u block.body = .ok after
  operations : ∀ u, processBlockExecution config .acceptAll engine t block.body (Nat.le_trans (by decide) fulu) >>=
      (fun t => processRandao config .acceptAll t block.body) >>=
      (fun t => processEth1Data (Nat.lt_trans before (by decide)) t block.body) = .ok u →
    OperationsRoom config u block.body st.latestBlockHeader.slot fulu before

/-- With `fuluRest`, `blockAfterSlots` is `processSlotsAcross`, then `processBlock`, then the state root. -/
theorem blockAfterSlots_fulu {fork bf : Fork} (config : Config) (engine : ExecutionEngine Preset.mainnet bf)
    (s : BeaconState Preset.mainnet fork) (block : BeaconBlock Preset.mainnet bf) (fulu : .fusaka ≤ bf)
    (before : bf < .glamsterdam) :
    blockAfterSlots config s block (fuluRest config engine block fulu before) =
      processSlotsAcross config .bls ⟨fork, s⟩ block.slot >>= fun adv =>
        if h : adv.fork = bf then
          processBlock config .acceptAll engine (h ▸ adv.state) block >>= fun d =>
            liftSsz (SszType.hashTreeRoot d) >>= fun r => pure (d, r)
        else throw (.blockForkMismatch bf adv.fork) := by
  unfold blockAfterSlots
  congr 1
  funext adv
  obtain ⟨af, ast⟩ := adv
  by_cases h : af = bf
  · subst h
    have altair : Fork.altair ≤ af := Nat.le_trans (by decide) fulu
    simp only [↓reduceDIte, processBlock, altair, processBlockAltair_fulu config .acceptAll engine ast block fulu before,
      fuluRest, bind_assoc, pure_bind]
  · simp only [h, ↓reduceDIte]
    rfl

/-- `processBlockHeader` only writes the latest block header. -/
theorem processBlockHeader_ok_shape {fork : Fork} {s s' : BeaconState Preset.mainnet fork}
    {block : BeaconBlock Preset.mainnet fork} (h : processBlockHeader s block = .ok s') :
    ∃ hdr, s' = { s with latestBlockHeader := hdr } := by
  simp only [processBlockHeader, bind_ok_iff, ensure_eq_ok, liftAccessor, liftSsz, mapError_eq_ok] at h
  obtain ⟨_, _, _, _, p, _, _, rfl, r, _, _, rfl, _, _, v, _, _, _, h⟩ := h
  exact ⟨_, (Except.ok.inj h).symm⟩

/-- The check of the state root, on a state with its root. -/
def stateRootChecked {bf : Fork} (block : BeaconBlock Preset.mainnet bf) (e : BeaconState Preset.mainnet bf × Root) :
    Except TransitionError (BeaconState Preset.mainnet bf) :=
  ensure (block.stateRoot = e.2) (.wrongStateRoot block.stateRoot e.2) >>= fun _ => pure e.1

/-- A state with its root, then `stateRootChecked`, is `checkStateRoot` on the state. -/
theorem stateRootChecked_eq {bf : Fork} (block : BeaconBlock Preset.mainnet bf)
    (y : Except TransitionError (BeaconState Preset.mainnet bf)) :
    ((y >>= fun d => liftSsz (SszType.hashTreeRoot d) >>= fun r => pure (d, r)) >>= stateRootChecked block) =
      y >>= fun d => checkStateRoot true d block >>= fun _ => pure d := by
  simp only [bind_assoc, checkStateRoot, ↓reduceIte, stateRootChecked, pure_bind]

/-- From Fulu, the proposer depends only on the slot and the lookahead. -/
theorem getBeaconProposerIndex_congr_fulu {bf : Fork} {a b : BeaconState Preset.mainnet bf} (fulu : .fusaka ≤ bf)
    (hsl : a.slot = b.slot) (hpl : a.proposerLookahead = b.proposerLookahead) :
    getBeaconProposerIndex a = getBeaconProposerIndex b := by
  unfold getBeaconProposerIndex
  simp only [fulu, ↓reduceDIte, hsl, hpl]

/-- The fields that the header, the payload, the reveal and the vote keep. -/
structure KeptToOperations {bf : Fork} (s t0 t' : BeaconState Preset.mainnet bf) : Prop where
  slot : t'.slot = s.slot
  validators : t'.validators = s.validators
  balances : t'.balances = t0.balances
  proposerLookahead : t'.proposerLookahead = s.proposerLookahead
  currentSyncCommittee : t'.currentSyncCommittee = s.currentSyncCommittee
  previousEpochParticipation : t'.previousEpochParticipation = s.previousEpochParticipation
  currentEpochParticipation : t'.currentEpochParticipation = s.currentEpochParticipation
  inactivityScores : t'.inactivityScores = s.inactivityScores
  slashings : t'.slashings = s.slashings
  pendingDeposits : t'.pendingDeposits = s.pendingDeposits
  mixes : MixesKeptBut (getCurrentEpoch s) s t'

theorem KeptToOperations.of_shapes {bf : Fork} {s t t0 t' : BeaconState Preset.mainnet bf}
    {block : BeaconBlock Preset.mainnet bf} (hhdr : processBlockHeader s block = .ok t)
    (ht0 : ∃ b x y z h, t0 = { t with
      balances := b, nextWithdrawalIndex := x, pendingPartialWithdrawals := y,
      nextWithdrawalValidatorIndex := z, latestExecutionPayloadHeader := fun _ => h })
    (ht' : ∃ mixes votes vote, t' = { t0 with randaoMixes := mixes, eth1DataVotes := votes, eth1Data := vote } ∧
      MixesKeptBut (getCurrentEpoch t0) t0 t') :
    KeptToOperations s t0 t' := by
  obtain ⟨hdr, rfl⟩ := processBlockHeader_ok_shape hhdr
  obtain ⟨b, x, y, z, h, rfl⟩ := ht0
  obtain ⟨mixes, votes, vote, rfl, hk⟩ := ht'
  exact ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, rfl, hk⟩

theorem KeptToOperations.unslashedSum_eq {bf : Fork} {s t0 t' : BeaconState Preset.mainnet bf}
    (h : KeptToOperations s t0 t') : unslashedSum t' = unslashedSum s := by
  have : unslashedTerm t' = unslashedTerm s := by
    funext j
    unfold unslashedTerm
    rw [h.validators]
  unfold unslashedSum
  rw [this, h.validators]

/-- `SlashFits` on the state the operations start from, from the state before the block. -/
theorem SlashFits.after_payload {bf : Fork} {s t0 t' : BeaconState Preset.mainnet bf} (hfits : SlashFits s)
    (h : KeptToOperations s t0 t') (hw : WithdrawnBalances s t0) : SlashFits t' := by
  refine ⟨fun b hb => ?_, fun x hx => ?_⟩
  · rw [h.balances] at hb
    obtain ⟨b0, hb0, hle⟩ := hw.2 b hb
    have := hfits.1 b0 hb0
    rw [h.unslashedSum_eq]
    omega
  · rw [h.slashings] at hx
    rw [h.unslashedSum_eq]
    exact hfits.2 x hx

/-- Before Gloas, EthLib's list types bound the attestations of a block and their aggregation bits. -/
theorem fulu_attestation_bounds {bf : Fork} (fulu : .fusaka ≤ bf) (before : bf < .glamsterdam)
    (block : BeaconBlock Preset.mainnet bf) :
    block.body.attestations.data.size ≤ 8 ∧
      ∀ a ∈ block.body.attestations.data.toList, a.aggregationBits.bits.size ≤ 131072 := by
  have electra : Fork.pectra ≤ bf := Nat.le_trans (by decide) fulu
  refine ⟨?_, fun a _ => ?_⟩
  · have h := block.body.attestations.bound before
    have : (parameters Preset.mainnet bf).MAX_ATTESTATIONS.toNat = 8 := by
      cases bf <;> first | rfl | exact absurd electra (by decide) | exact absurd before (by decide)
    omega
  · have h := a.aggregationBits.bound before
    have : maxAttesters Preset.mainnet bf = 131072 := by
      unfold maxAttesters
      rw [if_pos electra]
      decide
    omega

theorem advanceSlotsAcross_shaped {config : Config} {checks : SignatureChecks} :
    ∀ {count : Nat} {forked after : ForkedBeaconState Preset.mainnet},
      advanceSlotsAcross config checks count forked = .ok after → Consensus.Shaped forked.state → Consensus.Shaped after.state
  | 0, forked, after, computed, shaped => by
    simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at computed
    exact computed ▸ shaped
  | count + 1, forked, after, computed, shaped => by
    simp only [advanceSlotsAcross, bind_ok_iff] at computed
    obtain ⟨next, nextOk, rest⟩ := computed
    obtain ⟨advanced, advancedOk, upgraded⟩ := bind_ok_iff.mp nextOk
    exact advanceSlotsAcross_shaped rest
      (processUpgrades_shaped CapOrder.mainnet upgraded (advanceSlot_shaped advancedOk shaped))

/-- The slots before a block keep the shape of the state, with the upgrades on the way. -/
theorem processSlotsAcross_shaped {config : Config} {checks : SignatureChecks}
    {forked after : ForkedBeaconState Preset.mainnet} {slot : Consensus.Slot}
    (computed : processSlotsAcross config checks forked slot = .ok after) (shaped : Consensus.Shaped forked.state) :
    Consensus.Shaped after.state := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at computed
  obtain ⟨_, _, advanced⟩ := computed
  exact advanceSlotsAcross_shaped advanced shaped

theorem processSlotsAcross_slot {config : Config} {checks : SignatureChecks}
    {forked after : ForkedBeaconState Preset.mainnet} {slot : Consensus.Slot}
    (computed : processSlotsAcross config checks forked slot = .ok after) : after.state.slot = slot := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at computed
  obtain ⟨_, later, advanced⟩ := computed
  have h := advanceSlotsAcross_slot _ advanced
  have hl := UInt64.lt_iff_toNat_lt.mp later
  exact UInt64.toNat_inj.mp (by omega)

end LeanLh.Spec
