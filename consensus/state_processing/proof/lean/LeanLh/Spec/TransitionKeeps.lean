module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.BalanceFloorWalk
public import LeanLh.Spec.EffectiveCapped
public import LeanLh.Spec.EffectiveFitsBlock
public import LeanLh.Spec.EffectiveFitsWalk
public import LeanLh.Spec.EnvelopeOk
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.EpochNeedsBefore
public import LeanLh.Spec.EpochStages
public import LeanLh.Spec.EpochTargetBefore
public import LeanLh.Spec.Eth1Votes
public import LeanLh.Spec.KeysValid
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.LookaheadKept
public import LeanLh.Spec.ParentPayloadFrame
public import LeanLh.Spec.PaymentsWalk
public import LeanLh.Spec.PendingSum
public import LeanLh.Spec.PtcWindowBlock
public import LeanLh.Spec.PtcWindowWalk
public import LeanLh.Spec.QueuesFit
public import LeanLh.Spec.QueuesFitWalk
public import LeanLh.Spec.Rewards
public import LeanLh.Spec.TargetTotal
public import LeanLh.Spec.Transition
public import LeanLh.Spec.TransitionFirst
public import LeanLh.Spec.WithdrawalIndex
public import EthLib.Base.Proofs.ByteOrder
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Containers.Bid
public import EthLib.Consensus.Proofs.Containers.Builder
public import EthLib.Consensus.Proofs.Containers.Misc
public import EthLib.Consensus.Proofs.Containers.State
public import EthLib.Consensus.Proofs.ForkSchedule
public import EthLib.Consensus.Proofs.Participation
public import EthLib.Consensus.Proofs.PayloadTimeliness
public import EthLib.Consensus.Proofs.Shuffle
public import EthLib.Consensus.Proofs.ShufflePermutation
public import EthLib.Consensus.Proofs.Signing
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.AttesterSlashingEpoch
public import EthLib.Consensus.Proofs.Transition.BalanceNotRaised
public import EthLib.Consensus.Proofs.Transition.BalanceNotRaisedBlock
public import EthLib.Consensus.Proofs.Transition.Block
public import EthLib.Consensus.Proofs.Transition.BlockLedger
public import EthLib.Consensus.Proofs.Transition.BuilderDebtBlock
public import EthLib.Consensus.Proofs.Transition.BuilderDebtWithdrawals
public import EthLib.Consensus.Proofs.Transition.BuilderPayments
public import EthLib.Consensus.Proofs.Transition.BuilderRequests
public import EthLib.Consensus.Proofs.Transition.ChainRoots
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
public import EthLib.Consensus.Proofs.Transition.LookaheadActive
public import EthLib.Consensus.Proofs.Transition.Operations
public import EthLib.Consensus.Proofs.Transition.PartialWithdrawalQueue
public import EthLib.Consensus.Proofs.Transition.ParticipationFrames
public import EthLib.Consensus.Proofs.Transition.PayloadInputs
public import EthLib.Consensus.Proofs.Transition.PaymentReleaseRun
public import EthLib.Consensus.Proofs.Transition.ProposerLookahead
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.RegistryWrites
public import EthLib.Consensus.Proofs.Transition.Requests
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.RootLinks
public import EthLib.Consensus.Proofs.Transition.SlashingsHistory
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.SyncAggregate
public import EthLib.Consensus.Proofs.Transition.Totality.Bound
public import EthLib.Consensus.Proofs.Transition.Totality.ChainBlock
public import EthLib.Consensus.Proofs.Transition.Totality.EpochBounds
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.PendingDeposits
public import EthLib.Consensus.Proofs.Transition.Totality.PotentialSteps
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoad
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadChain
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proofs.Transition.Totality.Shape
public import EthLib.Consensus.Proofs.Transition.Totality.ShapeBlock
public import EthLib.Consensus.Proofs.Transition.Totality.SlashValidator
public import EthLib.Consensus.Proofs.Transition.Totality.Supply
public import EthLib.Consensus.Proofs.Transition.Totality.SupplyBlock
public import EthLib.Consensus.Proofs.Transition.Upgrade
public import EthLib.Consensus.Proofs.Transition.ValidatorCaps
public import EthLib.Consensus.Proofs.Transition.Withdrawals
public import EthLib.Consensus.Proofs.Transition.WithdrawalsPass
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.BuilderRequests
public import EthLib.Consensus.Transition.ForkBoundary
public import EthLib.Consensus.Transition.ParentPayload
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# What one transition hands to the next

`Carried` holds of each state that a chain reaches at the end of a block.
`Carried.after_transition` keeps it across the slots and the block of one transition.
`EpochSupply` is what each epoch boundary on the way still assumes.

Source: `Refines/TransitionKeeps.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

/-- From Gloas, a block adds at most its builder deposits to the registry of builders. -/
theorem processBlock_builders_le {fork : Fork} {config : Config} {checks : SignatureChecks}
    {s d : BeaconState Preset.mainnet fork} {engine : ExecutionEngine Preset.mainnet fork}
    {block : BeaconBlock Preset.mainnet fork} (gloas : .glamsterdam ≤ fork)
    (computed : processBlock config checks engine s block = .ok d) :
    (d.builders gloas).data.size ≤ (s.builders gloas).data.size +
      ((block.body.parentExecutionRequests gloas).builderDeposits gloas).data.size := by
  obtain ⟨parented, headed, _, _, _, _, _, parentOk, headedOk, -, -, -, -, -, -, size⟩ :=
    processBlock_gloas_steps gloas computed
  have kept : headed.builders = parented.builders := by
    obtain ⟨_, _, rfl⟩ := processBlockHeader_eq headedOk
    rfl
  rw [← size, kept]
  exact (parentPayloadFrame parentOk).builders

/-- The facts about a state that one transition hands to the next. -/
structure Carried (forked : ForkedBeaconState Preset.mainnet) : Prop where
  shaped : Consensus.Shaped forked.state
  keys : (validatorKeys forked.state).Nodup
  invariant : Invariant forked.state
  window : WindowOk forked
  effective : EffectiveFits forked.state
  nonempty : 0 < forked.state.validators.data.size
  payments : PaymentsOk forked
  queues : QueuesOk forked
  lookahead : LookaheadActive forked.state
  envelope : EnvelopeOk forked
  header : forked.state.latestBlockHeader.slot ≤ forked.state.slot
  valid : KeysValid forked.state
  pending : PendingOk forked
  votes : VotesOk forked
  counted : CountedOk forked

/-- What an epoch boundary of a walk still assumes: `EpochChain` less what `Carried` and `BalanceFloor` give. -/
structure EpochSupply {fork : Fork} (config : Config)
    (budget scoreBound bound : Nat) (s : BeaconState Preset.mainnet fork) (altair : .altair ≤ fork) : Prop where
  slashed : slashedBalanceSum s * (parameters Preset.mainnet fork).PROPORTIONAL_SLASHING_MULTIPLIER.toNat < 2 ^ 64
  history : ∀ capella, (s.historicalSummaries capella).data.size < Preset.mainnet.HISTORICAL_ROOTS_LIMIT.toNat
  /-- The sum of all effective balances is at most `budget` and at most 140 million ETH. With more than about 140.5 million
  ETH, a validator of 1 ETH that misses all 512 seats of a sync committee can lose more than `BalanceFloor` leaves. -/
  summed : effectiveBalanceSum s ≤ min budget (140 * 10 ^ 15)
  balances : ∀ b ∈ s.balances.data, b.toNat ≤ budget
  scored : ∀ score ∈ (s.inactivityScores altair).data, score.toNat ≤ bound
  room : bound + config.INACTIVITY_SCORE_BIAS.toNat ≤ scoreBound
  fits : scoreBound < 2 ^ 64
  /-- The balances, the effective balances and the pending deposits are far below 64 bits, with room for the rewards of the
  epoch. See `supplied_of_stake` for when it holds. -/
  supplied : ∃ total, getTotalActiveBalance s = .ok total ∧
    balanceSum s + effectiveBalanceSum s + 2 * pendingDepositSum s +
      issuanceBound (effectiveBalanceSum s) total.toNat < 2 ^ 62

/-- The slots keep the slot of the latest header. -/
theorem advanceSlotsAcross_headerSlot {config : Config} {checks : SignatureChecks} :
    ∀ {count : Nat} {s t : ForkedBeaconState Preset.mainnet}, advanceSlotsAcross config checks count s = .ok t →
      t.state.latestBlockHeader.slot = s.state.latestBlockHeader.slot
  | 0, s, t, ok => by
    simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at ok
    rw [← ok]
  | count + 1, s, t, ok => by
    simp only [advanceSlotsAcross, bind_ok_iff] at ok
    obtain ⟨next, nextOk, rest⟩ := ok
    refine (advanceSlotsAcross_headerSlot rest).trans ?_
    obtain ⟨-, -, -, _, -, header⟩ := advanceSlotAcross_cases nextOk
    rw [header]
    split <;> rfl

/-- `EpochChain` at each epoch boundary of a walk, from `EpochSupply` there, and `Carried` and `BalanceFloor` before the walk. -/
theorem chains_of_supplies {fork : Fork} {config : Config}
    {budget scoreBound : Nat} {s : BeaconState Preset.mainnet fork} {limit : Nat}
    (held : Carried ⟨fork, s⟩) (floor : BalanceFloor config s) (fulu : .fusaka ≤ fork)
    (supplies : ∀ m f w (c : BeaconState Preset.mainnet f) (altair : .altair ≤ f),
      advanceSlotsAcross config .bls m ⟨fork, s⟩ = .ok ⟨f, w⟩ →
      processSlot w = .ok c → (c.slot.toNat + 1) % 32 = 0 → c.slot.toNat < limit →
      ∃ bound, EpochSupply config budget scoreBound bound c altair) :
    ∀ m f w (c : BeaconState Preset.mainnet f), advanceSlotsAcross config .bls m ⟨fork, s⟩ = .ok ⟨f, w⟩ →
      processSlot w = .ok c → (c.slot.toNat + 1) % 32 = 0 → c.slot.toNat < limit →
      ∃ bound, EpochChain config budget scoreBound bound c := by
  intro m f w c walked cached boundary small
  have later : fork ≤ f := advanceSlotsAcross_fork_le walked
  have altair : Fork.altair ≤ f := Nat.le_trans (by decide) (Nat.le_trans fulu later)
  obtain ⟨bound, supply⟩ := supplies m f w c altair walked cached boundary small
  have fit := advanceSlotsAcross_queuesOk walked held.queues
  have reached : KeysValid w := keysValid_advanceSlotsAcross walked held.valid
  have shaped : Consensus.Shaped w := advanceSlotsAcross_shaped walked held.shaped
  have invariant : Invariant w := advanceSlotsAcross_invariant walked held.invariant
  have header : w.latestBlockHeader.slot ≤ w.slot := by
    have same : w.latestBlockHeader.slot = s.latestBlockHeader.slot := advanceSlotsAcross_headerSlot walked
    have slot : w.slot.toNat = s.slot.toNat + m := advanceSlotsAcross_slot m walked
    have before := UInt64.le_iff_toNat_le.mp held.header
    rw [same, UInt64.le_iff_toNat_le, slot]
    exact Nat.le_trans before (Nat.le_add_right _ _)
  have cachedHeader : c.latestBlockHeader.slot ≤ c.slot := by
    obtain ⟨_, -, latest⟩ := processSlot_latestBlockHeader cached
    rw [latest, processSlot_slot cached]
    split <;> exact header
  have cachedFloor := balanceFloor_processSlot cached (balanceFloor_advanceSlotsAcross fulu held.invariant walked floor)
  obtain ⟨writes, rfl⟩ := processSlot_ok cached
  have based := cachedFloor.funded altair cachedHeader boundary invariant.registryIndexable
    (effective_le_of_capped (s := w) shaped.capped) (Nat.le_trans supply.summed (Nat.min_le_right _ _))
  exact ⟨bound, altair, fun electra => Nat.lt_of_le_of_lt (fit electra).2 (by decide), supply.slashed, supply.history, based,
    Nat.le_trans supply.summed (Nat.min_le_left _ _), supply.balances, supply.scored, supply.room, supply.fits, supply.supplied, reached⟩

/-- After the slots before a block, the registry is within its limit. -/
theorem Carried.within {fork bf : Fork} {config : Config} {s : BeaconState Preset.mainnet fork}
    {st : BeaconState Preset.mainnet bf} {slot : Consensus.Slot} (held : Carried ⟨fork, s⟩) (fulu : .fusaka ≤ fork)
    (load : registryLoad s < 2 ^ 32) (slots : processSlotsAcross config .bls ⟨fork, s⟩ slot = .ok ⟨bf, st⟩) :
    st.RegistryWithinLimit := by
  have local_ := processSlotsAcross_localShaped slots held.shaped held.keys load (Nat.le_trans (by decide) fulu)
  exact Nat.le_trans (Nat.le_of_lt local_.1) (by decide)

/-- The slots and the block of one transition keep `Carried`, from Fulu and short of Heze.

The block carries no deposit, and `EpochChain` holds at each epoch boundary on the way.
From Gloas, `builderRoom` keeps the registry of builders within `2 ^ 40` entries. -/
theorem Carried.after_transition {fork bf : Fork} {config : Config} {checks : SignatureChecks} {budget scoreBound : Nat} {s : BeaconState Preset.mainnet fork}
    {st d : BeaconState Preset.mainnet bf} {engine : ExecutionEngine Preset.mainnet bf}
    {block : BeaconBlock Preset.mainnet bf} {slot : Consensus.Slot} (held : Carried ⟨fork, s⟩)
    (slots : processSlotsAcross config .bls ⟨fork, s⟩ slot = .ok ⟨bf, st⟩)
    (applied : processBlock config checks engine st block = .ok d) (fulu : .fusaka ≤ fork) (notHeze : bf < .hegota)
    (none : (block.body.deposits notHeze).data.size = 0) (load : registryLoad s < 2 ^ 32)
    (chains : ∀ m f w (c : BeaconState Preset.mainnet f), advanceSlotsAcross config .bls m ⟨fork, s⟩ = .ok ⟨f, w⟩ →
      processSlot w = .ok c → (c.slot.toNat + 1) % 32 = 0 → c.slot.toNat < slot.toNat →
      ∃ bound, EpochChain config budget scoreBound bound c)
    (builderRoom : ∀ gloas : .glamsterdam ≤ bf, (st.builders gloas).data.size +
      ((block.body.parentExecutionRequests gloas).builderDeposits gloas).data.size ≤ 2 ^ 40)
    (blobs : .glamsterdam ≤ bf → config.blobScheduleValid Preset.mainnet = true ∧
      config.MAX_BLOBS_PER_BLOCK_ELECTRA ≤ Preset.mainnet.MAX_BLOB_COMMITMENTS_PER_BLOCK) :
    Carried ⟨bf, d⟩ := by
  have shaped : Consensus.Shaped st := processSlotsAcross_shaped slots held.shaped
  have local_ := processSlotsAcross_localShaped slots held.shaped held.keys load (Nat.le_trans (by decide) fulu)
  have walked := slots
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at walked
  obtain ⟨_, _, advanced⟩ := walked
  have invariant : Invariant st := advanceSlotsAcross_invariant advanced held.invariant
  have keys : (validatorKeys st).Nodup := advanceSlotsAcross_keys advanced held.keys
  have within : st.RegistryWithinLimit := Nat.le_trans (Nat.le_of_lt local_.1) (by decide)
  have frame := frame_processBlock applied
  exact ⟨processBlock_shaped (by decide) applied shaped, frame.pubkeysDistinct keys, frame.invariant invariant,
    windowOk_after_block slots applied within held.nonempty held.window,
    (processSlotsAcross_effectiveFits slots rfl fulu notHeze held.effective held.shaped held.keys load
      held.invariant chains).after_block applied notHeze none,
    Nat.lt_of_lt_of_le held.nonempty
      (Nat.le_trans (processSlotsAcross_registryGrows slots) (stepKeeps_processBlock applied).1),
    paymentsOk_processBlock (processSlotsAcross_paymentsOk slots held.payments)
      (by
        have upper := processBlock_validators_size_le applied
        have count : blockDepositCount block.body = 0 := by simp [blockDepositCount, none]
        have fits : st.validators.data.size < 2 ^ 32 := local_.1
        show d.validators.data.size ≤ 2 ^ 40
        omega)
      (fun gloas => Nat.le_trans (processBlock_builders_le gloas applied) (builderRoom gloas)) applied,
    fun electra => by
      by_cases gloas : Fork.glamsterdam ≤ bf
      · exact queuesFit_processBlock gloas applied (processSlotsAcross_queuesOk slots held.queues electra)
      · exact QueuesFit.of_pre d electra (Nat.lt_of_not_le gloas),
    (processSlotsAcross_lookaheadActive slots held.lookahead).processBlock (by decide) applied,
    processBlock_envelopeOk blobs (processSlotsAcross_envelopeOk slots held.envelope) applied, by
      obtain ⟨_, _, latest⟩ := latestBlockHeader_processBlock applied
      show d.latestBlockHeader.slot ≤ d.slot
      rw [latest, frame.slot, (processBlock_parentRoot applied).1]
      exact UInt64.le_refl _,
    keysValid_processBlock applied notHeze none (keysValid_processSlotsAcross slots held.valid),
    fun electra => pendingFits_processBlock electra applied
      (processSlotsAcross_pendingOk slots held.pending electra),
    fun early => votesFit_processBlock early applied (processSlotsAcross_votesOk slots held.votes early),
    withdrawalsCounted_processBlock applied (processSlotsAcross_countedOk slots held.counted)⟩

/-- One transition from Electra adds at most the load of its block to `registryLoad`. -/
theorem registryLoad_after_transition {fork bf : Fork} {config : Config} {checks : SignatureChecks}
    {s : BeaconState Preset.mainnet fork} {st d : BeaconState Preset.mainnet bf}
    {engine : ExecutionEngine Preset.mainnet bf} {block : BeaconBlock Preset.mainnet bf} {slot : Consensus.Slot}
    (slots : processSlotsAcross config .bls ⟨fork, s⟩ slot = .ok ⟨bf, st⟩)
    (applied : processBlock config checks engine st block = .ok d) (electra : .pectra ≤ fork) :
    registryLoad d ≤ registryLoad s + blockLoadBound block.body := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at slots
  obtain ⟨_, _, advanced⟩ := slots
  have walked : registryLoad st ≤ registryLoad s := advanceSlotsAcross_registryLoad_le advanced electra
  have added := processBlock_registryLoad_le applied
  omega

end LeanLh.Spec
