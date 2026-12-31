module

public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.EffectiveBalance
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.EpochNeedsBefore
public import LeanLh.Spec.EpochStages
public import LeanLh.Spec.EpochTargetBefore
public import LeanLh.Spec.KeysValid
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.Rewards
public import LeanLh.Spec.SlashValidator
public import LeanLh.Spec.Transition
public import LeanLh.Spec.Upgrade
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
public import EthLib.Consensus.Proofs.Transition.BalanceNotRaised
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
public import EthLib.Consensus.Proofs.Transition.EpochRewards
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
public import EthLib.Consensus.Proofs.Transition.Totality.SlashValidator
public import EthLib.Consensus.Proofs.Transition.Totality.Supply
public import EthLib.Consensus.Proofs.Transition.Totality.SupplyBlock
public import EthLib.Consensus.Proofs.Transition.Upgrade
public import EthLib.Consensus.Proofs.Transition.ValidatorCaps
public import EthLib.Consensus.Proofs.Transition.Withdrawals
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.BuilderRequests
public import EthLib.Consensus.Transition.ForkBoundary
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# What a walk of slots keeps, and the conditions at an epoch boundary

`EpochChain` is `EpochStart` without the facts that a walk carries from its first state.
`upgrade_of_chains` gives `UpgradeNeeds` where the walk crosses into Gloas.

Source: `Refines/TransitionFirst.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

/-- The unslashed validators hold at most the whole effective balance. -/
theorem unslashedSum_le {fork : Fork} (t : BeaconState Preset.mainnet fork) : unslashedSum t ≤ effectiveBalanceSum t := by
  rw [effectiveBalanceSum_eq_sum_range]
  refine rangeSum_le fun i _ => ?_
  unfold unslashedTerm
  cases t.validators.data[i]? with
  | none => exact Nat.le_refl _
  | some x =>
    simp only [Option.map_some, Option.getD_some]
    split <;> omega

/-- `SlashFits` from a cap on the balances and on the sums of the effective and the slashed balances. -/
theorem SlashFits.of_sums {fork : Fork} {t : BeaconState Preset.mainnet fork} {budget : Nat}
    (balances : ∀ b ∈ t.balances.data, b.toNat ≤ budget) (room : budget + effectiveBalanceSum t + 2 ^ 60 < 2 ^ 64)
    (slashed : slashedBalanceSum t + effectiveBalanceSum t < 2 ^ 64) : SlashFits t := by
  have unslashed := unslashedSum_le t
  refine ⟨fun b member => ?_, fun x member => ?_⟩
  · have := balances b (Array.mem_toList_iff.mp member)
    omega
  · have : x.toNat ≤ slashedBalanceSum t := List.le_sum_of_mem (List.mem_map_of_mem member)
    omega

/-- A walk of slots keeps the invariant, with the upgrades on the way. -/
theorem advanceSlotsAcross_invariant {config : Config} {checks : SignatureChecks} :
    ∀ {count : Nat} {forked after : ForkedBeaconState Preset.mainnet},
      advanceSlotsAcross config checks count forked = .ok after → Invariant forked.state → Invariant after.state
  | 0, forked, after, computed, holds => by
    simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at computed
    exact computed ▸ holds
  | count + 1, forked, after, computed, holds => by
    simp only [advanceSlotsAcross, bind_ok_iff] at computed
    obtain ⟨next, nextOk, rest⟩ := computed
    obtain ⟨advanced, advancedOk, upgraded⟩ := bind_ok_iff.mp nextOk
    exact advanceSlotsAcross_invariant rest
      (processUpgrades_invariant (advanceSlot_invariant holds advancedOk).1 upgraded).1

/-- The invariant and the shape hold where a walk of slots meets an epoch transition. -/
theorem boundary_invariant {config : Config} {fork f : Fork} {s : BeaconState Preset.mainnet fork} {m : Nat}
    {w c : BeaconState Preset.mainnet f} (walked : advanceSlotsAcross config .bls m ⟨fork, s⟩ = .ok ⟨f, w⟩)
    (cached : processSlot w = .ok c) (holds : Invariant s) (shaped : Consensus.Shaped s) :
    Invariant c ∧ Consensus.Shaped c := by
  have invariant : Invariant w := advanceSlotsAcross_invariant walked holds
  have shape : Consensus.Shaped w := advanceSlotsAcross_shaped walked shaped
  obtain ⟨writes, same⟩ := processSlot_ok cached
  refine ⟨(frame_processSlot cached).invariant invariant, ?_⟩
  subst same
  exact ⟨shape.balancesMatch, shape.participationMatches, shape.inactivityScoresMatch, shape.capped, shape.inside⟩

/-- One slot keeps the keys distinct. -/
theorem advanceSlot_keys {config : Config} {fork : Fork}
    {state after : BeaconState Preset.mainnet fork} (computed : advanceSlot config .bls state = .ok after)
    (keys : (validatorKeys state).Nodup) : (validatorKeys after).Nodup := by
  obtain ⟨run, rfl⟩ := advanceSlot_steps computed
  have kept : ∀ cached, processSlot state = .ok cached → cached.validators = state.validators := by
    intro cached cachedOk
    obtain ⟨writes, rfl⟩ := processSlot_ok cachedOk
    rfl
  have validators := kept run.cached run.cachedOk
  have cachedKeys : (validatorKeys run.cached).Nodup := by
    simp only [validatorKeys, validators]
    exact keys
  have epochedKeys : (validatorKeys run.epoched).Nodup := by
    obtain ⟨boundary, epochedOk⟩ | ⟨notBoundary, same⟩ := processEpochIfLastSlot_cases run.epochedOk
    · exact keys_trace (processEpoch_trace epochedOk) cachedKeys
    · rw [same]
      exact cachedKeys
  exact epochedKeys

/-- A walk of slots keeps the keys distinct, with the upgrades on the way. -/
theorem advanceSlotsAcross_keys {config : Config} :
    ∀ {count : Nat} {forked after : ForkedBeaconState Preset.mainnet},
      advanceSlotsAcross config .bls count forked = .ok after → (validatorKeys forked.state).Nodup →
      (validatorKeys after.state).Nodup
  | 0, forked, after, computed, keys => by
    simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at computed
    exact computed ▸ keys
  | count + 1, forked, after, computed, keys => by
    simp only [advanceSlotsAcross, bind_ok_iff] at computed
    obtain ⟨next, nextOk, rest⟩ := computed
    obtain ⟨advanced, advancedOk, upgraded⟩ := bind_ok_iff.mp nextOk
    exact advanceSlotsAcross_keys rest (processUpgrades_induction (forked := ⟨forked.fork, advanced⟩)
      (property := fun state => (validatorKeys state.state).Nodup)
      (fun held stepOk => (upgradeFrame_upgradeNext stepOk).pubkeysDistinct held)
      (advanceSlot_keys advancedOk keys) upgraded)

/-- From Electra a walk of slots never raises the registry load, with the upgrades on the way. -/
theorem advanceSlotsAcross_registryLoad_le {config : Config} {checks : SignatureChecks} :
    ∀ {count : Nat} {forked after : ForkedBeaconState Preset.mainnet},
      advanceSlotsAcross config checks count forked = .ok after → .pectra ≤ forked.fork →
      registryLoad after.state ≤ registryLoad forked.state
  | 0, forked, after, computed, _ => by
    simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at computed
    exact computed ▸ Nat.le_refl _
  | count + 1, forked, after, computed, electra => by
    simp only [advanceSlotsAcross, bind_ok_iff] at computed
    obtain ⟨next, nextOk, rest⟩ := computed
    have step := advanceSlotAcross_weightedRegistryLoad_le nextOk
    obtain ⟨advanced, advancedOk, upgraded⟩ := bind_ok_iff.mp nextOk
    have forward : forked.fork ≤ next.fork := processUpgrades_fork_le (forked := ⟨forked.fork, advanced⟩) upgraded
    have later : Fork.pectra ≤ next.fork := Nat.le_trans electra forward
    have one : registryLoadFactor forked.fork = 1 := by
      unfold registryLoadFactor
      exact ite_eq_right (Nat.not_lt.mpr electra)
    have one' : registryLoadFactor next.fork = 1 := by
      unfold registryLoadFactor
      exact ite_eq_right (Nat.not_lt.mpr later)
    rw [one, one', Nat.one_mul, Nat.one_mul] at step
    exact Nat.le_trans (advanceSlotsAcross_registryLoad_le rest later) step

/-- The part of `EpochStart` that a walk of slots does not carry from its first state. -/
structure EpochChain {fork : Fork} (config : Config)
    (budget scoreBound bound : Nat) (s : BeaconState Preset.mainnet fork) : Prop where
  altair : .altair ≤ fork
  queue : ∀ electra, (s.pendingConsolidations electra).data.size < 2 ^ 64
  slashed : slashedBalanceSum s * (parameters Preset.mainnet fork).PROPORTIONAL_SLASHING_MULTIPLIER.toNat < 2 ^ 64
  history : ∀ capella, (s.historicalSummaries capella).data.size < Preset.mainnet.HISTORICAL_ROOTS_LIMIT.toNat
  based : BaseRewardsFunded s
  summed : effectiveBalanceSum s ≤ budget
  balances : ∀ b ∈ s.balances.data, b.toNat ≤ budget
  scored : ∀ score ∈ (s.inactivityScores altair).data, score.toNat ≤ bound
  room : bound + config.INACTIVITY_SCORE_BIAS.toNat ≤ scoreBound
  fits : scoreBound < 2 ^ 64
  supplied : ∃ total, getTotalActiveBalance s = .ok total ∧
    balanceSum s + effectiveBalanceSum s + 2 * pendingDepositSum s +
      issuanceBound (effectiveBalanceSum s) total.toNat < 2 ^ 62
  valid : KeysValid s

/-- `EpochStart` at an epoch boundary of a walk from Electra, from `EpochChain` there. -/
theorem EpochChain.start {fork f : Fork} {config : Config}
    {budget scoreBound bound m : Nat} {s : BeaconState Preset.mainnet fork} {w c : BeaconState Preset.mainnet f}
    (chain : EpochChain config budget scoreBound bound c) (shaped : Consensus.Shaped s)
    (keys : (validatorKeys s).Nodup) (load : registryLoad s < 2 ^ 32) (invariant : Invariant s)
    (electra : .pectra ≤ fork) (walked : advanceSlotsAcross config .bls m ⟨fork, s⟩ = .ok ⟨f, w⟩)
    (cached : processSlot w = .ok c) : EpochStart config budget scoreBound bound c := by
  have carried := boundary_invariant walked cached invariant shaped
  have loaded : registryLoad c < 2 ^ 32 := by
    have le := advanceSlotsAcross_registryLoad_le walked electra
    obtain ⟨writes, rfl⟩ := processSlot_ok cached
    exact Nat.lt_of_le_of_lt le load
  have distinct : (validatorKeys c).Nodup := by
    have held := advanceSlotsAcross_keys walked keys
    obtain ⟨writes, rfl⟩ := processSlot_ok cached
    exact held
  exact ⟨chain.altair, carried.2, distinct, loaded, chain.queue, chain.slashed, chain.history, chain.based, chain.summed, chain.balances, chain.scored, chain.room, chain.fits, carried.1, chain.supplied, chain.valid⟩

/-- The upgrade to Gloas on a walk from Electra, from `EpochChain` at the boundary before it. -/
theorem upgrade_of_chains {fork : Fork} {config : Config}
    {budget scoreBound target : Nat} {s : BeaconState Preset.mainnet fork} (shaped : Consensus.Shaped s)
    (keys : (validatorKeys s).Nodup) (load : registryLoad s < 2 ^ 32) (invariant : Invariant s)
    (electra : .pectra ≤ fork)
    (chains : ∀ m f w (c : BeaconState Preset.mainnet f), advanceSlotsAcross config .bls m ⟨fork, s⟩ = .ok ⟨f, w⟩ →
      processSlot w = .ok c → (c.slot.toNat + 1) % 32 = 0 → c.slot.toNat < target →
      ∃ bound, EpochChain config budget scoreBound bound c)
    (gloas : ∀ m w (c : BeaconState Preset.mainnet .fusaka), advanceSlotsAcross config .bls m ⟨fork, s⟩ = .ok ⟨.fusaka, w⟩ →
      processSlot w = .ok c → c.slot.toNat + 1 = config.GLOAS_FORK_EPOCH.toNat * 32 →
      registryLoad c + 1 < 2 ^ 32 ∧ ∀ ahead : UInt64, ahead = 1 ∨ ahead = 2 → ∀ active,
        getActiveValidatorIndicesChecked c (getCurrentEpoch c + ahead) = .ok active → 32 ≤ active.length) :
    ∀ m w u, advanceSlotsAcross config .bls m ⟨fork, s⟩ = .ok ⟨.fusaka, w⟩ →
      advanceSlot config .bls w = .ok u → u.slot.toNat = config.GLOAS_FORK_EPOCH.toNat * 32 → u.slot.toNat ≤ target →
      UpgradeNeeds u := by
  intro m w u walked advanced due early
  obtain ⟨run, -⟩ := advanceSlot_steps advanced
  have cached := run.cachedOk
  have next := advanceSlot_slot advanced
  have slot : run.cached.slot.toNat = w.slot.toNat := by
    obtain ⟨writes, same⟩ := processSlot_ok cached
    rw [same]
  obtain ⟨spare, draws⟩ := gloas m w run.cached walked cached (by omega)
  obtain ⟨bound, chain⟩ := chains m .fusaka w run.cached walked cached (by omega) (by omega)
  exact UpgradeNeeds.of_start (chain.start shaped keys load invariant electra walked cached) cached advanced
    (by omega) spare draws

/-- The shape the block steps read, after the slots before a block from Electra. -/
theorem processSlotsAcross_localShaped {fork : Fork} {config : Config} {s : BeaconState Preset.mainnet fork}
    {slot : Consensus.Slot} {after : ForkedBeaconState Preset.mainnet}
    (computed : processSlotsAcross config .bls ⟨fork, s⟩ slot = .ok after) (shaped : Consensus.Shaped s)
    (keys : (validatorKeys s).Nodup) (load : registryLoad s < 2 ^ 32) (electra : .pectra ≤ fork) :
    Shaped after.state := by
  have shape := processSlotsAcross_shaped computed shaped
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at computed
  obtain ⟨_, _, advanced⟩ := computed
  have le : registryLoad after.state ≤ registryLoad s := advanceSlotsAcross_registryLoad_le advanced electra
  have size : after.state.validators.data.size ≤ registryLoad after.state := Nat.le_add_right _ _
  exact ⟨by omega, shape.balancesMatch, shape.participationMatches, shape.inactivityScoresMatch,
    advanceSlotsAcross_keys advanced keys⟩

end LeanLh.Spec
