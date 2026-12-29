module

public import LeanLh.Spec.AttestationApplied
public import LeanLh.Spec.AttestationBlock
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.EpochStages
public import LeanLh.Spec.EpochTargetBefore
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.ProcessEpoch
public import LeanLh.Spec.TransitionFirst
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
public import EthLib.Consensus.Proofs.Transition.BuilderDebtWithdrawals
public import EthLib.Consensus.Proofs.Transition.BuilderPayments
public import EthLib.Consensus.Proofs.Transition.BuilderRequests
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
public import EthLib.Consensus.Proofs.Transition.PartialWithdrawalQueue
public import EthLib.Consensus.Proofs.Transition.ParticipationFrames
public import EthLib.Consensus.Proofs.Transition.PayloadInputs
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
public import EthLib.Consensus.Transition.ParentPayload
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# Three times the effective balances fit 64 bits, across slots

Source: `Refines/EffectiveFitsWalk.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

variable {config : Config}

/-- Three times the sum of the effective balances fits 64 bits. -/
def EffectiveFits {fork : Fork} (state : BeaconState Preset.mainnet fork) : Prop :=
  effectiveBalanceSum state * 3 < 2 ^ 64

theorem EffectiveFits.of_data {fork f : Fork} {s : BeaconState Preset.mainnet fork} {t : BeaconState Preset.mainnet f}
    (fits : EffectiveFits s) (same : t.validators.data = s.validators.data) : EffectiveFits t := by
  unfold EffectiveFits effectiveBalanceSum at fits ⊢
  rw [same]
  exact fits

/-- The upgrades due at a slot keep the bound, from Fulu and short of Heze. -/
theorem processUpgrades_effectiveFits {forked after : ForkedBeaconState Preset.mainnet}
    (computed : processUpgrades config .bls forked = .ok after) (fulu : .fusaka ≤ forked.fork)
    (notHeze : after.fork < .hegota) (fits : EffectiveFits forked.state) : EffectiveFits after.state := by
  have both : after.fork < .hegota → .fusaka ≤ after.fork ∧ EffectiveFits after.state := by
    refine processUpgrades_induction
      (property := fun st => st.fork < .hegota → .fusaka ≤ st.fork ∧ EffectiveFits st.state)
      ?_ (fun _ => ⟨fulu, fits⟩) computed
    intro pre post held stepOk early
    obtain ⟨preFulu, preFits⟩ := held (Nat.lt_trans post.property early)
    obtain ⟨preFork, preState⟩ := pre
    cases preFork <;>
      simp only [upgradeNext, bind_ok_iff, pure, Except.pure, Except.ok.injEq, throw, throwThe,
        MonadExceptOf.throw, reduceCtorEq] at stepOk
    all_goals first
      | (dsimp only at preFulu
         exact absurd preFulu (by decide))
      | (obtain ⟨a, ok, rfl⟩ := stepOk
         dsimp only at early ⊢
         first
           | exact ⟨by decide, preFits.of_data (upgradeToGloas_spec ok).1⟩
           | exact absurd early (by decide))
  exact (both notHeze).2

/-- A walk of slots never moves to an earlier fork. -/
theorem advanceSlotsAcross_fork_le {checks : SignatureChecks} :
    ∀ {count : Nat} {forked after : ForkedBeaconState Preset.mainnet},
      advanceSlotsAcross config checks count forked = .ok after → forked.fork ≤ after.fork
  | 0, forked, after, computed => by
    simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at computed
    exact computed ▸ Nat.le_refl _
  | count + 1, forked, after, computed => by
    simp only [advanceSlotsAcross, bind_ok_iff] at computed
    obtain ⟨next, nextOk, rest⟩ := computed
    obtain ⟨advanced, advancedOk, upgraded⟩ := bind_ok_iff.mp nextOk
    exact Nat.le_trans (processUpgrades_fork_le (forked := ⟨forked.fork, advanced⟩) upgraded)
      (advanceSlotsAcross_fork_le rest)

/-- A walk of slots keeps the bound, when each epoch on the way ends within it.

The walk starts at Fulu or later and ends short of Heze. -/
theorem advanceSlotsAcross_effectiveFits :
    ∀ {count : Nat} {forked after : ForkedBeaconState Preset.mainnet},
      advanceSlotsAcross config .bls count forked = .ok after → .fusaka ≤ forked.fork → after.fork < .hegota →
      EffectiveFits forked.state →
      (∀ m f w (c t : BeaconState Preset.mainnet f), m < count →
        advanceSlotsAcross config .bls m forked = .ok ⟨f, w⟩ → processSlot w = .ok c →
        (c.slot.toNat + 1) % 32 = 0 → processEpoch config .bls c = .ok t → EffectiveFits t) →
      EffectiveFits after.state
  | 0, forked, after, computed, _, _, fits, _ => by
    simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at computed
    exact computed ▸ fits
  | count + 1, forked, after, computed, fulu, notHeze, fits, epochs => by
    have whole := computed
    simp only [advanceSlotsAcross, bind_ok_iff] at computed
    obtain ⟨next, nextOk, rest⟩ := computed
    obtain ⟨advanced, advancedOk, upgraded⟩ := bind_ok_iff.mp nextOk
    have later : next.fork < .hegota := Nat.lt_of_le_of_lt (advanceSlotsAcross_fork_le rest) notHeze
    have forward : forked.fork ≤ next.fork := processUpgrades_fork_le (forked := ⟨forked.fork, advanced⟩) upgraded
    have stepped : EffectiveFits advanced := by
      obtain ⟨run, rfl⟩ := advanceSlot_steps advancedOk
      obtain ⟨writes, cachedEq⟩ := processSlot_ok run.cachedOk
      have epoched : EffectiveFits run.epoched := by
        obtain ⟨boundary, epochedOk⟩ | ⟨_, same⟩ := epochIfLast_cases run.epochedOk
        · refine epochs 0 forked.fork forked.state run.cached run.epoched (Nat.succ_pos _) rfl run.cachedOk ?_
            epochedOk
          have summed := Uint64.addChecked_ok_iff.mp run.nextOk
          have slotEq : run.cached.slot = forked.state.slot := by rw [cachedEq]
          have mod := congrArg UInt64.toNat boundary
          rw [UInt64.toNat_mod] at mod
          have last : run.next.toNat % 32 = 0 := mod
          have next : run.next.toNat = forked.state.slot.toNat + 1 := summed.2
          rw [slotEq]
          omega
        · rw [same]
          exact fits.of_data (by rw [cachedEq])
      exact epoched.of_data rfl
    refine advanceSlotsAcross_effectiveFits rest (Nat.le_trans fulu forward) notHeze
      (processUpgrades_effectiveFits upgraded fulu later stepped) ?_
    intro m f w c t small walked cached boundary epochOk
    refine epochs (m + 1) f w c t (Nat.succ_lt_succ small) ?_ cached boundary epochOk
    simp only [advanceSlotsAcross, bind_ok_iff]
    exact ⟨next, nextOk, walked⟩

/-- The slots before a block keep the bound, from `EpochChain` at each epoch boundary on the way. -/
theorem processSlotsAcross_effectiveFits {fork : Fork} {budget scoreBound : Nat}
    {s : BeaconState Preset.mainnet fork} {slot : Consensus.Slot} {after : ForkedBeaconState Preset.mainnet}
    {target : Nat} (computed : processSlotsAcross config .bls ⟨fork, s⟩ slot = .ok after) (htarget : slot.toNat = target)
    (fulu : .fusaka ≤ fork) (notHeze : after.fork < .hegota) (fits : EffectiveFits s)
    (shaped : Consensus.Shaped s) (keys : (validatorKeys s).Nodup) (load : registryLoad s < 2 ^ 32)
    (invariant : Invariant s)
    (chains : ∀ m f w (c : BeaconState Preset.mainnet f), advanceSlotsAcross config .bls m ⟨fork, s⟩ = .ok ⟨f, w⟩ →
      processSlot w = .ok c → (c.slot.toNat + 1) % 32 = 0 → c.slot.toNat < target →
      ∃ bound, EpochChain config budget scoreBound bound c) :
    EffectiveFits after.state := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at computed
  obtain ⟨_, _, advanced⟩ := computed
  refine advanceSlotsAcross_effectiveFits advanced fulu notHeze fits ?_
  intro m f w c t small walked cached boundary epochOk
  have reached := advanceSlotsAcross_slot m walked
  have slotEq : c.slot = w.slot := by
    obtain ⟨writes, rfl⟩ := processSlot_ok cached
    rfl
  obtain ⟨bound, chain⟩ := chains m f w c walked cached boundary (by
    rw [slotEq, ← htarget]
    have : w.slot.toNat = s.slot.toNat + m := reached
    omega)
  have start := chain.start shaped keys load invariant (Nat.le_trans (by decide) fulu) walked cached
  exact (EpochNeeds.of_start start).reseed t (processEpoch_trace epochOk)

end LeanLh.Spec
