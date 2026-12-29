module

public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.ExpectedWithdrawalsKept
public import LeanLh.Spec.Lemmas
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
public import EthLib.Consensus.Proofs.Transition.Block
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
public import EthLib.Consensus.Proofs.Transition.PayloadInputs
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.RegistryWrites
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
public import EthLib.Consensus.Proofs.Transition.Withdrawals
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.BuilderRequests
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# The bounds that the envelope check assumes, along a chain

`EnvelopeOk` is a field of `Carried`.

Source: `Refines/EnvelopeOk.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

/-- From Gloas, the two bounds the envelope check assumes of the state.

The expected withdrawals fit one payload, and the latest bid holds at most the preset's blob commitments. -/
def EnvelopeOk (forked : ForkedBeaconState Preset.mainnet) : Prop :=
  ∀ gloas : .glamsterdam ≤ forked.fork,
    (forked.state.payloadExpectedWithdrawals gloas).data.size ≤ 16 ∧
      (forked.state.latestExecutionPayloadBid gloas).blobKzgCommitments.data.size ≤
        Preset.mainnet.MAX_BLOB_COMMITMENTS_PER_BLOCK.toNat

theorem envelopeOk_upgradeNext {config : Config} {checks : SignatureChecks} {pre : ForkedBeaconState Preset.mainnet}
    {post : {post : ForkedBeaconState Preset.mainnet // pre.fork < post.fork}}
    (held : EnvelopeOk pre) (ok : upgradeNext config checks pre = .ok post) : EnvelopeOk post.val := by
  obtain ⟨fork, state⟩ := pre
  cases fork <;>
    simp only [Consensus.upgradeNext, bind_ok_iff, pure, Except.pure, Except.ok.injEq, throw,
      throwThe, MonadExceptOf.throw, reduceCtorEq] at ok <;>
    first
      | (obtain ⟨_, upgraded, rfl⟩ := ok
         first
           | exact fun gloas => absurd gloas (by dsimp only; decide)
           | (intro gloas
              obtain ⟨expected, commitments⟩ := upgradeToGloas_envelope_bounds upgraded
              dsimp only at gloas ⊢
              rw [expected, commitments]
              exact ⟨by decide, by decide⟩)
           | (intro gloas
              obtain ⟨expected, commitments⟩ := upgradeToHeze_envelope_lists upgraded
              dsimp only at gloas ⊢
              rw [expected, commitments]
              exact held (Nat.le_refl _)))

theorem advanceSlotsAcross_envelopeOk {config : Config} {checks : SignatureChecks} :
    ∀ {count : Nat} {forked after : ForkedBeaconState Preset.mainnet},
      advanceSlotsAcross config checks count forked = .ok after → EnvelopeOk forked → EnvelopeOk after
  | 0, forked, after, computed, held => by
    simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at computed
    exact computed ▸ held
  | count + 1, forked, after, computed, held => by
    simp only [advanceSlotsAcross, bind_ok_iff] at computed
    obtain ⟨next, nextOk, rest⟩ := computed
    obtain ⟨advanced, advancedOk, upgraded⟩ := bind_ok_iff.mp nextOk
    have kept := envelopeKept_advanceSlot advancedOk
    have slotted : EnvelopeOk ⟨forked.fork, advanced⟩ := fun gloas => by
      dsimp only
      rw [kept.expected, kept.bid]
      exact held gloas
    exact advanceSlotsAcross_envelopeOk rest
      (processUpgrades_induction (config := config) (checks := checks) (forked := ⟨forked.fork, advanced⟩)
        (property := EnvelopeOk) (fun held stepOk => envelopeOk_upgradeNext held stepOk) slotted upgraded)

/-- The slots before a block keep `EnvelopeOk`, with the upgrades on the way. -/
theorem processSlotsAcross_envelopeOk {config : Config} {checks : SignatureChecks}
    {forked after : ForkedBeaconState Preset.mainnet} {slot : Consensus.Slot}
    (computed : processSlotsAcross config checks forked slot = .ok after) (held : EnvelopeOk forked) :
    EnvelopeOk after := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at computed
  obtain ⟨_, _, advanced⟩ := computed
  exact advanceSlotsAcross_envelopeOk advanced held

/-- A block keeps `EnvelopeOk`, for a valid blob schedule. -/
theorem processBlock_envelopeOk {fork : Fork} {config : Config} {checks : SignatureChecks}
    {engine : ExecutionEngine Preset.mainnet fork} {state after : BeaconState Preset.mainnet fork}
    {block : BeaconBlock Preset.mainnet fork}
    (blobs : .glamsterdam ≤ fork → config.blobScheduleValid Preset.mainnet = true ∧
      config.MAX_BLOBS_PER_BLOCK_ELECTRA ≤ Preset.mainnet.MAX_BLOB_COMMITMENTS_PER_BLOCK)
    (held : EnvelopeOk ⟨fork, state⟩) (computed : processBlock config checks engine state block = .ok after) :
    EnvelopeOk ⟨fork, after⟩ := fun gloas =>
  processBlock_envelope_bounds gloas (blobs gloas).1 (blobs gloas).2 (held gloas).1 computed

end LeanLh.Spec
