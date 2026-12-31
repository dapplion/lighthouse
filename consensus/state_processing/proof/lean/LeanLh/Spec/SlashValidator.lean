module

public import LeanLh.Spec.EffectiveBalance
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.ExecutionRequests
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.Shuffling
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
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.Requests
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.StateTransition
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
# What one slashing changes

`SlashFits` says that each balance and each slashings entry has room for the balances not yet slashed.
`SlashShape` lists the fields that a slashing writes.
`rawTarget_slash` drops the term of the validator from the target weight.

Source: `Refines/SlashValidator.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

variable {fork : Fork}

theorem initiate_shape {config : Config} {st st' : BeaconState Preset.mainnet fork} {idx : ValidatorIndex}
    (h : initiateValidatorExit config st idx = .ok st') :
    ∃ vs left earliest,
      st' = { st with validators := vs, exitBalanceToConsume := left, earliestExitEpoch := earliest } := by
  obtain ⟨v, found, ⟨_, rfl⟩ | ⟨_, queued, ee, we, queue, _, set⟩⟩ := initiateValidatorExit_ok h
  · exact ⟨_, _, _, rfl⟩
  · obtain ⟨left, earliest, rfl⟩ := exitEpochAndUpdateChurnAtFork_eq queue
    obtain ⟨inside, rfl⟩ := setValidator_ok set
    exact ⟨_, left, earliest, rfl⟩

/-- The weight one validator adds to a target sum. -/
def targetTerm (t : BeaconState Preset.mainnet fork) (flags : Array ParticipationFlags) (ep : Epoch) (i : Nat) : Nat :=
  if inTarget t flags ep i then Consensus.balanceAt t i else 0

theorem rawTarget_eq (t : BeaconState Preset.mainnet fork) (flags : Array ParticipationFlags) (ep : Epoch) :
    rawTarget t flags ep = rangeSum t.validators.data.size (targetTerm t flags ep) := rfl

theorem targetTerm_le (t : BeaconState Preset.mainnet fork) (flags : Array ParticipationFlags) (ep : Epoch) {k : Nat}
    (hk : k < t.validators.data.size) : targetTerm t flags ep k ≤ rawTarget t flags ep := by
  have h := rangeSum_update (f := targetTerm t flags ep)
    (g := fun i => if i = k then 0 else targetTerm t flags ep i) hk (fun i _ hik => by simp [hik])
  simp only [↓reduceIte] at h
  rw [rawTarget_eq]
  omega

/-- Slashing one validator drops its term from the sum. -/
theorem rawTarget_slash {t t' : BeaconState Preset.mainnet fork} (flags : Array ParticipationFlags) (ep : Epoch)
    {k : Nat} (hk : k < t.validators.data.size) (hsize : t'.validators.data.size = t.validators.data.size)
    (hother : ∀ j, k ≠ j → t'.validators.data[j]? = t.validators.data[j]?)
    (hk' : inTarget t' flags ep k = false) :
    rawTarget t' flags ep + targetTerm t flags ep k = rawTarget t flags ep := by
  have hterm : ∀ i < t.validators.data.size, i ≠ k → targetTerm t flags ep i = targetTerm t' flags ep i := by
    intro i _ hik
    unfold targetTerm inTarget Consensus.balanceAt
    rw [hother i (Ne.symm hik)]
  have h := rangeSum_update hk hterm
  have h0 : targetTerm t' flags ep k = 0 := by simp [targetTerm, hk']
  rw [rawTarget_eq, rawTarget_eq, hsize]
  omega

theorem whistleblower_quotient (electra : .pectra ≤ fork) :
    (parameters Preset.mainnet fork).WHISTLEBLOWER_REWARD_QUOTIENT = 4096 := by
  simp [parameters, electra]
  rfl

theorem penalty_quotient (electra : .pectra ≤ fork) :
    (parameters Preset.mainnet fork).MIN_SLASHING_PENALTY_QUOTIENT = 4096 := by
  simp [parameters, electra]
  rfl

theorem RequestStep.congr {t u u' : BeaconState Preset.mainnet fork} (h : RequestStep t u) (hslot : u'.slot = u.slot)
    (hv : u'.validators = u.validators) : RequestStep t u' where
  slot := hslot.trans h.slot
  size := by rw [hv]; exact h.size
  active ep hle pos := by
    have : isActiveAt u' ep pos = isActiveAt u ep pos := by unfold isActiveAt; rw [hv]
    rw [this]; exact h.active ep hle pos
  effective i := by
    have : effectiveAt ⟨fork, u'⟩ i = effectiveAt ⟨fork, u⟩ i := by unfold effectiveAt; dsimp only; rw [hv]
    rw [this]; exact h.effective i
  keys := by
    have : validatorKeys u' = validatorKeys u := by unfold validatorKeys; rw [hv]
    rw [this]; exact h.keys

/-- The effective balance of the validator at a position, unless it is slashed. -/
def unslashedTerm (t : BeaconState Preset.mainnet fork) (j : Nat) : Nat :=
  ((t.validators.data[j]?).map fun v => if v.slashed then 0 else v.effectiveBalance.toNat).getD 0

/-- The sum of the effective balances of the validators not slashed. -/
def unslashedSum (t : BeaconState Preset.mainnet fork) : Nat := rangeSum t.validators.data.size (unslashedTerm t)

/-- One at a position whose validator is not slashed. -/
def unslashedOne (t : BeaconState Preset.mainnet fork) (j : Nat) : Nat :=
  ((t.validators.data[j]?).map fun v => if v.slashed then 0 else 1).getD 0

def unslashedCount (t : BeaconState Preset.mainnet fork) : Nat := rangeSum t.validators.data.size (unslashedOne t)

/-- Each balance and each slashings entry has room for every effective balance not yet slashed.

Each balance also keeps `2 ^ 60` of room, for the rewards the rest of the block pays. -/
def SlashFits (t : BeaconState Preset.mainnet fork) : Prop :=
  (∀ b ∈ t.balances.data.toList, b.toNat + unslashedSum t + 2 ^ 60 < 2 ^ 64) ∧
  ∀ x ∈ t.slashings.elements.toList, x.toNat + unslashedSum t < 2 ^ 64

theorem SlashFits.step {t t' : BeaconState Preset.mainnet fork} (eb : Nat) (h : SlashFits t)
    (hU : unslashedSum t' + eb = unslashedSum t)
    (hb : ∀ b ∈ t'.balances.data.toList, ∃ b0 ∈ t.balances.data.toList, b.toNat ≤ b0.toNat + eb)
    (hs : ∀ x ∈ t'.slashings.elements.toList, ∃ x0 ∈ t.slashings.elements.toList, x.toNat ≤ x0.toNat + eb) :
    SlashFits t' := by
  refine ⟨fun b hm => ?_, fun x hm => ?_⟩
  · obtain ⟨b0, hb0, hle⟩ := hb b hm
    have := h.1 b0 hb0
    omega
  · obtain ⟨x0, hx0, hle⟩ := hs x hm
    have := h.2 x0 hx0
    omega

theorem le_rangeSum {n k : Nat} (f : Nat → Nat) (hk : k < n) : f k ≤ rangeSum n f := by
  have h := rangeSum_update (f := f) (g := fun i => if i = k then 0 else f i) hk (fun i _ hik => by simp [hik])
  simp only [↓reduceIte] at h
  omega

/-- A slashing changes the registry, the balances, the slashings, the exit churn and the builder payments. -/
def SlashShape (s t : BeaconState Preset.mainnet fork) : Prop :=
  ∃ vs bs sl ex ee bp, t =
    { s with
      validators := vs
      balances := bs
      slashings := sl
      exitBalanceToConsume := ex
      earliestExitEpoch := ee
      builderPendingPayments := bp }

theorem SlashShape.refl (s : BeaconState Preset.mainnet fork) : SlashShape s s := ⟨_, _, _, _, _, _, rfl⟩

theorem SlashShape.trans {s t u : BeaconState Preset.mainnet fork} (h1 : SlashShape s t) (h2 : SlashShape t u) :
    SlashShape s u := by
  obtain ⟨_, _, _, _, _, _, rfl⟩ := h1
  obtain ⟨_, _, _, _, _, _, rfl⟩ := h2
  exact ⟨_, _, _, _, _, _, rfl⟩

/-- The spec slashes a validator of the registry without an arithmetic error. -/
def SlashTotal (config : Config) (s : BeaconState Preset.mainnet fork) (index : ValidatorIndex) : Prop :=
  index.toNat < s.validators.data.size → ∃ after, slashValidator config s index = .ok after

end LeanLh.Spec
