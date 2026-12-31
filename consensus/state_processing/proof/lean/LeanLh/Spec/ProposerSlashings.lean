module

public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.EpochStages
public import LeanLh.Spec.ExecutionRequests
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.SlashValidator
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
# Proposer slashings

`processProposerSlashing_of_checks` and `checks_of_processProposerSlashing` split a slashing into its checks and `slashValidator`.
The `*Bytes` definitions are SSZ encodings, used by `EncodersSerialize`.

Source: `Refines/ProposerSlashings.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

variable {fork : Fork}

/-- The SSZ encoding of a block header: the slot and the proposer in 8 little-endian bytes each, then the
three roots. -/
def beaconBlockHeaderBytes (h : BeaconBlockHeader) : List UInt8 :=
  (ByteOrder.toLE 8 h.slot.toNat).toList ++ (ByteOrder.toLE 8 h.proposerIndex.toNat).toList ++
    h.parentRoot.toList ++ h.stateRoot.toList ++ h.bodyRoot.toList

/-- The SSZ encoding of a proposer slashing: each signed header is its header, then its signature. -/
def proposerSlashingBytes (p : ProposerSlashing) : List UInt8 :=
  beaconBlockHeaderBytes p.signedHeader1.message ++ p.signedHeader1.signature.toList ++
    beaconBlockHeaderBytes p.signedHeader2.message ++ p.signedHeader2.signature.toList

theorem beaconBlockHeaderBytes_length (h : BeaconBlockHeader) : (beaconBlockHeaderBytes h).length = 112 := by
  simp [beaconBlockHeaderBytes]

theorem toLE_u64_inj {a b : UInt64} (h : ByteOrder.toLE 8 a.toNat = ByteOrder.toLE 8 b.toNat) : a = b := by
  have ha : a.toNat < 256 ^ 8 := by have := a.toNat_lt; simpa using this
  have hb : b.toNat < 256 ^ 8 := by have := b.toNat_lt; simpa using this
  have := congrArg ByteOrder.ofLE h
  rw [ByteOrder.ofLE_toLE, ByteOrder.ofLE_toLE, Nat.mod_eq_of_lt ha, Nat.mod_eq_of_lt hb] at this
  exact UInt64.toNat_inj.1 this

theorem beaconBlockHeaderBytes_inj {a b : BeaconBlockHeader} (h : beaconBlockHeaderBytes a = beaconBlockHeaderBytes b) :
    a = b := by
  obtain ⟨aslot, ap, apr, asr, abr⟩ := a
  obtain ⟨bslot, bp, bpr, bsr, bbr⟩ := b
  simp only [beaconBlockHeaderBytes, List.append_assoc] at h
  obtain ⟨h1, h⟩ := List.append_inj h (by simp)
  obtain ⟨h2, h⟩ := List.append_inj h (by simp)
  obtain ⟨h3, h⟩ := List.append_inj h (by simp)
  obtain ⟨h4, h5⟩ := List.append_inj h (by simp)
  rw [toLE_u64_inj (Vector.toList_inj.1 h1), toLE_u64_inj (Vector.toList_inj.1 h2), Vector.toList_inj.1 h3,
    Vector.toList_inj.1 h4, Vector.toList_inj.1 h5]

theorem processProposerSlashing_of_checks {config : Config} {state : BeaconState Preset.mainnet fork}
    {slashing : ProposerSlashing} {proposer : Validator}
    (slot : slashing.signedHeader1.message.slot = slashing.signedHeader2.message.slot)
    (index : slashing.signedHeader1.message.proposerIndex = slashing.signedHeader2.message.proposerIndex)
    (distinct : slashing.signedHeader1.message ≠ slashing.signedHeader2.message)
    (found : getValidator state slashing.signedHeader1.message.proposerIndex = .ok proposer)
    (slashable : isSlashableValidator proposer (getCurrentEpoch state) = true) :
    processProposerSlashing config .acceptAll state slashing =
      liftAccessor (slashValidator config state slashing.signedHeader1.message.proposerIndex) := by
  obtain ⟨d1, hd1⟩ := getDomain_total config state DOMAIN_BEACON_PROPOSER
    (some (computeEpochAtSlot Preset.mainnet slashing.signedHeader1.message.slot))
  obtain ⟨d2, hd2⟩ := getDomain_total config state DOMAIN_BEACON_PROPOSER
    (some (computeEpochAtSlot Preset.mainnet slashing.signedHeader2.message.slot))
  obtain ⟨r1, hr1⟩ := computeSigningRoot_total slashing.signedHeader1.message (Serialization.Ssz.SszType.AlwaysSized.sized _) d1
  obtain ⟨r2, hr2⟩ := computeSigningRoot_total slashing.signedHeader2.message (Serialization.Ssz.SszType.AlwaysSized.sized _) d2
  unfold processProposerSlashing checkHeaderSignature
  simp only [ensure_of _ slot, ensure_of _ index, ensure_of _ distinct, found, slashable, liftAccessor, hd1, hd2, liftSsz,
    hr1, hr2, mapError_ok, except_ok_bind, ensure_of, SignatureChecks.acceptAll]

/-- EthLib accepts a proposer slashing only when its checks pass. -/
theorem checks_of_processProposerSlashing {config : Config} {checks : SignatureChecks}
    {state after : BeaconState Preset.mainnet fork} {slashing : ProposerSlashing}
    (h : processProposerSlashing config checks state slashing = .ok after) :
    slashing.signedHeader1.message.slot = slashing.signedHeader2.message.slot ∧
      slashing.signedHeader1.message.proposerIndex = slashing.signedHeader2.message.proposerIndex ∧
      slashing.signedHeader1.message ≠ slashing.signedHeader2.message ∧
      ∃ proposer, getValidator state slashing.signedHeader1.message.proposerIndex = .ok proposer ∧
        isSlashableValidator proposer (getCurrentEpoch state) = true := by
  obtain ⟨run, -⟩ := processProposerSlashing_steps h
  exact ⟨run.sameSlot, run.sameProposer, run.distinct, run.proposer, run.proposerOk, run.slashable⟩

/-- EthLib's checks on the two headers, before it reads the registry. -/
def HeadersSlashable (p : ProposerSlashing) : Prop :=
  p.signedHeader1.message.slot = p.signedHeader2.message.slot ∧
    p.signedHeader1.message.proposerIndex = p.signedHeader2.message.proposerIndex ∧
    p.signedHeader1.message ≠ p.signedHeader2.message

theorem reward_le {r eb a b : Nat} (hr : r = eb / 4096) (h : a + eb = b) : r * 4096 + a ≤ b := by
  rw [hr, ← h, Nat.add_comm a eb]
  exact Nat.add_le_add_right (Nat.div_mul_le_self eb 4096) a

theorem Shaped.of_slash {s t : BeaconState Preset.mainnet fork} (h : Shaped s) (hst : RequestStep s t)
    (hsh : SlashShape s t) (hsz : SameSizes s t) : Shaped t := by
  obtain ⟨vs, bs, sl, ex, ee, bp, rfl⟩ := hsh
  refine ⟨hst.size ▸ h.count, ?_, fun a => ?_, fun a => ?_, hst.keys ▸ h.keys⟩
  · show bs.data.size = vs.data.size
    rw [hsz.2, hsz.1]
    exact h.balances
  · rw [show vs.data.size = s.validators.data.size from hsz.1]
    exact h.participation a
  · rw [show vs.data.size = s.validators.data.size from hsz.1]
    exact h.scores a

theorem proposer_of_slashShape {s t : BeaconState Preset.mainnet fork} (fulu : .fusaka ≤ fork)
    (h : SlashShape s t) : getBeaconProposerIndex t = getBeaconProposerIndex s := by
  obtain ⟨vs, bs, sl, ex, ee, bp, rfl⟩ := h
  unfold getBeaconProposerIndex
  rw [dite_eq_left_of_eq_true (eq_true fulu), dite_eq_left_of_eq_true (eq_true fulu)]

theorem reward_add_lt {r v a c U : Nat} (h1 : r * 4096 + a ≤ U) (h2 : v * 4096 + c ≤ a) (hU : U < 2 ^ 64) :
    r + v < 2 ^ 64 ∧ (r + v) * 4096 + c ≤ U := by
  omega

end LeanLh.Spec
