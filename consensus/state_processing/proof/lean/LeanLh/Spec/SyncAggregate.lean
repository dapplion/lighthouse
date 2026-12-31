module

public import LeanLh.Spec.EpochBridge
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
public import Mathlib.Tactic.NormNum
public import Mathlib.Data.Nat.Sqrt

/-!
# The rewards of a sync aggregate

`processSyncAggregate_fold` gives the step as a fold over the members, once each check passes.

Source: `Refines/SyncAggregate.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Base.Uint64 EthLib.Serialization.Ssz

variable {fork : Fork}

/-- The SSZ encoding of a sync aggregate: 512 bits packed into 64 bytes, then the 96-byte signature. -/
def syncAggregateBytes (agg : SyncAggregate Preset.mainnet) : List UInt8 :=
  List.ofFn (fun b : Fin 64 => packByte agg.syncCommitteeBits.bits.toArray b.val) ++ agg.syncCommitteeSignature.toList

theorem syncAggregateBytes_length (agg : SyncAggregate Preset.mainnet) : (syncAggregateBytes agg).length = 160 := by
  simp [syncAggregateBytes]

theorem held_bit : ∀ (c0 c1 c2 c3 c4 c5 c6 c7 : Bool) (k : Fin 8),
    ((if c0 then (1 : UInt8) <<< UInt8.ofNat 0 else 0) ||| (if c1 then (1 : UInt8) <<< UInt8.ofNat 1 else 0) |||
      (if c2 then (1 : UInt8) <<< UInt8.ofNat 2 else 0) ||| (if c3 then (1 : UInt8) <<< UInt8.ofNat 3 else 0) |||
      (if c4 then (1 : UInt8) <<< UInt8.ofNat 4 else 0) ||| (if c5 then (1 : UInt8) <<< UInt8.ofNat 5 else 0) |||
      (if c6 then (1 : UInt8) <<< UInt8.ofNat 6 else 0) |||
      (if c7 then (1 : UInt8) <<< UInt8.ofNat 7 else 0)).toBitVec.getLsbD k.val =
      [c0, c1, c2, c3, c4, c5, c6, c7].getD k.val false := by
  decide

theorem packByte_getLsbD (bits : Array Bool) (b k : Nat) (hk : k < 8) :
    (packByte bits b).toBitVec.getLsbD k = bits[b * 8 + k]?.getD false := by
  refine (held_bit (bits[b * 8 + 0]?.getD false) (bits[b * 8 + 1]?.getD false) (bits[b * 8 + 2]?.getD false)
    (bits[b * 8 + 3]?.getD false) (bits[b * 8 + 4]?.getD false) (bits[b * 8 + 5]?.getD false)
    (bits[b * 8 + 6]?.getD false) (bits[b * 8 + 7]?.getD false) ⟨k, hk⟩).trans ?_
  obtain _ | _ | _ | _ | _ | _ | _ | _ | k := k <;> first | rfl | omega

/-- The reward of each sync committee member that signs, for the total active balance `T`. -/
def syncRewardOf (T : Nat) : Nat := 64000000000 / T.sqrt * (T / 1000000000) * 2 / 64 / 32 / 512

theorem reward_base_lt (T : Nat) (hlow : 1000000000 ≤ T) (hT : T < 2 ^ 64) :
    64000000000 / T.sqrt * (T / 1000000000) < 2 ^ 56 := by
  have hs : 31622 ≤ T.sqrt := Nat.le_sqrt.2 (by omega)
  have ha : 64000000000 / T.sqrt ≤ 64000000000 / 31622 := Nat.div_le_div_left hs (by omega)
  have hb : T / 1000000000 ≤ 18446744073 := by omega
  calc 64000000000 / T.sqrt * (T / 1000000000) ≤ 64000000000 / 31622 * 18446744073 := Nat.mul_le_mul ha hb
    _ < 2 ^ 56 := by norm_num

theorem syncRewardOf_lt (T : Nat) (hlow : 1000000000 ≤ T) (hT : T < 2 ^ 64) : syncRewardOf T < 2 ^ 37 := by
  have := reward_base_lt T hlow hT
  unfold syncRewardOf
  omega

theorem mulChecked_ofNat (a b : Nat) (q : UInt64) (hq : q.toNat = b) (ha : a < 2 ^ 64) (h : a * b < 2 ^ 64) :
    mulChecked (UInt64.ofNat a) q = .ok (UInt64.ofNat (a * b)) := by
  refine mulChecked_ok_iff.2 ⟨?_, ?_⟩ <;>
    rw [UInt64.toNat_ofNat_of_lt' ha, hq] <;> [exact h; rw [UInt64.toNat_ofNat_of_lt' h]]

theorem divChecked_ofNat (a b : Nat) (q : UInt64) (hq : q.toNat = b) (hb : 0 < b) (ha : a < 2 ^ 64) :
    divChecked (UInt64.ofNat a) q = .ok (UInt64.ofNat (a / b)) := by
  refine divChecked_ok_iff.2 ⟨fun h => by rw [h] at hq; simp at hq; omega, ?_⟩
  rw [UInt64.toNat_ofNat_of_lt' (Nat.lt_of_le_of_lt (Nat.div_le_self _ _) ha), UInt64.toNat_ofNat_of_lt' ha, hq]

theorem syncProposerReward_ofNat (r : Nat) (hr : r < 2 ^ 37) :
    syncProposerReward (UInt64.ofNat r) = .ok (UInt64.ofNat (r * 8 / 56)) := by
  unfold syncProposerReward
  rw [mulChecked_ofNat r 8 PROPOSER_WEIGHT rfl (by omega) (by omega), except_ok_bind,
    divChecked_ofNat (r * 8) 56 (WEIGHT_DENOMINATOR - PROPOSER_WEIGHT) rfl (by norm_num) (by omega)]
  rfl

/-- With every check passing, the sync aggregate step is the fold of the member rewards over the state. -/
theorem processSyncAggregate_fold (config : Config) {s : BeaconState Preset.mainnet fork} (altair : .altair ≤ fork)
    (agg : SyncAggregate Preset.mainnet)
    (hkeys : ∃ pk, syncParticipantPubkeys (s.currentSyncCommittee altair).value agg.syncCommitteeBits = .ok pk)
    (hslot : 0 < s.slot.toNat) (hslotfit : s.slot.toNat + 8192 < 2 ^ 64)
    {reward pr : Gwei} (hreward : syncParticipantReward s = .ok reward) (hpr : syncProposerReward reward = .ok pr)
    {members : Array ValidatorIndex}
    (hmembers : (s.currentSyncCommittee altair).value.pubkeys.toArray.mapM (validatorIndexOfPubkey s) = .ok members) :
    processSyncAggregate config .acceptAll s altair agg =
      (members.zip agg.syncCommitteeBits.bits.toArray).foldlM
        (applySyncReward reward pr (getBeaconProposerIndex s)) s := by
  obtain ⟨pk, hpk⟩ := hkeys
  have hsat : (saturatingSub s.slot 1).toNat = s.slot.toNat - 1 := toNat_saturatingSub _ _
  obtain ⟨domain, hdom⟩ := getDomain_total config s DOMAIN_SYNC_COMMITTEE
    (some (computeEpochAtSlot Preset.mainnet (saturatingSub s.slot 1)))
  obtain ⟨root, hroot⟩ := getBlockRootAtSlot_exists (state := s) (slot := saturatingSub s.slot 1)
    (by rw [hsat]; omega) (by rw [hsat]; show _ + 8192 < _; omega) (by rw [hsat]; show _ ≤ _ + 8192; omega)
    (by decide)
  obtain ⟨sr, hsr⟩ := computeSigningRoot_total root (Serialization.Ssz.SszType.AlwaysSized.sized _) domain
  unfold processSyncAggregate
  simp only [hpk, hdom, hroot, hsr, hreward, hpr, hmembers, liftAccessor, liftSsz, Except.mapError, ensure,
    syncAggregateVerify, SignatureChecks.acceptAll, Bool.or_true, ↓reduceIte, except_ok_bind]

theorem validatorIndexOfPubkey_lt {s : BeaconState Preset.mainnet fork} {pk : Cryptography.Bls.BLSPubkey}
    {i : ValidatorIndex} (h : validatorIndexOfPubkey s pk = .ok i) : i.toNat < s.validators.data.size := by
  unfold validatorIndexOfPubkey at h
  split at h
  · rename_i p hp
    obtain ⟨inside, -, -⟩ := Array.findIdx?_eq_some_iff_getElem.mp hp
    by_cases hp64 : p < 2 ^ 64
    · simp only [ofNatChecked, ofNat?, hp64, ↓reduceDIte, liftArith, liftAccessor, Except.mapError,
        Except.ok.injEq] at h
      rw [← h, UInt64.toNat_ofNatLT]
      exact inside
    · simp only [ofNatChecked, ofNat?, hp64, ↓reduceDIte, liftArith, liftAccessor, Except.mapError,
        reduceCtorEq] at h
  · cases h

theorem members_lt {s : BeaconState Preset.mainnet fork} {pks : Array Cryptography.Bls.BLSPubkey}
    {members : List ValidatorIndex} (h : pks.mapM (validatorIndexOfPubkey s) = .ok members.toArray) :
    ∀ i ∈ members, i.toNat < s.validators.data.size := by
  rw [Array.mapM_eq_mapM_toList] at h
  cases hl : pks.toList.mapM (validatorIndexOfPubkey s) with
  | error e =>
    rw [hl] at h
    cases h
  | ok ys =>
    rw [hl] at h
    have hys : ys = members := by
      have h' : ys.toArray = members.toArray := by
        simpa only [Functor.map, Except.map, Except.ok.injEq] using h
      simpa using congrArg Array.toList h'
    subst hys
    intro i hi
    obtain ⟨pk, -, hpk⟩ := mapM_ok_mem hl i hi
    exact validatorIndexOfPubkey_lt hpk

end LeanLh.Spec
