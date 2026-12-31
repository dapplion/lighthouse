module

public import LeanLh.Spec.AttesterSlashings
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.Ptc
public import LeanLh.Spec.SyncAggregate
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
public import Mathlib.Data.List.Sort

/-!
# The committees an attestation names

`walk` goes over the named committees, and fails on a committee with no attester.
When the bits it spans fit the bit count, the committee checks of the spec pass with the same attesters, and the other way around.
`committeesSize_eq` gives `attestationCommitteesSize` as `sizeOf` over the shuffled positions, and `sortedSet_eq_mergeSort` gives `sortedSet` as a sort.
The `*Bytes` definitions are SSZ encodings, used by `EncodersSerialize`.

Source: `Refines/AttestationCommittees.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

variable {fork : Fork}

/-- The SSZ encoding of eight bytes of committee bits: bit `i` is bit `i % 8` of byte `i / 8`. -/
def committeeBitsBytes {n : Nat} (bits : Bitvector n) : List UInt8 :=
  List.ofFn fun b : Fin 8 => packByte bits.bits.toArray b.val

/-- The SSZ encoding of an attestation from Electra: the offset of its bits, its data, signature and
committee bits, then its bits with their closing bit. -/
def attestationBytes (a : Attestation Preset.mainnet fork) (electra : .pectra ≤ fork) : List UInt8 :=
  (ByteOrder.toLE 4 236).toList ++ attestationDataBytes a.data ++ a.signature.toList ++
    committeeBitsBytes (a.committeeBits electra) ++
    (packBitsDelimited a.aggregationBits.bits).data.toList

theorem packBitsDelimited_toList (bits : Array Bool) :
    (packBitsDelimited bits).data.toList =
      List.ofFn (n := (bits.size + 8) / 8) fun b => packByte (bits.push true) b.val := by
  simp [packBitsDelimited, packBits, Array.toList_ofFn]

theorem attestationBytes_length (a : Attestation Preset.mainnet fork) (electra : .pectra ≤ fork) :
    (attestationBytes a electra).length = 236 + (a.aggregationBits.bits.size + 8) / 8 := by
  simp [attestationBytes, attestationDataBytes, checkpointBytes, committeeBitsBytes, packBitsDelimited_toList]
  omega

/-- A number whose bit `k` is set and whose higher bits are clear has `log2` equal to `k`. -/
theorem log2_of_top (v k : Nat) (hk : v.testBit k = true) (hhi : ∀ j, k < j → v.testBit j = false) :
    Nat.log2 v = k := by
  have hv : v ≠ 0 := by rintro rfl; simp at hk
  rw [Nat.log2_eq_iff hv]
  exact ⟨Nat.ge_two_pow_of_testBit hk, Nat.lt_pow_two_of_testBit v fun i hi => hhi i (by omega)⟩

theorem packByte_testBit (bits : Array Bool) (b j : Nat) :
    (packByte bits b).toNat.testBit j = (decide (j < 8) && bits[b * 8 + j]?.getD false) := by
  by_cases hj : j < 8
  · simp only [hj, decide_true, Bool.true_and]
    exact packByte_getLsbD bits b j hj
  · simp only [hj, decide_false, Bool.false_and]
    exact Nat.testBit_lt_two_pow (lt_of_lt_of_le (packByte bits b).toNat_lt
      (Nat.pow_le_pow_right (by decide) (by omega)))

/-- The members of `l` whose bit, counted from `offset`, reads as set under `rd`. -/
def picks {α : Type} (rd : Nat → Bool) (offset : Nat) (l : List α) : List α :=
  (List.range l.length).filterMap fun j => if rd (offset + j) then l[j]? else none

theorem zipIdx_picks_from {α : Type} (rd : Nat → Bool) (offset : Nat) :
    ∀ (l : List α) (k : Nat),
      (l.zipIdx k).filterMap (fun x => if rd (offset + x.2) then some x.1 else none) =
        (List.range' k l.length).filterMap fun j => if rd (offset + j) then l[j - k]? else none
  | [], _ => rfl
  | x :: xs, k => by
    rw [List.zipIdx_cons, List.filterMap_cons, List.length_cons, List.range'_succ, List.filterMap_cons,
      zipIdx_picks_from rd offset xs (k + 1)]
    simp only [Nat.sub_self, List.getElem?_cons_zero]
    have hrest : (List.range' (k + 1) xs.length).filterMap
          (fun j => if rd (offset + j) then xs[j - (k + 1)]? else none) =
        (List.range' (k + 1) xs.length).filterMap (fun j => if rd (offset + j) then (x :: xs)[j - k]? else none) := by
      apply List.filterMap_congr
      intro j hj
      rw [List.mem_range'_1] at hj
      rw [show j - k = (j - (k + 1)) + 1 by omega, List.getElem?_cons_succ]
    rw [hrest]

theorem zipIdx_picks {α : Type} (rd : Nat → Bool) (offset : Nat) (l : List α) :
    l.zipIdx.filterMap (fun x => if rd (offset + x.2) then some x.1 else none) = picks rd offset l := by
  rw [zipIdx_picks_from, picks, List.range_eq_range']
  rfl

theorem picks_congr {α : Type} (rd rd' : Nat → Bool) (offset : Nat) (l : List α)
    (h : ∀ j, j < l.length → rd (offset + j) = rd' (offset + j)) : picks rd offset l = picks rd' offset l := by
  unfold picks
  apply List.filterMap_congr
  intro j hj
  rw [h j (List.mem_range.1 hj)]

theorem picks_nil {α : Type} (rd : Nat → Bool) (offset : Nat) : picks rd offset ([] : List α) = [] := rfl

/-- Silver's walk over the named committees: each must have a member whose bit is set.
It gives their members with set bits, in order, and the offset past the last. -/
def walk {α : Type} (rd : Nat → Bool) (comm : Nat → List α) : List Nat → Nat → Option (List α × Nat)
  | [], offset => some ([], offset)
  | ci :: rest, offset =>
    if picks rd offset (comm ci) = [] then none
    else (walk rd comm rest (offset + (comm ci).length)).map fun r => (picks rd offset (comm ci) ++ r.1, r.2)

theorem walk_le {α : Type} (rd : Nat → Bool) (comm : Nat → List α) :
    ∀ (idx : List Nat) (offset : Nat) (l : List α) (T : Nat), walk rd comm idx offset = some (l, T) → offset ≤ T
  | [], offset, l, T, h => by
    simp only [walk, Option.some.injEq, Prod.mk.injEq] at h
    omega
  | ci :: rest, offset, l, T, h => by
    unfold walk at h
    split at h
    · cases h
    · obtain ⟨r, hr, hrl⟩ := Option.map_eq_some_iff.1 h
      have := walk_le rd comm rest _ r.1 r.2 hr
      simp only [Prod.mk.injEq] at hrl
      omega

/-- A read of the bits and their closing bit agrees with a read of the bits below their count. -/
theorem push_read (bits : Array Bool) (p : Nat) (hp : p < bits.size) :
    (bits.push true)[p]?.getD false = bits.getD p false := by
  rw [Array.getElem?_push_lt hp, Array.getD_eq_getD_getElem?, Array.getElem?_eq_getElem hp]

theorem committeeAttesters_eq (bits : Array Bool) (offset : Nat) (c : List ValidatorIndex) :
    committeeAttesters bits offset c.toArray =
      if 0 < c.length ∧ bits.size < offset + c.length then .error (.bitOutOfRange (max offset bits.size))
      else .ok (picks (fun p => bits.getD p false) offset c) := by
  unfold committeeAttesters
  simp only [List.size_toArray]
  split
  · rfl
  · rename_i long
    rw [← zipIdx_picks (fun p => bits.getD p false) offset c]
    conv => rhs; rw [← List.attach_map_subtype_val c.zipIdx, List.filterMap_map]
    refine congrArg _ (List.filterMap_congr fun ⟨⟨member, seat⟩, inside⟩ _ => ?_)
    have below : seat < c.length := by simpa using (List.mem_zipIdx' inside).1
    simp [Array.getD, show offset + seat < bits.size by omega]

/-- Silver's read of an attestation's bits: past their count, the closing bit and then zeros. -/
abbrev silverRead (bits : Array Bool) (p : Nat) : Bool := (bits.push true)[p]?.getD false

theorem toUInt64_lt {ci : Nat} {count : UInt64} (h : ci < count.toNat) : ci.toUInt64 < count := by
  rw [UInt64.lt_iff_toNat_lt, Nat.toUInt64_eq, UInt64.toNat_ofNat', Nat.mod_eq_of_lt (lt_trans h count.toNat_lt)]
  exact h

theorem not_toUInt64_lt {ci : Nat} {count : UInt64} (h : count.toNat ≤ ci) (h64 : ci < 2 ^ 64) :
    ¬ ci.toUInt64 < count := by
  rw [UInt64.lt_iff_toNat_lt, Nat.toUInt64_eq, UInt64.toNat_ofNat', Nat.mod_eq_of_lt h64]
  omega

section Walk

variable (slot : UInt64) (bits : Array Bool) (count perSlot : UInt64) (active : Array ValidatorIndex)
  (shuffled : Array UInt64) (comm : Nat → List ValidatorIndex)

theorem sizeOf_walk
    (hcomm : ∀ ci, ci < count.toNat →
      beaconCommitteeOf Preset.mainnet slot ci.toUInt64 perSlot active shuffled = .ok (comm ci).toArray) :
    ∀ (idx : List Nat) (offset T : Nat), (∀ i ∈ idx, i < count.toNat) →
      attestationCommitteesSizeOf Preset.mainnet slot bits count perSlot active shuffled (idx.map Nat.toUInt64)
        offset = .ok T →
      ∃ l, walk (silverRead bits) comm idx offset = some (l, T) ∧
        committeesAttestersOf Preset.mainnet slot bits perSlot active shuffled (idx.map Nat.toUInt64) offset = .ok l
  | [], offset, T, _, h => by
    simp only [List.map_nil, attestationCommitteesSizeOf, Pure.pure, Except.pure, Except.ok.injEq] at h
    subst h
    exact ⟨[], rfl, rfl⟩
  | ci :: rest, offset, T, hidx, h => by
    have hci := hidx ci List.mem_cons_self
    simp only [List.map_cons, attestationCommitteesSizeOf, ensure_of _ (toUInt64_lt hci), hcomm ci hci, liftAccessor,
      committeeAttesters_eq, Bind.bind, Except.bind, Except.mapError, List.size_toArray] at h
    by_cases hr : 0 < (comm ci).length ∧ bits.size < offset + (comm ci).length
    · simp [hr] at h
    simp only [hr, ↓reduceIte] at h
    by_cases he : picks (fun p => bits.getD p false) offset (comm ci) = []
    · rw [ensure, ite_eq_right_iff.2 (fun hne => absurd he hne)] at h
      cases h
    rw [ensure_of _ he] at h
    obtain ⟨l, hw, ha⟩ := sizeOf_walk hcomm rest (offset + (comm ci).length) T
      (fun i hi => hidx i (List.mem_cons_of_mem _ hi)) h
    have hlen : 0 < (comm ci).length := by
      rcases List.eq_nil_or_concat (comm ci) with h0 | ⟨_, _, h0⟩
      · rw [h0] at he; exact absurd (picks_nil _ _) he
      · rw [h0]; simp
    have hpk : picks (silverRead bits) offset (comm ci) = picks (fun p => bits.getD p false) offset (comm ci) :=
      picks_congr _ _ _ _ fun j hj => push_read bits _ (by omega)
    refine ⟨picks (fun p => bits.getD p false) offset (comm ci) ++ l, ?_, ?_⟩
    · simp only [walk, hpk, he, ↓reduceIte, hw, Option.map_some]
    · simp only [List.map_cons, committeesAttestersOf, hcomm ci hci, committeeAttesters_eq, hr, ↓reduceIte,
        Bind.bind, Except.bind, List.size_toArray, ha, Pure.pure, Except.pure]

theorem walk_sizeOf
    (hcomm : ∀ ci, ci < count.toNat →
      beaconCommitteeOf Preset.mainnet slot ci.toUInt64 perSlot active shuffled = .ok (comm ci).toArray) :
    ∀ (idx : List Nat) (offset : Nat) (l : List ValidatorIndex) (T : Nat), (∀ i ∈ idx, i < count.toNat) →
      walk (silverRead bits) comm idx offset = some (l, T) → T ≤ bits.size →
      attestationCommitteesSizeOf Preset.mainnet slot bits count perSlot active shuffled (idx.map Nat.toUInt64)
          offset = .ok T ∧
        committeesAttestersOf Preset.mainnet slot bits perSlot active shuffled (idx.map Nat.toUInt64) offset = .ok l
  | [], offset, l, T, _, h, _ => by
    simp only [walk, Option.some.injEq, Prod.mk.injEq] at h
    obtain ⟨rfl, rfl⟩ := h
    exact ⟨rfl, rfl⟩
  | ci :: rest, offset, l, T, hidx, h, hT => by
    have hci := hidx ci List.mem_cons_self
    unfold walk at h
    split at h
    · cases h
    rename_i he
    obtain ⟨r, hr, hrl⟩ := Option.map_eq_some_iff.1 h
    simp only [Prod.mk.injEq] at hrl
    obtain ⟨rfl, rfl⟩ := hrl
    have hle := walk_le _ _ rest _ r.1 r.2 hr
    have hpk : picks (silverRead bits) offset (comm ci) = picks (fun p => bits.getD p false) offset (comm ci) :=
      picks_congr _ _ _ _ fun j hj => push_read bits _ (by omega)
    have hr' : ¬ (0 < (comm ci).length ∧ bits.size < offset + (comm ci).length) := by omega
    rw [hpk] at he
    obtain ⟨h1, h2⟩ := walk_sizeOf hcomm rest _ r.1 r.2 (fun i hi => hidx i (List.mem_cons_of_mem _ hi)) hr hT
    constructor
    · simp only [List.map_cons, attestationCommitteesSizeOf, ensure_of _ (toUInt64_lt hci), hcomm ci hci,
        liftAccessor, committeeAttesters_eq, hr', ↓reduceIte, Bind.bind, Except.bind, Except.mapError,
        List.size_toArray, ensure_of _ he, h1]
    · simp only [List.map_cons, committeesAttestersOf, hcomm ci hci, committeeAttesters_eq, hr', ↓reduceIte,
        Bind.bind, Except.bind, List.size_toArray, h2, Pure.pure, Except.pure, hpk]

end Walk

theorem sizeOf_big (slot : UInt64) (bits : Array Bool) (count perSlot : UInt64) (active : Array ValidatorIndex)
    (shuffled : Array UInt64) :
    ∀ (idx : List Nat) (offset T : Nat), (∃ i ∈ idx, count.toNat ≤ i) → (∀ i ∈ idx, i < 2 ^ 64) →
      attestationCommitteesSizeOf Preset.mainnet slot bits count perSlot active shuffled (idx.map Nat.toUInt64)
        offset ≠ .ok T
  | [], _, _, ⟨_, hi, _⟩, _, _ => by cases hi
  | ci :: rest, offset, T, hbig, h64, h => by
    simp only [List.map_cons, attestationCommitteesSizeOf] at h
    by_cases hci : count.toNat ≤ ci
    · rw [ensure, ite_eq_right (not_toUInt64_lt hci (h64 ci List.mem_cons_self))] at h
      cases h
    have hbig' : ∃ i ∈ rest, count.toNat ≤ i := by
      obtain ⟨i, hi, hle⟩ := hbig
      rcases List.mem_cons.1 hi with rfl | hi'
      · exact absurd hle hci
      · exact ⟨i, hi', hle⟩
    rw [ensure_of _ (toUInt64_lt (by omega))] at h
    simp only [Bind.bind, Except.bind] at h
    cases hb : liftAccessor (beaconCommitteeOf Preset.mainnet slot ci.toUInt64 perSlot active shuffled) with
    | error e => rw [hb] at h; cases h
    | ok c =>
      rw [hb] at h
      simp only at h
      cases ha : liftAccessor (committeeAttesters bits offset c) with
      | error e => rw [ha] at h; cases h
      | ok at' =>
        rw [ha] at h
        simp only at h
        cases hen : ensure (at' ≠ []) (TransitionError.noCommitteeAttester ci.toUInt64) with
        | error e => rw [hen] at h; cases h
        | ok u =>
          rw [hen] at h
          exact sizeOf_big slot bits count perSlot active shuffled rest _ T hbig'
            (fun i hi => h64 i (List.mem_cons_of_mem _ hi)) h

/-- The members of `l` at places `k` to `k + m` whose bit, counted from `offset`, reads as set. -/
def picksIn {α : Type} (rd : Nat → Bool) (offset : Nat) (l : List α) (k m : Nat) : List α :=
  (List.range' k m).filterMap fun j => if rd (offset + j) then l[j]? else none

theorem picksIn_succ {α : Type} (rd : Nat → Bool) (offset : Nat) (l : List α) (k m : Nat) :
    picksIn rd offset l k (m + 1) =
      (if rd (offset + k) then l[k]?.toList else []) ++ picksIn rd offset l (k + 1) m := by
  unfold picksIn
  rw [List.range'_succ, List.filterMap_cons]
  by_cases h : rd (offset + k) = true <;> simp only [h, ↓reduceIte] <;> cases l[k]? <;> rfl

theorem picks_eq_picksIn {α : Type} (rd : Nat → Bool) (offset : Nat) (l : List α) :
    picks rd offset l = picksIn rd offset l 0 l.length := by
  rw [picks, picksIn, List.range_eq_range']

theorem picks_length_le {α : Type} (rd : Nat → Bool) (offset : Nat) (l : List α) :
    (picks rd offset l).length ≤ l.length := by
  unfold picks
  exact le_trans (List.length_filterMap_le _ _) (by simp)

theorem zipIdx_indices_from : ∀ (L : List Bool) (k : Nat),
    (L.zipIdx k).filterMap (fun x => if x.1 then some x.2.toUInt64 else none) =
      ((List.range' k L.length).filter fun j => L[j - k]?.getD false).map Nat.toUInt64
  | [], _ => rfl
  | x :: xs, k => by
    rw [List.zipIdx_cons, List.filterMap_cons, List.length_cons, List.range'_succ, List.filter_cons,
      zipIdx_indices_from xs (k + 1)]
    have hrest : ((List.range' (k + 1) xs.length).filter fun j => xs[j - (k + 1)]?.getD false) =
        (List.range' (k + 1) xs.length).filter fun j => (x :: xs)[j - k]?.getD false := by
      apply List.filter_congr
      intro j hj
      rw [List.mem_range'_1] at hj
      rw [show j - k = (j - (k + 1)) + 1 by omega, List.getElem?_cons_succ]
    rw [hrest]
    simp only [Nat.sub_self, List.getElem?_cons_zero, Option.getD_some]
    cases x <;> simp

theorem committeeIndices_eq {n : Nat} (bits : Bitvector n) :
    getCommitteeIndices bits =
      ((List.range' 0 n).filter fun j => bits.bits.toArray[j]?.getD false).map Nat.toUInt64 := by
  unfold getCommitteeIndices
  have e := zipIdx_indices_from bits.bits.toList 0
  simp only [Nat.sub_zero, Vector.length_toList] at e
  refine (Eq.trans ?_ e).trans ?_
  · rfl
  · congr 1
    apply List.filter_congr
    intro j _
    simp [Vector.toList]

theorem picks_map {α β : Type} (rd : Nat → Bool) (offset : Nat) (l : List α) (f : α → β) :
    picks rd offset (l.map f) = (picks rd offset l).map f := by
  unfold picks
  rw [List.length_map, List.map_filterMap]
  apply List.filterMap_congr
  intro j _
  split <;> simp [List.getElem?_map]

theorem walk_map {α β : Type} (rd : Nat → Bool) (comm : Nat → List α) (f : α → β) :
    ∀ (idx : List Nat) (offset : Nat),
      walk rd (fun ci => (comm ci).map f) idx offset = (walk rd comm idx offset).map fun r => (r.1.map f, r.2)
  | [], offset => rfl
  | ci :: rest, offset => by
    simp only [walk, picks_map, List.map_eq_nil_iff, List.length_map, walk_map rd comm f rest]
    split
    · rfl
    · cases walk rd comm rest (offset + (comm ci).length) <;> simp

theorem walk_empty {α : Type} (rd : Nat → Bool) (comm : Nat → List α) (hcomm : ∀ ci, comm ci = [])
    (idx : List Nat) (hidx : idx ≠ []) (offset : Nat) : walk rd comm idx offset = none := by
  obtain ⟨ci, rest, rfl⟩ := List.exists_cons_of_ne_nil hidx
  simp [walk, hcomm, picks_nil]

theorem filter_low (p : Nat → Bool) (c : Nat) (hhi : ∀ i, c ≤ i → i < 64 → p i = false) :
    ∀ m, c ≤ m → m ≤ 64 → (List.range' 0 m).filter p = (List.range' 0 c).filter p := by
  intro m hcm
  induction m, hcm using Nat.le_induction with
  | base => intro _; rfl
  | succ m hm ih =>
    intro h64
    rw [List.range'_concat, List.filter_append, ih (by omega)]
    simp [hhi m (by omega) (by omega)]

/-- The committees that committee bits name, as Silver walks them: in increasing order. -/
def committeeIdx {n : Nat} (bits : Bitvector n) : List Nat :=
  (List.range' 0 n).filter fun j => bits.bits.toArray[j]?.getD false

theorem committeesSize_eq (s : BeaconState Preset.mainnet fork) (data : AttestationData) (bits : Array Bool)
    (cc : UInt64) (active : Array ValidatorIndex) (shuffled : Array UInt64)
    (hcnt : getCommitteeCountPerSlotChecked s data.target.epoch = .ok cc)
    (hshuf : attesterShuffle s (computeEpochAtSlot Preset.mainnet data.slot) = .ok (active, shuffled))
    (idx : List CommitteeIndex) (T : Nat) :
    attestationCommitteesSize s data bits idx 0 = .ok T ↔
      attestationCommitteesSizeOf Preset.mainnet data.slot bits cc
        (getCommitteeCountPerSlot s (computeEpochAtSlot Preset.mainnet data.slot)) active shuffled idx 0 = .ok T := by
  cases idx with
  | nil => simp [attestationCommitteesSize, attestationCommitteesSizeOf]
  | cons ci rest =>
    simp only [attestationCommitteesSize, hcnt, hshuf, liftAccessor, Except.mapError, Bind.bind, Except.bind]
    by_cases h : ci < cc
    · simp only [ensure_of _ h]
    · constructor
      · intro h'
        simp [ensure, h] at h'
      · intro h'
        simp [attestationCommitteesSizeOf, ensure, h, Bind.bind, Except.bind] at h'

theorem memberAt_inj (s : BeaconState Preset.mainnet fork) (epoch : Epoch) (active : List UInt64)
    (shuffled : Array UInt64) (hshuf : attesterShuffle s epoch = .ok (active.toArray, shuffled))
    (x y : Nat) (hx : x < active.length) (hy : y < active.length)
    (h : memberAt active.toArray shuffled x = memberAt active.toArray shuffled y) : x = y := by
  unfold attesterShuffle at hshuf
  simp only [Bind.bind, Except.bind, liftArith, Except.mapError] at hshuf
  cases hseed : getSeed s epoch DOMAIN_BEACON_ATTESTER with
  | error e => rw [hseed] at hshuf; cases hshuf
  | ok seed =>
  rw [hseed] at hshuf
  dsimp only at hshuf
  cases hact : getActiveValidatorIndicesChecked s epoch with
  | error e => rw [hact] at hshuf; cases hshuf
  | ok act =>
  rw [hact] at hshuf
  dsimp only at hshuf
  cases hcnt : ofNatChecked act.toArray.size with
  | error e => rw [hcnt] at hshuf; cases hshuf
  | ok cnt =>
  rw [hcnt] at hshuf
  dsimp only at hshuf
  obtain ⟨hlt, hcntv⟩ := ofNatChecked_ok_iff.1 hcnt
  cases hperm : computeShuffledPermutation Preset.mainnet cnt seed with
  | error e => rw [hperm] at hshuf; cases hshuf
  | ok perm =>
  rw [hperm] at hshuf
  dsimp only at hshuf
  simp only [Pure.pure, Except.pure, Except.ok.injEq, Prod.mk.injEq] at hshuf
  obtain ⟨hA, hP⟩ := hshuf
  have hactv : act = active := by simpa using hA
  subst hactv hP
  have hsorted := sorted_of_getActiveValidatorIndicesChecked_ok hact
  obtain ⟨hfits, -, rfl⟩ := computeShuffledPermutation_ok hperm
  replace hfits : cnt.toNat ≤ 2 ^ 40 := hfits.resolve_left (by decide)
  have hn : cnt.toNat = act.length := by simpa using hcntv
  have hp := Shuffle.shuffledPositions_perm Preset.mainnet.SHUFFLE_ROUND_COUNT.toNat seed (count := cnt.toNat)
    (by omega)
  set P := Shuffle.shuffledPositions Preset.mainnet.SHUFFLE_ROUND_COUNT.toNat seed cnt.toNat with hPdef
  have hnd : (P.toList.map UInt64.toNat).Nodup := hp.nodup_iff.2 List.nodup_range
  have hlen : (P.toList.map UInt64.toNat).length = act.length := by rw [hp.length_eq, List.length_range, hn]
  have hPsize : P.size = act.length := by simpa using hlen
  have hPx : ∀ z (hz : z < act.length), (P[z]'(by omega)).toNat < act.length := by
    intro z hz
    have hmem := List.getElem_mem (show z < (P.toList.map UInt64.toNat).length by omega)
    rw [hp.mem_iff, List.mem_range] at hmem
    simpa [hn] using hmem
  have hm : ∀ z (hz : z < act.length),
      memberAt act.toArray P z = act[(P[z]'(by omega)).toNat]'(hPx z hz) := by
    intro z hz
    unfold memberAt
    simp only [Array.getD_eq_getD_getElem?]
    rw [Array.getElem?_eq_getElem (show z < P.size by omega), Option.getD_some, List.getElem?_toArray,
      List.getElem?_eq_getElem (hPx z hz), Option.getD_some]
  have hactnd : act.Nodup := hsorted.imp fun h he => by subst he; simp at h
  rw [hm x hx, hm y hy] at h
  have h1 := (hactnd.getElem_inj_iff).1 h
  have h2 : (P.toList.map UInt64.toNat)[x]'(by omega) = (P.toList.map UInt64.toNat)[y]'(by omega) := by
    simpa using h1
  exact (hnd.getElem_inj_iff).1 h2

theorem picks_sublist {α : Type} (rd : Nat → Bool) (offset : Nat) (l : List α) : (picks rd offset l).Sublist l := by
  rw [← zipIdx_picks]
  suffices h : ∀ L : List (α × Nat),
      (L.filterMap fun x => if rd (offset + x.2) then some x.1 else none).Sublist (L.map Prod.fst) by
    simpa using h l.zipIdx
  intro L
  induction L with
  | nil => simp
  | cons x L ih =>
    by_cases hb : rd (offset + x.2) = true
    · simp only [List.filterMap_cons, hb, ↓reduceIte, List.map_cons]
      exact ih.cons_cons _
    · simp only [List.filterMap_cons, hb, Bool.false_eq_true, ↓reduceIte, List.map_cons]
      exact ih.cons _

theorem walk_sublist {α : Type} (rd : Nat → Bool) (comm : Nat → List α) :
    ∀ (idx : List Nat) (offset : Nat) (l : List α) (T : Nat), walk rd comm idx offset = some (l, T) →
      l.Sublist (idx.flatMap comm)
  | [], offset, l, T, h => by
    simp only [walk, Option.some.injEq, Prod.mk.injEq] at h
    rw [← h.1]
    exact List.nil_sublist _
  | ci :: rest, offset, l, T, h => by
    unfold walk at h
    split at h
    · cases h
    obtain ⟨r, hr, hrl⟩ := Option.map_eq_some_iff.1 h
    simp only [Prod.mk.injEq] at hrl
    rw [← hrl.1, List.flatMap_cons]
    exact (picks_sublist rd offset (comm ci)).append (walk_sublist rd comm rest _ r.1 r.2 hr)

theorem walk_congr {α : Type} (rd : Nat → Bool) (comm comm' : Nat → List α) :
    ∀ (idx : List Nat) (offset : Nat), (∀ ci ∈ idx, comm ci = comm' ci) →
      walk rd comm idx offset = walk rd comm' idx offset
  | [], _, _ => rfl
  | ci :: rest, offset, h => by
    simp only [walk, h ci List.mem_cons_self,
      walk_congr rd comm comm' rest _ (fun i hi => h i (List.mem_cons_of_mem _ hi))]

/-- The shuffled positions of committee `ci` of slot position `j`. -/
def posComm (n c j ci : Nat) : List Nat :=
  List.range' (startOf n c j ci) (startOf n c j (ci + 1) - startOf n c j ci)

theorem startOf_le_of_le (n c j a b : Nat) (h : a ≤ b) : startOf n c j a ≤ startOf n c j b :=
  Nat.div_le_div_right (Nat.mul_le_mul_left _ (by omega))

theorem posComm_pairwise (n c j : Nat) (idx : List Nat) (hidx : idx.Pairwise (· < ·)) :
    (idx.flatMap (posComm n c j)).Pairwise (· < ·) := by
  rw [List.pairwise_flatMap]
  refine ⟨fun ci _ => List.pairwise_lt_range', hidx.imp fun {a b} hab x hx y hy => ?_⟩
  simp only [posComm, List.mem_range'_1] at hx hy
  have := startOf_le_of_le n c j (a + 1) b hab
  omega

theorem sortedSet_eq_mergeSort (L : List ValidatorIndex) (h : L.Nodup) : sortedSet L = L.mergeSort (· ≤ ·) := by
  have hnd : (L.mergeSort (· ≤ ·)).Nodup := (List.mergeSort_perm L _).nodup_iff.2 h
  have hs : (L.mergeSort (· ≤ ·)).Pairwise (· < ·) := by
    refine ((mergeSort_sorted L).and hnd).imp fun {a b} hab => ?_
    obtain ⟨h1, h2⟩ := hab
    rw [UInt64.lt_iff_toNat_lt]
    rw [UInt64.le_iff_toNat_le] at h1
    have : a.toNat ≠ b.toNat := fun e => h2 (UInt64.toNat_inj.1 e)
    omega
  exact (hs.eq_of_mem_iff (sortedSet_sorted _) fun x => List.mem_mergeSort.trans mem_sortedSet.symm).symm

theorem committeeIdx_pairwise {n : Nat} (bits : Bitvector n) : (committeeIdx bits).Pairwise (· < ·) :=
  List.Pairwise.filter _ List.pairwise_lt_range'

end LeanLh.Spec
