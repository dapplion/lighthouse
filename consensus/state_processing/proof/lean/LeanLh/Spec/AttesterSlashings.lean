module

public import LeanLh.Spec.EffectiveBalance
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.ExecutionRequests
public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.Loop
public import LeanLh.Spec.ProposerSlashings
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
# Attester slashings

`mergeInter` walks two sorted lists once and gives their intersection, which is `slashingIndices` of the spec.
`processAttesterSlashing_of_fold` splits a slashing into its checks and a fold.
`SlashingTotal` says that the fold has no arithmetic error.
The `*Bytes` definitions are SSZ encodings, used by `EncodersSerialize`.

Source: `Refines/AttesterSlashings.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open EthLib.Base.Uint64

/-- The values in both of two ascending lists, by the walk that advances the smaller head. -/
def mergeInter : List Nat → List Nat → List Nat
  | [], _ => []
  | _ :: _, [] => []
  | x :: xs, y :: ys =>
    if x < y then mergeInter xs (y :: ys)
    else if y < x then mergeInter (x :: xs) ys
    else x :: mergeInter xs ys
termination_by l1 l2 => l1.length + l2.length

theorem mergeInter_nil_right (l : List Nat) : mergeInter l [] = [] := by
  cases l <;> simp [mergeInter]

theorem mergeInter_eq_filter : ∀ (l1 l2 : List Nat), l1.Pairwise (· < ·) → l2.Pairwise (· < ·) →
    mergeInter l1 l2 = l1.filter (fun x => decide (x ∈ l2))
  | [], _, _, _ => by simp [mergeInter]
  | x :: xs, [], _, _ => by simp [mergeInter]
  | x :: xs, y :: ys, h1, h2 => by
    rw [List.pairwise_cons] at h1 h2
    unfold mergeInter
    by_cases hxy : x < y
    · rw [ite_eq_left hxy, mergeInter_eq_filter xs (y :: ys) h1.2 (List.pairwise_cons.2 h2)]
      have hx : x ∉ y :: ys := by
        rintro (_ | ⟨_, hm⟩)
        · omega
        · have := h2.1 x hm
          omega
      rw [List.filter_cons_of_neg (by simpa using hx)]
    · rw [ite_eq_right hxy]
      by_cases hyx : y < x
      · rw [ite_eq_left hyx, mergeInter_eq_filter (x :: xs) ys (List.pairwise_cons.2 h1) h2.2]
        apply List.filter_congr
        intro z hz
        have hzy : z ≠ y := by
          rcases List.mem_cons.1 hz with rfl | hz
          · omega
          · have := h1.1 z hz
            omega
        simp [hzy]
      · rw [ite_eq_right hyx, mergeInter_eq_filter xs ys h1.2 h2.2]
        have hxy' : x = y := by omega
        subst hxy'
        rw [List.filter_cons_of_pos (by simp)]
        congr 1
        apply List.filter_congr
        intro z hz
        have := h1.1 z hz
        have hzx : z ≠ x := by omega
        simp [hzx]
termination_by l1 l2 => l1.length + l2.length

variable {fork : Fork}

def checkpointBytes (c : Checkpoint) : List UInt8 :=
  (ByteOrder.toLE 8 c.epoch.toNat).toList ++ c.root.toList

/-- The SSZ encoding of attestation data: five fixed-size fields, 128 bytes. -/
def attestationDataBytes (d : AttestationData) : List UInt8 :=
  (ByteOrder.toLE 8 d.slot.toNat).toList ++ (ByteOrder.toLE 8 d.index.toNat).toList ++ d.beaconBlockRoot.toList ++
    checkpointBytes d.source ++ checkpointBytes d.target

def indicesBytes (l : List ValidatorIndex) : List UInt8 :=
  (l.map fun i => (ByteOrder.toLE 8 i.toNat).toList).flatten

/-- The SSZ encoding of an indexed attestation: the offset of its indices, its data and signature, then the indices.
-/
def indexedAttestationBytes (a : IndexedAttestation Preset.mainnet fork) : List UInt8 :=
  (ByteOrder.toLE 4 228).toList ++ attestationDataBytes a.data ++ a.signature.toList ++
    indicesBytes a.attestingIndices.data.toList

/-- The SSZ encoding of an attester slashing: the offsets of its two attestations, then the two. -/
def attesterSlashingBytes (sl : AttesterSlashing Preset.mainnet fork) : List UInt8 :=
  (ByteOrder.toLE 4 8).toList ++ (ByteOrder.toLE 4 (8 + (indexedAttestationBytes sl.attestation1).length)).toList ++
    indexedAttestationBytes sl.attestation1 ++ indexedAttestationBytes sl.attestation2

/-- The SSZ encoding of a list of variable-size items: an offset table, then the items. -/
def varListBytes (items : List (List UInt8)) : List UInt8 :=
  ((List.range items.length).map fun i =>
      (ByteOrder.toLE 4 (4 * items.length + ((items.take i).map List.length).sum)).toList).flatten ++
    items.flatten

theorem checkpointBytes_length (c : Checkpoint) : (checkpointBytes c).length = 40 := by
  simp [checkpointBytes]

theorem attestationDataBytes_length (d : AttestationData) : (attestationDataBytes d).length = 128 := by
  simp [attestationDataBytes, checkpointBytes_length]

theorem indicesBytes_length (l : List ValidatorIndex) : (indicesBytes l).length = 8 * l.length :=
  flatten_map_length _ 8 (by simp) l

theorem indexedAttestationBytes_length (a : IndexedAttestation Preset.mainnet fork) :
    (indexedAttestationBytes a).length = 228 + 8 * a.attestingIndices.data.toList.length := by
  simp [indexedAttestationBytes, attestationDataBytes_length, indicesBytes_length]
  omega

theorem attesterSlashingBytes_length (sl : AttesterSlashing Preset.mainnet fork) :
    (attesterSlashingBytes sl).length = 8 + (228 + 8 * sl.attestation1.attestingIndices.data.toList.length) +
      (228 + 8 * sl.attestation2.attestingIndices.data.toList.length) := by
  simp only [attesterSlashingBytes, List.length_append, indexedAttestationBytes_length, Vector.length_toList]

def varOffset (items : List (List UInt8)) (i : Nat) : Nat :=
  4 * items.length + ((items.take i).map List.length).sum

theorem varTable_length (items : List (List UInt8)) :
    ((List.range items.length).map fun i =>
      (ByteOrder.toLE 4 (4 * items.length + ((items.take i).map List.length).sum)).toList).flatten.length =
      4 * items.length := by
  rw [flatten_map_length _ 4 (by simp), List.length_range]

theorem varListBytes_length (items : List (List UInt8)) :
    (varListBytes items).length = 4 * items.length + (items.map List.length).sum := by
  rw [varListBytes, List.length_append, varTable_length, List.length_flatten]

theorem varListBytes_offset (items : List (List UInt8)) (i : Nat) (hi : i < items.length) :
    ((varListBytes items).drop (4 * i)).take 4 = (ByteOrder.toLE 4 (varOffset items i)).toList := by
  rw [varListBytes, List.drop_append_of_le_length (by rw [varTable_length]; omega),
    List.take_append_of_le_length (by rw [List.length_drop, varTable_length]; omega)]
  have := chunk_of_flatten (fun i => (ByteOrder.toLE 4 (4 * items.length + ((items.take i).map List.length).sum)).toList)
    4 (by simp) (List.range items.length) i (by rw [List.length_range]; exact hi)
  rw [this, List.getElem_range]
  rfl

theorem flatten_drop_sum {α : Type} (items : List (List α)) (i : Nat) :
    items.flatten.drop ((items.take i).map List.length).sum = (items.drop i).flatten := by
  have h : items.flatten = (items.take i).flatten ++ (items.drop i).flatten := by
    rw [← List.flatten_append, List.take_append_drop]
  rw [h, show ((items.take i).map List.length).sum = (items.take i).flatten.length by rw [List.length_flatten],
    List.drop_left]

theorem varListBytes_item (items : List (List UInt8)) (i : Nat) (hi : i < items.length) :
    ((varListBytes items).drop (varOffset items i)).take items[i].length = items[i] := by
  have key : ∀ T : List UInt8, T.length = 4 * items.length →
      ((T ++ items.flatten).drop (4 * items.length + ((items.take i).map List.length).sum)).take items[i].length =
        items[i] := by
    intro T hT
    rw [← hT, List.drop_append, List.drop_eq_nil_of_le (by omega), List.nil_append, Nat.add_sub_cancel_left,
      flatten_drop_sum, List.drop_eq_getElem_cons hi, List.flatten_cons, List.take_left]
  exact key _ (varTable_length items)

theorem varOffset_succ (items : List (List UInt8)) (i : Nat) (hi : i < items.length) :
    varOffset items (i + 1) = varOffset items i + items[i].length := by
  simp only [varOffset, List.take_add_one, List.getElem?_eq_getElem hi, List.map_append, List.sum_append]
  simp [Nat.add_assoc]

theorem varOffset_length (items : List (List UInt8)) :
    varOffset items items.length = (varListBytes items).length := by
  rw [varOffset, List.take_length, varListBytes_length]

section Layout

variable (sl : AttesterSlashing Preset.mainnet fork)

theorem as_off1 : (attesterSlashingBytes sl).take 4 = (ByteOrder.toLE 4 8).toList := by
  simp [attesterSlashingBytes]

theorem as_off2 : ((attesterSlashingBytes sl).drop 4).take 4 = (ByteOrder.toLE 4 (8 + (indexedAttestationBytes sl.attestation1).length)).toList := by
  simp [attesterSlashingBytes]

theorem as_data1 : ((attesterSlashingBytes sl).drop 12).take 128 = attestationDataBytes sl.attestation1.data := by
  have h : attesterSlashingBytes sl = ((ByteOrder.toLE 4 8).toList ++
      (ByteOrder.toLE 4 (8 + (indexedAttestationBytes sl.attestation1).length)).toList ++ (ByteOrder.toLE 4 228).toList) ++
      attestationDataBytes sl.attestation1.data ++ (sl.attestation1.signature.toList ++
        indicesBytes sl.attestation1.attestingIndices.data.toList ++ indexedAttestationBytes sl.attestation2) := by
    simp [attesterSlashingBytes, indexedAttestationBytes]
  rw [h, take_drop_mid _ _ _ _ _ (by simp) (by rw [attestationDataBytes_length])]

theorem as_data2 : ((attesterSlashingBytes sl).drop (8 + (indexedAttestationBytes sl.attestation1).length + 4)).take 128 =
    attestationDataBytes sl.attestation2.data := by
  have h : attesterSlashingBytes sl = ((ByteOrder.toLE 4 8).toList ++
      (ByteOrder.toLE 4 (8 + (indexedAttestationBytes sl.attestation1).length)).toList ++
      indexedAttestationBytes sl.attestation1 ++ (ByteOrder.toLE 4 228).toList) ++
      attestationDataBytes sl.attestation2.data ++ (sl.attestation2.signature.toList ++
        indicesBytes sl.attestation2.attestingIndices.data.toList) := by
    simp [attesterSlashingBytes, indexedAttestationBytes]
  rw [h, take_drop_mid _ _ _ _ _ (by simp; omega) (by rw [attestationDataBytes_length])]

theorem as_idx1 :
    ((attesterSlashingBytes sl).drop 236).take (8 * sl.attestation1.attestingIndices.data.toList.length) =
      indicesBytes sl.attestation1.attestingIndices.data.toList := by
  have h : attesterSlashingBytes sl = ((ByteOrder.toLE 4 8).toList ++
      (ByteOrder.toLE 4 (8 + (indexedAttestationBytes sl.attestation1).length)).toList ++ (ByteOrder.toLE 4 228).toList ++
      attestationDataBytes sl.attestation1.data ++ sl.attestation1.signature.toList) ++
      indicesBytes sl.attestation1.attestingIndices.data.toList ++ indexedAttestationBytes sl.attestation2 := by
    simp [attesterSlashingBytes, indexedAttestationBytes]
  rw [h, take_drop_mid _ _ _ _ _ (by simp [attestationDataBytes_length]) (by rw [indicesBytes_length])]

theorem as_idx2 : (attesterSlashingBytes sl).drop (8 + (indexedAttestationBytes sl.attestation1).length + 228) =
    indicesBytes sl.attestation2.attestingIndices.data.toList := by
  have h : attesterSlashingBytes sl = ((ByteOrder.toLE 4 8).toList ++
      (ByteOrder.toLE 4 (8 + (indexedAttestationBytes sl.attestation1).length)).toList ++
      indexedAttestationBytes sl.attestation1 ++ (ByteOrder.toLE 4 228).toList ++
      attestationDataBytes sl.attestation2.data ++ sl.attestation2.signature.toList) ++
      indicesBytes sl.attestation2.attestingIndices.data.toList := by
    simp [attesterSlashingBytes, indexedAttestationBytes]
  rw [h, List.drop_left' (by simp [attestationDataBytes_length]; omega)]

end Layout

theorem le_last_of_pairwise (M : List Nat) (k : Nat) (hk : 0 < k) (hkM : k ≤ M.length)
    (hpw : (M.take k).Pairwise (· < ·)) : ∀ a ∈ M.take k, a ≤ M[k - 1] := by
  intro a ha
  obtain ⟨j, hj, rfl⟩ := List.getElem_of_mem ha
  rw [List.length_take] at hj
  rw [List.getElem_take]
  by_cases hjk : j = k - 1
  · subst hjk
    exact Nat.le_refl _
  · have := List.pairwise_iff_getElem.1 hpw j (k - 1) (by rw [List.length_take]; omega)
      (by rw [List.length_take]; omega) (by omega)
    rw [List.getElem_take, List.getElem_take] at this
    omega

theorem mergeInter_nil_left (l : List Nat) : mergeInter [] l = [] := by
  simp [mergeInter]

theorem mergeInter_lt {x y : Nat} (xs ys : List Nat) (h : x < y) :
    mergeInter (x :: xs) (y :: ys) = mergeInter xs (y :: ys) := by
  rw [mergeInter, ite_eq_left h]

theorem mergeInter_gt {x y : Nat} (xs ys : List Nat) (h : y < x) :
    mergeInter (x :: xs) (y :: ys) = mergeInter (x :: xs) ys := by
  rw [mergeInter, ite_eq_right (by omega), ite_eq_left h]

theorem mergeInter_same (x : Nat) (xs ys : List Nat) : mergeInter (x :: xs) (x :: ys) = x :: mergeInter xs ys := by
  rw [mergeInter, ite_eq_right (Nat.lt_irrefl x), ite_eq_right (Nat.lt_irrefl x)]

theorem drop_cons_map (L : List ValidatorIndex) (a : Nat) (ha : a < L.length) :
    (L.map UInt64.toNat).drop a = L[a].toNat :: (L.map UInt64.toNat).drop (a + 1) := by
  rw [List.drop_eq_getElem_cons (by simpa using ha), List.getElem_map]

theorem unslashedOne_le (t : BeaconState Preset.mainnet fork) (i : Nat) : unslashedOne t i ≤ 1 := by
  unfold unslashedOne
  cases t.validators.data[i]? with
  | none => simp
  | some v => simp only [Option.map_some, Option.getD_some]; split <;> omega

theorem unslashedCount_le (t : BeaconState Preset.mainnet fork) : unslashedCount t ≤ t.validators.data.size := by
  have h := rangeSum_le (n := t.validators.data.size) (f := unslashedOne t) (g := fun _ => 1)
    (fun i _ => unslashedOne_le t i)
  unfold unslashedCount
  simpa [rangeSum] using h

theorem slashIfSlashable_eq (config : Config) (t : BeaconState Preset.mainnet fork) (any : Bool)
    (c : ValidatorIndex) (v : Validator) (hget : getValidator t c = .ok v) :
    slashIfSlashable config (t, any) c =
      if isSlashableValidator v (getCurrentEpoch t) = true then
        liftAccessor (slashValidator config t c) >>= fun t' => pure (t', true)
      else pure (t, any) := by
  have h : slashIfSlashable config (t, any) c = (liftAccessor (getValidator t c) >>= fun v' =>
      if isSlashableValidator v' (getCurrentEpoch t) = true then
        liftAccessor (slashValidator config t c) >>= fun t' => pure (t', true)
      else pure (t, any)) := rfl
  rw [h, hget]
  rfl

theorem checkpointBytes_inj {a b : Checkpoint} (h : checkpointBytes a = checkpointBytes b) : a = b := by
  obtain ⟨ae, ar⟩ := a
  obtain ⟨be, br⟩ := b
  simp only [checkpointBytes] at h
  obtain ⟨h1, h2⟩ := List.append_inj h (by simp)
  rw [toLE_u64_inj (Vector.toList_inj.1 h1), Vector.toList_inj.1 h2]

theorem attestationDataBytes_inj {a b : AttestationData} (h : attestationDataBytes a = attestationDataBytes b) :
    a = b := by
  obtain ⟨sa, ai, ar, asrc, atgt⟩ := a
  obtain ⟨bs, bi, br, bsrc, btgt⟩ := b
  simp only [attestationDataBytes, List.append_assoc] at h
  obtain ⟨h1, h⟩ := List.append_inj h (by simp)
  obtain ⟨h2, h⟩ := List.append_inj h (by simp)
  obtain ⟨h3, h⟩ := List.append_inj h (by simp)
  obtain ⟨h4, h5⟩ := List.append_inj h (by simp [checkpointBytes_length])
  rw [toLE_u64_inj (Vector.toList_inj.1 h1), toLE_u64_inj (Vector.toList_inj.1 h2), Vector.toList_inj.1 h3,
    checkpointBytes_inj h4, checkpointBytes_inj h5]

theorem unslashedSum_lt {t : BeaconState Preset.mainnet fork} (hfits : SlashFits t)
    (hne : 0 < t.balances.data.size) : unslashedSum t < 2 ^ 64 := by
  have h := hfits.1 (t.balances.data[0]) (by simp)
  omega

theorem pairwise_toNat (l : List ValidatorIndex) :
    (l.map UInt64.toNat).Pairwise (· < ·) ↔ l.Pairwise (· < ·) := by
  simp only [List.pairwise_map, UInt64.lt_iff_toNat_lt]

theorem maxAttesters_mainnet (electra : .pectra ≤ fork) : maxAttesters Preset.mainnet fork = 131072 := by
  unfold maxAttesters
  simp only [electra, ↓reduceIte]
  rfl

theorem len_le_of_wellShaped {a : IndexedAttestation Preset.mainnet fork} (electra : .pectra ≤ fork)
    (g : indicesWellShaped a = true) : a.attestingIndices.data.toList.length ≤ 131072 := by
  have hmax := maxAttesters_mainnet electra
  by_cases hg : Fork.glamsterdam ≤ fork
  · rw [← hmax]
    exact (of_decide_eq_true g).2.2 hg
  · have hb := (a.attestingIndices.bound (Nat.lt_of_not_le hg)).trans hmax.le
    simpa using hb

theorem isValid_acceptAll (config : Config) {s : BeaconState Preset.mainnet fork}
    {a : IndexedAttestation Preset.mainnet fork} (good : indicesWellShaped a = true)
    (inRange : ∀ i ∈ a.attestingIndices.data.toList, i.toNat < s.validators.data.size) :
    isValidIndexedAttestation config .acceptAll s a = .ok true := by
  obtain ⟨domain, domained⟩ := getDomain_total config s DOMAIN_BEACON_ATTESTER (some a.data.target.epoch)
  obtain ⟨root, rooted⟩ :=
    computeSigningRoot_total a.data (Serialization.Ssz.SszType.AlwaysSized.sized _) domain
  have hc : ¬ (a.attestingIndices.data.toList = [] ∨ a.attestingIndices.data.toList ≠ sortedSet a.attestingIndices.data.toList ∨
      (.glamsterdam ≤ fork ∧ maxAttesters Preset.mainnet fork < a.attestingIndices.data.toList.length)) := by
    rw [← indicesWellShaped_eq_false_iff, good]
    simp
  simp only [isValidIndexedAttestation]
  split
  · rename_i h
    exact absurd h hc
  · rw [mapM_getValidator_of_lt Validator.pubkey inRange]
    simp only [domained, rooted, liftAccessor, liftSsz, Except.mapError, Bind.bind, Except.bind, pure, Except.pure]
    rfl

theorem checks_of_processAttesterSlashing {config : Config} {checks : SignatureChecks}
    {s s' : BeaconState Preset.mainnet fork} {sl : AttesterSlashing Preset.mainnet fork}
    (hp : processAttesterSlashing config checks s sl = .ok s') :
    isSlashableAttestationData sl.attestation1.data sl.attestation2.data = true ∧
      indicesWellShaped sl.attestation1 = true ∧ indicesWellShaped sl.attestation2 = true := by
  have hbad : ∀ a : IndexedAttestation Preset.mainnet fork, indicesWellShaped a = false →
      isValidIndexedAttestation config checks s a = .ok false :=
    fun a h => isValidIndexedAttestation_of_indicesWellShaped_eq_false h
  unfold processAttesterSlashing at hp
  cases h0 : isSlashableAttestationData sl.attestation1.data sl.attestation2.data
  · simp [h0, ensure, Bind.bind, Except.bind] at hp
  cases h1 : indicesWellShaped sl.attestation1
  · simp [h0, hbad _ h1, ensure, Bind.bind, Except.bind] at hp
  cases h2 : indicesWellShaped sl.attestation2
  · cases hv1 : isValidIndexedAttestation config checks s sl.attestation1 with
    | error x => simp [h0, hv1, ensure, Bind.bind, Except.bind] at hp
    | ok v1 =>
      cases v1
      · simp [h0, hv1, ensure, Bind.bind, Except.bind] at hp
      · simp [h0, hv1, hbad _ h2, ensure, Bind.bind, Except.bind] at hp
  exact ⟨rfl, rfl, rfl⟩

theorem processAttesterSlashing_of_fold {config : Config} {s t : BeaconState Preset.mainnet fork}
    {sl : AttesterSlashing Preset.mainnet fork} {any : Bool}
    (h0 : isSlashableAttestationData sl.attestation1.data sl.attestation2.data = true)
    (v1 : isValidIndexedAttestation config .acceptAll s sl.attestation1 = .ok true)
    (v2 : isValidIndexedAttestation config .acceptAll s sl.attestation2 = .ok true)
    (hf : (slashingIndices sl).foldlM (slashIfSlashable config) (s, false) = .ok (t, any)) :
    processAttesterSlashing config .acceptAll s sl =
      if any = true then .ok t else .error (.noneSlashed (slashingIndices sl).length) := by
  unfold processAttesterSlashing
  cases any <;> simp [h0, v1, v2, hf, ensure, Bind.bind, Except.bind, pure, Except.pure]

theorem processAttesterSlashing_of_fold_error {config : Config} {s : BeaconState Preset.mainnet fork}
    {sl : AttesterSlashing Preset.mainnet fork} {err : TransitionError}
    (h0 : isSlashableAttestationData sl.attestation1.data sl.attestation2.data = true)
    (v1 : isValidIndexedAttestation config .acceptAll s sl.attestation1 = .ok true)
    (v2 : isValidIndexedAttestation config .acceptAll s sl.attestation2 = .ok true)
    (hf : (slashingIndices sl).foldlM (slashIfSlashable config) (s, false) = .error err) :
    processAttesterSlashing config .acceptAll s sl = .error err := by
  unfold processAttesterSlashing
  simp [h0, v1, v2, hf, ensure, Bind.bind, Except.bind]

theorem slashingIndices_eq {sl : AttesterSlashing Preset.mainnet fork}
    (hs : sl.attestation1.attestingIndices.data.toList.Pairwise (· < ·)) :
    slashingIndices sl = sl.attestation1.attestingIndices.data.toList.filter
      (· ∈ sl.attestation2.attestingIndices.data.toList) :=
  sortedSet_eq_self (hs.filter _)

theorem mergeInter_toNat (l1 l2 : List ValidatorIndex) (h1 : (l1.map UInt64.toNat).Pairwise (· < ·))
    (h2 : (l2.map UInt64.toNat).Pairwise (· < ·)) :
    mergeInter (l1.map UInt64.toNat) (l2.map UInt64.toNat) = (l1.filter (· ∈ l2)).map UInt64.toNat := by
  rw [mergeInter_eq_filter _ _ h1 h2, List.filter_map]
  congr 1
  apply List.filter_congr
  intro x _
  simp only [Function.comp, decide_eq_decide]
  constructor
  · intro h
    obtain ⟨y, hy, hyx⟩ := List.mem_map.1 h
    rw [← UInt64.toNat_inj.1 hyx]
    exact hy
  · intro h
    exact List.mem_map.2 ⟨x, h, rfl⟩

/-- The spec slashes the validators that both attestations of a slashing name without an arithmetic error.

It says so when each of them is in the registry. -/
def SlashingTotal (config : Config) (s : BeaconState Preset.mainnet fork) (sl : AttesterSlashing Preset.mainnet fork) :
    Prop :=
  (∀ i ∈ slashingIndices sl, i.toNat < s.validators.data.size) →
    ∃ b, (slashingIndices sl).foldlM (slashIfSlashable config) (s, false) = .ok b

theorem varOffset_le (items : List (List UInt8)) (i : Nat) : varOffset items i ≤ (varListBytes items).length := by
  rw [← varOffset_length]
  unfold varOffset
  have h := congrArg (fun l => (l.map List.length).sum) (List.take_append_drop i items)
  simp only [List.map_append, List.sum_append] at h
  rw [List.take_length]
  omega

theorem varOffset_zero (items : List (List UInt8)) : varOffset items 0 = 4 * items.length := by
  simp [varOffset]

theorem attesterSlashingBytes_ne_nil (sl : AttesterSlashing Preset.mainnet fork) : attesterSlashingBytes sl ≠ [] := by
  intro h
  have h' := congrArg List.length h
  rw [attesterSlashingBytes_length] at h'
  simp at h'

end LeanLh.Spec
