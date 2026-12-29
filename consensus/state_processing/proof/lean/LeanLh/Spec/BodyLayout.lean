module

public import LeanLh.Spec.ContainerLayout
public import LeanLh.Spec.EncodersSerialize
public import LeanLh.Spec.EpochBridge
public import LeanLh.Spec.Eth1Data
public import LeanLh.Spec.Lemmas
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
public import EthLib.Consensus.Proofs.Transition.Withdrawals
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.BuilderRequests
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# The SSZ encoding of a block body

`fulu_body_sectioned` and `gloas_body_sectioned` say where each variable-size field sits.

Source: `Refines/BodyLayout.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

theorem encodes_prod {α β : Type} [SszType α] [SszFields β] {pair : α × β} {l : List ByteArray}
    (h : SszFields.encodes pair = .ok l) :
    ∃ e rest, SszType.encode pair.1 = .ok e ∧ SszFields.encodes pair.2 = .ok rest ∧ l = e :: rest := by
  change (do return (← SszType.encode pair.1) :: (← SszFields.encodes pair.2)) = .ok l at h
  cases he : SszType.encode pair.1 with
  | error err => simp [he, Bind.bind, Except.bind] at h
  | ok e =>
    cases hrest : SszFields.encodes pair.2 with
    | error err => simp [he, hrest, Bind.bind, Except.bind] at h
    | ok rest =>
      simp [he, hrest, Bind.bind, Except.bind, pure, Except.pure] at h
      exact ⟨e, rest, rfl, rfl, h.symm⟩

theorem encodes_present {p : Prop} [Decidable p] {α β : Type} [SszType α] [SszFields β] (hp : p)
    {pair : (p → α) × β} {l : List ByteArray}
    (h : @SszFields.encodes _ (presentFieldsProd p α β) pair = .ok l) :
    ∃ e rest, SszType.encode (pair.1 hp) = .ok e ∧ SszFields.encodes pair.2 = .ok rest ∧ l = e :: rest := by
  change (if present : p then (do return (← SszType.encode (pair.1 present)) :: (← SszFields.encodes pair.2))
    else SszFields.encodes pair.2) = .ok l at h
  simp only [hp, ↓reduceDIte] at h
  cases he : SszType.encode (pair.1 hp) with
  | error err => simp [he, Bind.bind, Except.bind] at h
  | ok e =>
    cases hrest : SszFields.encodes pair.2 with
    | error err => simp [he, hrest, Bind.bind, Except.bind] at h
    | ok rest =>
      simp [he, hrest, Bind.bind, Except.bind, pure, Except.pure] at h
      exact ⟨e, rest, rfl, rfl, h.symm⟩

theorem encodes_absent {p : Prop} [Decidable p] {α β : Type} [SszType α] [SszFields β] (hp : ¬ p)
    {pair : (p → α) × β} {l : List ByteArray}
    (h : @SszFields.encodes _ (presentFieldsProd p α β) pair = .ok l) : SszFields.encodes pair.2 = .ok l := by
  change (if present : p then (do return (← SszType.encode (pair.1 present)) :: (← SszFields.encodes pair.2))
    else SszFields.encodes pair.2) = .ok l at h
  simpa only [hp, ↓reduceDIte] using h

theorem encodes_absent_last {p : Prop} [Decidable p] {α : Type} [SszType α] (hp : ¬ p)
    {field : p → α} {l : List ByteArray}
    (h : @SszFields.encodes _ (presentFields p α) field = .ok l) : l = [] := by
  change (if present : p then (do return [← SszType.encode (field present)]) else return []) = .ok l at h
  simp only [hp, ↓reduceDIte, pure, Except.pure] at h
  exact (Except.ok.inj h).symm

theorem encodes_present_last {p : Prop} [Decidable p] {α : Type} [SszType α] (hp : p)
    {field : p → α} {l : List ByteArray}
    (h : @SszFields.encodes _ (presentFields p α) field = .ok l) : ∃ e, SszType.encode (field hp) = .ok e ∧ l = [e] := by
  change (if present : p then (do return [← SszType.encode (field present)]) else return []) = .ok l at h
  simp only [hp, ↓reduceDIte] at h
  cases he : SszType.encode (field hp) with
  | error err => simp [he, Bind.bind, Except.bind] at h
  | ok e =>
    simp [he, Bind.bind, Except.bind, pure, Except.pure] at h
    exact ⟨e, rfl, h.symm⟩

theorem encodes_last {α : Type} [SszType α] {field : α} {l : List ByteArray}
    (h : SszFields.encodes field = .ok l) : ∃ e, SszType.encode field = .ok e ∧ l = [e] := by
  change (do return [← SszType.encode field]) = .ok l at h
  cases he : SszType.encode field with
  | error err => simp [he, Bind.bind, Except.bind] at h
  | ok e =>
    simp [he, Bind.bind, Except.bind, pure, Except.pure] at h
    exact ⟨e, rfl, h.symm⟩

set_option maxRecDepth 4000 in
/-- The bytes of a Fulu block body: three fixed fields, five offsets, the sync aggregate, four offsets, then
the nine variable-size fields. -/
theorem fulu_body_layout {bf : Fork} (fulu : .fusaka ≤ bf) (before : bf < .glamsterdam)
    (body : BeaconBlockBody Preset.mainnet bf) {out : ByteArray}
    (h : SszType.serialize body = .ok out) :
    ∃ ps sl atts dp ve pl bc kz er : ByteArray,
      SszType.encode body.proposerSlashings = .ok ps ∧ SszType.encode body.attesterSlashings = .ok sl ∧
      SszType.encode body.attestations = .ok atts ∧ SszType.encode (body.deposits (Nat.lt_trans before (by decide))) = .ok dp ∧
      SszType.encode body.voluntaryExits = .ok ve ∧
      SszType.encode (body.executionPayload ⟨Nat.le_trans (by decide) fulu, before⟩) = .ok pl ∧
      SszType.encode (body.blsToExecutionChanges (Nat.le_trans (by decide) fulu)) = .ok bc ∧
      SszType.encode (body.blobKzgCommitments ⟨Nat.le_trans (by decide) fulu, before⟩) = .ok kz ∧
      SszType.encode (body.executionRequests ⟨Nat.le_trans (by decide) fulu, before⟩) = .ok er ∧
      out.data.toList = partsHead 396 [(true, body.randaoReveal.toList),
        (true, eth1DataBytes (body.eth1Data (Nat.lt_trans before (by decide)))), (true, body.graffiti.toList),
        (false, ps.data.toList), (false, sl.data.toList), (false, atts.data.toList), (false, dp.data.toList),
        (false, ve.data.toList), (true, syncAggregateBytes (body.syncAggregate (Nat.le_trans (by decide) fulu))),
        (false, pl.data.toList), (false, bc.data.toList), (false, kz.data.toList), (false, er.data.toList)] ++
        (ps.data.toList ++ sl.data.toList ++ atts.data.toList ++ dp.data.toList ++ ve.data.toList ++
          pl.data.toList ++ bc.data.toList ++ kz.data.toList ++ er.data.toList) ∧
      out.data.toList.length < 2 ^ 32 := by
  cases bf <;> try first | exact absurd fulu (by decide) | exact absurd before (by decide)
  all_goals
    have hstruct : encodeStruct (body.randaoReveal, body.eth1Data, body.graffiti, body.proposerSlashings,
        body.attesterSlashings, body.attestations, body.deposits, body.voluntaryExits, body.syncAggregate,
        body.executionPayload, body.blsToExecutionChanges, body.blobKzgCommitments, body.executionRequests,
        body.signedExecutionPayloadBid, body.payloadAttestations, body.parentExecutionRequests) = .ok out := h
    unfold encodeStruct at hstruct
    cases hencodes : SszFields.encodes (body.randaoReveal, body.eth1Data, body.graffiti, body.proposerSlashings,
        body.attesterSlashings, body.attestations, body.deposits, body.voluntaryExits, body.syncAggregate,
        body.executionPayload, body.blsToExecutionChanges, body.blobKzgCommitments, body.executionRequests,
        body.signedExecutionPayloadBid, body.payloadAttestations, body.parentExecutionRequests) with
    | error err => simp [hencodes, Bind.bind, Except.bind] at hstruct
    | ok l =>
      simp only [hencodes, Bind.bind, Except.bind] at hstruct
      obtain ⟨e1, r1, h1, hr1, rfl⟩ := encodes_prod hencodes
      obtain ⟨e2, r2, h2, hr2, rfl⟩ := encodes_present (by decide) hr1
      obtain ⟨e3, r3, h3, hr3, rfl⟩ := encodes_prod hr2
      obtain ⟨ps, r4, h4, hr4, rfl⟩ := encodes_prod hr3
      obtain ⟨sl, r5, h5, hr5, rfl⟩ := encodes_prod hr4
      obtain ⟨atts, r6, h6, hr6, rfl⟩ := encodes_prod hr5
      obtain ⟨dp, r7, h7, hr7, rfl⟩ := encodes_present (by decide) hr6
      obtain ⟨ve, r8, h8, hr8, rfl⟩ := encodes_prod hr7
      obtain ⟨e9, r9, h9, hr9, rfl⟩ := encodes_present (by decide) hr8
      obtain ⟨pl, r10, h10, hr10, rfl⟩ := encodes_present (by decide) hr9
      obtain ⟨bc, r11, h11, hr11, rfl⟩ := encodes_present (by decide) hr10
      obtain ⟨kz, r12, h12, hr12, rfl⟩ := encodes_present (by decide) hr11
      obtain ⟨er, r13, h13, hr13, rfl⟩ := encodes_present (by decide) hr12
      have hr14 := encodes_absent (by decide) hr13
      have hr15 := encodes_absent (by decide) hr14
      obtain rfl := encodes_absent_last (by decide) hr15
      obtain rfl : e1 = ⟨body.randaoReveal.toArray⟩ :=
        (Except.ok.inj ((show SszType.encode body.randaoReveal = .ok ⟨_⟩ from rfl).symm.trans h1)).symm
      obtain rfl : e2 = ⟨(eth1DataBytes (body.eth1Data (by decide))).toArray⟩ :=
        (Except.ok.inj ((eth1DataBytes_serialize _).symm.trans h2)).symm
      obtain rfl : e3 = ⟨body.graffiti.toArray⟩ :=
        (Except.ok.inj ((show SszType.encode body.graffiti = .ok ⟨_⟩ from rfl).symm.trans h3)).symm
      obtain rfl : e9 = ⟨(syncAggregateBytes (body.syncAggregate (by decide))).toArray⟩ :=
        (Except.ok.inj ((syncAggregateBytes_serialize _).symm.trans h9)).symm
      have hlayout := assemble_parts [(true, body.randaoReveal.toList),
        (true, eth1DataBytes (body.eth1Data (by decide))), (true, body.graffiti.toList),
        (false, ps.data.toList), (false, sl.data.toList), (false, atts.data.toList), (false, dp.data.toList),
        (false, ve.data.toList), (true, syncAggregateBytes (body.syncAggregate (by decide))),
        (false, pl.data.toList), (false, bc.data.toList), (false, kz.data.toList), (false, er.data.toList)]
        (out := out) hstruct
      have heth1 : (eth1DataBytes (body.eth1Data (by decide))).length = 72 := by simp [eth1DataBytes]
      simp only [headLength, partsBodies, Vector.length_toList, heth1, syncAggregateBytes_length,
        List.append_nil] at hlayout
      refine ⟨ps, sl, atts, dp, ve, pl, bc, kz, er, h4, h5, h6, h7, h8, h10, h11, h12, h13, ?_, ?_⟩
      · simpa using hlayout.1
      · rw [hlayout.1]
        simpa [partsHead_length, headLength, heth1, syncAggregateBytes_length] using hlayout.2

set_option maxRecDepth 4000 in
/-- The bytes of a Gloas block body. The layout is that of a Fulu body, with other fields behind the last
four offsets. -/
theorem gloas_body_layout {bf : Fork} (gloas : .glamsterdam ≤ bf) (before : bf < .hegota)
    (body : BeaconBlockBody Preset.mainnet bf) {out : ByteArray}
    (h : SszType.serialize body = .ok out) :
    ∃ ps sl atts dp ve bc sb pa pr : ByteArray,
      SszType.encode body.proposerSlashings = .ok ps ∧ SszType.encode body.attesterSlashings = .ok sl ∧
      SszType.encode body.attestations = .ok atts ∧ SszType.encode (body.deposits before) = .ok dp ∧
      SszType.encode body.voluntaryExits = .ok ve ∧
      SszType.encode (body.blsToExecutionChanges (Nat.le_trans (by decide) gloas)) = .ok bc ∧
      SszType.encode (body.signedExecutionPayloadBid gloas) = .ok sb ∧
      SszType.encode (body.payloadAttestations gloas) = .ok pa ∧
      SszType.encode (body.parentExecutionRequests gloas) = .ok pr ∧
      out.data.toList = partsHead 396 [(true, body.randaoReveal.toList),
        (true, eth1DataBytes (body.eth1Data before)), (true, body.graffiti.toList),
        (false, ps.data.toList), (false, sl.data.toList), (false, atts.data.toList), (false, dp.data.toList),
        (false, ve.data.toList), (true, syncAggregateBytes (body.syncAggregate (Nat.le_trans (by decide) gloas))),
        (false, bc.data.toList), (false, sb.data.toList), (false, pa.data.toList), (false, pr.data.toList)] ++
        (ps.data.toList ++ sl.data.toList ++ atts.data.toList ++ dp.data.toList ++ ve.data.toList ++
          bc.data.toList ++ sb.data.toList ++ pa.data.toList ++ pr.data.toList) ∧
      out.data.toList.length < 2 ^ 32 := by
  cases bf <;> try first | exact absurd gloas (by decide) | exact absurd before (by decide)
  ·
    have hstruct : encodeStruct (body.randaoReveal, body.eth1Data, body.graffiti, body.proposerSlashings,
        body.attesterSlashings, body.attestations, body.deposits, body.voluntaryExits, body.syncAggregate,
        body.executionPayload, body.blsToExecutionChanges, body.blobKzgCommitments, body.executionRequests,
        body.signedExecutionPayloadBid, body.payloadAttestations, body.parentExecutionRequests) = .ok out := h
    unfold encodeStruct at hstruct
    cases hencodes : SszFields.encodes (body.randaoReveal, body.eth1Data, body.graffiti, body.proposerSlashings,
        body.attesterSlashings, body.attestations, body.deposits, body.voluntaryExits, body.syncAggregate,
        body.executionPayload, body.blsToExecutionChanges, body.blobKzgCommitments, body.executionRequests,
        body.signedExecutionPayloadBid, body.payloadAttestations, body.parentExecutionRequests) with
    | error err => simp [hencodes, Bind.bind, Except.bind] at hstruct
    | ok l =>
      simp only [hencodes, Bind.bind, Except.bind] at hstruct
      obtain ⟨e1, r1, h1, hr1, rfl⟩ := encodes_prod hencodes
      obtain ⟨e2, r2, h2, hr2, rfl⟩ := encodes_present (by decide) hr1
      obtain ⟨e3, r3, h3, hr3, rfl⟩ := encodes_prod hr2
      obtain ⟨ps, r4, h4, hr4, rfl⟩ := encodes_prod hr3
      obtain ⟨sl, r5, h5, hr5, rfl⟩ := encodes_prod hr4
      obtain ⟨atts, r6, h6, hr6, rfl⟩ := encodes_prod hr5
      obtain ⟨dp, r7, h7, hr7, rfl⟩ := encodes_present (by decide) hr6
      obtain ⟨ve, r8, h8, hr8, rfl⟩ := encodes_prod hr7
      obtain ⟨e9, r9, h9, hr9, rfl⟩ := encodes_present (by decide) hr8
      have hr10 := encodes_absent (by decide) hr9
      obtain ⟨bc, r11, h11, hr11, rfl⟩ := encodes_present (by decide) hr10
      have hr12 := encodes_absent (by decide) hr11
      have hr13 := encodes_absent (by decide) hr12
      obtain ⟨sb, r14, h14, hr14, rfl⟩ := encodes_present (by decide) hr13
      obtain ⟨pa, r15, h15, hr15, rfl⟩ := encodes_present (by decide) hr14
      obtain ⟨pr, h16, rfl⟩ := encodes_present_last (by decide) hr15
      obtain rfl : e1 = ⟨body.randaoReveal.toArray⟩ :=
        (Except.ok.inj ((show SszType.encode body.randaoReveal = .ok ⟨_⟩ from rfl).symm.trans h1)).symm
      obtain rfl : e2 = ⟨(eth1DataBytes (body.eth1Data (by decide))).toArray⟩ :=
        (Except.ok.inj ((eth1DataBytes_serialize _).symm.trans h2)).symm
      obtain rfl : e3 = ⟨body.graffiti.toArray⟩ :=
        (Except.ok.inj ((show SszType.encode body.graffiti = .ok ⟨_⟩ from rfl).symm.trans h3)).symm
      obtain rfl : e9 = ⟨(syncAggregateBytes (body.syncAggregate (by decide))).toArray⟩ :=
        (Except.ok.inj ((syncAggregateBytes_serialize _).symm.trans h9)).symm
      have hlayout := assemble_parts [(true, body.randaoReveal.toList),
        (true, eth1DataBytes (body.eth1Data (by decide))), (true, body.graffiti.toList),
        (false, ps.data.toList), (false, sl.data.toList), (false, atts.data.toList), (false, dp.data.toList),
        (false, ve.data.toList), (true, syncAggregateBytes (body.syncAggregate (by decide))),
        (false, bc.data.toList), (false, sb.data.toList), (false, pa.data.toList), (false, pr.data.toList)]
        (out := out) hstruct
      have heth1 : (eth1DataBytes (body.eth1Data (by decide))).length = 72 := by simp [eth1DataBytes]
      simp only [headLength, partsBodies, Vector.length_toList, heth1, syncAggregateBytes_length,
        List.append_nil] at hlayout
      refine ⟨ps, sl, atts, dp, ve, bc, sb, pa, pr, h4, h5, h6, h7, h8, h11, h14, h15, h16, ?_, ?_⟩
      · simpa using hlayout.1
      · rw [hlayout.1]
        simpa [partsHead_length, headLength, heth1, syncAggregateBytes_length] using hlayout.2

/-- Where a body keeps the offsets of its nine variable-size fields. -/
def bodyOffsetPositions : List Nat := [200, 204, 208, 212, 216, 380, 384, 388, 392]

/-- Bytes that hold nine sections behind the offsets of a block body. -/
structure BodySectioned (bytes : List UInt8) (sections : List (List UInt8)) : Prop where
  count : sections.length = 9
  offset : ∀ i, i < 9 → (bytes.drop (bodyOffsetPositions.getD i 0)).take 4 =
    (ByteOrder.toLE 4 (396 + ((sections.take i).map List.length).sum)).toList
  part : ∀ i, i < 9 → (bytes.drop (396 + ((sections.take i).map List.length).sum)).take
    (sections.getD i []).length = sections.getD i []
  total : bytes.length = 396 + (sections.map List.length).sum
  small : bytes.length < 2 ^ 32

/-- Bytes laid out as a block body are sectioned: three fixed fields, five offsets, the sync aggregate,
four offsets, then nine sections. -/
theorem sectioned_of_parts {reveal vote graffiti sync s0 s1 s2 s3 s4 s5 s6 s7 s8 out : List UInt8}
    (hreveal : reveal.length = 96) (hvote : vote.length = 72) (hgraffiti : graffiti.length = 32)
    (hsync : sync.length = 160)
    (hout : out = partsHead 396 [(true, reveal), (true, vote), (true, graffiti), (false, s0), (false, s1),
      (false, s2), (false, s3), (false, s4), (true, sync), (false, s5), (false, s6), (false, s7), (false, s8)] ++
      (s0 ++ s1 ++ s2 ++ s3 ++ s4 ++ s5 ++ s6 ++ s7 ++ s8))
    (hsmall : out.length < 2 ^ 32) :
    out.take 96 = reveal ∧ (out.drop 96).take 72 = vote ∧ (out.drop 220).take 160 = sync ∧
      BodySectioned out [s0, s1, s2, s3, s4, s5, s6, s7, s8] := by
  have htakeN : ∀ (s r : List UInt8) (n : Nat), s.length = n → (s ++ r).take n = s := fun s r n hs => by
    rw [← hs]
    simp
  refine ⟨?_, ?_, ?_, ?_⟩
  · rw [hout]
    simp only [partsHead, List.append_assoc]
    exact htakeN _ _ 96 hreveal
  · rw [hout]
    simp only [partsHead, List.append_assoc]
    have hfirst : ∀ (a b : List UInt8), a.length = 96 → (a ++ b).drop 96 = b := fun a b ha => by
      rw [← ha]
      simp
    rw [hfirst _ _ hreveal]
    exact htakeN _ _ 72 hvote
  · rw [hout]
    simp only [partsHead, List.append_assoc]
    have hdrop : ∀ (a b : List UInt8) (n k : Nat), a.length = k → k ≤ n → (a ++ b).drop n = b.drop (n - k) :=
      fun a b n k ha hk => by
        subst ha
        have hn : n = a.length + (n - a.length) := by omega
        rw [hn, List.drop_append]
        simp
    have htake : ∀ (s r : List UInt8), s.length = 160 → (s ++ r).take 160 = s := fun s r hs => by
      rw [← hs]
      simp
    rw [hdrop _ _ 220 96 hreveal (by omega), hdrop _ _ _ 72 hvote (by omega), hdrop _ _ _ 32 hgraffiti (by omega),
      hdrop _ _ _ 4 (by simp) (by omega), hdrop _ _ _ 4 (by simp) (by omega), hdrop _ _ _ 4 (by simp) (by omega),
      hdrop _ _ _ 4 (by simp) (by omega), hdrop _ _ _ 4 (by simp) (by omega)]
    exact htake _ _ hsync
  · have hhead := partsHead_length 396 [(true, reveal),
      (true, vote), (true, graffiti),
      (false, s0), (false, s1), (false, s2), (false, s3),
      (false, s4), (true, sync),
      (false, s5), (false, s6), (false, s7), (false, s8)]
    simp only [headLength, hreveal, hvote, hgraffiti, hsync] at hhead
    have hsections : ∀ i, i < 9 →
        (out.drop (bodyOffsetPositions.getD i 0)).take 4 = (ByteOrder.toLE 4 (396 +
          (([s0, s1, s2, s3, s4, s5,
            s6, s7, s8].take i).map List.length).sum)).toList ∧
        (out.drop (396 + (([s0, s1, s2, s3,
          s4, s5, s6, s7, s8].take i).map
            List.length).sum)).take ([s0, s1, s2, s3,
          s4, s5, s6, s7, s8].getD i []).length =
          [s0, s1, s2, s3, s4, s5,
            s6, s7, s8].getD i [] := by
      intro i hi
      have hsection := fun s hs => layout_sections [(true, reveal),
        (true, vote), (true, graffiti),
        (false, s0), (false, s1), (false, s2), (false, s3),
        (false, s4), (true, sync),
        (false, s5), (false, s6), (false, s7), (false, s8)]
        (out := out)
        (by simpa [headLength, hreveal, hvote, hgraffiti, hsync, partsBodies] using hout) s hs
      simp only [headLength, hreveal, hvote, hgraffiti, hsync, partSections, List.mem_cons,
        forall_eq_or_imp] at hsection
      obtain ⟨s0, s1, s2, s3, s4, s5, s6, s7, s8, -⟩ := hsection
      have hcases : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 ∨ i = 4 ∨ i = 5 ∨ i = 6 ∨ i = 7 ∨ i = 8 := by omega
      rcases hcases with rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl | rfl
      · exact ⟨by simpa [bodyOffsetPositions, Nat.add_assoc] using s0.1, by simpa [Nat.add_assoc] using s0.2.1⟩
      · exact ⟨by simpa [bodyOffsetPositions, Nat.add_assoc] using s1.1, by simpa [Nat.add_assoc] using s1.2.1⟩
      · exact ⟨by simpa [bodyOffsetPositions, Nat.add_assoc] using s2.1, by simpa [Nat.add_assoc] using s2.2.1⟩
      · exact ⟨by simpa [bodyOffsetPositions, Nat.add_assoc] using s3.1, by simpa [Nat.add_assoc] using s3.2.1⟩
      · exact ⟨by simpa [bodyOffsetPositions, Nat.add_assoc] using s4.1, by simpa [Nat.add_assoc] using s4.2.1⟩
      · exact ⟨by simpa [bodyOffsetPositions, Nat.add_assoc] using s5.1, by simpa [Nat.add_assoc] using s5.2.1⟩
      · exact ⟨by simpa [bodyOffsetPositions, Nat.add_assoc] using s6.1, by simpa [Nat.add_assoc] using s6.2.1⟩
      · exact ⟨by simpa [bodyOffsetPositions, Nat.add_assoc] using s7.1, by simpa [Nat.add_assoc] using s7.2.1⟩
      · exact ⟨by simpa [bodyOffsetPositions, Nat.add_assoc] using s8.1, by simpa [Nat.add_assoc] using s8.2.1⟩
    refine ⟨rfl, fun i hi => (hsections i hi).1, fun i hi => (hsections i hi).2, ?_, hsmall⟩
    rw [hout, List.length_append, hhead]
    simp

theorem fulu_body_sectioned {bf : Fork} (fulu : .fusaka ≤ bf) (before : bf < .glamsterdam)
    (body : BeaconBlockBody Preset.mainnet bf) {out : ByteArray}
    (h : SszType.serialize body = .ok out) :
    ∃ ps sl atts dp ve pl bc kz er : ByteArray,
      SszType.encode body.proposerSlashings = .ok ps ∧ SszType.encode body.attesterSlashings = .ok sl ∧
      SszType.encode body.attestations = .ok atts ∧ SszType.encode (body.deposits (Nat.lt_trans before (by decide))) = .ok dp ∧
      SszType.encode body.voluntaryExits = .ok ve ∧
      SszType.encode (body.executionPayload ⟨Nat.le_trans (by decide) fulu, before⟩) = .ok pl ∧
      SszType.encode (body.blsToExecutionChanges (Nat.le_trans (by decide) fulu)) = .ok bc ∧
      SszType.encode (body.blobKzgCommitments ⟨Nat.le_trans (by decide) fulu, before⟩) = .ok kz ∧
      SszType.encode (body.executionRequests ⟨Nat.le_trans (by decide) fulu, before⟩) = .ok er ∧
      out.data.toList.take 96 = body.randaoReveal.toList ∧
      (out.data.toList.drop 96).take 72 = eth1DataBytes (body.eth1Data (Nat.lt_trans before (by decide))) ∧
      (out.data.toList.drop 220).take 160 = syncAggregateBytes (body.syncAggregate (Nat.le_trans (by decide) fulu)) ∧
      BodySectioned out.data.toList [ps.data.toList, sl.data.toList, atts.data.toList, dp.data.toList,
        ve.data.toList, pl.data.toList, bc.data.toList, kz.data.toList, er.data.toList] := by
  obtain ⟨ps, sl, atts, dp, ve, pl, bc, kz, er, h1, h2, h3, h4, h5, h6, h7, h8, h9, hout, hsmall⟩ :=
    fulu_body_layout fulu before body h
  exact ⟨ps, sl, atts, dp, ve, pl, bc, kz, er, h1, h2, h3, h4, h5, h6, h7, h8, h9,
    sectioned_of_parts (by simp) (by simp [eth1DataBytes]) (by simp) (syncAggregateBytes_length _) hout hsmall⟩

theorem gloas_body_sectioned {bf : Fork} (gloas : .glamsterdam ≤ bf) (before : bf < .hegota)
    (body : BeaconBlockBody Preset.mainnet bf) {out : ByteArray}
    (h : SszType.serialize body = .ok out) :
    ∃ ps sl atts dp ve bc sb pa pr : ByteArray,
      SszType.encode body.proposerSlashings = .ok ps ∧ SszType.encode body.attesterSlashings = .ok sl ∧
      SszType.encode body.attestations = .ok atts ∧ SszType.encode (body.deposits before) = .ok dp ∧
      SszType.encode body.voluntaryExits = .ok ve ∧
      SszType.encode (body.blsToExecutionChanges (Nat.le_trans (by decide) gloas)) = .ok bc ∧
      SszType.encode (body.signedExecutionPayloadBid gloas) = .ok sb ∧
      SszType.encode (body.payloadAttestations gloas) = .ok pa ∧
      SszType.encode (body.parentExecutionRequests gloas) = .ok pr ∧
      out.data.toList.take 96 = body.randaoReveal.toList ∧
      (out.data.toList.drop 96).take 72 = eth1DataBytes (body.eth1Data before) ∧
      (out.data.toList.drop 220).take 160 =
        syncAggregateBytes (body.syncAggregate (Nat.le_trans (by decide) gloas)) ∧
      BodySectioned out.data.toList [ps.data.toList, sl.data.toList, atts.data.toList, dp.data.toList,
        ve.data.toList, bc.data.toList, sb.data.toList, pa.data.toList, pr.data.toList] := by
  obtain ⟨ps, sl, atts, dp, ve, bc, sb, pa, pr, h1, h2, h3, h4, h5, h6, h7, h8, h9, hout, hsmall⟩ :=
    gloas_body_layout gloas before body h
  exact ⟨ps, sl, atts, dp, ve, bc, sb, pa, pr, h1, h2, h3, h4, h5, h6, h7, h8, h9,
    sectioned_of_parts (by simp) (by simp [eth1DataBytes]) (by simp) (syncAggregateBytes_length _) hout hsmall⟩

end LeanLh.Spec
