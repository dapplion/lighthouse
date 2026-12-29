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
public import EthLib.Consensus.Proofs.Transition.Withdrawals
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.BuilderRequests
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# The SSZ encoding of a container

A container is a fixed part with offsets, then the variable-size parts.

Source: `Refines/ContainerLayout.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

/-- The parts of a container: each is written in place, or left behind an offset. -/
abbrev Parts := List (Bool × List UInt8)

def byteSlots (parts : Parts) : List (Bool × ByteArray) :=
  parts.map fun part => (part.1, ⟨part.2.toArray⟩)

def headLength : Parts → Nat
  | [] => 0
  | (true, part) :: rest => part.length + headLength rest
  | (false, _) :: rest => 4 + headLength rest

/-- The variable-size parts, one after another. -/
def partsBodies : Parts → List UInt8
  | [] => []
  | (true, _) :: rest => partsBodies rest
  | (false, part) :: rest => part ++ partsBodies rest

/-- The fixed part: each fixed-size part in place, and the offset of each other part. -/
def partsHead : Nat → Parts → List UInt8
  | _, [] => []
  | start, (true, part) :: rest => part ++ partsHead start rest
  | start, (false, part) :: rest => (ByteOrder.toLE 4 start).toList ++ partsHead (start + part.length) rest

theorem headWidthFrom_parts (parts : Parts) (width : Nat) :
    headWidthFrom (byteSlots parts) width = width + headLength parts := by
  induction parts generalizing width with
  | nil => rfl
  | cons part rest ih =>
    obtain ⟨_ | _, bytes⟩ := part <;>
    · simp only [byteSlots, List.map_cons, headWidthFrom, headLength]
      rw [← byteSlots, ih]
      simp [ByteArray.size, bytesPerOffset]
      omega

theorem bodyWidthFrom_parts (parts : Parts) (width : Nat) :
    bodyWidthFrom (byteSlots parts) width = width + (partsBodies parts).length := by
  induction parts generalizing width with
  | nil => rfl
  | cons part rest ih =>
    obtain ⟨_ | _, bytes⟩ := part
    · simp only [byteSlots, List.map_cons, bodyWidthFrom, partsBodies]
      rw [← byteSlots, ih]
      simp [ByteArray.size]
      omega
    · simp only [byteSlots, List.map_cons, bodyWidthFrom, partsBodies]
      rw [← byteSlots, ih]

theorem headOfFrom_parts (parts : Parts) (start : Nat) (out : ByteArray) :
    (headOfFrom start (byteSlots parts) out).data.toList = out.data.toList ++ partsHead start parts := by
  induction parts generalizing start out with
  | nil => simp [byteSlots, headOfFrom, partsHead]
  | cons part rest ih =>
    obtain ⟨_ | _, bytes⟩ := part
    · simp only [byteSlots, List.map_cons, headOfFrom, partsHead]
      rw [← byteSlots, ih]
      simp [ByteArray.size, uintBytes, bytesPerOffset]
      rfl
    · simp only [byteSlots, List.map_cons, headOfFrom, partsHead]
      rw [← byteSlots, ih]
      simp

theorem bodiesOfFrom_parts (parts : Parts) (out : ByteArray) :
    (bodiesOfFrom (byteSlots parts) out).data.toList = out.data.toList ++ partsBodies parts := by
  induction parts generalizing out with
  | nil => simp [byteSlots, bodiesOfFrom, partsBodies]
  | cons part rest ih =>
    obtain ⟨_ | _, bytes⟩ := part
    · simp only [byteSlots, List.map_cons, bodiesOfFrom, partsBodies]
      rw [← byteSlots, ih]
      simp
    · simp only [byteSlots, List.map_cons, bodiesOfFrom, partsBodies]
      rw [← byteSlots, ih]

/-- Whatever EthLib assembles from parts is their fixed part followed by the variable-size parts. -/
theorem assemble_parts (parts : Parts) {out : ByteArray}
    (h : Serialization.Ssz.assemble (parts.map (·.1)) (parts.map fun part => ⟨part.2.toArray⟩) = .ok out) :
    out.data.toList = partsHead (headLength parts) parts ++ partsBodies parts ∧
      headLength parts + (partsBodies parts).length < 2 ^ 32 := by
  have hslots : ∀ items : Parts, List.zipWith Prod.mk (items.map (·.1))
      (items.map fun part => (⟨part.2.toArray⟩ : ByteArray)) = byteSlots items := fun items => by
    induction items with
    | nil => rfl
    | cons part rest ih => simp [byteSlots]
  unfold Serialization.Ssz.assemble at h
  simp only [hslots, headWidth, bodyWidth, headWidthFrom_parts, bodyWidthFrom_parts, Nat.zero_add] at h
  by_cases hfits : headLength parts + (partsBodies parts).length ≥ 2 ^ (8 * bytesPerOffset)
  · simp only [hfits, ↓reduceIte] at h
    cases h
  · simp only [hfits, ↓reduceIte, pure, Except.pure] at h
    have hout := (Except.ok.inj h).symm
    refine ⟨?_, by unfold bytesPerOffset at hfits; omega⟩
    rw [hout, bodiesOfFrom_parts, headOfFrom_parts]
    simp [ByteArray.emptyWithCapacity]
    rfl

structure Section where
  offsetAt : Nat
  start : Nat
  body : List UInt8

/-- Each variable-size part, with where its offset sits and where its bytes start. -/
def partSections : Nat → Nat → Parts → List Section
  | _, _, [] => []
  | offsetAt, start, (true, part) :: rest => partSections (offsetAt + part.length) start rest
  | offsetAt, start, (false, part) :: rest =>
      ⟨offsetAt, start, part⟩ :: partSections (offsetAt + 4) (start + part.length) rest

theorem partsHead_length (start : Nat) (parts : Parts) : (partsHead start parts).length = headLength parts := by
  induction parts generalizing start with
  | nil => rfl
  | cons part rest ih =>
    obtain ⟨_ | _, bytes⟩ := part <;> simp [partsHead, headLength, ih]

theorem section_in_head (parts : Parts) (offsetAt start : Nat) (s : Section)
    (hs : s ∈ partSections offsetAt start parts) :
    offsetAt ≤ s.offsetAt ∧ s.offsetAt + 4 ≤ offsetAt + headLength parts ∧
      ((partsHead start parts).drop (s.offsetAt - offsetAt)).take 4 = (ByteOrder.toLE 4 s.start).toList := by
  induction parts generalizing offsetAt start with
  | nil => simp [partSections] at hs
  | cons part rest ih =>
    obtain ⟨_ | _, bytes⟩ := part
    · simp only [partSections, List.mem_cons] at hs
      rcases hs with rfl | hs
      · simp [partsHead, headLength]
      · obtain ⟨hle, hfit, hread⟩ := ih (offsetAt + 4) (start + bytes.length) hs
        refine ⟨by omega, by simp only [headLength]; omega, ?_⟩
        simp only [partsHead]
        have hsplit : s.offsetAt - offsetAt = (ByteOrder.toLE 4 start).toList.length +
            (s.offsetAt - (offsetAt + 4)) := by simp; omega
        rw [hsplit, List.drop_append]
        simpa [List.drop_eq_nil_of_le] using hread
    · simp only [partSections] at hs
      obtain ⟨hle, hfit, hread⟩ := ih (offsetAt + bytes.length) start hs
      refine ⟨by omega, by simp only [headLength]; omega, ?_⟩
      simp only [partsHead]
      have hsplit : s.offsetAt - offsetAt = bytes.length + (s.offsetAt - (offsetAt + bytes.length)) := by omega
      rw [hsplit, List.drop_append]
      simpa [List.drop_eq_nil_of_le] using hread

theorem section_in_bodies (parts : Parts) (offsetAt start : Nat) (s : Section)
    (hs : s ∈ partSections offsetAt start parts) :
    start ≤ s.start ∧ s.start + s.body.length ≤ start + (partsBodies parts).length ∧
      ((partsBodies parts).drop (s.start - start)).take s.body.length = s.body := by
  induction parts generalizing offsetAt start with
  | nil => simp [partSections] at hs
  | cons part rest ih =>
    obtain ⟨_ | _, bytes⟩ := part
    · simp only [partSections, List.mem_cons] at hs
      rcases hs with rfl | hs
      · simp [partsBodies]
      · obtain ⟨hle, hfit, hread⟩ := ih (offsetAt + 4) (start + bytes.length) hs
        refine ⟨by omega, by simp only [partsBodies, List.length_append]; omega, ?_⟩
        simp only [partsBodies]
        have hsplit : s.start - start = bytes.length + (s.start - (start + bytes.length)) := by omega
        rw [hsplit, List.drop_append]
        simpa [List.drop_eq_nil_of_le] using hread
    · simp only [partSections] at hs
      exact ih (offsetAt + bytes.length) start hs

/-- In a laid-out container, each variable-size part sits where its offset says. -/
theorem layout_sections (parts : Parts) {out : List UInt8}
    (hout : out = partsHead (headLength parts) parts ++ partsBodies parts)
    (s : Section) (hs : s ∈ partSections 0 (headLength parts) parts) :
    (out.drop s.offsetAt).take 4 = (ByteOrder.toLE 4 s.start).toList ∧
      (out.drop s.start).take s.body.length = s.body ∧
      s.offsetAt + 4 ≤ headLength parts ∧ headLength parts ≤ s.start ∧ s.start + s.body.length ≤ out.length := by
  obtain ⟨_, hfit, hread⟩ := section_in_head parts 0 (headLength parts) s hs
  obtain ⟨hle, hfitBody, hbody⟩ := section_in_bodies parts 0 (headLength parts) s hs
  have hheadLength := partsHead_length (headLength parts) parts
  refine ⟨?_, ?_, by omega, hle, by rw [hout, List.length_append, hheadLength]; exact hfitBody⟩
  · rw [hout, List.drop_append_of_le_length (by omega), List.take_append_of_le_length (by simp; omega)]
    simpa using hread
  · have hsplit : s.start = (partsHead (headLength parts) parts).length + (s.start - headLength parts) := by omega
    rw [hout, hsplit, List.drop_append]
    simpa [hheadLength, List.drop_eq_nil_of_le] using hbody

/-- In assembled bytes, each variable-size part sits where its offset says. -/
theorem assemble_sections (parts : Parts) {out : ByteArray}
    (h : Serialization.Ssz.assemble (parts.map (·.1)) (parts.map fun part => ⟨part.2.toArray⟩) = .ok out)
    (s : Section) (hs : s ∈ partSections 0 (headLength parts) parts) :
    (out.data.toList.drop s.offsetAt).take 4 = (ByteOrder.toLE 4 s.start).toList ∧
      (out.data.toList.drop s.start).take s.body.length = s.body ∧
      s.offsetAt + 4 ≤ headLength parts ∧ headLength parts ≤ s.start ∧
      s.start + s.body.length ≤ out.data.toList.length ∧ out.data.toList.length < 2 ^ 32 := by
  obtain ⟨hout, hsmall⟩ := assemble_parts parts h
  obtain ⟨h1, h2, h3, h4, h5⟩ := layout_sections parts hout s hs
  refine ⟨h1, h2, h3, h4, h5, ?_⟩
  rw [hout, List.length_append, partsHead_length]
  exact hsmall

/-- What `assemble` writes, for any flags and encodings: the fixed part, then the bodies. -/
theorem assemble_zipped (flags : List Bool) (encodings : List ByteArray) {out : ByteArray}
    (h : Serialization.Ssz.assemble flags encodings = .ok out) :
    Serialization.Ssz.assemble
      ((List.zipWith (fun flag e => (flag, e.data.toList)) flags encodings).map (·.1))
      ((List.zipWith (fun flag (e : ByteArray) => (flag, e.data.toList)) flags encodings).map
        fun part => (⟨part.2.toArray⟩ : ByteArray)) = .ok out := by
  have hslots : ∀ (fs : List Bool) (es : List ByteArray), List.zipWith Prod.mk fs es =
      List.zipWith Prod.mk ((List.zipWith (fun flag e => (flag, e.data.toList)) fs es).map (·.1))
        ((List.zipWith (fun flag (e : ByteArray) => (flag, e.data.toList)) fs es).map
          fun part => (⟨part.2.toArray⟩ : ByteArray)) := fun fs => by
    induction fs with
    | nil => intro es; rfl
    | cons flag rest ih =>
      intro es
      cases es with
      | nil => rfl
      | cons e others =>
        simp only [List.zipWith_cons_cons, List.map_cons]
        rw [← ih others]
  unfold Serialization.Ssz.assemble at h ⊢
  rw [← hslots]
  exact h

theorem assemble_layout (flags : List Bool) (encodings : List ByteArray) {out : ByteArray}
    (h : Serialization.Ssz.assemble flags encodings = .ok out) :
    out.data.toList =
      partsHead (headLength (List.zipWith (fun flag e => (flag, e.data.toList)) flags encodings))
        (List.zipWith (fun flag e => (flag, e.data.toList)) flags encodings) ++
      partsBodies (List.zipWith (fun flag e => (flag, e.data.toList)) flags encodings) :=
  (assemble_parts _ (assemble_zipped flags encodings h)).1

theorem assemble_size (flags : List Bool) (encodings : List ByteArray) {out : ByteArray}
    (h : Serialization.Ssz.assemble flags encodings = .ok out) :
    out.size = headLength (List.zipWith (fun flag e => (flag, e.data.toList)) flags encodings) +
      (partsBodies (List.zipWith (fun flag e => (flag, e.data.toList)) flags encodings)).length := by
  have hlength := congrArg List.length (assemble_layout flags encodings h)
  rw [List.length_append, partsHead_length] at hlength
  exact hlength

theorem assemble_small (flags : List Bool) (encodings : List ByteArray) {out : ByteArray}
    (h : Serialization.Ssz.assemble flags encodings = .ok out) : out.size < 2 ^ 32 := by
  rw [assemble_size flags encodings h]
  exact (assemble_parts _ (assemble_zipped flags encodings h)).2

end LeanLh.Spec
