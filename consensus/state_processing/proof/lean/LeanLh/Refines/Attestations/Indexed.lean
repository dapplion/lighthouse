module

public import LeanLh.Refines.Attestations.Members
public import LeanLh.Spec.AttestationSpec

/-!
# Attestations: the indexed attestation

The code makes the indexed attestation from the committees of its cache. It fails for an attestation that the spec rejects
in `checkAttestationCommittees`, where the spec reads the same committees once more.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open lean_entry LeanLh.StateAbs LeanLh.Spec Attestations
open types.attestation.beacon_committee

variable {fork : Base.Fork} {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Attestations

/-! ## The attesters in the spec -/

/-- The checked count of committees is the count, where there is a shuffle. -/
theorem count_checked {t : BeaconState Preset.mainnet fork} {epoch : Consensus.Epoch} {r : Array ValidatorIndex × Array UInt64}
    (shuffle : attesterShuffle t epoch = .ok r) :
    getCommitteeCountPerSlotChecked t epoch = .ok (getCommitteeCountPerSlot t epoch) := by
  simp only [attesterShuffle, bind_ok_iff] at shuffle
  obtain ⟨-, -, active, checked, count, counted, -⟩ := shuffle
  have made : getCommitteeCountPerSlotChecked t epoch = .ok (committeeCountOf Preset.mainnet count) := by
    rw [List.size_toArray] at counted
    simp only [getCommitteeCountPerSlotChecked, checked, counted, Bind.bind, Except.bind, pure, Except.pure]
  rw [made, getCommitteeCountPerSlotChecked_ok made]

/-- Whether the committee bits of an attestation name committees of the slot, each with an attester, and whether there is
one aggregation bit for each member. -/
def CommitteesChecked (t : BeaconState Preset.mainnet fork) (a : Attestation Preset.mainnet fork) (electra : .pectra ≤ fork) : Prop :=
  attestationCommitteesSize t a.data a.aggregationBits.bits (getCommitteeIndices (a.committeeBits electra)) 0 =
    .ok a.aggregationBits.bits.size

/-- The walk over the committees that the code reads. -/
def WalksTo (committees : Slice BeaconCommittee) (a : Attestation Preset.mainnet fork) (electra : .pectra ≤ fork)
    (l : List ValidatorIndex) : Prop :=
  (∀ i ∈ committeeIdx (a.committeeBits electra), i < committees.val.length) ∧
    walk (fun p => a.aggregationBits.bits.getD p false) (membersAt committees) (committeeIdx (a.committeeBits electra)) 0 =
      some (l, a.aggregationBits.bits.size)

theorem attesters_eth {t : BeaconState Preset.mainnet fork} {a : Attestation Preset.mainnet fork} (electra : .pectra ≤ fork)
    {committees : Slice BeaconCommittee} (of : CommitteesOf t a.data.slot committees)
    (target : a.data.target.epoch = computeEpochAtSlot Preset.mainnet a.data.slot) :
    (CommitteesChecked t a electra ↔ ∃ l, WalksTo committees a electra l) ∧
      ∀ l, WalksTo committees a electra l → getAttestingIndices t a = .ok (sortedSet l) := by
  obtain ⟨active, positions, shuffle, each⟩ := of.shuffle
  have named : ∀ i ∈ committeeIdx (a.committeeBits electra), i < 2 ^ 64 := by
    intro i h
    have := List.mem_range'_1.mp (List.mem_filter.mp h).1
    have most : Preset.mainnet.MAX_COMMITTEES_PER_SLOT.toNat = 64 := rfl
    omega
  have indices : getCommitteeIndices (a.committeeBits electra) = (committeeIdx (a.committeeBits electra)).map Nat.toUInt64 :=
    committeeIndices_eq _
  obtain ⟨checked, attesters⟩ := walk_checked a.data.slot a.aggregationBits.bits _ active positions _ each
    (committeeIdx (a.committeeBits electra)) named
  rw [← of.count] at checked attesters
  constructor
  · rw [CommitteesChecked, committeesSize_eq t a.data a.aggregationBits.bits _ active positions
      (by rw [target]; exact count_checked shuffle) shuffle, indices, checked]
    exact ⟨fun ⟨inside, l, walked⟩ => ⟨l, inside, walked⟩, fun ⟨l, inside, walked⟩ => ⟨inside, l, walked⟩⟩
  · rintro l ⟨inside, walked⟩
    have made := attesters l inside walked
    unfold getAttestingIndices
    by_cases nobody : getCommitteeIndices (a.committeeBits electra) = []
    · rw [ite_eq_left ⟨electra, nobody⟩]
      have none_ : committeeIdx (a.committeeBits electra) = [] := by
        rw [indices] at nobody; exact List.map_eq_nil_iff.mp nobody
      rw [none_] at walked
      simp only [walk, Option.some.injEq, Prod.mk.injEq] at walked
      rw [← walked.1]
      simp [sortedSet]
    · rw [ite_eq_right (fun ⟨_, h⟩ => nobody h)]
      simp only [shuffle, attestingIndicesOf, indices, made, Bind.bind, Except.bind, pure, Except.pure]
      rw [dite_eq_left electra]

/-- The walk gives no more attesters than bits, and no more than members. -/
theorem WalksTo.length_le {a : Attestation Preset.mainnet fork} {electra : .pectra ≤ fork} {committees : Slice BeaconCommittee}
    {l : List ValidatorIndex} (h : WalksTo committees a electra l) : l.length ≤ a.aggregationBits.bits.size :=
  walk_length _ _ _ 0 l _ h.2

end Attestations

/-! ## The indexed attestation -/

namespace AttestationOf

theorem data_eq (a : AttestationOf f) : a.abs.data = attestationData a.data := by cases f <;> rfl

theorem electra (f : Live) : .pectra ≤ f.fork := by cases f <;> decide

theorem bits_eq {a : AttestationOf f} (sized : a.Sized) : a.abs.aggregationBits.bits = a.bits.toArray := by
  cases f with
  | gloas => rfl
  | fulu => exact congrArg List.toArray (List.take_of_length_le sized.bits)

theorem committeeIdx_eq (a : AttestationOf f) : committeeIdx (a.abs.committeeBits (electra f)) =
    committeeIdx (⟨bitsOf a.committeeBits 64⟩ : Bitvector 64) := by cases f <;> rfl

end AttestationOf

open state_processing.common.get_attesting_indices in
/-- The read of the attesters, as both forms of the code call it. -/
theorem attesters_corr {T : Type} (setting : Setting spec config) (v : View f) (behaviour : ssz.bitfield.BitfieldBehaviour T)
    (a : AttestationOf f) (sized : a.Sized) (bits : ssz.bitfield.Bitfield T) (same : bits.bits = a.bits)
    {committees : Slice BeaconCommittee} (of : CommitteesOf v.abs (u64 a.data.slot) committees)
    (target : (attestationData a.data).target.epoch = computeEpochAtSlot Preset.mainnet (u64 a.data.slot)) :
    (∃ xs l, attesting_indices_electra.get_attesting_indices behaviour committees bits a.committeeBits = ok (.Ok xs) ∧
        WalksTo committees a.abs (AttestationOf.electra f) l ∧ xs.val.map u64 = sortedSet l) ∨
      ∃ e, attesting_indices_electra.get_attesting_indices behaviour committees bits a.committeeBits = ok (.Err e) ∧
        ¬ ∃ l, WalksTo committees a.abs (AttestationOf.electra f) l := by
  have read : readBit bits = fun p => a.abs.aggregationBits.bits.getD p false := by
    funext p
    rw [AttestationOf.bits_eq sized, readBit, same]
    simp
  have size : bits.bits.length = a.abs.aggregationBits.bits.size := by rw [AttestationOf.bits_eq sized, same]; simp
  have result := get_attesting_indices_ok setting.h64 behaviour committees bits a.committeeBits (by rw [same]; exact sized.bits')
    sized.committees (of.distinct _ (committeeIdx_pairwise _)) of.each
  rw [read, size, ← AttestationOf.committeeIdx_eq] at result
  rcases result with ⟨xs, l, run, inside, walked, value⟩ | ⟨e, run, never⟩
  · exact .inl ⟨xs, l, run, ⟨inside, walked⟩, value⟩
  · exact .inr ⟨e, run, fun ⟨l, inside, walked⟩ => never ⟨inside, l, walked⟩⟩

theorem indexed_of_eq (a : AttestationOf .fulu) (xs : alloc.vec.Vec U64) (short : xs.val.length ≤ 131072) :
    (do indexedAttestationOf a.abs (← (Except.ok (xs.val.map u64) : Except AccessorError _))) =
      .ok (IndexedOf.abs (f := .fulu) ⟨⟨xs, short⟩, a.data, a.signature⟩) := by
  have fits : Live.fulu.fork < .glamsterdam → (xs.val.map u64).length ≤ maxAttesters Preset.mainnet Live.fulu.fork := by
    intro _
    rw [List.length_map]
    exact short
  show indexedAttestationOf a.abs (xs.val.map u64) = _
  rw [indexedAttestationOf, dite_eq_left fits]
  rfl

/-- The spec refuses the attestation: the committees do not fit, or it has too many attesters. From Gloas the spec has no
limit in the type and checks the number with the signature. -/
def Refused (v : View f) (a : AttestationOf f) : Prop :=
  CommitteesChecked v.abs a.abs (AttestationOf.electra f) → ∀ i, getIndexedAttestation v.abs a.abs = .ok i →
    ∀ config checks, isValidIndexedAttestation config checks v.abs i = .ok false

theorem too_many {t : BeaconState Preset.mainnet Live.gloas.fork} {i : IndexedAttestation Preset.mainnet Live.gloas.fork}
    (long : 131072 < i.attestingIndices.data.toList.length) (config : Config) (checks : SignatureChecks) :
    isValidIndexedAttestation config checks t i = .ok false := by
  have most : maxAttesters Preset.mainnet Live.gloas.fork = 131072 := by decide
  have gloas : Fork.glamsterdam ≤ Live.gloas.fork := by decide
  unfold isValidIndexedAttestation
  simp only [most, long, gloas, and_self, or_true, ↓reduceIte]
  rfl

open state_processing.common.get_attesting_indices in
/-- `get_indexed_attestation_from_state`. The code gives the indexed attestation of the spec, or an error for an attestation
that the spec refuses. -/
theorem indexed_from_state_corr (setting : Setting spec config) (v : View f) (caches : CachesOk v) (votes : VotesReady config v)
    (a : AttestationOf f) (sized : a.Sized)
    (target : (attestationData a.data).target.epoch = computeEpochAtSlot Preset.mainnet (u64 a.data.slot))
    (near : computeEpochAtSlot Preset.mainnet (u64 a.data.slot) = getPreviousEpoch v.abs ∨
      computeEpochAtSlot Preset.mainnet (u64 a.data.slot) = getCurrentEpoch v.abs) :
    (CommitteesChecked v.abs a.abs (AttestationOf.electra f) ∧ ∃ i : IndexedOf f, a.indexed v.state = ok (.Ok i.owned) ∧
        i.data = a.data ∧ getAttestingIndices v.abs a.abs = .ok (i.indices.val.map u64) ∧
        getIndexedAttestation v.abs a.abs = .ok i.abs) ∨
      (Refused v a ∧ ∃ e, a.indexed v.state = ok (.Err e)) := by
  obtain ⟨committees, run, of⟩ := committees_of_slot_ok setting v caches a.data.slot votes.previous votes.current near
  have of' : CommitteesOf v.abs a.abs.data.slot committees.deref := by rw [AttestationOf.data_eq]; exact of
  obtain ⟨checked, attesters⟩ := attesters_eth (AttestationOf.electra f) of' (by rw [AttestationOf.data_eq]; exact target)
  have bits : ∀ l, WalksTo committees.deref a.abs (AttestationOf.electra f) l → l.length ≤ a.bits.length := by
    intro l walks
    have := walks.length_le
    rwa [AttestationOf.bits_eq sized, List.size_toArray] at this
  cases f with
  | fulu =>
    have run' : types.state.beacon_state.BeaconState.get_beacon_committees_at_slot v.state
        (types.attestation.attestation.AttestationElectra.data a).slot = ok (.Ok committees) := run
    rcases attesters_corr setting v ssz.bitfield.Variable.U131072.Insts.SszBitfieldBitfieldBehaviour a sized
      (types.attestation.attestation.AttestationElectra.aggregation_bits a) rfl of target with
      ⟨xs, l, made, walks, value⟩ | ⟨e, made, never⟩
    · have length : xs.val.length = (sortedSet l).length := by rw [← value, List.length_map]
      have short : xs.val.length ≤ 131072 := by
        have := bits l walks
        have := sized.bits
        have := length_sortedSet_le l
        simp only [Live.limit] at *
        omega
      have made' : attesting_indices_electra.get_attesting_indices
          ssz.bitfield.Variable.U131072.Insts.SszBitfieldBitfieldBehaviour committees.deref
          (types.attestation.attestation.AttestationElectra.aggregation_bits a)
          (types.attestation.attestation.AttestationElectra.committee_bits a) = ok (.Ok xs) := made
      have read := attesters l walks
      refine .inl ⟨checked.mpr ⟨l, walks⟩, ⟨⟨xs, short⟩, a.data, a.signature⟩, ?_, rfl, read.trans (congrArg Except.ok value.symm), ?_⟩
      · simp only [AttestationOf.indexed, attesting_indices_electra.get_indexed_attestation_from_state, run', lh,
          attesting_indices_electra.get_indexed_attestation, made', ssz_types.variable_list.VariableList.new.U131072,
          short, ↓reduceDIte]
        rfl
      · rw [getIndexedAttestation, read, ← value]
        exact indexed_of_eq a xs short
    · have made' : attesting_indices_electra.get_attesting_indices
          ssz.bitfield.Variable.U131072.Insts.SszBitfieldBitfieldBehaviour committees.deref
          (types.attestation.attestation.AttestationElectra.aggregation_bits a)
          (types.attestation.attestation.AttestationElectra.committee_bits a) = ok (.Err e) := made
      refine .inr ⟨fun passed => absurd (checked.mp passed) never, .BeaconStateError e, ?_⟩
      simp only [AttestationOf.indexed, attesting_indices_electra.get_indexed_attestation_from_state, run', lh,
        attesting_indices_electra.get_indexed_attestation, made']
  | gloas =>
    have run' : types.state.beacon_state.BeaconState.get_beacon_committees_at_slot v.state
        (types.attestation.attestation.AttestationGloas.data a).slot = ok (.Ok committees) := run
    rcases attesters_corr setting v ssz.bitfield.progressive.Progressive.Insts.SszBitfieldBitfieldBehaviour a sized
      (types.attestation.attestation.AttestationGloas.aggregation_bits a) rfl of target with
      ⟨xs, l, made, walks, value⟩ | ⟨e, made, never⟩
    · have length : xs.val.length = (sortedSet l).length := by rw [← value, List.length_map]
      have made' : attesting_indices_electra.get_attesting_indices
          ssz.bitfield.progressive.Progressive.Insts.SszBitfieldBitfieldBehaviour committees.deref
          (types.attestation.attestation.AttestationGloas.aggregation_bits a)
          (types.attestation.attestation.AttestationGloas.committee_bits a) = ok (.Ok xs) := made
      have read := attesters l walks
      by_cases short : xs.val.length ≤ 131072
      case neg =>
        refine .inr ⟨fun _ i value config checks => ?_, .BeaconStateError (.SszTypesError (.OutOfBounds xs.len 131072#usize)), ?_⟩
        · rw [getIndexedAttestation, read] at value
          have indices : i.attestingIndices.data.toList = sortedSet l := by
            have : i = _ := (Except.ok.inj value).symm
            rw [this]
          exact too_many (by rw [indices, ← length]; omega) config checks
        · simp only [AttestationOf.indexed, attesting_indices_gloas.get_indexed_attestation_from_state, run', lh,
            attesting_indices_gloas.get_indexed_attestation, made', core.result.Result.map_err,
            ssz_types.progressive_variable_list.ProgressiveVariableList.new.U131072, short, ↓reduceDIte,
            types.state.beacon_state.BeaconStateError.SszTypesError.constructor]
      refine .inl ⟨checked.mpr ⟨l, walks⟩, ⟨⟨xs, short⟩, a.data, a.signature⟩, ?_, rfl, read.trans (congrArg Except.ok value.symm), ?_⟩
      · simp only [AttestationOf.indexed, attesting_indices_gloas.get_indexed_attestation_from_state, run', lh,
          attesting_indices_gloas.get_indexed_attestation, made', core.result.Result.map_err,
          ssz_types.progressive_variable_list.ProgressiveVariableList.new.U131072, short, ↓reduceDIte]
        rfl
      · rw [getIndexedAttestation, read, ← value]
        rfl
    · have made' : attesting_indices_electra.get_attesting_indices
          ssz.bitfield.progressive.Progressive.Insts.SszBitfieldBitfieldBehaviour committees.deref
          (types.attestation.attestation.AttestationGloas.aggregation_bits a)
          (types.attestation.attestation.AttestationGloas.committee_bits a) = ok (.Err e) := made
      refine .inr ⟨fun passed => absurd (checked.mp passed) never, .BeaconStateError e, ?_⟩
      simp only [AttestationOf.indexed, attesting_indices_gloas.get_indexed_attestation_from_state, run', lh,
        attesting_indices_gloas.get_indexed_attestation, made']

end LeanLh.Refines
