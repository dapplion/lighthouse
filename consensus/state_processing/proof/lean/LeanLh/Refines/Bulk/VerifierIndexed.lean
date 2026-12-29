module

public import LeanLh.Refines.Bulk.VerifierLoop
public import LeanLh.Refines.Attestations.Context
public import LeanLh.Refines.Attestations.Verify
public import LeanLh.Refines.Attestations.PayloadProcess

/-!
# The bulk check: the indexed attestation of each attestation

The block theorem reads the indexed attestation after the checks of `processAttestation`. The bulk check reads it before. So
here there is an answer for each attestation: a value, or an error. For an attestation that the spec can count, the value is
the one of the spec, and an error means too many attesters.

`SignReady` is enough. The landed theorems have more hypotheses (`VotesReady`), which they do not use here.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open lean_entry LeanLh.StateAbs LeanLh.Spec Attestations
open types.attestation.beacon_committee
open state_processing.common.get_attesting_indices state_processing.consensus_context
open LeanLh.Refines.Signatures (PublicKey AggregatePublicKey PointSignature AggregateSignature)

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The committees of a slot -/

/-- `committees_of_slot_ok` for a slot of the next epoch too, if its cache is built. -/
theorem committees_of_built (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (slot : types.core.slot_epoch.Slot) (recent : RecentEpoch v.abs (computeEpochAtSlot Preset.mainnet (u64 slot)))
    (built : ∀ relative, epochOf v.abs relative = computeEpochAtSlot Preset.mainnet (u64 slot) → CommitteesBuilt v relative) :
    ∃ committees, types.state.beacon_state.BeaconState.get_beacon_committees_at_slot v.state slot = ok (.Ok committees) ∧
      CommitteesOf v.abs (u64 slot) committees.deref := by
  obtain ⟨committees, run, count, each⟩ := get_beacon_committees_at_slot_ok setting v caches slot recent built
  have least := UInt64.le_iff_toNat_le.mp (one_le_getCommitteeCountPerSlot v.abs (computeEpochAtSlot Preset.mainnet (u64 slot)))
  have most : (getCommitteeCountPerSlot v.abs (computeEpochAtSlot Preset.mainnet (u64 slot))).toNat ≤ 64 := by
    have limit : (Preset.mainnet.MAX_COMMITTEES_PER_SLOT : UInt64).toNat = 64 := rfl
    simp only [getCommitteeCountPerSlot, committeeCountOf, Committees.toNat_max, Committees.toNat_min, limit, UInt64.toNat_one]
    omega
  have same : committees.deref.val = committees.val := by simp
  have each' : ∀ i, i < committees.deref.val.length →
      getBeaconCommittee v.abs (u64 slot) i.toUInt64 = .ok (membersAt committees.deref i).toArray := by
    intro i inside
    rw [same] at inside
    obtain ⟨-, place, read⟩ := each i _ (List.getElem?_eq_getElem inside)
    have number : u64 committees.val[i].index = i.toUInt64 := by
      apply UInt64.toNat_inj.mp
      rw [Nat.toUInt64_eq, UInt64.toNat_ofNat', Nat.mod_eq_of_lt (by omega)]
      exact place
    rw [number] at read
    rw [read]
    simp [membersAt, List.getElem?_eq_getElem inside]
  obtain ⟨active, positions, shuffle⟩ : ∃ active positions,
      attesterShuffle v.abs (computeEpochAtSlot Preset.mainnet (u64 slot)) = .ok (active, positions) := by
    have first := each' 0 (by rw [same, count]; exact least)
    rw [getBeaconCommittee, bind_ok_iff] at first
    obtain ⟨⟨active, positions⟩, shuffle, -⟩ := first
    exact ⟨active, positions, shuffle⟩
  exact ⟨committees, run, committeesOf_intro shuffle (by rw [same, count]) most each'⟩

/-- For each slot, the committees of the spec or an error. -/
theorem committees_total (setting : Setting spec config) (v : View f) (ready : SignReady v) (slot : types.core.slot_epoch.Slot) :
    (∃ committees, types.state.beacon_state.BeaconState.get_beacon_committees_at_slot v.state slot = ok (.Ok committees) ∧
      CommitteesOf v.abs (u64 slot) committees.deref) ∨
    ∃ e, types.state.beacon_state.BeaconState.get_beacon_committees_at_slot v.state slot = ok (.Err e) := by
  by_cases recent : RecentEpoch v.abs (computeEpochAtSlot Preset.mainnet (u64 slot))
  swap
  · exact .inr (get_beacon_committees_at_slot_far v slot recent)
  by_cases built : ∀ relative, epochOf v.abs relative = computeEpochAtSlot Preset.mainnet (u64 slot) → CommitteesBuilt v relative
  · exact .inl (committees_of_built setting v ready.caches slot recent built)
  · obtain ⟨relative, named, same⟩ := relative_epoch_from_epoch_ok v (toU64 (computeEpochAtSlot Preset.mainnet (u64 slot)))
      (by rw [u64_toU64]; exact recent)
    rw [u64_toU64] at same
    have missing : ¬ CommitteesBuilt v relative := by
      intro there
      refine built fun other equal => ?_
      cases other with
      | Previous => exact ready.previous
      | Current => exact ready.current
      | Next =>
        cases relative with
        | Next => exact there
        | Previous =>
          have := congrArg UInt64.toNat (equal.trans same.symm)
          simp only [epochOf, next_toNat, getPreviousEpoch_toNat] at this
          omega
        | Current =>
          have := congrArg UInt64.toNat (equal.trans same.symm)
          simp only [epochOf, next_toNat] at this
          omega
    obtain ⟨e, run⟩ := committee_cache_err v relative missing
    refine .inr ?_
    simp only [types.state.beacon_state.BeaconState.get_beacon_committees_at_slot,
      types.state.beacon_state.BeaconState.committee_cache_at_slot, lh, named, run]
    exact ⟨_, rfl⟩

/-! ## The attesters -/

/-- `attesters_corr` for any target. -/
theorem attesters_total {T : Type} (setting : Setting spec config) (v : View f) (behaviour : ssz.bitfield.BitfieldBehaviour T)
    (a : AttestationOf f) (sized : a.Sized) (bits : ssz.bitfield.Bitfield T) (same : bits.bits = a.bits)
    {committees : Slice BeaconCommittee} (of : CommitteesOf v.abs (u64 a.data.slot) committees) :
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

theorem countable_checked {t : BeaconState Preset.mainnet f.fork} {a : Attestation Preset.mainnet f.fork} (countable : Countable t a) :
    CommitteesChecked t a (AttestationOf.electra f) :=
  (check_committees_inv t a (AttestationOf.electra f) countable.2.2).2

/-- More attesters than the code can put in a list. -/
def TooMany (t : BeaconState Preset.mainnet f.fork) (a : Attestation Preset.mainnet f.fork) : Prop :=
  ∀ i, getIndexedAttestation t a = .ok i → maxAttesters Preset.mainnet f.fork < i.attestingIndices.data.toList.length

/-- The signature of an attestation. -/
def signatureOf : {f : Live} → AttestationOf f →
    bls.generic_aggregate_signature.GenericAggregateSignature PublicKey AggregatePublicKey PointSignature AggregateSignature
  | .fulu, a => types.attestation.attestation.AttestationElectra.signature a
  | .gloas, a => types.attestation.attestation.AttestationGloas.signature a

theorem indexed_total (setting : Setting spec config) (v : View f) (ready : SignReady v) (a : AttestationOf f) (sized : a.Sized) :
    (∃ i : IndexedOf f, a.indexed v.state = ok (.Ok i.owned) ∧ Signatures.indexedSignature i = signatureOf a ∧
        (Countable v.abs a.abs → getIndexedAttestation v.abs a.abs = .ok i.abs)) ∨
      ∃ e, a.indexed v.state = ok (.Err e) ∧ (Countable v.abs a.abs → TooMany v.abs a.abs) := by
  rcases committees_total setting v ready a.data.slot with ⟨committees, run, of⟩ | ⟨e, run⟩
  swap
  · have never : ¬ Countable v.abs a.abs := by
      rintro ⟨near, target, -⟩
      rw [target, AttestationOf.data_eq] at near
      obtain ⟨_, run', -⟩ := committees_of_slot_ok setting v ready.caches a.data.slot ready.previous ready.current near
      rw [run] at run'
      simp at run'
    refine .inr ?_
    cases f with
    | fulu =>
      have run' : types.state.beacon_state.BeaconState.get_beacon_committees_at_slot v.state
          (types.attestation.attestation.AttestationElectra.data a).slot = ok (.Err e) := run
      simp only [AttestationOf.indexed, attesting_indices_electra.get_indexed_attestation_from_state, run', lh]
      exact ⟨_, rfl, fun h => absurd h never⟩
    | gloas =>
      have run' : types.state.beacon_state.BeaconState.get_beacon_committees_at_slot v.state
          (types.attestation.attestation.AttestationGloas.data a).slot = ok (.Err e) := run
      simp only [AttestationOf.indexed, attesting_indices_gloas.get_indexed_attestation_from_state, run', lh]
      exact ⟨_, rfl, fun h => absurd h never⟩
  have of' : CommitteesOf v.abs a.abs.data.slot committees.deref := by rw [AttestationOf.data_eq]; exact of
  have eth (countable : Countable v.abs a.abs) := attesters_eth (AttestationOf.electra f) of' countable.2.1
  have bits : ∀ l, WalksTo committees.deref a.abs (AttestationOf.electra f) l → l.length ≤ a.bits.length := by
    intro l walks
    have := walks.length_le
    rwa [AttestationOf.bits_eq sized, List.size_toArray] at this
  cases f with
  | fulu =>
    have run' : types.state.beacon_state.BeaconState.get_beacon_committees_at_slot v.state
        (types.attestation.attestation.AttestationElectra.data a).slot = ok (.Ok committees) := run
    rcases attesters_total setting v ssz.bitfield.Variable.U131072.Insts.SszBitfieldBitfieldBehaviour a sized
      (types.attestation.attestation.AttestationElectra.aggregation_bits a) rfl of with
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
      refine .inl ⟨⟨⟨xs, short⟩, a.data, a.signature⟩, ?_, rfl, fun countable => ?_⟩
      · simp only [AttestationOf.indexed, attesting_indices_electra.get_indexed_attestation_from_state, run', lh,
          attesting_indices_electra.get_indexed_attestation, made', ssz_types.variable_list.VariableList.new.U131072,
          short, ↓reduceDIte]
        rfl
      · rw [getIndexedAttestation, (eth countable).2 l walks, ← value]
        exact indexed_of_eq a xs short
    · have made' : attesting_indices_electra.get_attesting_indices
          ssz.bitfield.Variable.U131072.Insts.SszBitfieldBitfieldBehaviour committees.deref
          (types.attestation.attestation.AttestationElectra.aggregation_bits a)
          (types.attestation.attestation.AttestationElectra.committee_bits a) = ok (.Err e) := made
      refine .inr ⟨.BeaconStateError e, ?_, fun countable => absurd ((eth countable).1.mp (countable_checked countable)) never⟩
      simp only [AttestationOf.indexed, attesting_indices_electra.get_indexed_attestation_from_state, run', lh,
        attesting_indices_electra.get_indexed_attestation, made']
  | gloas =>
    have run' : types.state.beacon_state.BeaconState.get_beacon_committees_at_slot v.state
        (types.attestation.attestation.AttestationGloas.data a).slot = ok (.Ok committees) := run
    rcases attesters_total setting v ssz.bitfield.progressive.Progressive.Insts.SszBitfieldBitfieldBehaviour a sized
      (types.attestation.attestation.AttestationGloas.aggregation_bits a) rfl of with
      ⟨xs, l, made, walks, value⟩ | ⟨e, made, never⟩
    · have length : xs.val.length = (sortedSet l).length := by rw [← value, List.length_map]
      have made' : attesting_indices_electra.get_attesting_indices
          ssz.bitfield.progressive.Progressive.Insts.SszBitfieldBitfieldBehaviour committees.deref
          (types.attestation.attestation.AttestationGloas.aggregation_bits a)
          (types.attestation.attestation.AttestationGloas.committee_bits a) = ok (.Ok xs) := made
      by_cases short : xs.val.length ≤ 131072
      case neg =>
        refine .inr ⟨.BeaconStateError (.SszTypesError (.OutOfBounds xs.len 131072#usize)), ?_, fun countable i found => ?_⟩
        · simp only [AttestationOf.indexed, attesting_indices_gloas.get_indexed_attestation_from_state, run', lh,
            attesting_indices_gloas.get_indexed_attestation, made', core.result.Result.map_err,
            ssz_types.progressive_variable_list.ProgressiveVariableList.new.U131072, short, ↓reduceDIte,
            types.state.beacon_state.BeaconStateError.SszTypesError.constructor]
        · rw [getIndexedAttestation, (eth countable).2 l walks] at found
          have indices : i.attestingIndices.data.toList = sortedSet l := by
            have : i = _ := (Except.ok.inj found).symm
            rw [this]
          have most : maxAttesters Preset.mainnet Live.gloas.fork = 131072 := by decide
          rw [indices, most, ← length]
          omega
      refine .inl ⟨⟨⟨xs, short⟩, a.data, a.signature⟩, ?_, rfl, fun countable => ?_⟩
      · simp only [AttestationOf.indexed, attesting_indices_gloas.get_indexed_attestation_from_state, run', lh,
          attesting_indices_gloas.get_indexed_attestation, made', core.result.Result.map_err,
          ssz_types.progressive_variable_list.ProgressiveVariableList.new.U131072, short, ↓reduceDIte]
        rfl
      · rw [getIndexedAttestation, (eth countable).2 l walks, ← value]
        rfl
    · have made' : attesting_indices_electra.get_attesting_indices
          ssz.bitfield.progressive.Progressive.Insts.SszBitfieldBitfieldBehaviour committees.deref
          (types.attestation.attestation.AttestationGloas.aggregation_bits a)
          (types.attestation.attestation.AttestationGloas.committee_bits a) = ok (.Err e) := made
      refine .inr ⟨.BeaconStateError e, ?_, fun countable => absurd ((eth countable).1.mp (countable_checked countable)) never⟩
      simp only [AttestationOf.indexed, attesting_indices_gloas.get_indexed_attestation_from_state, run', lh,
        attesting_indices_gloas.get_indexed_attestation, made']

/-! ## The context -/

theorem signatureOf_eq {a b : AttestationOf f} (same : a.abs = b.abs) : signatureOf a = signatureOf b := by
  have equal : ∀ {x y : bls.generic_aggregate_signature.GenericAggregateSignature PublicKey AggregatePublicKey PointSignature
      AggregateSignature}, aggregateSignature x = aggregateSignature y → x = y := by
    rintro ⟨x⟩ ⟨y⟩ h
    exact congrArg _ (Signatures.bytes_injective _ h)
  cases f with
  | fulu => exact equal (congrArg Attestation.signature same)
  | gloas => exact equal (congrArg Attestation.signature same)

/-- `ConsensusContext::get_indexed_attestation` for each attestation of the block. The spec reads the indexed attestation only
for an attestation that it can count. -/
theorem context_indexed (setting : Setting spec config) (v : View f) (ready : SignReady v)
    {attestations : List (AttestationOf f)} (all : ∀ a ∈ attestations, a.Sized)
    (roots : RootsDiffer (attestations.map AttestationOf.abs)) (a : AttestationOf f) (member : a ∈ attestations)
    (ctxt : ConsensusContext) (indexed : IndexedOk v ctxt attestations) :
    (∃ (i : IndexedOf f) (map : _), ConsensusContext.get_indexed_attestation ctxt v.state a.ref =
          ok (.Ok i.ref, { ctxt with indexed_attestations := map }) ∧
        IndexedOk v { ctxt with indexed_attestations := map } attestations ∧ Signatures.indexedSignature i = signatureOf a ∧
        (Countable v.abs a.abs → getIndexedAttestation v.abs a.abs = .ok i.abs)) ∨
      ∃ e, ConsensusContext.get_indexed_attestation ctxt v.state a.ref = ok (.Err e, ctxt) ∧
        (Countable v.abs a.abs → TooMany v.abs a.abs) := by
  obtain ⟨r, rooted⟩ := attestation_root_ok (all a member)
  have key : treeRoot a.abs = ok (toRoot r) := by simp only [treeRoot, rooted]
  rcases get_indexed_attestation_eq ctxt v.state a key with ⟨stored, entry, hit⟩ | ⟨made, failed⟩
  · obtain ⟨b, inside, same, computed⟩ := indexed.entries _ _ entry
    have equal : a.abs = b.abs := roots _ (List.mem_map_of_mem member) _ (List.mem_map_of_mem inside)
      (hashTreeRoot_of_treeRoot key same)
    rcases indexed_total setting v ready b (all b inside) with ⟨i, run, signature, value⟩ | ⟨e, run, -⟩
    · have owned : stored = i.owned := by
        rw [computed] at run
        simpa using run
      exact .inl ⟨i, ctxt.indexed_attestations, hit i owned, indexed, signature.trans (signatureOf_eq equal.symm), equal ▸ value⟩
    · rw [computed] at run
      simp at run
  · rcases indexed_total setting v ready a (all a member) with ⟨i, run, signature, value⟩ | ⟨e, run, many⟩
    · refine .inl ⟨i, _, made i run, ⟨fun k j entry => ?_⟩, signature, value⟩
      rcases List.mem_append.mp entry with old | new
      · exact indexed.entries k j old
      · obtain ⟨rfl, rfl⟩ := Prod.mk.injEq .. ▸ List.mem_singleton.mp new
        exact ⟨a, member, key, run⟩
    · exact .inr ⟨e, failed e run, many⟩

/-- The lists of the code have at most as many attesters as Lighthouse can hold. -/
theorem indexed_few (i : IndexedOf f) : i.abs.attestingIndices.data.toList.length ≤ maxAttesters Preset.mainnet f.fork := by
  have most : 131072 ≤ maxAttesters Preset.mainnet f.fork := by cases f <;> decide
  rw [Signatures.indexed_abs_indices, List.length_map]
  refine Nat.le_trans ?_ most
  cases f with
  | fulu => exact (types.attestation.indexed_attestation.IndexedAttestationElectra.attesting_indices i).len_le
  | gloas => exact (types.attestation.indexed_attestation.IndexedAttestationGloas.attesting_indices i).len_le

end LeanLh.Refines.Bulk
