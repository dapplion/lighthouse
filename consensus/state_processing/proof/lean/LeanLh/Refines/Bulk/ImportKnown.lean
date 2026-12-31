module

public import LeanLh.Refines.Bulk.Defs
public import LeanLh.Refines.Committees.StateCaches
public import LeanLh.Refines.Selection.PtcRead
public import LeanLh.Refines.Final.Advance

/-!
# What the bulk check learned holds on the state of the block

The bulk check stores the indexed attestations of the block in the context. It computes them on the cheap state of the import,
and the block reads them on the full state. The two states have the same validators, mixes and committees of the payload, so
the code would compute the same values there.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs lean_entry types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- Two states with the same duties: who is in each committee, and who proposes. -/
structure SameDuties (s t : BeaconState Preset.mainnet f.fork) : Prop where
  slot : t.slot = s.slot
  validators : t.validators = s.validators
  mixes : t.randaoMixes = s.randaoMixes
  lookahead : t.proposerLookahead = s.proposerLookahead
  window : t.ptcWindow = s.ptcWindow

section Spec
variable {s t : BeaconState Preset.mainnet f.fork}

theorem SameDuties.epoch (same : SameDuties s t) : getCurrentEpoch t = getCurrentEpoch s := by
  simp only [getCurrentEpoch, same.slot]

theorem SameDuties.recent (same : SameDuties s t) {epoch : Epoch} (h : RecentEpoch s epoch) :
    RecentEpoch t epoch := by
  unfold RecentEpoch getPreviousEpoch at h ⊢
  rw [same.epoch]
  exact h

theorem SameDuties.count (same : SameDuties s t) (epoch : Epoch) :
    getCommitteeCountPerSlot t epoch = getCommitteeCountPerSlot s epoch := by
  simp only [getCommitteeCountPerSlot, getActiveValidatorIndices, same.validators]

theorem SameDuties.committee (same : SameDuties s t) (slot : Slot) (i : CommitteeIndex) :
    getBeaconCommittee t slot i = getBeaconCommittee s slot i := by
  simp only [getBeaconCommittee, getCommitteeCountPerSlot, getActiveValidatorIndices, getActiveValidatorIndicesChecked, attesterShuffle, getSeed, getRandaoMix,
    same.validators, same.mixes]

theorem SameDuties.proposer (same : SameDuties s t) : getBeaconProposerIndex t = getBeaconProposerIndex s := by
  have fulu : Fork.fusaka ≤ f.fork := by cases f <;> decide
  simp only [getBeaconProposerIndex, fulu, ↓reduceDIte, same.lookahead, same.slot]

end Spec

/-! ## The attesters -/

theorem index_injective (h64 : System.Platform.numBits = 64) : Function.Injective index := by
  intro a b same
  have bound : ∀ i : Usize, i.val < 2 ^ 64 := fun i => by
    have := i.hBounds
    rwa [UScalarTy.numBits, h64] at this
  have values := congrArg UInt64.toNat same
  simp only [index, UInt64.toNat_ofNat', Nat.mod_eq_of_lt (bound a), Nat.mod_eq_of_lt (bound b)] at values
  exact UScalar.eq_of_val_eq values

/-- The committees that the code gives on one state, it gives on the other one too, when all its caches are built. -/
theorem committees_moved (setting : Setting spec config) {v w : View f} (ready : SignReady w) (caches : CachesOk v)
    (built : ∀ relative, CommitteesBuilt v relative) (same : SameDuties w.abs v.abs) {slot : types.core.slot_epoch.Slot}
    {committees} (ran : BeaconState.get_beacon_committees_at_slot w.state slot = ok (.Ok committees)) :
    BeaconState.get_beacon_committees_at_slot v.state slot = ok (.Ok committees) := by
  by_cases recent : RecentEpoch w.abs (computeEpochAtSlot Preset.mainnet (u64 slot))
  swap
  · obtain ⟨e, failed⟩ := get_beacon_committees_at_slot_far w slot recent
    rw [failed] at ran
    simp at ran
  have next : epochOf w.abs .Next = computeEpochAtSlot Preset.mainnet (u64 slot) → CommitteesBuilt w .Next := by
    intro here
    by_contra missing
    obtain ⟨relative, named, epoch⟩ := relative_epoch_from_epoch_ok w (toU64 (computeEpochAtSlot Preset.mainnet (u64 slot)))
      (by rw [u64_toU64]; exact recent)
    rw [u64_toU64, ← here] at epoch
    have chosen : relative = .Next := by
      have := congrArg UInt64.toNat epoch
      have after := next_toNat w.abs
      have before := getPreviousEpoch_toNat w.abs
      cases relative <;> simp only [epochOf] at this <;> first | rfl | omega
    subst chosen
    obtain ⟨e, failed⟩ := committee_cache_err w .Next missing
    simp only [BeaconState.get_beacon_committees_at_slot, BeaconState.committee_cache_at_slot, lh, named, failed] at ran
    simp at ran
  have builtW : ∀ relative, epochOf w.abs relative = computeEpochAtSlot Preset.mainnet (u64 slot) → CommitteesBuilt w relative
    | .Previous, _ => ready.previous
    | .Current, _ => ready.current
    | .Next, here => next here
  obtain ⟨xs, ranW, lengthW, allW⟩ := get_beacon_committees_at_slot_ok setting w ready.caches slot recent builtW
  obtain ⟨ys, ranV, lengthV, allV⟩ := get_beacon_committees_at_slot_ok setting v caches slot (same.recent recent)
    fun relative _ => built relative
  obtain rfl : xs = committees := by rw [ranW] at ran; simpa using ran
  rw [ranV]
  have equal : ys = xs := by
    refine (alloc.vec.Vec.eq_iff _ _).mpr ?_
    apply List.ext_getElem?
    intro i
    have length : ys.val.length = xs.val.length := by rw [lengthW, lengthV, same.count]
    cases foundV : ys.val[i]? with
    | none =>
      rw [List.getElem?_eq_none_iff] at foundV
      exact (List.getElem?_eq_none (by omega)).symm
    | some y =>
      have inside := (List.getElem?_eq_some_iff.mp foundV).1
      obtain ⟨x, foundW⟩ : ∃ x, xs.val[i]? = some x := ⟨_, List.getElem?_eq_getElem (by omega)⟩
      rw [foundW]
      obtain ⟨slotV, indexV, readV⟩ := allV i y foundV
      obtain ⟨slotW, indexW, readW⟩ := allW i x foundW
      have number : u64 y.index = u64 x.index := UInt64.toNat_inj.mp (by rw [u64_toNat, u64_toNat, indexV, indexW])
      have members : y.committee = x.committee := by
        rw [same.committee, number, readW] at readV
        have lists : x.committee.val.map index = y.committee.val.map index := by
          have := congrArg Array.toList (Except.ok.inj readV)
          simpa only using this
        exact (Slice.ext _ _ (List.map_injective_iff.mpr (index_injective setting.h64) lists)).symm
      have numbers : y.index = x.index := UScalar.eq_of_val_eq (by rw [indexV, indexW])
      have slots : y.slot = x.slot := by rw [slotV, slotW]
      obtain ⟨_, _, _⟩ := y
      obtain ⟨_, _, _⟩ := x
      simp only at slots numbers members
      rw [slots, numbers, members]
  rw [equal]

/-- The code computes the attesters from the committees at one slot. -/
theorem indexed_moved (setting : Setting spec config) {v w : View f} (ready : SignReady w) (caches : CachesOk v)
    (built : ∀ relative, CommitteesBuilt v relative) (same : SameDuties w.abs v.abs) (a : AttestationOf f) {i}
    (ran : a.indexed w.state = ok (.Ok i)) : a.indexed v.state = ok (.Ok i) := by
  have moved := fun slot committees => committees_moved setting ready caches built same (slot := slot) (committees := committees)
  cases f <;>
  · simp only [AttestationOf.indexed,
      state_processing.common.get_attesting_indices.attesting_indices_electra.get_indexed_attestation_from_state,
      state_processing.common.get_attesting_indices.attesting_indices_gloas.get_indexed_attestation_from_state] at ran ⊢
    obtain ⟨r, first, rest⟩ := bind_eq_ok ran
    cases r with
    | Ok committees =>
      rw [moved _ _ first]
      exact (bind_tc_ok _ _).trans rest
    | Err e => simp [lh] at rest

/-- The code computes the voters from the committee of the payload. -/
theorem ptc_moved (setting : Setting spec config) {v w : View .gloas} (same : SameDuties w.abs v.abs)
    {slot : types.core.slot_epoch.Slot} {ptc}
    (ran : BeaconState.get_ptc w.state slot spec = ok (.Ok ptc)) : BeaconState.get_ptc v.state slot spec = ok (.Ok ptc) := by
  have gloas : Fork.glamsterdam ≤ Live.gloas.fork := by decide
  have read : getPtc config v.abs gloas (u64 slot) = getPtc config w.abs gloas (u64 slot) := by
    simp only [getPtc, ptcWindowPosition, same.window, same.epoch, same.slot]
  rcases get_ptc_corr setting w gloas slot with ⟨p, q, runW, readW, p', rfl, equal⟩ | ⟨r, err, runW, readW, e, rfl⟩
  swap
  · rw [runW] at ran
    simp at ran
  obtain rfl : p' = ptc := by rw [runW] at ran; simpa using ran
  rcases get_ptc_corr setting v gloas slot with ⟨p, q', runV, readV, p'', rfl, equal'⟩ | ⟨r, err, runV, readV, e, rfl⟩
  swap
  · rw [read, readW] at readV
    simp at readV
  obtain rfl : q = q' := by rw [read, readW] at readV; simpa using readV
  have lists : p''.vec.val.map index = p'.vec.val.map index := by
    have := congrArg Vector.toList (equal'.trans equal.symm)
    simpa only [ptcOf, StateAbs.fixedVec, Vector.toList_mk] using this
  have vectors := (alloc.vec.Vec.eq_iff _ _).mpr (List.map_injective_iff.mpr (index_injective setting.h64) lists)
  rw [runV]
  obtain ⟨_, _⟩ := p'
  obtain ⟨_, _⟩ := p''
  simp only at vectors
  subst vectors
  rfl

theorem payload_indexed_moved (setting : Setting spec config) {v w : View .gloas} (same : SameDuties w.abs v.abs)
    (a : types.attestation.payload_attestation.PayloadAttestation) {i}
    (ran : state_processing.common.get_payload_attesting_indices.get_indexed_payload_attestation w.state a spec = ok (.Ok i)) :
    state_processing.common.get_payload_attesting_indices.get_indexed_payload_attestation v.state a spec = ok (.Ok i) := by
  unfold state_processing.common.get_payload_attesting_indices.get_indexed_payload_attestation at ran ⊢
  obtain ⟨r, first, rest⟩ := bind_eq_ok ran
  cases r with
  | Ok indices =>
    have again : state_processing.common.get_payload_attesting_indices.get_payload_attesting_indices v.state a spec =
        ok (.Ok indices) := by
      unfold state_processing.common.get_payload_attesting_indices.get_payload_attesting_indices at first ⊢
      obtain ⟨p, found, inner⟩ := bind_eq_ok first
      cases p with
      | Ok ptc =>
        rw [ptc_moved setting same found]
        exact (bind_tc_ok _ _).trans inner
      | Err e => simp [lh] at inner
    rw [again]
    exact (bind_tc_ok _ _).trans rest
  | Err e => simp [lh] at rest

/-- What a context knows from the bulk check on the cheap state, it knows on the state of the block. -/
theorem KnownContext.moved (setting : Setting spec config) {v w : View f} (ready : SignReady w) (caches : CachesOk v)
    (built : ∀ relative, CommitteesBuilt v relative) (same : SameDuties w.abs v.abs) {block : BlockOf f}
    {ctxt : state_processing.consensus_context.ConsensusContext} (known : KnownContext spec w block ctxt) :
    KnownContext spec v block ctxt where
  context := {
    slot := by
      have : u64 v.slot = u64 w.slot := by rw [← View.abs_slot, ← View.abs_slot]; exact same.slot
      rw [known.context.slot, u64_injective this]
    current := by rw [same.epoch]; exact known.context.current
    previous := by
      have : getPreviousEpoch v.abs = getPreviousEpoch w.abs := by simp only [getPreviousEpoch, same.epoch]
      rw [this]; exact known.context.previous
    proposer := fun i found => by rw [same.proposer]; exact known.context.proposer i found }
  root := known.root
  attestations := ⟨fun key indexed entry => by
    obtain ⟨a, member, rooted, ran⟩ := known.attestations.entries key indexed entry
    exact ⟨a, member, rooted, indexed_moved setting ready caches built same a ran⟩⟩
  payloadAttestations := ⟨fun key indexed entry => by
    obtain ⟨a, member, rooted, ran⟩ := known.payloadAttestations.entries key indexed entry
    cases f with
    | fulu => exact absurd member List.not_mem_nil
    | gloas => exact ⟨a, member, rooted, payload_indexed_moved setting same a ran⟩⟩

end LeanLh.Refines.Bulk
