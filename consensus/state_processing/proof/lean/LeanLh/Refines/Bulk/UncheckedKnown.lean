module

public import LeanLh.Refines.Bulk.UncheckedBasics

/-!
# What the context knows, on a later state of the block

The bulk check stores indexed attestations in the context, from the state before the block. The block reads them later, on other
states, and after it built the committee caches. The entries are still right there.

- `IndexedOk.keeps`: an entry stays right on a state that keeps each built committee cache. `build_committee_cache_keeps`: the code
  replaces a cache only when it was not built.
- `PayloadIndexedOk.same`: the same for the payload attestations, when the spec has the same value for them on both states.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry Committees
open types.state.beacon_state types.core.relative_epoch types.state.committee_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The committee caches -/

/-- Each committee cache of `v` that is built is in `w` too. -/
def KeepsCommittees (v w : View f) : Prop :=
  ∀ relative cache, v.committee_caches.val[placeOf relative]? = some cache →
    cache.value.initialized_epoch = some (toU64 (epochOf v.abs relative)) → w.committee_caches.val[placeOf relative]? = some cache

/-- When the total balance is there, `build_committee_cache` writes one cache, and only if it was not built. It keeps the slot,
the total and the state of the spec. -/
theorem build_committee_cache_keeps (setting : Setting spec config) (v : View f) (fits : RegistryFits v.abs) (total : TotalBuilt v)
    (relative : RelativeEpoch) {w : View f} (run : BeaconState.build_committee_cache v.state relative spec = ok (.Ok (), w.state)) :
    KeepsCommittees v w ∧ w.slot = v.slot ∧ TotalBuilt w ∧ w.abs = v.abs := by
  have built_ := total
  obtain ⟨balance, cached⟩ := total
  obtain ⟨i, at_, value⟩ := committee_cache_index_ok relative
  obtain ⟨cache, place⟩ := cache_exists v relative
  have place' := place
  rw [← value] at place'
  have some_ : v.total_active_balance.isNone = false := by rw [cached]; rfl
  by_cases built : cache.value.initialized_epoch = some (toU64 (epochOf v.abs relative))
  · have same : BeaconState.build_committee_cache v.state relative spec = ok (.Ok (), v.state) := by
      simp only [BeaconState.build_committee_cache, at_, committee_cache_at_index_ok v place', lh, into_epoch_eq,
        is_initialized_eq, built, ↓reduceIte, core.option.Option.is_none, some_, Bool.false_eq_true]
    rw [same] at run
    obtain rfl := View.state_injective (by simpa using run)
    exact ⟨fun _ _ here _ => here, rfl, built_, rfl⟩
  · obtain ⟨fresh, made, holds⟩ := committee_cache_initialized_ok setting v (toU64 (epochOf v.abs relative)) fits.registry
      (by rw [u64_toU64]; exact recent_epochOf v.abs relative) (by rw [u64_toU64]; exact fits.active relative)
    obtain ⟨old, back, borrowed, written⟩ := committee_cache_at_index_mut_ok v i (by rw [value]; exact placeOf_lt relative)
    have forced : BeaconState.force_build_committee_cache v.state relative spec = ok (.Ok (), (putCache v i fresh).state) := by
      simp only [BeaconState.force_build_committee_cache, lh, into_epoch_eq, at_, BeaconState.initialize_committee_cache, made,
        borrowed, written]
    have some' : (putCache v i fresh).total_active_balance.isNone = false := some_
    have same : BeaconState.build_committee_cache v.state relative spec = ok (.Ok (), (putCache v i fresh).state) := by
      simp only [BeaconState.build_committee_cache, at_, committee_cache_at_index_ok v place', lh, into_epoch_eq,
        is_initialized_eq, built, ↓reduceIte, core.option.Option.is_none, forced, some', Bool.false_eq_true]
    rw [same] at run
    obtain rfl := View.state_injective (by simpa using run)
    refine ⟨?_, rfl, Registry.total_congr built_ rfl rfl, putCache_abs v i fresh⟩
    intro other c here right
    rw [putCache_at v i fresh _ (by rw [value]; exact placeOf_lt relative), ite_eq_right (fun e => ?_), here]
    obtain rfl := placeOf_injective (e.trans value)
    rw [place] at here
    obtain rfl := Option.some.inj here
    exact built right

/-- A cache that `v` finds, `w` finds too. -/
theorem KeepsCommittees.committee_cache {v w : View f} (keeps : KeepsCommittees v w) (slot : w.slot = v.slot) (relative : RelativeEpoch)
    {cache} (found : BeaconState.committee_cache v.state relative = ok (.Ok cache)) :
    BeaconState.committee_cache w.state relative = ok (.Ok cache) := by
  obtain ⟨i, at_, value⟩ := committee_cache_index_ok relative
  obtain ⟨c, place⟩ := cache_exists v relative
  have epoch : epochOf w.abs relative = epochOf v.abs relative := by
    have now : getCurrentEpoch w.abs = getCurrentEpoch v.abs := by simp only [getCurrentEpoch, View.abs_slot, slot]
    cases relative <;> simp only [epochOf, getPreviousEpoch, now]
  have place' := place
  rw [← value] at place'
  simp only [BeaconState.committee_cache, at_, committee_cache_at_index_ok v place', lh, into_epoch_eq, is_initialized_eq] at found
  by_cases right : c.value.initialized_epoch = some (toU64 (epochOf v.abs relative))
  swap
  · simp [right] at found
  have there := keeps relative c place right
  rw [← value] at there
  simp only [right, ↓reduceIte] at found
  simp only [BeaconState.committee_cache, at_, committee_cache_at_index_ok w there, lh, into_epoch_eq, is_initialized_eq, epoch,
    right, ↓reduceIte]
  exact found

/-- The committees of a slot are the same, or `v` returns an error. -/
theorem KeepsCommittees.at_slot {v w : View f} (keeps : KeepsCommittees v w) (slot : w.slot = v.slot) (s : types.core.slot_epoch.Slot) :
    (∃ e, BeaconState.get_beacon_committees_at_slot v.state s = ok (.Err e)) ∨
      BeaconState.get_beacon_committees_at_slot w.state s = BeaconState.get_beacon_committees_at_slot v.state s := by
  have now : w.currentEpoch = v.currentEpoch := View.currentEpoch_congr slot
  by_cases recent : RecentEpoch v.abs (computeEpochAtSlot Preset.mainnet (u64 s))
  swap
  · obtain ⟨e, failed⟩ := committee_cache_at_slot_far v s recent
    exact .inl ⟨e, by simp only [BeaconState.get_beacon_committees_at_slot, failed, lh]⟩
  obtain ⟨relative, named, -⟩ := relative_epoch_from_epoch_ok v (toU64 (computeEpochAtSlot Preset.mainnet (u64 s)))
    (by rw [u64_toU64]; exact recent)
  have named' := named
  rw [← now] at named'
  have at_v : BeaconState.committee_cache_at_slot v.state s = BeaconState.committee_cache v.state relative := by
    simp only [BeaconState.committee_cache_at_slot, lh, named]
  have at_w : BeaconState.committee_cache_at_slot w.state s = BeaconState.committee_cache w.state relative := by
    simp only [BeaconState.committee_cache_at_slot, lh, named']
  by_cases built : CommitteesBuilt v relative
  swap
  · obtain ⟨e, failed⟩ := committee_cache_err v relative built
    exact .inl ⟨e, by simp only [BeaconState.get_beacon_committees_at_slot, at_v, failed, lh]⟩
  obtain ⟨cache, place, right⟩ := built
  obtain ⟨i, at_, value⟩ := committee_cache_index_ok relative
  rw [← value] at place
  have run : BeaconState.committee_cache v.state relative = ok (.Ok cache) := by
    simp only [BeaconState.committee_cache, at_, committee_cache_at_index_ok v place, lh, into_epoch_eq, is_initialized_eq,
      right, ↓reduceIte]
  refine .inr ?_
  simp only [BeaconState.get_beacon_committees_at_slot, at_v, at_w, run, keeps.committee_cache slot relative run]

/-- An indexed attestation that `v` computes, `w` computes too. -/
theorem KeepsCommittees.indexed {v w : View f} (keeps : KeepsCommittees v w) (slot : w.slot = v.slot) (a : AttestationOf f) {i}
    (found : a.indexed v.state = ok (.Ok i)) : a.indexed w.state = ok (.Ok i) := by
  cases f with
  | fulu =>
    simp only [AttestationOf.indexed,
      state_processing.common.get_attesting_indices.attesting_indices_electra.get_indexed_attestation_from_state] at found ⊢
    rcases keeps.at_slot slot (types.attestation.attestation.AttestationElectra.data a).slot with ⟨e, failed⟩ | same
    · simp [failed, lh] at found
    · rw [same]; exact found
  | gloas =>
    simp only [AttestationOf.indexed,
      state_processing.common.get_attesting_indices.attesting_indices_gloas.get_indexed_attestation_from_state] at found ⊢
    rcases keeps.at_slot slot (types.attestation.attestation.AttestationGloas.data a).slot with ⟨e, failed⟩ | same
    · simp [failed, lh] at found
    · rw [same]; exact found

theorem _root_.LeanLh.Refines.IndexedOk.keeps {v w : View f} {ctxt ctxt' : state_processing.consensus_context.ConsensusContext}
    {attestations : List (AttestationOf f)} (h : IndexedOk v ctxt attestations) (keeps : KeepsCommittees v w) (slot : w.slot = v.slot)
    (map : ctxt'.indexed_attestations = ctxt.indexed_attestations) : IndexedOk w ctxt' attestations :=
  ⟨fun key i entry => by
    obtain ⟨a, member, rooted, run⟩ := h.entries key i (map ▸ entry)
    exact ⟨a, member, rooted, keeps.indexed slot a run⟩⟩

theorem KeepsCommittees.trans {u v w : View f} (one : KeepsCommittees u v) (two : KeepsCommittees v w) (slot : v.slot = u.slot) :
    KeepsCommittees u w := by
  intro relative cache place right
  refine two relative cache (one relative cache place right) ?_
  have now : getCurrentEpoch v.abs = getCurrentEpoch u.abs := by simp only [getCurrentEpoch, View.abs_slot, slot]
  rw [right]
  cases relative <;> simp only [epochOf, getPreviousEpoch, now]

theorem KeepsCommittees.of_eq {v w : View f} (same : w.committee_caches = v.committee_caches) : KeepsCommittees v w :=
  fun _ _ place _ => by rw [same]; exact place

theorem KeepsCommittees.built {v w : View f} (keeps : KeepsCommittees v w) (slot : w.slot = v.slot) {relative : RelativeEpoch}
    (built : CommitteesBuilt v relative) : CommitteesBuilt w relative := by
  obtain ⟨cache, place, right⟩ := built
  refine ⟨cache, keeps relative cache place right, right.trans ?_⟩
  have now : getCurrentEpoch w.abs = getCurrentEpoch v.abs := by simp only [getCurrentEpoch, View.abs_slot, slot]
  cases relative <;> simp only [epochOf, getPreviousEpoch, now]

/-! ## The payload attestations -/

/-- The code copies the data and the signature. -/
theorem get_indexed_payload_attestation_copies (setting : Setting spec config) (v : View .gloas)
    {a : types.attestation.payload_attestation.PayloadAttestation} (sized : a.aggregation_bits.bits.length = 512) {i}
    (run : state_processing.common.get_payload_attesting_indices.get_indexed_payload_attestation v.state a spec = ok (.Ok i)) :
    i.data = a.data ∧ i.signature = a.signature := by
  unfold state_processing.common.get_payload_attesting_indices.get_indexed_payload_attestation at run
  rcases Attestations.get_payload_attesting_indices_corr setting v (by decide) a sized with
    ⟨r, committee, read, -, indices, rfl, few, -⟩ | ⟨r, e, read, -, e', rfl⟩
  · simp only [read, lh, ssz_types.variable_list.VariableList.new.U512, few, ↓reduceDIte, Attestations.payload_data_clone] at run
    have same := run
    simp only [Result.ok.injEq, core.result.Result.Ok.injEq] at same
    rw [← same]
    exact ⟨rfl, rfl⟩
  · simp [read, lh] at run

theorem indexedPayloadAttestation_injective {i j : types.attestation.indexed_payload_attestation.IndexedPayloadAttestation}
    (data : i.data = j.data) (signature : i.signature = j.signature)
    (same : indexedPayloadAttestation i = indexedPayloadAttestation j) : i = j := by
  obtain ⟨⟨indices⟩, d, s⟩ := i
  obtain ⟨⟨indices'⟩, d', s'⟩ := j
  cases data
  cases signature
  have lists : indices.val.map u64 = indices'.val.map u64 := by
    have := congrArg (·.attestingIndices.data.toList) same
    simpa only [indexedPayloadAttestation] using this
  have : indices = indices' := alloc.vec.Vec.ext _ _ (List.map_injective_iff.mpr Attestations.u64_injective' lists)
  subst this
  rfl

theorem _root_.LeanLh.Refines.PayloadIndexedOk.same (setting : Setting spec config) {v w : View f}
    {ctxt ctxt' : state_processing.consensus_context.ConsensusContext}
    {attestations : List types.attestation.payload_attestation.PayloadAttestation} (h : PayloadIndexedOk spec v ctxt attestations)
    (gloas : f = .gloas) (sized : ∀ a ∈ attestations, a.aggregation_bits.bits.length = 512)
    (same : ∀ gloas a, getIndexedPayloadAttestation config w.abs gloas a = getIndexedPayloadAttestation config v.abs gloas a)
    (map : ctxt'.indexed_payload_attestations = ctxt.indexed_payload_attestations) : PayloadIndexedOk spec w ctxt' attestations := by
  subst gloas
  refine ⟨fun key i entry => ?_⟩
  obtain ⟨a, member, rooted, run⟩ := h.entries key i (map ▸ entry)
  refine ⟨a, member, rooted, ?_⟩
  have one := Attestations.get_indexed_payload_attestation_corr setting v (by decide) a (sized a member)
  have two := Attestations.get_indexed_payload_attestation_corr setting w (by decide) a (sized a member)
  rw [same] at two
  rw [run] at one
  rcases one with ⟨_, x, eq, value, _, rfl, abs⟩ | ⟨_, _, eq, _, e, rfl⟩
  swap
  · simp at eq
  obtain rfl : _ = i := by simpa using eq.symm
  rcases two with ⟨_, x', run', value', i', rfl, abs'⟩ | ⟨_, _, _, value', _⟩
  swap
  · rw [value] at value'; cases value'
  rw [value] at value'
  obtain rfl := Except.ok.inj value'
  obtain ⟨data, signature⟩ := get_indexed_payload_attestation_copies setting v (sized a member) run
  obtain ⟨data', signature'⟩ := get_indexed_payload_attestation_copies setting w (sized a member) run'
  rw [run', indexedPayloadAttestation_injective (data'.trans data.symm) (signature'.trans signature.symm) (abs'.trans abs.symm)]

end LeanLh.Refines.Bulk
