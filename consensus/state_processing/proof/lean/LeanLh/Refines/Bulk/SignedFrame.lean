module

public import LeanLh.Refines.Bulk.Defs
public import LeanLh.Spec.AttestationKept
public import LeanLh.Spec.PtcWindowBlock
public import EthLib.Consensus.Proofs.Transition.RegistryWrites

/-!
# The fields of a state that say who signs

`SignerFields s t`: the two states have the same slot, forks, keys, proposers and committees. `SignerStep s t` is this, with
the same block roots and the same keys of builders. Both are about fields, so they are easy to prove for a step of the
block. `SignerStep.same` gives `SameSigners`.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls
open LeanLh.Spec lean_entry

variable {fork : Base.Fork} {config : Config}

structure SignerFields (s t : BeaconState Preset.mainnet fork) : Prop where
  slot : t.slot = s.slot
  genesis : t.genesisValidatorsRoot = s.genesisValidatorsRoot
  versions : t.forkVersions = s.forkVersions
  keys : validatorKeys t = validatorKeys s
  lookahead : t.proposerLookahead = s.proposerLookahead
  committee : t.currentSyncCommittee = s.currentSyncCommittee
  window : t.ptcWindow = s.ptcWindow
  active : ActiveKept (getCurrentEpoch s) s t
  /-- Only the mix of the current epoch can be new. -/
  mixes : MixesKeptBut (getCurrentEpoch s) s t

structure SignerStep (s t : BeaconState Preset.mainnet fork) : Prop extends SignerFields s t where
  roots : t.blockRoots = s.blockRoots
  builders : ∀ gloas, (t.builders gloas).data.map (·.pubkey) = (s.builders gloas).data.map (·.pubkey)

variable {s t u : BeaconState Preset.mainnet fork}

theorem epoch_of_slot' (slot : t.slot = s.slot) : getCurrentEpoch t = getCurrentEpoch s := by
  simp only [getCurrentEpoch, slot]

theorem SignerFields.epoch (h : SignerFields s t) : getCurrentEpoch t = getCurrentEpoch s := epoch_of_slot' h.slot

theorem SignerFields.previous (h : SignerFields s t) : getPreviousEpoch t = getPreviousEpoch s := by
  simp only [getPreviousEpoch, h.epoch]

theorem SignerFields.refl (s : BeaconState Preset.mainnet fork) : SignerFields s s :=
  ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, ActiveKept.refl _ _, fun _ _ => rfl⟩

theorem SignerFields.trans (one : SignerFields s t) (two : SignerFields t u) : SignerFields s u where
  slot := two.slot.trans one.slot
  genesis := two.genesis.trans one.genesis
  versions := two.versions.trans one.versions
  keys := two.keys.trans one.keys
  lookahead := two.lookahead.trans one.lookahead
  committee := two.committee.trans one.committee
  window := two.window.trans one.window
  active := one.active.trans (one.epoch ▸ two.active)
  mixes := fun epoch other => (two.mixes epoch (by rw [one.epoch]; exact other)).trans (one.mixes epoch other)

theorem SignerFields.symm (h : SignerFields s t) : SignerFields t s where
  slot := h.slot.symm
  genesis := h.genesis.symm
  versions := h.versions.symm
  keys := h.keys.symm
  lookahead := h.lookahead.symm
  committee := h.committee.symm
  window := h.window.symm
  active := fun epoch le position => (h.active epoch (by rw [← h.epoch]; exact le) position).symm
  mixes := fun epoch other => (h.mixes epoch (by rw [← h.epoch]; exact other)).symm

theorem SignerStep.refl (s : BeaconState Preset.mainnet fork) : SignerStep s s := ⟨.refl s, rfl, fun _ => rfl⟩

theorem SignerStep.trans (one : SignerStep s t) (two : SignerStep t u) : SignerStep s u :=
  ⟨one.toSignerFields.trans two.toSignerFields, two.roots.trans one.roots,
    fun gloas => (two.builders gloas).trans (one.builders gloas)⟩

theorem SignerStep.symm (h : SignerStep s t) : SignerStep t s :=
  ⟨h.toSignerFields.symm, h.roots.symm, fun gloas => (h.builders gloas).symm⟩

theorem SignerStep.foldlM {α ε : Type} {step : BeaconState Preset.mainnet fork → α → Except ε (BeaconState Preset.mainnet fork)}
    (each : ∀ s x t, step s x = .ok t → SignerStep s t) {items : List α} (ran : items.foldlM step s = .ok t) :
    SignerStep s t :=
  foldlM_ok_rel SignerStep SignerStep.refl SignerStep.trans each ran

/-- A step that writes only fields of the registry, with the same keys and the same active validators. -/
theorem SignerStep.of_writes (writes : WritesRegistry s t) (keys : validatorKeys t = validatorKeys s)
    (active : ActiveStep s t) : SignerStep s t := by
  have active' := active.2.mono (getCurrentEpoch_le_activityFixedEpoch s)
  obtain ⟨_, rfl⟩ := writes
  exact ⟨⟨rfl, rfl, rfl, keys, rfl, rfl, rfl, active', fun _ _ => rfl⟩, rfl, fun _ => rfl⟩

theorem keys_of_frame (frame : Frame s t) (sizes : SameSizes s t) : validatorKeys t = validatorKeys s :=
  validatorKeys_eq_of_prefix_size frame.pubkeysPrefix sizes.1

/-! ## What the fields give -/

theorem SignerFields.key (h : SignerFields s t) (i : ValidatorIndex) :
    (getValidator t i).map (·.pubkey) = (getValidator s i).map (·.pubkey) := getValidator_key h.keys i

theorem SignerFields.domain (h : SignerFields s t) (kind : DomainType) (epoch : Option Epoch) :
    getDomain config t kind epoch = getDomain config s kind epoch := by
  simp only [getDomain, h.epoch, h.versions, h.genesis]

theorem SignerFields.proposer (h : SignerFields s t) (fulu : .fusaka ≤ fork) :
    getBeaconProposerIndex t = getBeaconProposerIndex s :=
  getBeaconProposerIndex_congr_fulu fulu h.slot h.lookahead

section Votes

variable {e : Epoch}

theorem recent_bounds (recent : e = getPreviousEpoch s ∨ e = getCurrentEpoch s) :
    e ≤ getCurrentEpoch s ∧ (getCurrentEpoch s).toNat ≤ e.toNat + 1 := by
  have before := Consensus.getPreviousEpoch_toNat s
  rcases recent with rfl | rfl
  · exact ⟨getPreviousEpoch_le s, by omega⟩
  · exact ⟨UInt64.le_refl _, by omega⟩

variable (h : SignerFields s t) (recent : e = getPreviousEpoch s ∨ e = getCurrentEpoch s)
include h recent

theorem SignerFields.seed (kind : DomainType) : getSeed t e kind = getSeed s e kind :=
  getSeed_of_mixesKeptBut h.mixes (recent_bounds recent).1 (recent_bounds recent).2 kind

theorem SignerFields.count : getCommitteeCountPerSlotChecked t e = getCommitteeCountPerSlotChecked s e := by
  simp only [getCommitteeCountPerSlotChecked, h.active.getActiveValidatorIndicesChecked_eq (recent_bounds recent).1]

theorem SignerFields.perSlot : getCommitteeCountPerSlot t e = getCommitteeCountPerSlot s e := by
  simp only [getCommitteeCountPerSlot, h.active.getActiveValidatorIndices_eq (recent_bounds recent).1]

theorem SignerFields.shuffle : attesterShuffle t e = attesterShuffle s e := by
  simp only [attesterShuffle, h.seed recent, h.active.getActiveValidatorIndicesChecked_eq (recent_bounds recent).1]

end Votes

theorem SignerFields.committeeOf {slot : Slot} (h : SignerFields s t)
    (recent : computeEpochAtSlot Preset.mainnet slot = getPreviousEpoch s ∨ computeEpochAtSlot Preset.mainnet slot = getCurrentEpoch s)
    (index : CommitteeIndex) : getBeaconCommittee t slot index = getBeaconCommittee s slot index := by
  simp only [getBeaconCommittee, h.seed recent, h.active.getActiveValidatorIndicesChecked_eq (recent_bounds recent).1]

theorem SignerFields.attesters {slot : Slot} (h : SignerFields s t)
    (recent : computeEpochAtSlot Preset.mainnet slot = getPreviousEpoch s ∨ computeEpochAtSlot Preset.mainnet slot = getCurrentEpoch s)
    (bits : Array Bool) (l : List CommitteeIndex) :
    ∀ offset, committeesAttesters t slot bits l offset = committeesAttesters s slot bits l offset := by
  induction l with
  | nil => intro _; rfl
  | cons index rest ih => intro offset; simp only [committeesAttesters, h.committeeOf recent, ih]

/-- The committees of a vote for the previous or the current epoch, and who attests, are the same. -/
theorem SignerFields.indexed (h : SignerFields s t) {a : Attestation Preset.mainnet fork}
    (recent : computeEpochAtSlot Preset.mainnet a.data.slot = getPreviousEpoch s ∨
      computeEpochAtSlot Preset.mainnet a.data.slot = getCurrentEpoch s) :
    getIndexedAttestation t a = getIndexedAttestation s a := by
  simp only [getIndexedAttestation, getAttestingIndices, h.shuffle recent, h.perSlot recent, h.attesters recent,
    h.committeeOf recent]

theorem SignerFields.committees (h : SignerFields s t) {a : Attestation Preset.mainnet fork} (electra : .pectra ≤ fork)
    (target : a.data.target.epoch = getPreviousEpoch s ∨ a.data.target.epoch = getCurrentEpoch s)
    (same : a.data.target.epoch = computeEpochAtSlot Preset.mainnet a.data.slot) :
    checkAttestationCommittees t a = checkAttestationCommittees s a := by
  have size : ∀ bits l offset, attestationCommitteesSize t a.data bits l offset = attestationCommitteesSize s a.data bits l offset := by
    intro bits l
    induction l with
    | nil => intro _; rfl
    | cons index rest ih =>
      intro offset
      simp only [attestationCommitteesSize, h.count target, h.shuffle (same ▸ target), h.perSlot (same ▸ target),
        h.committeeOf (same ▸ target), ih]
  simp only [checkAttestationCommittees, electra, ↓reduceDIte, size]

theorem SignerFields.payloadIndexed (h : SignerFields s t) (gloas : .glamsterdam ≤ fork) (a : PayloadAttestation Preset.mainnet) :
    getIndexedPayloadAttestation config t gloas a = getIndexedPayloadAttestation config s gloas a := by
  simp only [getIndexedPayloadAttestation, getPtc, ptcWindowPosition, h.epoch, h.slot, h.window]

variable {f : Live}

theorem SignerFields.countable {s t : BeaconState Preset.mainnet f.fork} (h : SignerFields s t) (a : Attestation Preset.mainnet f.fork)
    (counted : Countable s a) : Countable t a := by
  obtain ⟨target, same, committees⟩ := counted
  exact ⟨by rw [h.previous, h.epoch]; exact target, same, by rw [h.committees f.electra target same]; exact committees⟩

theorem fulu_le (f : Live) : Fork.fusaka ≤ f.fork := by cases f <;> decide

theorem mapKeys_of (keys : validatorKeys t = validatorKeys s) :
    t.validators.data.map (·.pubkey) = s.validators.data.map (·.pubkey) := by
  apply Array.toList_inj.mp
  simpa [validatorKeys] using keys

theorem SignerStep.builder (h : SignerStep s t) (gloas : .glamsterdam ≤ fork) {i : BuilderIndex} {b : Builder}
    (found : getBuilder s gloas i = .ok b) : ∃ b', getBuilder t gloas i = .ok b' ∧ b'.pubkey = b.pubkey := by
  have at_ := congrArg (·[i.toNat]?) (h.builders gloas)
  simp only [Array.getElem?_map, getBuilder_eq_ok_iff.mp found, Option.map_some, Option.map_eq_some_iff] at at_
  obtain ⟨b', there, same⟩ := at_
  exact ⟨b', getBuilder_eq_ok_iff.mpr there, same⟩

theorem SignerStep.same {s t : BeaconState Preset.mainnet f.fork} (h : SignerStep s t) : SameSigners config s t where
  slot := h.slot
  genesis := h.genesis
  versions := h.versions
  keys := mapKeys_of h.keys
  proposer := h.proposer (fulu_le f)
  committee := by rw [h.committee]
  root := by simp only [getBlockRootAtSlot, h.slot, h.roots]
  builders := fun gloas _ _ found => h.builder gloas found
  countable := fun a => ⟨h.symm.countable a, h.countable a⟩
  indexed := fun _ counted => h.indexed (counted.2.1 ▸ counted.1)
  payloadIndexed := h.payloadIndexed

end LeanLh.Refines.Bulk
