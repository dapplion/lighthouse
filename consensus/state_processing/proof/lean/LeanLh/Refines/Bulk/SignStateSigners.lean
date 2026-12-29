module

public import LeanLh.Refines.Bulk.SignStateNeeds
public import LeanLh.Refines.Bulk.SignedSlots

/-!
# The same signers

`SignsLike` says that two states give the same answer to each question about the signatures of a block. The state roots do
not matter for it, and neither do the slots inside of an epoch.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs LeanLh.Spec lean_entry LeanLh.Refines.Hashing

variable {f : Live} {config : Config}

/-- Each question about the signatures of a block has the same answer on both states. -/
structure SignsLike (config : Config) (s t : BeaconState Preset.mainnet f.fork) : Prop where
  body : ∀ block, BodySigned config s block ↔ BodySigned config t block
  block : ∀ block, BlockSigned config s block ↔ BlockSigned config t block
  countable : ∀ a, Countable s a ↔ Countable t a
  /-- What the bulk check needs of the state. -/
  needs : ∀ block : BlockOf f, SignNeeds config s block ↔ SignNeeds config t block

variable {s t u : BeaconState Preset.mainnet f.fork}

/-- The fields that the committees and the proposers come from. The slot may differ. -/
structure SameSources (s t : BeaconState Preset.mainnet f.fork) : Prop where
  validators : t.validators = s.validators
  randaoMixes : t.randaoMixes = s.randaoMixes
  proposerLookahead : t.proposerLookahead = s.proposerLookahead
  ptcWindow : t.ptcWindow = s.ptcWindow

theorem SameSources.trans (one : SameSources s t) (two : SameSources t u) : SameSources s u where
  validators := two.validators.trans one.validators
  randaoMixes := two.randaoMixes.trans one.randaoMixes
  proposerLookahead := two.proposerLookahead.trans one.proposerLookahead
  ptcWindow := two.ptcWindow.trans one.ptcWindow

theorem SameButRoots.sources (same : SameButRoots s t) : SameSources s t := by
  rw [same.rest]
  exact ⟨rfl, rfl, rfl, rfl⟩

theorem SignsLike.trans (one : SignsLike config s t) (two : SignsLike config t u) : SignsLike config s u where
  body := fun x => (one.body x).trans (two.body x)
  block := fun x => (one.block x).trans (two.block x)
  countable := fun x => (one.countable x).trans (two.countable x)
  needs := fun x => (one.needs x).trans (two.needs x)

theorem SignerFields.signNeeds (fields : SignerFields s t) {block : BlockOf f} (needs : SignNeeds config s block) :
    SignNeeds config t block where
  body := needs.body
  schedule := by rw [fields.epoch]; exact needs.schedule
  versionsOk := by
    have := needs.versionsOk
    unfold Signatures.VersionsOk at this ⊢
    rw [fields.epoch, fields.previous, fields.versions]
    exact this
  syncKeys := by rw [fields.committee]; exact needs.syncKeys
  roots := needs.roots
  payloadRoots := needs.payloadRoots

theorem SignerFields.signsLike (fields : SignerFields s t) (builders : t.builders = s.builders) : SignsLike config s t where
  body := fun _ => ⟨(fields.signed builders).1, (fields.symm.signed builders.symm).1⟩
  block := fun _ => ⟨(fields.signed builders).2, (fields.symm.signed builders.symm).2⟩
  countable := fun a => ⟨fields.countable a, fields.symm.countable a⟩
  needs := fun _ => ⟨fields.signNeeds, fields.symm.signNeeds⟩

/-- No signature reads the state roots. -/
theorem SameButRoots.signsLike (same : SameButRoots s t) (slot : Consensus.Slot) :
    SignsLike config { s with slot := slot } { t with slot := slot } := by
  have rest := same.rest
  rw [rest]
  exact SignerFields.signsLike ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, .of_validators rfl _, fun _ _ => rfl⟩ rfl

/-- Slots inside of an epoch never fail on a state of Lighthouse. -/
theorem advanceSlots_ok (h64 : System.Platform.numBits = 64) : ∀ (count : Nat) (v : View f), BitsShaped v →
    (v.slot.val + count) / 32 = v.slot.val / 32 → v.slot.val + count < 2 ^ 64 →
    ∃ w : View f, advanceSlots config .bls count v.abs = .ok w.abs
  | 0, v, _, _, _ => ⟨v, rfl⟩
  | count + 1, v, bits, inside, room => by
    obtain ⟨computed, made⟩ := v.hashTreeRoot_ok h64
    rw [← root_toRoot computed] at made
    obtain ⟨blockRoot, block, -⟩ := header_root_ok (filled v.latest_block_header (toRoot computed))
    have cached := cacheSlot_abs v made block
    obtain ⟨next, -, value, -⟩ := next_slot (slot := v.slot) (by omega)
    have shaped : BitsShaped (v.cached (toRoot computed) blockRoot) := by
      cases f <;> exact ⟨bits.justification, bits.availability⟩
    have one := slotRest_inside_eq (config := config) (v := v) (c := v.cached (toRoot computed) blockRoot) rfl shaped (by omega)
      value (by omega)
    have bits' : BitsShaped ({ (v.cached (toRoot computed) blockRoot).nextUnset with slot := next } : View f) := by
      have := nextUnset_bits shaped
      cases f <;> exact ⟨this.justification, this.availability⟩
    obtain ⟨w, rest⟩ := advanceSlots_ok h64 count _ bits' (by show (next.val + count) / 32 = next.val / 32; omega)
      (by show next.val + count < _; omega)
    refine ⟨w, ?_⟩
    rw [advanceSlots, advanceSlot_eq config .bls cached, one]
    exact rest

/-- The slots from a state to a later slot of its epoch succeed, and change no signer. -/
theorem signsLike_inside (h64 : System.Platform.numBits = 64) (v : View f) (bits : BitsShaped v) {slot : Consensus.Slot}
    (epoch : computeEpochAtSlot Preset.mainnet slot = getCurrentEpoch v.abs) (later : v.abs.slot ≤ slot) :
    ∃ t, advanceSlotsAcross config .bls (slot.toNat - v.abs.slot.toNat) ⟨f.fork, v.abs⟩ = .ok ⟨f.fork, t⟩ ∧
      t.slot = slot ∧ SameSources v.abs t ∧ SignsLike config { v.abs with slot := slot } t := by
  have order : v.slot.val ≤ slot.toNat := by
    have := UInt64.le_iff_toNat_le.mp later
    rwa [View.abs_slot, u64_toNat] at this
  have same := congrArg UInt64.toNat epoch
  simp only [computeEpochAtSlot, getCurrentEpoch, UInt64.toNat_div, View.abs_slot, u64_toNat,
    show Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 from rfl] at same
  have small := slot.toNat_lt
  obtain ⟨w, ran⟩ := advanceSlots_ok (config := config) h64 (slot.toNat - v.abs.slot.toNat) v bits
    (by rw [View.abs_slot, u64_toNat]; omega) (by rw [View.abs_slot, u64_toNat]; omega)
  have across := advanceSlotsAcross_inside (config := config) (slot.toNat - v.abs.slot.toNat) v.abs
    (by rw [View.abs_slot, u64_toNat]; omega)
  obtain ⟨writes, kept⟩ := advanceSlots_inside _ (by rw [View.abs_slot, u64_toNat]; omega) ran
  have sources : SameSources v.abs w.abs := by
    rw [kept]
    exact ⟨rfl, rfl, rfl, rfl⟩
  rw [ran] at across
  refine ⟨w.abs, across, ?_⟩
  by_cases more : v.abs.slot < slot
  · have slots : processSlots config .bls v.abs slot = .ok w.abs := by
      simp only [processSlots, ensure, more, ↓reduceIte]
      exact ran
    obtain ⟨fields, builders⟩ := signerFields_processSlots epoch slots
    exact ⟨(processSlots_slot slots).2, sources, fields.signsLike builders⟩
  · have here : v.abs.slot = slot := UInt64.le_antisymm later (UInt64.not_lt.mp more)
    rw [here, Nat.sub_self] at ran
    have : v.abs = w.abs := Except.ok.inj ran
    rw [← this]
    refine ⟨here, ⟨rfl, rfl, rfl, rfl⟩, ?_⟩
    have still : ({ v.abs with slot := slot } : BeaconState Preset.mainnet f.fork) = v.abs := by rw [← here]
    rw [still]
    exact (SignerFields.refl v.abs).signsLike rfl

end LeanLh.Refines.Bulk
