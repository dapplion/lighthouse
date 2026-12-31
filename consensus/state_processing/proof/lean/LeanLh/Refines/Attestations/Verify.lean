module

public import LeanLh.Refines.Attestations.Context
public import LeanLh.Refines.Signatures.IndexedAttestation
public import LeanLh.Refines.Signatures.ForkAt

/-!
# The checks of an attestation

`verify_attestation_for_block_inclusion_corr`: an attestation that passes has all that `processAttestation` checks
(`Verified`). For any other the code gives an error and `processAttestation` too.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs LeanLh.Spec Attestations
open state_processing.consensus_context state_processing.per_block_processing.verify_attestation

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace AttestationOf

theorem ref_data (a : AttestationOf f) : types.attestation.attestation.AttestationRef.data a.ref = ok a.data := by
  cases f <;> rfl

theorem ref_true (a : AttestationOf f) : a.abs.data.index = u64 a.data.index := by cases f <;> rfl

end AttestationOf

/-- The checks of Casper FFG on a vote: its target is recent and is the epoch of its slot, and its source is justified. -/
structure VoteFits {fork : Fork} (t : BeaconState Preset.mainnet fork) (data : AttestationData) : Prop where
  epoch : data.target.epoch = computeEpochAtSlot Preset.mainnet data.slot
  recent : data.target.epoch = getPreviousEpoch t ∨ data.target.epoch = getCurrentEpoch t
  source : data.source = if data.target.epoch = getCurrentEpoch t then t.currentJustifiedCheckpoint
    else t.previousJustifiedCheckpoint

theorem verify_casper_ffg_vote_ok (v : View f) (a : AttestationOf f) :
    (verify_casper_ffg_vote a.ref v.state = ok (.Ok ()) ∧ VoteFits v.abs a.abs.data) ∨
      (∃ e, verify_casper_ffg_vote a.ref v.state = ok (.Err e)) ∧ ¬ VoteFits v.abs a.abs.data := by
  rw [AttestationOf.data_eq]
  have epoch : u64 (toU64 (computeEpochAtSlot Preset.mainnet (u64 a.data.slot))) =
      computeEpochAtSlot Preset.mainnet (attestationData a.data).slot := by rw [u64_toU64]; rfl
  have now : u64 v.currentEpoch = getCurrentEpoch v.abs := by rw [View.currentEpoch, u64_toU64]
  have before : u64 v.previousEpoch = getPreviousEpoch v.abs := by rw [View.previousEpoch, u64_toU64]
  simp only [verify_casper_ffg_vote, AttestationOf.ref_data, lh, epoch, now, before, error,
    state_processing.per_block_processing.errors.BlockOperationError.invalid]
  have target : (attestationData a.data).target.epoch = u64 a.data.target.epoch := rfl
  have source : (attestationData a.data).source = checkpoint a.data.source := rfl
  by_cases one : u64 a.data.target.epoch = computeEpochAtSlot Preset.mainnet (attestationData a.data).slot
  case neg => exact .inr ⟨⟨_, by simp only [one, ↓reduceIte]; rfl⟩, fun h => one h.epoch⟩
  by_cases current : u64 a.data.target.epoch = getCurrentEpoch v.abs
  · by_cases same : checkpoint a.data.source = checkpoint v.current_justified_checkpoint
    · refine .inl ⟨by rw [ite_eq_left one, ite_eq_left current, ite_eq_left same], one, .inr current, ?_⟩
      rw [source, target, ite_eq_left current, same, View.abs_current_justified_checkpoint]
    · refine .inr ⟨⟨_, by rw [ite_eq_left one, ite_eq_left current, ite_eq_right same]⟩, fun h => same ?_⟩
      have := h.source
      rwa [source, target, ite_eq_left current, View.abs_current_justified_checkpoint] at this
  by_cases previous : u64 a.data.target.epoch = getPreviousEpoch v.abs
  · by_cases same : checkpoint a.data.source = checkpoint v.previous_justified_checkpoint
    · refine .inl ⟨by rw [ite_eq_left one, ite_eq_right current, ite_eq_left previous, ite_eq_left same], one, .inl previous, ?_⟩
      rw [source, target, ite_eq_right current, same, View.abs_previous_justified_checkpoint]
    · refine .inr ⟨⟨_, by rw [ite_eq_left one, ite_eq_right current, ite_eq_left previous, ite_eq_right same]⟩, fun h => same ?_⟩
      have := h.source
      rwa [source, target, ite_eq_right current, View.abs_previous_justified_checkpoint] at this
  · exact .inr ⟨⟨_, by rw [ite_eq_left one, ite_eq_right current, ite_eq_right previous]⟩, fun h => h.recent.elim previous current⟩

/-! ## The bound of the index -/

theorem gloas_enabled_ok (called : types.fork.fork_name.ForkName) (known : called ≠ .Izar) :
    types.fork.fork_name.ForkName.gloas_enabled called = ok (decide (Fork.glamsterdam ≤ Signatures.forkOf called)) := by
  cases called <;> first | exact absurd rfl known | (fork_enabled <;> decide)

/-- A slot that is not after the state has no fork after the one of the state. -/
theorem fork_at_attestation (setting : Setting spec config) (v : View f) (fit : VotesFit config v.abs) (fulu : f = .fulu)
    (slot : types.core.slot_epoch.Slot) (past : u64 slot ≤ v.abs.slot) :
    ∃ called, types.core.chain_spec.ChainSpec.fork_name_at_slot spec slot = ok called ∧
      types.fork.fork_name.ForkName.gloas_enabled called = ok false := by
  have le : computeEpochAtSlot Preset.mainnet (u64 slot) ≤ getCurrentEpoch v.abs := by
    rw [UInt64.le_iff_toNat_le] at past ⊢
    simp only [getCurrentEpoch, computeEpochAtSlot, UInt64.toNat_div]
    exact Nat.div_le_div_right past
  have near : u64 (toU64 (computeEpochAtSlot Preset.mainnet (u64 slot))) ≠ FAR_FUTURE_EPOCH := by
    rw [u64_toU64]
    intro far
    have := congrArg UInt64.toNat far
    simp only [computeEpochAtSlot, UInt64.toNat_div] at this
    have small := (u64 slot).toNat_lt
    rw [show FAR_FUTURE_EPOCH.toNat = 2 ^ 64 - 1 from rfl, show Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 from rfl] at this
    omega
  obtain ⟨called, run, fork, known, _⟩ := Signatures.fork_name_at_epoch_ok setting.fits near
  refine ⟨called, by simp only [types.core.chain_spec.ChainSpec.fork_name_at_slot, lh, run], ?_⟩
  rw [gloas_enabled_ok called known, fork, u64_toU64]
  have schedule := fit.schedule
  subst fulu
  refine congrArg ok (decide_eq_false fun later => ?_)
  unfold Config.consensusForkAtEpoch at schedule later
  rw [UInt64.le_iff_toNat_le] at le
  simp only [UInt64.le_iff_toNat_le] at schedule later
  split at schedule
  · exact absurd schedule (by decide)
  split at schedule
  · exact absurd schedule (by decide)
  rw [ite_eq_right (by omega), ite_eq_right (by omega)] at later
  revert later
  repeat' split
  all_goals decide

/-! ## All the checks -/

/-- The code tests the index, then the vote, then it computes the indexed attestation and checks it. -/
structure StateChecks (v : View f) (a : AttestationOf f) (ctxt : ConsensusContext) (spec : types.core.chain_spec.ChainSpec)
    (run : Result (core.result.Result types.attestation.indexed_attestation.IndexedAttestationRef
      (state_processing.per_block_processing.errors.BlockOperationError
        state_processing.per_block_processing.errors.AttestationInvalid) × ConsensusContext)) : Prop where
  vote : ∀ e, verify_casper_ffg_vote a.ref v.state = ok (.Err e) → ∃ e, run = ok (.Err e, ctxt)
  indexed : verify_casper_ffg_vote a.ref v.state = ok (.Ok ()) → ∀ e ctxt',
    ConsensusContext.get_indexed_attestation ctxt v.state a.ref = ok (.Err e, ctxt') → ∃ e, run = ok (.Err e, ctxt')
  invalid : verify_casper_ffg_vote a.ref v.state = ok (.Ok ()) → ∀ i ctxt',
    ConsensusContext.get_indexed_attestation ctxt v.state a.ref = ok (.Ok i, ctxt') → ∀ e,
    state_processing.per_block_processing.is_valid_indexed_attestation.is_valid_indexed_attestation v.state i .True spec =
      ok (.Err e) → ∃ e, run = ok (.Err e, ctxt')
  valid : verify_casper_ffg_vote a.ref v.state = ok (.Ok ()) → ∀ i ctxt',
    ConsensusContext.get_indexed_attestation ctxt v.state a.ref = ok (.Ok i, ctxt') →
    state_processing.per_block_processing.is_valid_indexed_attestation.is_valid_indexed_attestation v.state i .True spec =
      ok (.Ok ()) → run = ok (.Ok i, ctxt')

theorem index_two (n : U64) : n < 2#u64 ↔ u64 n < 2 := by
  exact Iff.rfl

theorem verify_attestation_for_state_checks (setting : Setting spec config) (v : View f) (fit : VotesFit config v.abs)
    (a : AttestationOf f) (past : u64 a.data.slot ≤ v.abs.slot) (ctxt : ConsensusContext) :
    (¬ IndexOk f.fork (u64 a.data.index) ∧ ∃ e, verify_attestation_for_state v.state a.ref ctxt .True spec = ok (.Err e, ctxt)) ∨
      IndexOk f.fork (u64 a.data.index) ∧
        StateChecks v a ctxt spec (verify_attestation_for_state v.state a.ref ctxt .True spec) := by
  have data := AttestationOf.ref_data a
  cases f with
  | fulu =>
    obtain ⟨called, run, enabled⟩ := fork_at_attestation setting v fit rfl a.data.slot past
    have index : IndexOk Live.fulu.fork (u64 a.data.index) ↔ a.data.index = 0#u64 := by
      rw [IndexOk, ite_eq_right (by decide), ← u64_eq_iff]
      rfl
    simp only [AttestationOf.ref] at data
    by_cases inside : a.data.index = 0#u64
    · refine .inr ⟨index.mpr inside, ?_⟩
      constructor <;> simp only [AttestationOf.ref]
      · intro e vote
        simp only [verify_attestation_for_state, data, lh, run, enabled, inside, vote, Bool.false_eq_true, ↓reduceIte]
        exact ⟨_, rfl⟩
      · intro vote e ctxt' read
        simp only [verify_attestation_for_state, data, lh, run, enabled, inside, vote, read, Bool.false_eq_true, ↓reduceIte]
        exact ⟨_, rfl⟩
      · intro vote i ctxt' read e bad
        simp only [verify_attestation_for_state, data, lh, run, enabled, inside, vote, read, bad, Bool.false_eq_true, ↓reduceIte]
        cases e <;> simp only [lh, state_processing.per_block_processing.errors.BlockOperationError.invalid] <;> exact ⟨_, rfl⟩
      · intro vote i ctxt' read good
        simp only [verify_attestation_for_state, data, lh, run, enabled, inside, vote, read, good, Bool.false_eq_true, ↓reduceIte]
    · refine .inl ⟨mt index.mp inside, ?_⟩
      simp only [verify_attestation_for_state, AttestationOf.ref, data, lh, run, enabled, inside, Bool.false_eq_true, ↓reduceIte,
        state_processing.per_block_processing.errors.BlockOperationError.invalid]
      exact ⟨_, rfl⟩
  | gloas =>
    have index : IndexOk Live.gloas.fork (u64 a.data.index) ↔ a.data.index < 2#u64 := by
      rw [IndexOk, ite_eq_left (by decide), index_two]
    simp only [AttestationOf.ref] at data
    by_cases inside : a.data.index < 2#u64
    · refine .inr ⟨index.mpr inside, ?_⟩
      constructor <;> simp only [AttestationOf.ref]
      · intro e vote
        simp only [verify_attestation_for_state, data, lh, inside, vote, ↓reduceIte]
        exact ⟨_, rfl⟩
      · intro vote e ctxt' read
        simp only [verify_attestation_for_state, data, lh, inside, vote, read, ↓reduceIte]
        exact ⟨_, rfl⟩
      · intro vote i ctxt' read e bad
        simp only [verify_attestation_for_state, data, lh, inside, vote, read, bad, ↓reduceIte]
        cases e <;> simp only [lh, state_processing.per_block_processing.errors.BlockOperationError.invalid] <;> exact ⟨_, rfl⟩
      · intro vote i ctxt' read good
        simp only [verify_attestation_for_state, data, lh, inside, vote, read, good, ↓reduceIte]
    · refine .inl ⟨mt index.mp inside, ?_⟩
      simp only [verify_attestation_for_state, AttestationOf.ref, data, lh, inside, ↓reduceIte,
        state_processing.per_block_processing.errors.BlockOperationError.invalid]
      exact ⟨_, rfl⟩

/-! ## The theorem -/

/-- What a passed attestation has. -/
structure Verified (config : Config) (v : View f) (a : AttestationOf f) (i : IndexedOf f) : Prop where
  past : a.abs.data.slot.toNat < v.abs.slot.toNat
  vote : VoteFits v.abs a.abs.data
  index : IndexOk f.fork a.abs.data.index
  indexed : IndexedAs v a i
  valid : isValidIndexedAttestation config .bls v.abs i.abs = .ok true

theorem check_committees_iff (v : View f) (a : AttestationOf f) :
    checkAttestationCommittees v.abs a.abs = .ok () ↔
      IndexOk f.fork a.abs.data.index ∧ CommitteesChecked v.abs a.abs (AttestationOf.electra f) :=
  ⟨check_committees_inv v.abs a.abs (AttestationOf.electra f), fun ⟨index, size⟩ => check_committees_ok v.abs a.abs _ index size⟩

/-- The spec rejects the attestation. -/
def Rejected (config : Config) (v : View f) (a : AttestationOf f) : Prop :=
  ∀ parentSlot, ∃ e, processAttestation config .bls v.abs parentSlot a.abs = .error e

theorem Rejected.of {v : View f} {a : AttestationOf f} (h : a.abs.data.slot.toNat < v.abs.slot.toNat → VoteFits v.abs a.abs.data →
      IndexOk f.fork a.abs.data.index → CommitteesChecked v.abs a.abs (AttestationOf.electra f) →
      ∀ i, getIndexedAttestation v.abs a.abs = .ok i → isValidIndexedAttestation config .bls v.abs i ≠ .ok true) :
    Rejected config v a := by
  refine fun parentSlot => processAttestation_error config .bls v.abs a.abs f.altair parentSlot ?_
  rintro ⟨recent, epoch, past, committees, ⟨earned, flags⟩, i, value, valid⟩
  obtain ⟨index, size⟩ := (check_committees_iff v a).mp committees
  refine h past ⟨epoch, recent, ?_⟩ index size i value valid
  unfold getAttestationParticipationFlagIndices at flags
  simp only [bind_ok_iff] at flags
  obtain ⟨_, _, _, _, _, _, flags⟩ := flags
  by_contra other
  rw [ite_eq_right other] at flags
  cases flags

/-- `verify_attestation_for_block_inclusion`. -/
theorem verify_attestation_for_block_inclusion_corr (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (votes : VotesReady config v) {attestations : List (AttestationOf f)} (all : ∀ a ∈ attestations, a.Sized)
    (roots : RootsDiffer (attestations.map AttestationOf.abs)) (a : AttestationOf f) (member : a ∈ attestations)
    (ctxt : ConsensusContext) (indexed : IndexedOk v ctxt attestations) :
    (∃ i map, Verified config v a i ∧ IndexedOk v { ctxt with indexed_attestations := map } attestations ∧
        verify_attestation_for_block_inclusion v.state a.ref ctxt .True spec =
          ok (.Ok i.ref, { ctxt with indexed_attestations := map })) ∨
      (∃ e ctxt', verify_attestation_for_block_inclusion v.state a.ref ctxt .True spec = ok (.Err e, ctxt')) ∧
        Rejected config v a := by
  have small := votes.fit.slot
  have data := AttestationOf.data_eq a
  have slot : a.abs.data.slot = u64 a.data.slot := by rw [data]; rfl
  have least : u64 spec.min_attestation_inclusion_delay = 1 := setting.fits.min_attestation_inclusion_delay
  simp only [verify_attestation_for_block_inclusion, AttestationOf.ref_data, lh, least]
  have fits : (u64 a.data.slot).toNat + (1 : UInt64).toNat < 2 ^ 64 ∨ ¬ a.abs.data.slot.toNat < v.abs.slot.toNat := by
    have : (1 : UInt64).toNat = 1 := rfl
    rw [slot]
    omega
  by_cases past : a.abs.data.slot.toNat < v.abs.slot.toNat
  case neg =>
    refine .inr ⟨?_, Rejected.of fun h => absurd h past⟩
    by_cases room : (u64 a.data.slot).toNat + (1 : UInt64).toNat < 2 ^ 64
    · have late : ¬ u64 (toU64 (u64 a.data.slot + 1)) ≤ u64 v.slot := by
        rw [u64_toU64, UInt64.le_iff_toNat_le, UInt64.toNat_add, Nat.mod_eq_of_lt room, ← View.abs_slot]
        have : (1 : UInt64).toNat = 1 := rfl
        rw [slot] at past
        omega
      simp only [addChecked_of_lt room, checked_ok, lh, late, ↓reduceIte,
        state_processing.per_block_processing.errors.BlockOperationError.invalid]
      exact ⟨_, _, rfl⟩
    · simp only [addChecked, room, ↓reduceIte, checked, lh]
      exact ⟨_, _, rfl⟩
  have room := fits.resolve_right (not_not_intro past)
  have early : u64 (toU64 (u64 a.data.slot + 1)) ≤ u64 v.slot := by
    rw [u64_toU64, UInt64.le_iff_toNat_le, UInt64.toNat_add, Nat.mod_eq_of_lt room, ← View.abs_slot]
    have : (1 : UInt64).toNat = 1 := rfl
    rw [slot] at past
    omega
  simp only [addChecked_of_lt room, checked_ok, lh, early, ↓reduceIte]
  rcases verify_attestation_for_state_checks setting v votes.fit a (by rw [UInt64.le_iff_toNat_le, ← slot]; omega) ctxt with
    ⟨index, e, run⟩ | ⟨index, checks⟩
  · exact .inr ⟨⟨e, ctxt, run⟩, Rejected.of fun _ _ h => absurd (by rw [data] at h; exact h) index⟩
  rcases verify_casper_ffg_vote_ok v a with ⟨run, vote⟩ | ⟨⟨e, run⟩, vote⟩
  case inr =>
    obtain ⟨e, run⟩ := checks.vote e run
    exact .inr ⟨⟨e, ctxt, run⟩, Rejected.of fun _ h => absurd h vote⟩
  have target : (attestationData a.data).target.epoch = computeEpochAtSlot Preset.mainnet (u64 a.data.slot) := by
    rw [← data, ← slot]
    exact vote.epoch
  have near : computeEpochAtSlot Preset.mainnet (u64 a.data.slot) = getPreviousEpoch v.abs ∨
      computeEpochAtSlot Preset.mainnet (u64 a.data.slot) = getCurrentEpoch v.abs := by
    rw [← target, ← data]
    exact vote.recent
  rcases get_indexed_attestation_corr setting v caches votes all roots a member target near ctxt indexed with
    ⟨i, map, good, kept, read⟩ | ⟨refused, e, read⟩
  case inr =>
    obtain ⟨e, run⟩ := checks.indexed run e _ read
    exact .inr ⟨⟨e, ctxt, run⟩, Rejected.of fun _ _ _ h i value => by rw [refused h i value config .bls]; nofun⟩
  rcases Signatures.is_valid_indexed_attestation_corr setting v i with ⟨check, valid⟩ | ⟨e, check, invalid⟩
  · exact .inl ⟨i, map, ⟨past, vote, by rw [data]; exact index, good, valid⟩, kept, checks.valid run _ _ read check⟩
  · obtain ⟨e, run⟩ := checks.invalid run _ _ read e check
    refine .inr ⟨⟨e, _, run⟩, Rejected.of fun _ _ _ _ i' value => ?_⟩
    have same : i.abs = i' := Except.ok.inj (good.value.symm.trans value)
    rwa [← same]

end LeanLh.Refines
