module

public import LeanLh.Refines.Attestations.Reward
public import LeanLh.Refines.Selection.ProposerIndex

/-!
# One attestation at Fulu

`fulu_process_attestation_corr`: `altair_deneb::process_attestation` against `processAttestation`, for an attestation of a
block. The lemmas before it are for both forks.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs LeanLh.Spec
open types.state.beacon_state state_processing.consensus_context

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Attestations

/-! ## Both forks -/

/-- The state has the block root at the slot of a passed attestation, and at the slot before. -/
theorem block_root_near {v : View f} {a : AttestationOf f} {i : IndexedOf f} (votes : VotesReady config v) (h : Verified config v a i)
    {s : Slot} (low : a.abs.data.slot.toNat ≤ s.toNat + 1) (high : s.toNat ≤ a.abs.data.slot.toNat) :
    ∃ r, getBlockRootAtSlot v.abs s = .ok r := by
  have past := h.past
  have small := votes.fit.slot
  have eight : Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT.toNat = 8192 := rfl
  refine getBlockRootAtSlot_exists (by omega) (by rw [eight]; omega) ?_ (by rw [eight]; omega)
  rw [eight]
  have recent := h.vote.recent
  rw [h.vote.epoch] at recent
  have slots : ∀ s : Slot, (computeEpochAtSlot Preset.mainnet s).toNat = s.toNat / 32 := fun s => UInt64.toNat_div s 32
  have now : (getCurrentEpoch v.abs).toNat = v.abs.slot.toNat / 32 := slots _
  rcases recent with same | same
  · have := congrArg UInt64.toNat same
    rw [slots, getPreviousEpoch_toNat, now] at this
    omega
  · have := congrArg UInt64.toNat same
    rw [slots, now] at this
    omega

theorem block_root_known {v : View f} {a : AttestationOf f} {i : IndexedOf f} (votes : VotesReady config v) (h : Verified config v a i) :
    ∃ r, getBlockRootAtSlot v.abs a.abs.data.slot = .ok r := block_root_near votes h (Nat.le_succ _) (Nat.le_refl _)

/-- The start of the loop: the epoch of the flags is the current or the previous epoch. -/
theorem flagging {v : View f} (ready : BlockReady v) (votes : VotesReady config v) {a : AttestationOf f} {i : IndexedOf f}
    (h : Verified config v a i) :
    Flagging config v a.data.target.epoch (a.abs.data.target.epoch == getCurrentEpoch v.abs) := by
  have recent := h.vote.recent
  have target : a.abs.data.target.epoch = u64 a.data.target.epoch := by rw [AttestationOf.data_eq]; rfl
  refine ⟨ready, votes, ?_⟩
  rw [target] at recent ⊢
  by_cases same : u64 a.data.target.epoch = getCurrentEpoch v.abs
  · simp [same]
  · rw [ite_eq_right (by simpa using same)]
    exact ⟨same, recent.resolve_right same⟩

theorem setEpochParticipation_abs (v : View f) (flags progressive current) :
    setEpochParticipation v.abs current (participationFor (v.withFlags flags progressive current).abs f.altair current) =
      (v.withFlags flags progressive current).abs := by
  cases f <;> cases current <;> rfl

theorem proposer_with_flags (v : View f) (flags progressive current) :
    getBeaconProposerIndex (v.withFlags flags progressive current).abs = getBeaconProposerIndex v.abs := by
  cases f <;> cases current <;> rfl

theorem indexed_iter (i : IndexedOf f) :
    types.attestation.indexed_attestation.IndexedAttestationRef.attesting_indices_iter i.ref = ok ⟨i.indices.deref, 0⟩ := by
  cases f <;>
    simp only [types.attestation.indexed_attestation.IndexedAttestationRef.attesting_indices_iter, IndexedOf.ref, lh,
      ssz_types.variable_list.Deref.deref.U131072, ssz_types.progressive_variable_list.Deref.deref.U131072, core.slice.Slice.iter] <;> rfl

theorem weights_eq : u64 types.core.consts.altair.WEIGHT_DENOMINATOR = 64 ∧ u64 types.core.consts.altair.PROPOSER_WEIGHT = 8 ∧
    subChecked (64 : UInt64) 8 = .ok 56 ∧ mulChecked (56 : UInt64) 64 = .ok 3584 ∧ divChecked (3584 : UInt64) 8 = .ok 448 ∧
    ∀ n : UInt64, divChecked n 448 = .ok (n / 448) := by
  simp only [types.core.consts.altair.WEIGHT_DENOMINATOR, types.core.consts.altair.PROPOSER_WEIGHT]
  exact ⟨rfl, rfl, rfl, rfl, rfl, fun _ => rfl⟩

/-- The error of an attestation with its place in the block. -/
theorem into_with_index_ok (e : state_processing.per_block_processing.errors.BlockOperationError
      state_processing.per_block_processing.errors.AttestationInvalid) (n : Usize) :
    ∃ e', state_processing.per_block_processing.errors.BlockOperationErrorAttestationInvalid.Insts.State_processingPer_block_processingErrorsIntoWithIndexBlockProcessingError.into_with_index
      e n = ok e' := by
  cases e <;> exact ⟨_, rfl⟩

/-- What holds of the state and of the context after an attestation. -/
structure After (config : Config) (v w : View f) (ctxt ctxt' : ConsensusContext) (attestations : List (AttestationOf f)) : Prop where
  keep : AttestationsKeep v w
  ready : BlockReady w
  votes : VotesReady config w
  context : ContextOk w ctxt'
  indexed : IndexedOk w ctxt' attestations
  payload : ctxt'.indexed_payload_attestations = ctxt.indexed_payload_attestations

/-- The total of the active balances fits. -/
theorem total_known (setting : Setting spec config) {v : View f} (votes : VotesReady config v) :
    ∃ total, getTotalActiveBalance v.abs = .ok total := by
  rw [getTotalActiveBalance_abs setting, ite_eq_left (Nat.lt_of_le_of_lt (activeSum_le _ _) votes.fit.total)]
  exact ⟨_, rfl⟩

/-- The flags of a passed attestation, in the code and in the spec. -/
theorem earned_flags (setting : Setting spec config) {v : View f} (votes : VotesReady config v) {a : AttestationOf f} {i : IndexedOf f}
    (h : Verified config v a i) (parent_slot : Option types.core.slot_epoch.Slot) (parentSlot : Slot)
    (parent : f = .gloas → parent_slot.map u64 = some parentSlot) :
    ReadCorr (state_processing.common.get_attestation_participation.get_attestation_participation_flag_indices v.state
        a.data parent_slot (toU64 (u64 v.slot - u64 a.data.slot)) spec)
      (getAttestationParticipationFlagIndices v.abs a.abs.data (v.abs.slot - a.abs.data.slot) parentSlot)
      (fun flags flags' => flags.vec.val.map index = flags') := by
  have known := block_root_known votes h
  rw [AttestationOf.data_eq] at known ⊢
  have := get_attestation_participation_flag_indices_corr setting v a.data parent_slot parentSlot parent
    (toU64 (u64 v.slot - u64 a.data.slot)) votes.availability known
  rw [u64_toU64] at this
  rw [View.abs_slot]
  exact this

/-- The state after the flags and the reward keeps what the next attestation needs. -/
theorem after_flags {v w : View f} {ctxt ctxt' : ConsensusContext} {attestations : List (AttestationOf f)} {e current values progressive}
    (good : Flagging config (w.withFlags values progressive current) e current) (extra : PaymentsOnly v.extra w.extra)
    (same : ∃ x, w = { v with extra := x }) (context : ContextOk v ctxt') (indexed : IndexedOk v ctxt' attestations)
    (payload : ctxt'.indexed_payload_attestations = ctxt.indexed_payload_attestations)
    {balances : Model.BoundedList (f.limit 1099511627776) U64} (size : balances.vals.length = v.balances.vals.length) :
    After config v { w.withFlags values progressive current with balances := balances } ctxt ctxt' attestations := by
  obtain ⟨x, rfl⟩ := same
  have proposer : getBeaconProposerIndex ({ ({ v with extra := x } : View f).withFlags values progressive current with
      balances := balances } : View f).abs = getBeaconProposerIndex v.abs := by cases f <;> cases current <;> rfl
  have slot : ({ ({ v with extra := x } : View f).withFlags values progressive current with balances := balances } : View f).slot = v.slot := by
    cases current <;> rfl
  have now : getCurrentEpoch ({ ({ v with extra := x } : View f).withFlags values progressive current with balances := balances } : View f).abs =
      getCurrentEpoch v.abs := by
    simp only [getCurrentEpoch, View.abs_slot]
    rw [show _ = v.slot from slot]
  refine ⟨?_, good.ready.with_balances _ (size.trans (by cases current <;> rfl)), good.votes.congr rfl rfl rfl rfl
    (fun h => by cases f with | fulu => trivial | gloas => exact h), ?_, ?_, payload⟩
  · cases current with
    | true => exact ⟨v.previous_epoch_participation, values, balances, progressive, x, rfl, extra⟩
    | false => exact ⟨values, v.current_epoch_participation, balances, progressive, x, rfl, extra⟩
  · refine ⟨context.slot.trans slot.symm, context.current.trans now.symm, ?_, fun i cached => (context.proposer i cached ▸ proposer)⟩
    rw [context.previous]
    simp only [getPreviousEpoch, now]
  · exact indexed.congr slot (by cases current <;> rfl) rfl

/-! ## Fulu -/

open state_processing.per_block_processing.process_operations in
theorem fulu_process_attestation_corr (setting : Setting spec config) (v : View .fulu) (ready : BlockReady v)
    (votes : VotesReady config v) {attestations : List (AttestationOf .fulu)} (all : ∀ a ∈ attestations, a.Sized)
    (roots : RootsDiffer (attestations.map AttestationOf.abs)) (a : AttestationOf .fulu) (member : a ∈ attestations) (n : Usize)
    (ctxt : ConsensusContext) (context : ContextOk v ctxt) (indexed : IndexedOk v ctxt attestations) (parentSlot : Slot) :
    BlockStepCorr (altair_deneb.process_attestation v.state a.ref n ctxt .True spec)
      (processAttestation config .bls v.abs parentSlot a.abs)
      (fun _ w ctxt' => After config v w ctxt ctxt' attestations) := by
  obtain ⟨proposer, run, isProposer, context1⟩ := get_proposer_index_ok setting v ctxt context
  have indexed1 : IndexedOk v { ctxt with proposer_index := some proposer } attestations := indexed.congr rfl rfl rfl
  unfold altair_deneb.process_attestation
  simp only [run, lh]
  rcases verify_attestation_for_block_inclusion_corr setting v ready.caches votes all roots a member _ indexed1 with
    ⟨i, map, verified, indexed2, run⟩ | ⟨⟨e, ctxt', run⟩, rejected⟩
  case inr =>
    obtain ⟨e', made⟩ := into_with_index_ok e n
    obtain ⟨err, eth⟩ := rejected parentSlot
    rw [eth]
    simp only [run, lh, made,
      altair_deneb.process_attestation.closure.Insts.CoreOpsFunctionFnOnceTupleBlockOperationErrorAttestationInvalidBlockProcessingError.call_once]
    exact .stop ⟨_, rfl⟩
  have past : u64 a.data.slot ≤ u64 v.slot := by
    have := verified.past
    rw [AttestationOf.data_eq] at this
    exact UInt64.le_iff_toNat_le.mpr (Nat.le_of_lt this)
  have delay : subChecked (u64 v.slot) (u64 a.data.slot) = .ok (u64 v.slot - u64 a.data.slot) := by
    rw [subChecked, ite_eq_left past]
  simp only [run, lh, AttestationOf.ref_data, delay]
  have flags := earned_flags setting votes verified none parentSlot (fun h => nomatch h)
  rcases flags with ⟨r, earned, run, eth, flags, rfl, rfl⟩ | ⟨r, e, run, eth, err, rfl⟩
  case inr =>
    obtain ⟨err', eth⟩ := processAttestation_no_flags (config := config) eth
    rw [eth]
    simp only [run, lh]
    exact .stop ⟨_, rfl⟩
  obtain ⟨total, sum⟩ := total_known setting votes
  rw [processAttestation_verified verified parentSlot eth sum]
  simp only [run, lh]
  have loop := fulu_attester_loop setting (flagging ready votes verified) context1.previous context1.current a.data.target rfl sum flags
    i.indices.deref (by simpa using attesters_ok setting verified) 0#u64
  have attesters : i.indices.deref.val = i.indices.val := by simp
  rw [attesters] at loop
  simp only [applyAttestation]
  rcases loop with ⟨r, ⟨updated, numerator⟩, run, eth, values, progressive, numerator', rfl, good, one, two⟩ | ⟨r, e, run, eth, err, stop⟩
  case inr =>
    obtain ⟨state', numerator', ret⟩ := r
    simp only at stop
    subst stop
    have eth : List.foldlM (addAttesterFlags v.abs total (flags.vec.val.map index))
      (participationFor v.abs Live.fulu.altair (a.abs.data.target.epoch == getCurrentEpoch v.abs), 0) (i.indices.val.map u64) = .error e := eth
    simp only [run, eth, lh]
    exact .stop ⟨_, rfl⟩
  have eth : List.foldlM (addAttesterFlags v.abs total (flags.vec.val.map index))
      (participationFor v.abs Live.fulu.altair (a.abs.data.target.epoch == getCurrentEpoch v.abs), 0) (i.indices.val.map u64) =
        .ok (updated, numerator) := eth
  simp only at one two
  subst one two
  obtain ⟨first, second, third, fourth, fifth, share⟩ := weights_eq
  simp only [run, eth, lh, setEpochParticipation_abs, proposer_with_flags, isProposer]
  simp only [first, second, third, fourth, fifth, share, checked_ok, u64_toU64, lh]
  rcases increase_balance_run setting (v.withFlags values progressive (a.abs.data.target.epoch == getCurrentEpoch v.abs))
    (UScalar.cast .Usize proposer) (toU64 (u64 numerator' / 448)) with ⟨balances, run, size, eth⟩ | ⟨⟨e, state, run⟩, eth⟩
  · have eth := eth _ rfl
    rw [index_cast setting, u64_toU64] at eth
    simp only [run, eth, lh, paymentStep]
    refine .both ⟨_, _, _, rfl, rfl, after_flags (ctxt := ctxt) good (PaymentsOnly.refl _) ⟨_, rfl⟩ ?_ indexed2 rfl (size.trans (by rw [View.withFlags_balances]))⟩
    exact ⟨context1.slot, context1.current, context1.previous, context1.proposer⟩
  · obtain ⟨err, eth⟩ := eth _ rfl
    rw [index_cast setting, u64_toU64] at eth
    simp only [run, eth, lh]
    exact .stop ⟨_, rfl⟩

end Attestations

end LeanLh.Refines
