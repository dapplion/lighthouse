module

public import LeanLh.Refines.Attestations.Basics
public import LeanLh.Refines.Committees.Roots

/-!
# The participation flags of an attestation
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open Attestations

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem is_attestation_same_slot_corr (setting : Setting spec config) (v : View f)
    (data : types.attestation.attestation_data.AttestationData) :
    ReadCorr (types.state.beacon_state.BeaconState.is_attestation_same_slot v.state data)
      (isAttestationSameSlot v.abs (attestationData data)) (fun x y => x = y) := by
  simp only [types.state.beacon_state.BeaconState.is_attestation_same_slot, isAttestationSameSlot, lh, attestationData]
  by_cases zero : u64 data.slot = 0
  · simp only [zero, ↓reduceIte, decide_true]
    exact .both ⟨_, rfl, rfl⟩
  have one : (1 : UInt64) ≤ u64 data.slot := by
    have : (u64 data.slot).toNat ≠ 0 := fun h => zero (UInt64.toNat_inj.mp h)
    rw [UInt64.le_iff_toNat_le]
    simp only [UInt64.toNat_one]
    omega
  simp only [zero, ↓reduceIte, decide_false, Bool.false_eq_true, subChecked, one, lh]
  refine Corr.read (get_block_root_corr setting v data.slot) (fun here here' same => ?_) fun e => ⟨.Err e, by simp only [lh], e, rfl⟩
  subst same
  simp only [lh]
  refine Corr.read (get_block_root_corr setting v _) (fun last last' same => ?_) fun e => ⟨.Err e, by simp only [lh], e, rfl⟩
  subst same
  simp only [lh]
  by_cases h : root data.beacon_block_root = root here
  · simp only [h, ↓reduceIte, beq_self_eq_true, Bool.true_and]
    exact .both ⟨_, rfl, Bool.eq_iff_iff.mpr (by simp)⟩
  · simp only [h, ↓reduceIte, beq_eq_false_iff_ne.mpr h, Bool.false_and]
    exact .both ⟨_, rfl, rfl⟩

theorem get_attestation_participation_flag_indices_corr (setting : Setting spec config) (v : View f)
    (data : types.attestation.attestation_data.AttestationData) (parent_slot : Option types.core.slot_epoch.Slot)
    (parentSlot : Slot) (parent : f = .gloas → parent_slot.map u64 = some parentSlot) (delay : U64)
    (sized : AvailabilitySized v) (known : ∃ r, getBlockRootAtSlot v.abs (u64 data.slot) = .ok r) :
    ReadCorr (state_processing.common.get_attestation_participation.get_attestation_participation_flag_indices v.state
        data parent_slot delay spec)
      (getAttestationParticipationFlagIndices v.abs (attestationData data) (u64 delay) parentSlot)
      (fun flags flags' => flags.vec.val.map index = flags') := by
  obtain ⟨headRoot, known⟩ := known
  obtain ⟨_, read, here, rfl, rfl⟩ := (get_block_root_corr setting v data.slot).of_spec_ok known
  obtain ⟨justified, code, eth⟩ : ∃ justified,
      (∀ inst : Decidable (u64 data.target.epoch = getCurrentEpoch v.abs),
        @ite _ _ inst (ok v.current_justified_checkpoint) (ok v.previous_justified_checkpoint) = ok justified) ∧
      (if (attestationData data).target.epoch = getCurrentEpoch v.abs then v.abs.currentJustifiedCheckpoint
        else v.abs.previousJustifiedCheckpoint) = checkpoint justified := by
    rw [View.abs_current_justified_checkpoint, View.abs_previous_justified_checkpoint]
    by_cases now : u64 data.target.epoch = getCurrentEpoch v.abs
    · exact ⟨_, fun _ => if_pos now, if_pos now⟩
    · exact ⟨_, fun _ => if_neg now, if_neg now⟩
  have slot : (attestationData data).slot = u64 data.slot := rfl
  simp only [state_processing.common.get_attestation_participation.get_attestation_participation_flag_indices,
    getAttestationParticipationFlagIndices, lh, eth, slot, known, read, ↓reduceIte]
  refine Corr.bind_left (code _) ?_
  have matched : (attestationData data).source = checkpoint data.source := rfl
  have target : (attestationData data).target.root = root data.target.root := rfl
  have epoch : (attestationData data).target.epoch = u64 data.target.epoch := rfl
  have head : (attestationData data).beaconBlockRoot = root data.beacon_block_root := rfl
  simp only [matched, target, epoch, head]
  refine corr_optional (checkpoint data.source = checkpoint justified)
    (Rel := fun (r : core.ops.control_flow.ControlFlow _ _) b =>
      r = .Continue (checkpoint data.source == checkpoint justified && root data.target.root == b))
    (Stop := fun (r : core.ops.control_flow.ControlFlow _ _) => ∃ e, r = .Break (core.result.Result.Err e)) ?_ ?_ ?_ ?_ ?_
  · intro source
    simp only [source, ↓reduceIte]
    refine corr_after (get_block_root_at_epoch_corr setting v data.target.epoch) ?_ ?_
    · rintro _ _ ⟨x, rfl, rfl⟩
      exact ⟨_, by simp only [lh]; rfl, congrArg _ (Bool.eq_iff_iff.mpr (by simp))⟩
    · rintro _ ⟨e, rfl⟩
      exact ⟨.Break (.Err e), by simp only [lh], e, rfl⟩
  · intro source
    simp only [source, ↓reduceIte]
    exact ⟨_, rfl, fun b => congrArg _ (by simp [source])⟩
  · intro source b c
    simp only [source, ↓reduceIte, lh]
    cases (if gloas : Fork.glamsterdam ≤ f.fork then payloadMatches v.abs gloas (attestationData data) parentSlot
      else Except.ok true) <;> simp only [lh, ne_eq, reduceCtorEq, not_false_eq_true]
  · rintro _ b rfl
    generalize (checkpoint data.source == checkpoint justified && root data.target.root == b) = matches_target
    simp only
    refine Corr.bind (Rel := fun (r : core.ops.control_flow.ControlFlow _ _) b => r = .Continue b)
      (Stop := fun (r : core.ops.control_flow.ControlFlow _ _) => ∃ e, r = .Break (core.result.Result.Err e)) ?_ ?_ ?_
    · by_cases gloas : Fork.glamsterdam ≤ f.fork
      · cases f with
        | fulu => exact absurd gloas (by decide)
        | gloas =>
          obtain ⟨p, rfl, same⟩ : ∃ p, parent_slot = some p ∧ u64 p = parentSlot := by simpa using parent rfl
          simp only [gloas, ↓reduceIte, ↓reduceDIte, lh, payloadMatches]
          refine Corr.read (is_attestation_same_slot_corr setting v data) ?_
            fun e => ⟨.Break (.Err e), by simp only [lh], e, rfl⟩
          rintro here _ rfl
          simp only [lh]
          cases here with
          | true =>
            simp only [↓reduceIte]
            by_cases zero : data.index = 0#u64
            · have zero' : (attestationData data).index = 0 := congrArg u64 zero
              simp only [zero, zero', bne_self_eq_false, Bool.false_eq_true, ↓reduceIte]
              exact .both rfl
            · have zero' : ¬ (attestationData data).index = 0 := fun h => zero (u64_injective h)
              simp only [bne_iff_ne.mpr zero, zero', ↓reduceIte]
              exact .stop ⟨_, rfl⟩
          | false =>
            have place : (usizeOf ((UScalar.cast UScalarTy.Usize p).val % (8192#usize).val)).val =
                (parentSlot % Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT).toNat := by
              rw [usizeOf_val, Hashing.cast_usize_val setting.h64, ← same, UInt64.toNat_mod]
              · rfl
              · rw [setting.h64]
                exact Nat.lt_of_lt_of_le (Nat.mod_lt _ (by decide)) (by decide)
            have inside : (parentSlot % Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT).toNat < 8192 := by
              rw [UInt64.toNat_mod]
              exact Nat.mod_lt _ (by decide)
            generalize usizeOf ((UScalar.cast UScalarTy.Usize p).val % (8192#usize).val) = i at place
            have bit : v.extra.execution_payload_availability.bits[i.val]? =
                some (v.extra.execution_payload_availability.bits.getD i.val false) := by
              have small : i.val < v.extra.execution_payload_availability.bits.length := by
                rw [show _ = _ from sized, place]
                exact inside
              simp [List.getD_eq_getElem?_getD, List.getElem?_eq_getElem small]
            have bit' : (v.abs.executionPayloadAvailability gloas).bits[
                (parentSlot % Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT).toNat]? =
                some (v.extra.execution_payload_availability.bits.getD i.val false) := by
              rw [View.abs_execution_payload_availability, place]
              exact bitsOf_get _ inside
            replace bit' := readCircular_ok_iff.mpr bit'
            generalize v.extra.execution_payload_availability.bits.getD i.val false = available at bit bit'
            have nonzero : ¬ (8192#usize).val = 0 := by decide
            simp only [Bool.false_eq_true, ↓reduceIte, nonzero, lh, ssz.bitfield.Bitfield.get, bit, bit',
              state_processing.common.get_attestation_participation.get_attestation_participation_flag_indices.closure.Insts.CoreOpsFunctionFnOnceTupleBoolU64.call_once]
            cases available with
            | true =>
              simp only [↓reduceIte, lh]
              exact .both (congrArg _ (Bool.eq_iff_iff.mpr (by simp [attestationData, ← u64_eq_iff])))
            | false =>
              simp only [Bool.false_eq_true, ↓reduceIte, lh]
              exact .both (congrArg _ (Bool.eq_iff_iff.mpr (by simp [attestationData, ← u64_eq_iff])))
      · simp only [gloas, decide_false, ↓reduceIte, ↓reduceDIte, Bool.false_eq_true]
        exact .both rfl
    · rintro _ payload rfl
      obtain ⟨matches_head, run_head, value_head⟩ : ∃ matches_head : Bool,
          (if matches_target = true then do
            let is_matching_target ← if root data.beacon_block_root = root here then ok payload else ok false
            ok (core.ops.control_flow.ControlFlow.Continue is_matching_target)
          else ok (core.ops.control_flow.ControlFlow.Continue matches_target) :
            Result (core.ops.control_flow.ControlFlow (core.result.Result (smallvec.SmallVec (Std.Array Usize 3#usize) Usize)
              types.state.beacon_state.BeaconStateError) Bool)) = ok (.Continue matches_head) ∧
          matches_head = (matches_target && root data.beacon_block_root == root here && payload) := by
        cases matches_target <;> by_cases same : root data.beacon_block_root = root here <;> simp [same, lh]
      simp only
      refine Corr.bind_left run_head ?_
      by_cases source : checkpoint data.source = checkpoint justified
      · simp only [source, ↓reduceIte, smallvec.SmallVec.new, lh]
        have room : 3 < Usize.max := by rw [Hashing.usize_max setting.h64]; decide
        obtain ⟨a, run_a, value_a⟩ : ∃ a : smallvec.SmallVec (Std.Array Usize 3#usize) Usize,
            (if delay ≤ toU64 (integerSquareroot (u64 32#u64)) then
              smallvec.SmallVec.push (Array.Insts.SmallvecArray Usize 3#usize) ⟨.new _⟩ types.core.consts.altair.TIMELY_SOURCE_FLAG_INDEX
            else ok ⟨.new _⟩) = ok a ∧
            a.vec.val = if u64 delay ≤ integerSquareroot Preset.mainnet.SLOTS_PER_EPOCH then
              [types.core.consts.altair.TIMELY_SOURCE_FLAG_INDEX] else [] := by
          by_cases early : delay ≤ toU64 (integerSquareroot (u64 32#u64))
          · have early' : u64 delay ≤ integerSquareroot Preset.mainnet.SLOTS_PER_EPOCH := early
            simp only [early, early', ↓reduceIte]
            obtain ⟨a, run, value⟩ := small_push_ok (Array.Insts.SmallvecArray Usize 3#usize) ⟨.new _⟩
              types.core.consts.altair.TIMELY_SOURCE_FLAG_INDEX (by simp; omega)
            exact ⟨a, run, by simpa using value⟩
          · have early' : ¬ u64 delay ≤ integerSquareroot Preset.mainnet.SLOTS_PER_EPOCH := early
            simp only [early, early', ↓reduceIte]
            exact ⟨_, rfl, rfl⟩
        refine Corr.bind_left run_a ?_
        have size_a : a.vec.val.length ≤ 1 := by rw [value_a]; split <;> simp
        obtain ⟨b, run_b, value_b⟩ : ∃ b : smallvec.SmallVec (Std.Array Usize 3#usize) Usize,
            (if matches_target = true then
              smallvec.SmallVec.push (Array.Insts.SmallvecArray Usize 3#usize) a types.core.consts.altair.TIMELY_TARGET_FLAG_INDEX
            else ok a) = ok b ∧
            b.vec.val = a.vec.val ++ if matches_target then [types.core.consts.altair.TIMELY_TARGET_FLAG_INDEX] else [] := by
          cases matches_target with
          | true =>
            simp only [↓reduceIte]
            exact small_push_ok _ a _ (by omega)
          | false =>
            simp only [Bool.false_eq_true, ↓reduceIte, List.append_nil]
            exact ⟨_, rfl, rfl⟩
        refine Corr.bind_left run_b ?_
        have size_b : b.vec.val.length ≤ 2 := by
          rw [value_b, List.length_append]
          split <;> simp <;> omega
        obtain ⟨c, run_c, value_c⟩ := small_push_ok (Array.Insts.SmallvecArray Usize 3#usize) b
          types.core.consts.altair.TIMELY_HEAD_FLAG_INDEX (by omega)
        have least : delay = spec.min_attestation_inclusion_delay ↔
            u64 delay = Preset.mainnet.MIN_ATTESTATION_INCLUSION_DELAY := by
          rw [← setting.fits.min_attestation_inclusion_delay, u64_eq_iff]
        have dencun : Fork.dencun ≤ f.fork := by cases f <;> decide
        have f0 : index types.core.consts.altair.TIMELY_SOURCE_FLAG_INDEX = TIMELY_SOURCE_FLAG_INDEX := by
          simp only [types.core.consts.altair.TIMELY_SOURCE_FLAG_INDEX]; rfl
        have f1 : index types.core.consts.altair.TIMELY_TARGET_FLAG_INDEX = TIMELY_TARGET_FLAG_INDEX := by
          simp only [types.core.consts.altair.TIMELY_TARGET_FLAG_INDEX]; rfl
        have f2 : index types.core.consts.altair.TIMELY_HEAD_FLAG_INDEX = TIMELY_HEAD_FLAG_INDEX := by
          simp only [types.core.consts.altair.TIMELY_HEAD_FLAG_INDEX]; rfl
        simp only [run_c, lh, dencun, decide_true, Bool.true_or, Bool.and_true, least, ← value_head]
        by_cases head : matches_head = true ∧ u64 delay = Preset.mainnet.MIN_ATTESTATION_INCLUSION_DELAY
        · simp only [head.1, head.2, ↓reduceIte, beq_self_eq_true, Bool.true_and]
          refine .both ⟨_, rfl, ?_⟩
          rw [value_c, value_b, value_a]
          simp only [List.map_append, apply_ite (List.map index), List.map_cons, List.map_nil, f0, f1, f2, head.2]
        · have head' : (matches_head && u64 delay == Preset.mainnet.MIN_ATTESTATION_INCLUSION_DELAY) = false := by
            simpa using head
          have run : (if matches_head = true then
              if u64 delay = Preset.mainnet.MIN_ATTESTATION_INCLUSION_DELAY then
                ok (core.result.Result.Ok c : core.result.Result _ types.state.beacon_state.BeaconStateError)
              else ok (.Ok b) else ok (.Ok b)) = ok (.Ok b) := by
            split <;> try split
            · exact absurd ⟨‹_›, ‹_›⟩ head
            · rfl
            · rfl
          rw [run]
          simp only [head', Bool.false_eq_true, ↓reduceIte, List.append_nil]
          refine .both ⟨_, rfl, ?_⟩
          rw [value_b, value_a]
          simp only [List.map_append, apply_ite (List.map index), List.map_cons, List.map_nil, f0, f1]
      · simp only [source, ↓reduceIte, lh]
        exact .stop ⟨_, rfl⟩
    · rintro _ ⟨e, rfl⟩
      exact ⟨_, rfl, e, rfl⟩
  · rintro _ ⟨e, rfl⟩
    exact ⟨_, rfl, e, rfl⟩

end LeanLh.Refines
