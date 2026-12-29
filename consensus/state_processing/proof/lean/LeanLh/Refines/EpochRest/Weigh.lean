module

public import LeanLh.Refines.EpochRest.BitsSet
public import LeanLh.Refines.EpochRest.Defs
public import LeanLh.Refines.Committees.Roots

/-!
# `weigh_justification_and_finalization`

Lighthouse copies a part of the state (`JustificationAndFinalizationState`), updates the copy, and writes it back
later. `Copied s v` says that `s` is the copy of `v`. The function updates the copy as the spec updates the state.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open lean_entry.state_processing.per_epoch_processing.justification_and_finalization_state
open lean_entry.state_processing.per_epoch_processing.weigh_justification_and_finalization

variable {f : Live}

namespace EpochRest

/-- `s` is the copy of `v`. The bits have their length, which the Rust type gives. -/
structure Copied (s : JustificationAndFinalizationState) (v : View f) : Prop where
  previousEpoch : u64 s.previous_epoch = getPreviousEpoch v.abs
  currentEpoch : u64 s.current_epoch = getCurrentEpoch v.abs
  /-- Both epochs have begun, so their first block roots are there. -/
  previousRoot : ∃ x, s.previous_epoch_target_root = .Ok x ∧ getBlockRoot v.abs (getPreviousEpoch v.abs) = .ok (root x)
  currentRoot : ∃ x, s.current_epoch_target_root = .Ok x ∧ getBlockRoot v.abs (getCurrentEpoch v.abs) = .ok (root x)
  previousJustified : s.previous_justified_checkpoint = v.previous_justified_checkpoint
  currentJustified : s.current_justified_checkpoint = v.current_justified_checkpoint
  finalized : s.finalized_checkpoint = v.finalized_checkpoint
  bits : s.justification_bits = v.justification_bits
  four : v.justification_bits.bits.length = 4

/-- The state with the copy written back. -/
def written (s : JustificationAndFinalizationState) (v : View f) : View f :=
  { v with
    previous_justified_checkpoint := s.previous_justified_checkpoint
    current_justified_checkpoint := s.current_justified_checkpoint
    finalized_checkpoint := s.finalized_checkpoint
    justification_bits := s.justification_bits }

theorem written_abs (s : JustificationAndFinalizationState) (v : View f) :
    (written s v).abs = { v.abs with
      previousJustifiedCheckpoint := checkpoint s.previous_justified_checkpoint
      currentJustifiedCheckpoint := checkpoint s.current_justified_checkpoint
      finalizedCheckpoint := checkpoint s.finalized_checkpoint
      justificationBits := ⟨bitsOf s.justification_bits _⟩ } := by
  cases f <;> rfl

theorem get_block_root_eq {pe ce : types.core.slot_epoch.Epoch} {pr cr pj cj fin bits}
    (epoch : types.core.slot_epoch.Epoch) (inside : epoch = pe ∨ epoch = ce) :
    JustificationAndFinalizationState.get_block_root_at_epoch ⟨pe, .Ok pr, ce, .Ok cr, pj, cj, fin, bits⟩ epoch =
      ok (.Ok (if epoch = pe then pr else cr)) := by
  simp only [JustificationAndFinalizationState.get_block_root_at_epoch, epoch_eq_eq, u64_eq_iff, bind_tc_ok,
    core.result.Result.Insts.CoreCloneClone.clone, alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCloneClone,
    alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCloneClone.clone, decide_eq_true_eq]
  by_cases h : epoch = pe
  · simp only [h, ↓reduceIte, bind_tc_ok, bind_ok, decide_true]
  · have second := inside.resolve_left h
    have apart : ¬ ce = pe := second ▸ h
    simp only [second, apart, ↓reduceIte, bind_tc_ok, bind_ok, decide_true, decide_false, Bool.false_eq_true]

/-- Four bits, with the length as the spec writes it. -/
def fourBits (a b c d : Bool) : Vector Bool JUSTIFICATION_BITS_LENGTH.toNat := (#v[a, b, c, d] : Vector Bool 4)

theorem shiftJustificationBits_four (a b c d : Bool) :
    shiftJustificationBits ⟨bitsOf (⟨[a, b, c, d]⟩ : ssz.bitfield.Bitfield ssz.bitfield.Fixed.U4) JUSTIFICATION_BITS_LENGTH.toNat⟩ =
      fourBits false a b c := by
  apply Vector.ext
  intro i inside
  have : i = 0 ∨ i = 1 ∨ i = 2 ∨ i = 3 := by
    have : i < 4 := inside
    omega
  rcases this with rfl | rfl | rfl | rfl <;> simp only [shiftJustificationBits, bitsOf, Vector.getElem_ofFn] <;> rfl

/-! With these rules `simp` evaluates a step before it looks at what follows. So it never visits the paths that are
not taken. -/

@[local congr] theorem bind_first {α β : Type} {x y : Result α} {k : α → Result β} (h : x = y) :
    Bind.bind x k = Bind.bind y k := by rw [h]

@[local congr] theorem std_bind_first {α β : Type} {x y : Result α} {k : α → Result β} (h : x = y) :
    Std.bind x k = Std.bind y k := by rw [h]

@[local congr] theorem except_bind_first {α β ε : Type} {x y : Except ε α} {k : α → Except ε β} (h : x = y) :
    Bind.bind x k = Bind.bind y k := by rw [h]

theorem except_ok_bind {α β ε : Type} (x : α) (k : α → Except ε β) : Bind.bind (Except.ok x) k = k x := rfl

theorem except_error_bind {α β ε : Type} (e : ε) (k : α → Except ε β) : Bind.bind (Except.error e) k = Except.error e := rfl

/-- An optional write to the finalized checkpoint, as one state. -/
theorem set_finalized {rule : Prop} [Decidable rule] {pe ce pr cr pj cj x y bits} :
    (if rule then ok (⟨pe, pr, ce, cr, pj, cj, x, bits⟩ : JustificationAndFinalizationState)
      else ok ⟨pe, pr, ce, cr, pj, cj, y, bits⟩) = ok ⟨pe, pr, ce, cr, pj, cj, if rule then x else y, bits⟩ := by
  split <;> rfl

/-- The rule of the spec for one source checkpoint. -/
theorem finalizes_checkpoint (justified : Bool) (source : types.attestation.checkpoint.Checkpoint) (gap epoch : Epoch) :
    finalizes justified (checkpoint source).epoch gap epoch =
      if justified then match addChecked (u64 source.epoch) gap with
        | .ok e => .ok (decide (e = epoch))
        | .error e => .error (.accessor (.arith e))
      else .ok false := by
  cases justified
  · rfl
  · show (do let x ← liftAccessor (liftArith (addChecked (u64 source.epoch) gap)); return x == epoch) = _
    cases addChecked (u64 source.epoch) gap <;> rfl

/-- The numbers that the code adds and multiplies with. -/
theorem small_numbers : u64 1#u64 = 1 ∧ u64 2#u64 = 2 ∧ u64 3#u64 = 3 := ⟨rfl, rfl, rfl⟩

/-- The result of the function, against the result of the spec. -/
def WeighCorr (v : View f) (run : Result (core.result.Result JustificationAndFinalizationState
    state_processing.per_epoch_processing.errors.EpochProcessingError))
    (spec : Except TransitionError (BeaconState Preset.mainnet f.fork)) : Prop :=
  Corr run spec (fun r t => ∃ s, r = .Ok s ∧ (written s v).abs = t ∧ s.justification_bits.bits.length = 4)
    (fun r => ∃ e, r = .Err e)

theorem rejected {v : View f} (e : state_processing.per_epoch_processing.errors.EpochProcessingError) (err : TransitionError) :
    WeighCorr v (ok (.Err e)) (.error err) := .stop ⟨e, rfl⟩

/-- Runs both sides along the path that the given facts fix. -/
local syntax "evaluate" "[" Lean.Parser.Tactic.simpLemma,* "]" : tactic
local macro_rules
  | `(tactic| evaluate [$facts,*]) => `(tactic|
    simp [↓reduceIte, JustificationAndFinalizationState.impl.previous_epoch,
      JustificationAndFinalizationState.impl.current_epoch,
      JustificationAndFinalizationState.impl.previous_justified_checkpoint,
      JustificationAndFinalizationState.impl.current_justified_checkpoint,
      JustificationAndFinalizationState.previous_justified_checkpoint_mut,
      JustificationAndFinalizationState.current_justified_checkpoint_mut,
      JustificationAndFinalizationState.finalized_checkpoint_mut,
      JustificationAndFinalizationState.impl.justification_bits,
      JustificationAndFinalizationState.justification_bits_mut,
      ssz.bitfield.Bitfield.shift_up, ssz.bitfield.Bitfield.set, ssz.bitfield.Bitfield.Insts.CoreCloneClone.clone,
      core.result.Result.Insts.CoreOpsTry.branch,
      core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual,
      state_processing.per_epoch_processing.errors.EpochProcessingError.Insts.CoreConvertFromArithError.from,
      state_processing.per_epoch_processing.errors.EpochProcessingError.Insts.CoreConvertFromBeaconStateError.from,
      get_block_root_eq, set_finalized, UInt64.le_iff_toNat_le, small_numbers,
      liftAccessor, liftArith, Except.mapError, except_ok_bind, except_error_bind, Pure.pure, Except.pure, $facts,*])

/-- Continues into the finalization rules, whose bits are now known. -/
local macro "rules" : tactic => `(tactic|
  evaluate [all_bits_set_1_4, all_bits_set_1_3, all_bits_set_0_3, all_bits_set_0_2, finalizes_checkpoint])

/-- The same when a sum overflows. -/
local macro "rules!" refused:ident : tactic => `(tactic|
  evaluate [all_bits_set_1_4, all_bits_set_1_3, all_bits_set_0_3, all_bits_set_0_2, finalizes_checkpoint, $refused:ident])

/-- Splits on whether a sum of a rule overflows, which is an error on both sides, and on whether the rule holds. -/
local macro "sum" source:term:max gap:term:max " at " now:term:max : tactic => `(tactic|
  (rcases addChecked (u64 ($source).epoch) $gap with e | y
   · obtain ⟨_, refused⟩ := checked_error e
     rules! refused
     exact rejected _ _
   by_cases rule : y = u64 $now
   all_goals evaluate [all_bits_set_1_4, all_bits_set_1_3, all_bits_set_0_3, all_bits_set_0_2, finalizes_checkpoint, rule]))

/-- What the four cases have in common. -/
structure Parts (v : View f) (pe ce : types.core.slot_epoch.Epoch) (pr cr : alloy_primitives.bits.fixed.FixedBytes 32#usize)
    (a b c d : Bool) : Prop where
  previousEpoch : u64 pe = getPreviousEpoch v.abs
  currentEpoch : u64 ce = getCurrentEpoch v.abs
  previousRoot : getBlockRoot v.abs (u64 pe) = .ok (root pr)
  currentRoot : getBlockRoot v.abs (u64 ce) = .ok (root (if ce = pe then pr else cr))
  bits : v.justification_bits = ⟨[a, b, c, d]⟩

/-- The function of the spec, with its bits written out. -/
theorem spec_weigh {v : View f} {pe ce : types.core.slot_epoch.Epoch} {pr cr} {a b c d : Bool}
    (parts : Parts v pe ce pr cr a b c d) {total previous current : U64} {w x t : UInt64}
    (m1 : mulChecked (u64 previous) 3 = .ok w) (m2 : mulChecked (u64 total) 2 = .ok t)
    (m3 : mulChecked (u64 current) 3 = .ok x) :
    weighJustificationAndFinalization v.abs (u64 total) (u64 previous) (u64 current) = (do
      let justified ← if t.toNat ≤ w.toNat then .ok ⟨u64 pe, root pr⟩ else .ok (checkpoint v.current_justified_checkpoint)
      let justified ← if t.toNat ≤ x.toNat then .ok ⟨u64 ce, root (if ce = pe then pr else cr)⟩ else .ok justified
      let one := decide (t.toNat ≤ w.toNat) || a
      let zero := decide (t.toNat ≤ x.toNat)
      let byOldPrevious3 ← finalizes (one && b && c) (checkpoint v.previous_justified_checkpoint).epoch 3 (u64 ce)
      let byOldPrevious2 ← finalizes (one && b) (checkpoint v.previous_justified_checkpoint).epoch 2 (u64 ce)
      let byOldCurrent2 ← finalizes (zero && one && b) (checkpoint v.current_justified_checkpoint).epoch 2 (u64 ce)
      let byOldCurrent1 ← finalizes (zero && one) (checkpoint v.current_justified_checkpoint).epoch 1 (u64 ce)
      .ok { v.abs with
        previousJustifiedCheckpoint := checkpoint v.current_justified_checkpoint
        currentJustifiedCheckpoint := justified
        justificationBits := ⟨fourBits zero one b c⟩
        finalizedCheckpoint :=
          if byOldCurrent2 || byOldCurrent1 then checkpoint v.current_justified_checkpoint
          else if byOldPrevious3 || byOldPrevious2 then checkpoint v.previous_justified_checkpoint
          else checkpoint v.finalized_checkpoint }) := by
  unfold weighJustificationAndFinalization justifyCheckpoint
  rw [View.abs_justification_bits, parts.bits, shiftJustificationBits_four, View.abs_previous_justified_checkpoint,
    View.abs_current_justified_checkpoint, View.abs_finalized_checkpoint, ← parts.previousEpoch, ← parts.currentEpoch,
    m1, m2, m3]
  dsimp only
  rw [parts.previousRoot, parts.currentRoot]
  by_cases p : t.toNat ≤ w.toNat <;> by_cases q : t.toNat ≤ x.toNat <;>
    simp only [liftAccessor, liftArith, Except.mapError, except_ok_bind, UInt64.le_iff_toNat_le, p, q, decide_true,
      decide_false, ↓reduceIte, Bool.false_eq_true, Pure.pure, Except.pure] <;> rfl

/-- Both sides return, and the fields that the function writes agree. -/
theorem weighed {v : View f} {s : JustificationAndFinalizationState} {justified fin : Checkpoint} {bits}
    (previous : s.previous_justified_checkpoint = v.current_justified_checkpoint)
    (current : checkpoint s.current_justified_checkpoint = justified) (finalized : checkpoint s.finalized_checkpoint = fin)
    (four : s.justification_bits.bits.length = 4) (same : bitsOf s.justification_bits _ = bits) :
    WeighCorr v (ok (.Ok s)) (.ok { v.abs with
      previousJustifiedCheckpoint := checkpoint v.current_justified_checkpoint
      currentJustifiedCheckpoint := justified, justificationBits := ⟨bits⟩, finalizedCheckpoint := fin }) := by
  refine .both ⟨s, rfl, ?_, four⟩
  rw [written_abs, previous, current, finalized, same]

set_option maxHeartbeats 2000000 in
/-- Neither epoch gets justified. -/
theorem weigh_neither {v : View f} {pe ce : types.core.slot_epoch.Epoch} {pr cr} {a b c d : Bool}
    (parts : Parts v pe ce pr cr a b c d) {total previous current : U64} {w x t : UInt64}
    (m1 : mulChecked (u64 previous) 3 = .ok w) (m2 : mulChecked (u64 total) 2 = .ok t)
    (m3 : mulChecked (u64 current) 3 = .ok x) (p : ¬ t.toNat ≤ w.toNat) (q : ¬ t.toNat ≤ x.toNat) :
    WeighCorr v (weigh_justification_and_finalization ⟨pe, .Ok pr, ce, .Ok cr, v.previous_justified_checkpoint,
        v.current_justified_checkpoint, v.finalized_checkpoint, ⟨[a, b, c, d]⟩⟩ total previous current)
      (weighJustificationAndFinalization v.abs (u64 total) (u64 previous) (u64 current)) := by
  rw [spec_weigh parts m1 m2 m3]
  unfold weigh_justification_and_finalization
  evaluate [m1, m2, m3, p, q]
  cases a
  · rules
    exact weighed rfl rfl rfl rfl rfl
  cases b
  · rules
    exact weighed rfl rfl rfl rfl rfl
  cases c
  · rules
    all_goals sum v.previous_justified_checkpoint 2 at ce
    all_goals exact weighed rfl rfl rfl rfl rfl
  · rules
    all_goals sum v.previous_justified_checkpoint 3 at ce
    all_goals sum v.previous_justified_checkpoint 2 at ce
    all_goals exact weighed rfl rfl rfl rfl rfl

set_option maxHeartbeats 2000000 in
/-- Only the previous epoch gets justified. -/
theorem weigh_previous {v : View f} {pe ce : types.core.slot_epoch.Epoch} {pr cr} {a b c d : Bool}
    (parts : Parts v pe ce pr cr a b c d) {total previous current : U64} {w x t : UInt64}
    (m1 : mulChecked (u64 previous) 3 = .ok w) (m2 : mulChecked (u64 total) 2 = .ok t)
    (m3 : mulChecked (u64 current) 3 = .ok x) (p : t.toNat ≤ w.toNat) (q : ¬ t.toNat ≤ x.toNat) :
    WeighCorr v (weigh_justification_and_finalization ⟨pe, .Ok pr, ce, .Ok cr, v.previous_justified_checkpoint,
        v.current_justified_checkpoint, v.finalized_checkpoint, ⟨[a, b, c, d]⟩⟩ total previous current)
      (weighJustificationAndFinalization v.abs (u64 total) (u64 previous) (u64 current)) := by
  rw [spec_weigh parts m1 m2 m3]
  unfold weigh_justification_and_finalization
  evaluate [m1, m2, m3, p, q]
  cases b
  · rules
    exact weighed rfl rfl rfl rfl rfl
  cases c
  · rules
    all_goals sum v.previous_justified_checkpoint 2 at ce
    all_goals exact weighed rfl rfl rfl rfl rfl
  · rules
    all_goals sum v.previous_justified_checkpoint 3 at ce
    all_goals sum v.previous_justified_checkpoint 2 at ce
    all_goals exact weighed rfl rfl rfl rfl rfl

set_option maxHeartbeats 2000000 in
/-- Only the current epoch gets justified. -/
theorem weigh_current {v : View f} {pe ce : types.core.slot_epoch.Epoch} {pr cr} {a b c d : Bool}
    (parts : Parts v pe ce pr cr a b c d) {total previous current : U64} {w x t : UInt64}
    (m1 : mulChecked (u64 previous) 3 = .ok w) (m2 : mulChecked (u64 total) 2 = .ok t)
    (m3 : mulChecked (u64 current) 3 = .ok x) (p : ¬ t.toNat ≤ w.toNat) (q : t.toNat ≤ x.toNat) :
    WeighCorr v (weigh_justification_and_finalization ⟨pe, .Ok pr, ce, .Ok cr, v.previous_justified_checkpoint,
        v.current_justified_checkpoint, v.finalized_checkpoint, ⟨[a, b, c, d]⟩⟩ total previous current)
      (weighJustificationAndFinalization v.abs (u64 total) (u64 previous) (u64 current)) := by
  rw [spec_weigh parts m1 m2 m3]
  unfold weigh_justification_and_finalization
  evaluate [m1, m2, m3, p, q]
  cases a
  · rules
    exact weighed rfl rfl rfl rfl rfl
  cases b
  · rules
    all_goals sum v.current_justified_checkpoint 1 at ce
    all_goals exact weighed rfl rfl rfl rfl rfl
  cases c
  · rules
    all_goals sum v.previous_justified_checkpoint 2 at ce
    all_goals sum v.current_justified_checkpoint 2 at ce
    all_goals sum v.current_justified_checkpoint 1 at ce
    all_goals exact weighed rfl rfl rfl rfl rfl
  · rules
    all_goals sum v.previous_justified_checkpoint 3 at ce
    all_goals sum v.previous_justified_checkpoint 2 at ce
    all_goals sum v.current_justified_checkpoint 2 at ce
    all_goals sum v.current_justified_checkpoint 1 at ce
    all_goals exact weighed rfl rfl rfl rfl rfl

set_option maxHeartbeats 2000000 in
/-- Both epochs get justified. -/
theorem weigh_both {v : View f} {pe ce : types.core.slot_epoch.Epoch} {pr cr} {a b c d : Bool}
    (parts : Parts v pe ce pr cr a b c d) {total previous current : U64} {w x t : UInt64}
    (m1 : mulChecked (u64 previous) 3 = .ok w) (m2 : mulChecked (u64 total) 2 = .ok t)
    (m3 : mulChecked (u64 current) 3 = .ok x) (p : t.toNat ≤ w.toNat) (q : t.toNat ≤ x.toNat) :
    WeighCorr v (weigh_justification_and_finalization ⟨pe, .Ok pr, ce, .Ok cr, v.previous_justified_checkpoint,
        v.current_justified_checkpoint, v.finalized_checkpoint, ⟨[a, b, c, d]⟩⟩ total previous current)
      (weighJustificationAndFinalization v.abs (u64 total) (u64 previous) (u64 current)) := by
  rw [spec_weigh parts m1 m2 m3]
  unfold weigh_justification_and_finalization
  evaluate [m1, m2, m3, p, q]
  cases b
  · rules
    all_goals sum v.current_justified_checkpoint 1 at ce
    all_goals exact weighed rfl rfl rfl rfl rfl
  cases c
  · rules
    all_goals sum v.previous_justified_checkpoint 2 at ce
    all_goals sum v.current_justified_checkpoint 2 at ce
    all_goals sum v.current_justified_checkpoint 1 at ce
    all_goals exact weighed rfl rfl rfl rfl rfl
  · rules
    all_goals sum v.previous_justified_checkpoint 3 at ce
    all_goals sum v.previous_justified_checkpoint 2 at ce
    all_goals sum v.current_justified_checkpoint 2 at ce
    all_goals sum v.current_justified_checkpoint 1 at ce
    all_goals exact weighed rfl rfl rfl rfl rfl

/-- A product overflows, which is an error on both sides. -/
theorem weigh_overflow {v : View f} {pe ce : types.core.slot_epoch.Epoch} {pr cr} {a b c d : Bool}
    (parts : Parts v pe ce pr cr a b c d) {total previous current : U64} {w t : UInt64} {e : ArithError}
    (m1 : mulChecked (u64 previous) 3 = .ok w) (m2 : mulChecked (u64 total) 2 = .ok t)
    (m3 : mulChecked (u64 current) 3 = .error e) :
    WeighCorr v (weigh_justification_and_finalization ⟨pe, .Ok pr, ce, .Ok cr, v.previous_justified_checkpoint,
        v.current_justified_checkpoint, v.finalized_checkpoint, ⟨[a, b, c, d]⟩⟩ total previous current)
      (weighJustificationAndFinalization v.abs (u64 total) (u64 previous) (u64 current)) := by
  obtain ⟨_, refused⟩ := checked_error e
  unfold weighJustificationAndFinalization justifyCheckpoint weigh_justification_and_finalization
  rw [← parts.previousEpoch, ← parts.currentEpoch, m1, m2, m3]
  dsimp only
  rw [parts.previousRoot]
  by_cases p : t.toNat ≤ w.toNat <;>
  · evaluate [m1, m2, m3, p, refused]
    exact rejected _ _

/-- The function updates the copy as the spec updates the state. It returns an error exactly when the spec does. -/
theorem weigh_ok {s : JustificationAndFinalizationState} {v : View f} (copied : Copied s v) (total previous current : U64) :
    WeighCorr v (weigh_justification_and_finalization s total previous current)
      (weighJustificationAndFinalization v.abs (u64 total) (u64 previous) (u64 current)) := by
  obtain ⟨previousEpoch, currentEpoch, ⟨pr, hp, rootP⟩, ⟨cr, hc, rootC⟩, h1, h2, h3, h4, four⟩ := copied
  obtain ⟨pe, _, ce, _, _, _, _, _⟩ := s
  dsimp only at previousEpoch currentEpoch hp hc h1 h2 h3 h4
  subst hp hc h1 h2 h3 h4
  obtain ⟨a, b, c, d, bits⟩ : ∃ a b c d, v.justification_bits = ⟨[a, b, c, d]⟩ := by
    rcases h : v.justification_bits with ⟨bs⟩
    rw [h] at four
    match bs, four with
    | [a, b, c, d], _ => exact ⟨a, b, c, d, rfl⟩
  have parts : Parts v pe ce pr cr a b c d := by
    refine ⟨previousEpoch, currentEpoch, by rw [previousEpoch, rootP], ?_, bits⟩
    split
    · rename_i same
      rw [same, previousEpoch, rootP]
    · rw [currentEpoch, rootC]
  rw [bits]
  cases m1 : mulChecked (u64 previous) 3 with
  | error e =>
    obtain ⟨_, refused⟩ := checked_error e
    unfold weighJustificationAndFinalization weigh_justification_and_finalization
    evaluate [m1, refused]
    exact rejected _ _
  | ok w =>
  cases m2 : mulChecked (u64 total) 2 with
  | error e =>
    obtain ⟨_, refused⟩ := checked_error e
    unfold weighJustificationAndFinalization weigh_justification_and_finalization
    evaluate [m1, m2, refused]
    exact rejected _ _
  | ok t =>
  cases m3 : mulChecked (u64 current) 3 with
  | error e => exact weigh_overflow parts m1 m2 m3
  | ok x =>
  by_cases p : t.toNat ≤ w.toNat <;> by_cases q : t.toNat ≤ x.toNat
  · exact weigh_both parts m1 m2 m3 p q
  · exact weigh_previous parts m1 m2 m3 p q
  · exact weigh_current parts m1 m2 m3 p q
  · exact weigh_neither parts m1 m2 m3 p q

end EpochRest

end LeanLh.Refines
