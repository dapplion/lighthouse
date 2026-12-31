module

public import LeanLh.Refines.Selection.PtcLoop

/-!
# The first window of payload timeliness committees

The upgrade to Gloas fills the previous epoch with zeros, and computes the current and the next epoch.
-/

@[expose] public section

namespace LeanLh.Refines.Selection

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Hashing
open core.ops.range core.iter.range

/-! ## The epochs of the code -/

theorem step_le (a b : U64) : StepU64.partialOrdInst.le a b = ok (decide (a.val ≤ b.val)) := by
  show core.cmp.PartialOrdU64.le a b = _
  simp [core.cmp.impls.PartialOrdU64.le, liftFun2]

theorem step_lt (a b : U64) : StepU64.partialOrdInst.lt a b = ok (decide (a.val < b.val)) := by
  show core.cmp.PartialOrdU64.lt a b = _
  simp [core.cmp.impls.PartialOrdU64.lt, liftFun2]

theorem step_one : Step.forward_checked StepU64 0#u64 1#usize = ok (some 1#u64) := by
  show UScalarStep.forward_checked 0#u64 1#usize = _
  have room : (0#u64).val + (1#usize).val ≤ UScalar.max .U64 := by scalar_tac
  rw [UScalarStep.forward_checked, dite_eq_left room]
  rfl

theorem not_empty (a b : U64) (order : a.val ≤ b.val) :
    RangeInclusive.is_empty StepU64.partialOrdInst ⟨a, b, false⟩ = ok false := by
  have run := step_le a b
  rw [decide_eq_true order] at run
  simp only [RangeInclusive.is_empty, run, Bool.false_eq_true, ↓reduceIte, bind_ok]
  rfl

theorem epoch_first : RangeInclusive.Insts.CoreIterTraitsIteratorIterator.next StepU64 ⟨0#u64, 1#u64, false⟩ =
    ok (some 0#u64, ⟨1#u64, 1#u64, false⟩) := by
  have less : StepU64.partialOrdInst.lt 0#u64 1#u64 = ok true := step_lt _ _
  simp only [RangeInclusive.Insts.CoreIterTraitsIteratorIterator.next, not_empty 0#u64 1#u64 (by decide), less,
    step_one, Bool.false_eq_true, ↓reduceIte, bind_ok]

theorem epoch_second : RangeInclusive.Insts.CoreIterTraitsIteratorIterator.next StepU64 ⟨1#u64, 1#u64, false⟩ =
    ok (some 1#u64, ⟨1#u64, 1#u64, true⟩) := by
  have less : StepU64.partialOrdInst.lt 1#u64 1#u64 = ok false := step_lt _ _
  have copy : StepU64.cloneInst.clone 1#u64 = ok 1#u64 := rfl
  simp only [RangeInclusive.Insts.CoreIterTraitsIteratorIterator.next, not_empty 1#u64 1#u64 (by decide), less,
    copy, Bool.false_eq_true, ↓reduceIte, bind_ok]

theorem epoch_done : RangeInclusive.Insts.CoreIterTraitsIteratorIterator.next StepU64 ⟨1#u64, 1#u64, true⟩ =
    ok (none, ⟨1#u64, 1#u64, true⟩) := by
  simp only [RangeInclusive.Insts.CoreIterTraitsIteratorIterator.next, RangeInclusive.is_empty, ↓reduceIte, bind_ok]

/-- A loop over two epochs, which adds the committees of each epoch or stops at an error. -/
theorem epochs_bind {W R Q : Type}
    {step : RangeInclusive U64 × W → Result (ControlFlow (RangeInclusive U64 × W) (W × Option R))}
    {w : W} {k : W × Option R → Result Q} (Goal : Result Q → Prop) (items : W → List Row)
    (rows : U64 → Except AccessorError (List (PayloadTimelinessCommittee Preset.mainnet))) (Failed : R → Prop)
    (last : ∀ r r' w, RangeInclusive.Insts.CoreIterTraitsIteratorIterator.next StepU64 r = ok (none, r') →
      step (r, w) = ok (.done (w, none)))
    (next : ∀ r r' a w, RangeInclusive.Insts.CoreIterTraitsIteratorIterator.next StepU64 r = ok (some a, r') →
      a.val ≤ 1 → (items w).length ≤ 64 →
      Corr (step (r, w)) (rows a)
        (fun c ps => ∃ w' xs, c = .cont (r', w') ∧ items w' = items w ++ xs ∧ xs.map rowPtc = ps ∧ xs.length = 32)
        (fun c => ∃ w' e, c = .done (w', some e) ∧ Failed e))
    (start : (items w).length = 32)
    (good : ∀ w' xs ys, items w' = items w ++ xs ++ ys → xs.length = 32 → ys.length = 32 →
      rows 0#u64 = .ok (xs.map rowPtc) → rows 1#u64 = .ok (ys.map rowPtc) → Goal (k (w', none)))
    (bad : ∀ w' e, Failed e → (∃ err, rows 0#u64 = .error err) ∨ (∃ ps err, rows 0#u64 = .ok ps ∧ rows 1#u64 = .error err) →
      Goal (k (w', some e))) :
    Goal (Std.bind (loop step (⟨0#u64, 1#u64, false⟩, w)) k) := by
  rcases next _ _ _ w epoch_first (by decide) (by omega) with
    ⟨_, _, run, value, w', xs, rfl, added, rfl, count⟩ | ⟨_, err, run, value, w', e, rfl, failed⟩
  · rcases next _ _ _ w' epoch_second (by decide) (by rw [added, List.length_append]; omega) with
      ⟨_, _, run', value', w'', ys, rfl, added', rfl, count'⟩ | ⟨_, err, run', value', w'', e, rfl, failed⟩
    · rw [loop.eq_1, run, bind_ok]
      show Goal (Std.bind (loop step _) k)
      rw [loop.eq_1, run', bind_ok]
      show Goal (Std.bind (loop step _) k)
      rw [loop.eq_1, last _ _ w'' epoch_done, bind_ok]
      show Goal (Std.bind (ok _) k)
      rw [bind_ok]
      exact good w'' xs ys (by rw [added', added]) count count' value value'
    · rw [loop.eq_1, run, bind_ok]
      show Goal (Std.bind (loop step _) k)
      rw [loop.eq_1, run', bind_ok]
      show Goal (Std.bind (ok _) k)
      rw [bind_ok]
      exact bad w'' e failed (.inr ⟨_, err, value, value'⟩)
  · rw [loop.eq_1, run, bind_ok]
    show Goal (Std.bind (ok _) k)
    rw [bind_ok]
    exact bad w' e failed (.inl ⟨err, value⟩)

/-! ## The window of the spec -/

variable {fork : Fork}

/-- The committee at a position of the first window, as the spec computes it. -/
def initialRow (t : BeaconState Preset.mainnet fork) (position : Nat) :
    Except AccessorError (PayloadTimelinessCommittee Preset.mainnet) := do
  if position < Preset.mainnet.SLOTS_PER_EPOCH.toNat then return Vector.replicate _ 0
  let slot ← ptcWindowSlot Preset.mainnet (getCurrentEpoch t) (position - Preset.mainnet.SLOTS_PER_EPOCH.toNat)
  match ((_root_.Array.range (Preset.mainnet.MIN_SEED_LOOKAHEAD.toNat + 1)).map fun ahead => (do
      let epoch := getCurrentEpoch t + ahead.toUInt64
      return (← getSeed t epoch DOMAIN_PTC_ATTESTER, getCommitteeCountPerSlot t epoch, ← attesterShuffle t epoch) :
      Except AccessorError (Bytes32 × UInt64 × _root_.Array ValidatorIndex × _root_.Array UInt64)))[
        (position - Preset.mainnet.SLOTS_PER_EPOCH.toNat) / Preset.mainnet.SLOTS_PER_EPOCH.toNat]? with
  | some shared =>
    let (epochSeed, perSlot, active, shuffled) ← shared
    computePtcOf t slot epochSeed perSlot active shuffled
  | none => throw (.ptcSlotOutOfRange slot t.slot)

theorem initial_window_eq (t : BeaconState Preset.mainnet fork) :
    initializePtcWindow t =
      Serialization.Ssz.RootedVector.ofVector <$> (Vector.range 96).mapM (initialRow t) := by
  rfl

theorem initialRow_zero (t : BeaconState Preset.mainnet fork) (position : Nat) (inside : position < 32) :
    initialRow t position = .ok (Vector.replicate _ 0) := by
  unfold initialRow
  rw [ite_eq_left (by rw [slots_per_epoch_toNat]; exact inside)]
  rfl

/-- The committee of slot `offset` of the epoch `ahead` epochs after the current one. -/
theorem initialRow_later (t : BeaconState Preset.mainnet fork) (ahead offset : Nat) (near : ahead ≤ 1) (inside : offset < 32) :
    initialRow t (32 * ahead + 32 + offset) = rowAt t (getCurrentEpoch t + ahead.toUInt64) offset := by
  have low := getCurrentEpoch_lt t
  have size : Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 := slots_per_epoch_toNat
  have back : 32 * ahead + 32 + offset - 32 = 32 * ahead + offset := by omega
  have div : (32 * ahead + offset) / 32 = ahead := by omega
  have rest : (32 * ahead + offset) % 32 = offset := by omega
  have small : ahead.toUInt64.toNat = ahead := UInt64.toNat_ofNat_of_lt' (by show ahead < 2 ^ 64; omega)
  have sum : addChecked (getCurrentEpoch t) ahead.toUInt64 = .ok (getCurrentEpoch t + ahead.toUInt64) :=
    ite_eq_left (by rw [small]; omega)
  have plain : addChecked (getCurrentEpoch t + ahead.toUInt64) (Nat.toUInt64 0) = .ok (getCurrentEpoch t + ahead.toUInt64) := by
    rw [addChecked, ite_eq_left (by have := (getCurrentEpoch t + ahead.toUInt64).toNat_lt; simpa using this)]
    exact congrArg _ (UInt64.add_zero _)
  have slot : ptcWindowSlot Preset.mainnet (getCurrentEpoch t) (32 * ahead + offset) =
      ptcWindowSlot Preset.mainnet (getCurrentEpoch t + ahead.toUInt64) offset := by
    unfold ptcWindowSlot
    simp only [size, div, rest, sum, Nat.div_eq_of_lt inside, Nat.mod_eq_of_lt inside, plain]
  rw [← shared_inputs t _ offset inside]
  unfold initialRow
  rw [ite_eq_right (by rw [size]; omega)]
  simp only [size, back, div, slot]
  rw [_root_.Array.getElem?_map, _root_.Array.getElem?_range,
    ite_eq_left (show ahead < Preset.mainnet.MIN_SEED_LOOKAHEAD.toNat + 1 from Nat.lt_succ_of_le near)]
  rfl

theorem mapM_const {α β ε : Type} (g : α → Except ε β) (z : β) :
    ∀ l : List α, (∀ x ∈ l, g x = .ok z) → l.mapM g = .ok (List.replicate l.length z)
  | [], _ => rfl
  | x :: l, all => by
    rw [List.mapM_cons, all x List.mem_cons_self, mapM_const g z l fun y mem => all y (List.mem_cons_of_mem _ mem)]
    rfl

/-- The whole first window: zeros, then the current epoch, then the next one. -/
theorem initial_rows (t : BeaconState Preset.mainnet fork) :
    (List.range' 0 96).mapM (initialRow t) = (do
      let first ← (List.range' 0 32).mapM (rowAt t (getCurrentEpoch t))
      let second ← (List.range' 0 32).mapM (rowAt t (getCurrentEpoch t + 1))
      return List.replicate 32 (Vector.replicate _ 0) ++ (first ++ second)) := by
  have split : List.range' 0 96 =
      List.range' 0 32 ++ ((List.range' 0 32).map (32 * 0 + 32 + ·) ++ (List.range' 0 32).map (32 * 1 + 32 + ·)) := by decide
  have low : ∀ offset ∈ List.range' 0 32, offset < 32 := fun offset mem => by simpa using (List.mem_range'_1.mp mem).2
  have zeros := mapM_const (initialRow t) (Vector.replicate _ 0) (List.range' 0 32)
    fun offset mem => initialRow_zero t offset (low offset mem)
  have first := mapM_same (List.range' 0 32) (initialRow t ∘ fun x => 32 * 0 + 32 + x)
    (rowAt t (getCurrentEpoch t)) fun offset mem => by
      refine (initialRow_later t 0 offset (by decide) (low offset mem)).trans ?_
      exact congrArg (rowAt t · offset) (UInt64.add_zero _)
  have second := mapM_same (List.range' 0 32) (initialRow t ∘ fun x => 32 * 1 + 32 + x)
    (rowAt t (getCurrentEpoch t + 1)) fun offset mem => initialRow_later t 1 offset (by decide) (low offset mem)
  rw [split, List.mapM_append, List.mapM_append, List.mapM_map, List.mapM_map, zeros, first, second, List.length_range']
  cases (List.range' 0 32).mapM (rowAt t (getCurrentEpoch t)) with
  | error e => rfl
  | ok a => cases (List.range' 0 32).mapM (rowAt t (getCurrentEpoch t + 1)) <;> rfl

end LeanLh.Refines.Selection
