module

public import LeanLh.Refines.Selection.Proposer
public import LeanLh.Refines.Selection.Collect

/-!
# The proposers of the slots of an epoch

The code walks over the slots with `slot_iter`, and the spec over offsets. The first slot must fit in 64 bits, with the
31 slots after it: `slot_iter` stops early where the spec rejects.
-/

@[expose] public section

namespace LeanLh.Refines.Selection

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Hashing
open types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- Slot number `k` of an epoch. -/
def slotAt (epoch : types.core.slot_epoch.Epoch) (k : Nat) : types.core.slot_epoch.Slot := toU64 (UInt64.ofNat (epoch.val * 32 + k))

theorem slotAt_toNat {epoch : types.core.slot_epoch.Epoch} {k : Nat} (small : epoch.val * 32 + k < 2 ^ 64) :
    (u64 (slotAt epoch k)).toNat = epoch.val * 32 + k := by
  rw [slotAt, u64_toU64, UInt64.toNat_ofNat', Nat.mod_eq_of_lt small]

theorem slot_iter_next (epoch : types.core.slot_epoch.Epoch) (c : U64) (more : c.val < 32) (small : epoch.val * 32 + 32 ≤ 2 ^ 64) :
    ∃ c' : U64, types.core.slot_epoch.SlotIter.Insts.CoreIterTraitsIteratorIteratorSlot.next
        { current_iteration := c, epoch := epoch, slots_per_epoch := 32#u64 } =
      ok (some (slotAt epoch c.val), { current_iteration := c', epoch := epoch, slots_per_epoch := 32#u64 }) ∧
      c'.val = c.val + 1 := by
  have size : UInt64.toNat Preset.mainnet.SLOTS_PER_EPOCH = 32 := rfl
  have start : computeStartSlotAtEpoch Preset.mainnet (u64 epoch) = .ok (u64 epoch * Preset.mainnet.SLOTS_PER_EPOCH) := by
    simp only [computeStartSlotAtEpoch, mulChecked]
    exact ite_eq_left (by rw [size, u64_toNat]; omega)
  have step : addChecked (u64 c) 1 = .ok (u64 c + 1) := by
    simp only [addChecked]
    exact ite_eq_left (by rw [u64_toNat]; show c.val + 1 < 2 ^ 64; omega)
  have first : (u64 epoch * Preset.mainnet.SLOTS_PER_EPOCH).toNat = epoch.val * 32 := by
    rw [UInt64.toNat_mul, size, u64_toNat, Nat.mod_eq_of_lt (by omega)]
  have sum : addChecked (u64 epoch * Preset.mainnet.SLOTS_PER_EPOCH) (u64 c) =
      .ok (UInt64.ofNat (epoch.val * 32 + c.val)) := by
    simp only [addChecked, first, u64_toNat]
    refine (ite_eq_left (by omega)).trans (congrArg Except.ok (UInt64.toNat_inj.mp ?_))
    rw [UInt64.toNat_add, first, u64_toNat, UInt64.toNat_ofNat']
  refine ⟨toU64 (u64 c + 1), ?_, ?_⟩
  · unfold types.core.slot_epoch.SlotIter.Insts.CoreIterTraitsIteratorIteratorSlot.next
    rw [ite_eq_right (by rw [ge_iff_le, UScalar.le_equiv]; show ¬ 32 ≤ c.val; omega)]
    simp only [lh, checked_add_eq, start, step, sum, core.result.Result.ok, u64_toU64, slotAt]
  · rw [← u64_toNat, u64_toU64, UInt64.toNat_add, u64_toNat, Nat.mod_eq_of_lt]
    · rfl
    · show c.val + 1 < 2 ^ 64; omega

/-- `slot_iter` gives the 32 slots of the epoch. -/
theorem slot_iter_yields (epoch : types.core.slot_epoch.Epoch) (small : epoch.val * 32 + 32 ≤ 2 ^ 64) :
    ∀ (n : Nat) (c : U64), c.val + n = 32 → Yields types.core.slot_epoch.SlotIter.Insts.CoreIterTraitsIteratorIteratorSlot
      { current_iteration := c, epoch := epoch, slots_per_epoch := 32#u64 } ((List.range' c.val n).map (slotAt epoch)) := by
  intro n
  induction n with
  | zero =>
    intro c full
    refine .nil (i' := { current_iteration := c, epoch := epoch, slots_per_epoch := 32#u64 }) ?_
    show types.core.slot_epoch.SlotIter.Insts.CoreIterTraitsIteratorIteratorSlot.next _ = _
    unfold types.core.slot_epoch.SlotIter.Insts.CoreIterTraitsIteratorIteratorSlot.next
    exact ite_eq_left (by rw [ge_iff_le, UScalar.le_equiv]; show 32 ≤ c.val; omega)
  | succ n ih =>
    intro c full
    obtain ⟨c', run, next⟩ := slot_iter_next epoch c (by omega) small
    rw [List.range'_succ, List.map_cons]
    refine .cons run ?_
    rw [← next]
    exact ih c' (by omega)

/-- A map over a vector is the map over its list. -/
theorem vector_mapM_toList {α β ε : Type} {n : Nat} (xs : Vector α n) (g : α → Except ε β) :
    (xs.mapM g).map Vector.toList = xs.toList.mapM g := by
  have whole := Vector.toArray_mapM (f := g) (xs := xs)
  rw [_root_.Array.mapM_eq_mapM_toList] at whole
  have lists := congrArg (Except.map _root_.Array.toList) whole
  revert lists
  show _ → _ = xs.toArray.toList.mapM g
  cases xs.mapM g <;> cases xs.toArray.toList.mapM g <;> intro lists <;> exact lists

/-- The candidates of the proposer draws, in the registry and not too many. -/
structure ProposerCandidates (v : View f) (indices : Slice Usize) : Prop where
  known : ∀ j ∈ indices.val, j.val < v.abs.validators.data.size
  few : indices.val.length ≤ 2 ^ 24

theorem rootVec_bytes (r : Bytes32) (h : (alloc.vec.Vec.deref (rootVec r)).val.length = 32) :
    sliceBytes (alloc.vec.Vec.deref (rootVec r)) h = r :=
  (sliceBytes_root _ h (toRoot r) (by simp [alloc.vec.Vec.deref])).trans (root_toRoot r)

/-- The proposer of one slot. The closure keeps its state. -/
theorem slot_proposer_corr (setting : Setting spec config) (v : View f) (seed : Slice U8)
    (hseed : seed.val.length = 32) (indices : Slice Usize) (given : ProposerCandidates v indices)
    (gloas : Bool) (named : gloas = decide (f = .gloas)) (slot : types.core.slot_epoch.Slot) :
    Corr (BeaconState.compute_proposer_indices.closure.Insts.CoreOpsFunctionFnMutTupleSlotResultUsizeBeaconStateError.call_mut
        (seed, gloas, v.state, indices, spec) slot)
      (computeSlotProposer v.abs (indices.val.map index).toArray (proposerSlotSeed (sliceBytes seed hseed) (u64 slot)))
      (fun r s => ∃ j, r = (.Ok j, (seed, gloas, v.state, indices, spec)) ∧ index j = s)
      (fun r => ∃ e, r = (.Err e, (seed, gloas, v.state, indices, spec))) := by
  have size : (alloc.vec.Vec.deref (rootVec (proposerSlotSeed (sliceBytes seed hseed) (u64 slot)))).val.length = 32 := by
    simp [alloc.vec.Vec.deref, rootVec_val]
  have hashed : proposerSlotSeed (sliceBytes seed hseed) (u64 slot) = seedHash (sliceBytes seed hseed) slot.val := rfl
  unfold BeaconState.compute_proposer_indices.closure.Insts.CoreOpsFunctionFnMutTupleSlotResultUsizeBeaconStateError.call_mut
  simp only [lh, to_vec_eq, int_to_bytes8_eq, append_eq _ hseed, hash_eq _ hseed]
  have bytes : (alloc.vec.Vec.deref (rootVec (seedHash (sliceBytes seed hseed) slot.val))).val.length = 32 := size
  rw [hashed]
  generalize seedHash (sliceBytes seed hseed) slot.val = r at bytes
  have root_ := rootVec_bytes r bytes
  cases f with
  | fulu =>
    have off : gloas = false := by rw [named]; rfl
    subst off
    have run := compute_proposer_index_corr setting v indices _ bytes given.few given.known
    rw [root_] at run
    simp only [Bool.false_eq_true, ↓reduceIte, computeSlotProposer,
      show ¬ Fork.glamsterdam ≤ Live.fulu.fork by decide]
    rcases run with ⟨a, b, run, value, j, rfl, same, -⟩ | ⟨a, err, run, value, e, rfl⟩
    · exact .inl ⟨_, b, by simp only [run, lh]; rfl, value, j, rfl, same⟩
    · exact .inr ⟨_, err, by simp only [run, lh]; rfl, value, e, rfl⟩
  | gloas =>
    have on : gloas = true := by rw [named]; rfl
    subst on
    have candidates : Candidates
        BeaconState.compute_proposer_indices.closure.closure.Insts.CoreOpsFunctionFnTupleUsizeResultU64BeaconStateError
        v.state v.abs indices true :=
      ⟨given.known, fun j mem => get_effective_balance_ok setting.h64 v j (given.known j mem), fun _ => given.few⟩
    have run := weighted_selection_proposers setting v candidates _ bytes 1#usize 1 rfl
    rw [root_] at run
    simp only [↓reduceIte, computeSlotProposer, show Fork.glamsterdam ≤ Live.gloas.fork by decide]
    refine Corr.bind run (fun a b h => ?_) (fun a h => ?_)
    · obtain ⟨l, rfl, same⟩ := h
      have len : l.val.length = 1 := by
        have := congrArg List.length same
        simpa using this
      obtain ⟨j, one⟩ := List.length_eq_one_iff.mp len
      have first : b[0] = index j := by
        have entry : b.toList[0]? = some (index j) := by rw [← same, one]; rfl
        obtain ⟨h, value⟩ := List.getElem?_eq_some_iff.mp entry
        exact value
      have here : (alloc.vec.Vec.deref l).val.head? = some j := by simp [alloc.vec.Vec.deref, one]
      simp only [lh, core.slice.Slice.first, here, core.option.OptionShared0T.copied]
      exact .inl ⟨_, b[0], rfl, rfl, j, rfl, first.symm⟩
    · obtain ⟨e, rfl⟩ := h
      simp only [lh]
      exact ⟨_, rfl, e, rfl⟩

theorem mapM_same {α β ε : Type} (xs : List α) (g h : α → Except ε β) (same : ∀ x ∈ xs, g x = h x) :
    xs.mapM g = xs.mapM h := by
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    rw [List.mapM_cons, List.mapM_cons, same x List.mem_cons_self, ih fun y mem => same y (List.mem_cons_of_mem _ mem)]

theorem lift_bind {α β : Type} (a : α) (g : α → Except AccessorError β) : (liftArith (.ok a) >>= g) = g a := rfl

/-- The spec draws for each offset. The offsets give the slots of the epoch. -/
theorem computeProposerIndices_toList (v : View f) (epoch : types.core.slot_epoch.Epoch) (seed : Bytes32)
    (indices : Array ValidatorIndex) (small : epoch.val * 32 + 32 ≤ 2 ^ 64) :
    (computeProposerIndices v.abs (u64 epoch) seed indices).map Vector.toList =
      ((List.range' 0 32).map (slotAt epoch)).mapM fun slot =>
        computeSlotProposer v.abs indices (proposerSlotSeed seed (u64 slot)) := by
  have size : UInt64.toNat Preset.mainnet.SLOTS_PER_EPOCH = 32 := rfl
  have start : computeStartSlotAtEpoch Preset.mainnet (u64 epoch) = .ok (u64 epoch * Preset.mainnet.SLOTS_PER_EPOCH) := by
    simp only [computeStartSlotAtEpoch, mulChecked]
    exact ite_eq_left (by rw [size, u64_toNat]; omega)
  have first : (u64 epoch * Preset.mainnet.SLOTS_PER_EPOCH).toNat = epoch.val * 32 := by
    rw [UInt64.toNat_mul, size, u64_toNat, Nat.mod_eq_of_lt (by omega)]
  unfold computeProposerIndices
  rw [start, lift_bind]
  refine (vector_mapM_toList _ _).trans ?_
  rw [List.mapM_map, Vector.toList_range, List.range_eq_range']
  refine mapM_same _ _ _ fun k mem => ?_
  have low : k < 32 := by
    have := (List.mem_range'_1.mp mem).2
    simpa [size] using this
  have sum : addChecked (u64 epoch * Preset.mainnet.SLOTS_PER_EPOCH) k.toUInt64 = .ok (u64 (slotAt epoch k)) := by
    have small' : k.toUInt64.toNat = k := by
      show (UInt64.ofNat k).toNat = k
      rw [UInt64.toNat_ofNat', Nat.mod_eq_of_lt (by omega)]
    simp only [addChecked, first, small']
    refine (ite_eq_left (by omega)).trans (congrArg Except.ok (UInt64.toNat_inj.mp ?_))
    rw [UInt64.toNat_add, first, small', slotAt_toNat (by omega), Nat.mod_eq_of_lt (by omega)]
  simp only [sum]
  exact lift_bind _ fun slot => computeSlotProposer v.abs indices (proposerSlotSeed seed slot)

/-- The proposers of all slots of an epoch. -/
theorem slot_proposers_corr (setting : Setting spec config) (v : View f) (seed : Slice U8)
    (hseed : seed.val.length = 32) (indices : Slice Usize) (given : ProposerCandidates v indices)
    (gloas : Bool) (named : gloas = decide (f = .gloas)) (epoch : types.core.slot_epoch.Epoch)
    (small : epoch.val * 32 + 32 ≤ 2 ^ 64) :
    Corr (core.iter.traits.iterator.Iterator.collect.default
        (core.iter.adapters.map.Map.Insts.CoreIterTraitsIteratorIterator
          types.core.slot_epoch.SlotIter.Insts.CoreIterTraitsIteratorIteratorSlot
          BeaconState.compute_proposer_indices.closure.Insts.CoreOpsFunctionFnMutTupleSlotResultUsizeBeaconStateError)
        (core.result.Result.Insts.CoreIterTraitsCollectFromIteratorResult BeaconStateError
          (core.iter.traits.collect.FromIteratorVec Usize))
        ⟨{ current_iteration := 0#u64, epoch := epoch, slots_per_epoch := 32#u64 },
          (seed, gloas, v.state, indices, spec)⟩)
      (computeProposerIndices v.abs (u64 epoch) (sliceBytes seed hseed) (indices.val.map index).toArray)
      (fun r p => ∃ l, r = .Ok l ∧ l.val.map index = p.toList) (fun r => ∃ e, r = .Err e) := by
  have items := slot_iter_yields epoch small 32 0#u64 rfl
  have run := collect_results_corr items (by simp; scalar_tac)
    BeaconState.compute_proposer_indices.closure.Insts.CoreOpsFunctionFnMutTupleSlotResultUsizeBeaconStateError
    (seed, gloas, v.state, indices, spec) _ (fun j s => index j = s)
    (fun slot _ => slot_proposer_corr setting v seed hseed indices given gloas named slot)
  have whole := computeProposerIndices_toList v epoch (sliceBytes seed hseed) (indices.val.map index).toArray small
  rw [show (0#u64).val = 0 from rfl, ← whole] at run
  cases value : computeProposerIndices v.abs (u64 epoch) (sliceBytes seed hseed) (indices.val.map index).toArray with
  | error err =>
    rw [value] at run
    obtain ⟨r, run, stopped⟩ := run.of_spec_error rfl
    exact .inr ⟨r, err, run, rfl, stopped⟩
  | ok p =>
    rw [value] at run
    obtain ⟨r, run, l, rfl, all⟩ := run.of_spec_ok rfl
    refine .inl ⟨_, p, run, rfl, l, rfl, ?_⟩
    exact List.forall₂_eq_eq_eq ▸ (List.forall₂_map_left_iff.mpr all)

end LeanLh.Refines.Selection
