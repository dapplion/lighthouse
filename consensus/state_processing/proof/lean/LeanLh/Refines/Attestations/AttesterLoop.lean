module

public import LeanLh.Refines.Attestations.WeightFold

/-!
# The loop over the attesters

`fulu_attester_loop`: the state after the loop has the flags of the spec, and the numerator is that of the spec. The lemmas
before it are for both forks.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Withdrawals LeanLh.Refines.Operations
open types.state.beacon_state types.state.progressive_balances_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Attestations

/-! ## One attester -/

/-- The attesters are active validators, and none is there twice. -/
structure AttestersOk (v : View f) (e : types.core.slot_epoch.Epoch) (ids : List U64) : Prop where
  distinct : (ids.map u64).Nodup
  attester : ∀ a ∈ ids, ∃ x, Attester v e (UScalar.cast .Usize a) x

theorem Attester.congr {v w : View f} {e i x} (h : Attester v e i x) (same : w.validators = v.validators) : Attester w e i x :=
  ⟨by have := h.here; rw [View.abs_validators] at this ⊢; rw [same]; exact this, h.active⟩

theorem index_cast (setting : Setting spec config) (a : U64) : index (UScalar.cast .Usize a) = u64 a := by
  apply UInt64.toNat_inj.mp
  rw [index_toNat setting.h64, Hashing.cast_usize_val setting.h64, u64_toNat]

theorem Flagging.flags_length {v : View f} {e current} (h : Flagging config v e current) :
    (v.flagsOf current).vals.length = v.abs.validators.data.size := by
  have shaped := h.ready.shaped
  cases current with
  | true => rw [← shaped.current, View.abs_current_epoch_participation_data]; simp [View.flagsOf]
  | false => rw [← shaped.previous, View.abs_previous_epoch_participation_data]; simp [View.flagsOf]

/-- What the code reads for an attester before its flags. -/
theorem attester_start {v : View f} {e current} (h : Flagging config v e current) {i : Usize} {x : Validator}
    (a : Attester v e i x) :
    ∃ raw b, AttesterStart config v e current i x raw b ∧
      types.state.epoch_cache.EpochCache.get_effective_balance v.epoch_cache i = ok (.Ok b) ∧
      types.state.slashings_cache.SlashingsCache.is_slashed v.slashings_cache i = ok x.slashed := by
  obtain ⟨b, read, balance⟩ := effective_balance_ok h.ready.caches.epoch (h.joined a)
  have inside : i.val < (v.flagsOf current).vals.length := by
    rw [h.flags_length]
    exact (Array.getElem?_eq_some_iff.mp a.here).1
  exact ⟨_, b, ⟨h, a, List.getElem?_eq_getElem inside, balance⟩, read, is_slashed_ok h.ready.caches h.ready.ready.slashings a.here⟩

theorem addFlagReward_congr {preset : Preset} {fork : Fork} {s t : BeaconState preset fork} (same : s.validators = t.validators) :
    addFlagReward s = addFlagReward t := by
  funext total earned index step flag
  simp only [addFlagReward, getBaseReward, getValidator, same]

theorem addAttesterFlags_congr {preset : Preset} {fork : Fork} {s t : BeaconState preset fork} (same : s.validators = t.validators) :
    addAttesterFlags s = addAttesterFlags t := by
  funext total earned step index
  simp only [addAttesterFlags, addFlagReward_congr same]

theorem participation_ext {preset : Preset} {fork : Fork} {p q : EpochParticipation preset fork} (h : p.data = q.data) : p = q := by
  cases p; cases q; cases h; rfl

/-- The flags of the view at an attester. -/
theorem flags_at (setting : Setting spec config) (v : View f) (current : Bool) {a : U64}
    {raw : types.attestation.participation_flags.ParticipationFlags}
    (flagged : (v.flagsOf current).vals[(UScalar.cast .Usize a : Usize).val]? = some raw) :
    (participationFor v.abs f.altair current).data[(u64 a).toNat]? = some (participation raw) := by
  rw [View.flagsOf_abs, List.getElem?_toArray, List.getElem?_map, u64_toNat, ← Hashing.cast_usize_val setting.h64 a, flagged]
  rfl

theorem attester_flags_ok (setting : Setting spec config) (v : View f) (current : Bool) {total : Gwei} {earned : List UInt64} {n n' : Gwei}
    {a : U64} {raw raw' : types.attestation.participation_flags.ParticipationFlags} {flags : ParticipationFlags}
    (flagged : (v.flagsOf current).vals[(UScalar.cast .Usize a : Usize).val]? = some raw)
    (turns : (List.finRange PARTICIPATION_FLAG_WEIGHTS.length).foldlM (addFlagReward v.abs total earned (u64 a)) (participation raw, n) =
      .ok (flags, n')) (same : participation raw' = flags) (progressive) :
    addAttesterFlags v.abs total earned (participationFor v.abs f.altair current, n) (u64 a) =
      .ok (participationFor (v.withFlags (setAt (v.flagsOf current) (UScalar.cast .Usize a : Usize).val raw') progressive current).abs
        f.altair current, n') := by
  obtain ⟨inside, value⟩ := Array.getElem?_eq_some_iff.mp (flags_at setting v current flagged)
  simp only [addAttesterFlags, inside, ↓reduceDIte, value, turns, lh]
  refine congrArg (fun p => Except.ok (p, n')) (participation_ext ?_)
  refine Eq.trans ?_ (View.flagsOf_abs _ current).symm
  rw [View.withFlags_flagsOf, setAt_vals, List.map_set, same, Hashing.cast_usize_val setting.h64]
  apply Array.ext'
  simp only [Array.toList_set, View.flagsOf_abs, u64_toNat]

theorem attester_flags_error (setting : Setting spec config) (v : View f) (current : Bool) {total : Gwei} {earned : List UInt64} {n : Gwei}
    {a : U64} {raw : types.attestation.participation_flags.ParticipationFlags} {e : TransitionError}
    (flagged : (v.flagsOf current).vals[(UScalar.cast .Usize a : Usize).val]? = some raw)
    (turns : (List.finRange PARTICIPATION_FLAG_WEIGHTS.length).foldlM (addFlagReward v.abs total earned (u64 a)) (participation raw, n) =
      .error e) :
    addAttesterFlags v.abs total earned (participationFor v.abs f.altair current, n) (u64 a) = .error e := by
  obtain ⟨inside, value⟩ := Array.getElem?_eq_some_iff.mp (flags_at setting v current flagged)
  simp only [addAttesterFlags, inside, ↓reduceDIte, value, turns, lh]

/-! ## The loop at Fulu -/

open state_processing.per_block_processing.process_operations in
theorem fulu_attester_loop (setting : Setting spec config) {v : View f} {e : types.core.slot_epoch.Epoch} {current : Bool}
    (good : Flagging config v e current) {previous now : types.core.slot_epoch.Epoch}
    (hprevious : u64 previous = getPreviousEpoch v.abs) (hnow : u64 now = getCurrentEpoch v.abs)
    (c : types.attestation.checkpoint.Checkpoint) (target : c.epoch = e) {total : Gwei} (sum : getTotalActiveBalance v.abs = .ok total)
    (flags : smallvec.SmallVec (Std.Array Usize 3#usize) Usize) (ids : Slice U64) (attesters : AttestersOk v e ids.val) (numerator : U64) :
    Corr (altair_deneb.process_attestation_loop0 ⟨ids, 0⟩ v.state previous now c flags numerator)
      ((ids.val.map u64).foldlM (addAttesterFlags v.abs total (flags.vec.val.map index)) (participationFor v.abs f.altair current, u64 numerator))
      (fun r p => ∃ values progressive numerator', r = ((v.withFlags values progressive current).state, numerator', none) ∧
        Flagging config (v.withFlags values progressive current) e current ∧
        participationFor (v.withFlags values progressive current).abs f.altair current = p.1 ∧ u64 numerator' = p.2)
      (fun r => ∃ e, r.2.2 = some (.Err e)) := by
  unfold altair_deneb.process_attestation_loop0
  rw [List.foldlM_map]
  refine Corr.loop_foldlM
    (Rel := fun left s p => Yields (core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator U64) left s.1 ∧ (∀ a ∈ left, a ∈ ids.val) ∧
      s.2.2.1 = c ∧ ∃ values progressive, s.2.1 = (v.withFlags values progressive current).state ∧
        Flagging config (v.withFlags values progressive current) e current ∧
        participationFor (v.withFlags values progressive current).abs f.altair current = p.1 ∧ u64 s.2.2.2 = p.2) ?_ ?_ _ _ _
    ⟨slice_yields ids, fun _ h => h, rfl, v.flagsOf current, v.progressive_balances_cache, by rw [View.withFlags_self],
      by rw [View.withFlags_self]; exact good, by rw [View.withFlags_self], rfl⟩
  · rintro ⟨iter, state, c', numerator⟩ p ⟨⟨iter', next⟩, _, _, values, progressive, same, good, one, two⟩
    simp only at same
    subst same
    refine ⟨_, ?_, values, progressive, numerator, rfl, good, one, two⟩
    have next : core.slice.iter.IteratorSliceIter.next iter = ok (none, iter') := next
    simp only [altair_deneb.process_attestation_loop0.body, next, lh]
  · rintro a left ⟨iter, state, c', numerator⟩ ⟨p, n⟩ ⟨⟨iter', next, rest⟩, within, rfl, values, progressive, same, good, one, two⟩
    simp only at same one two next rest
    subst same one two
    have next : core.slice.iter.IteratorSliceIter.next iter = ok (some a, iter') := next
    obtain ⟨x, attester⟩ := attesters.attester a (within a List.mem_cons_self)
    have attester := attester.congr (View.withFlags_validators v values progressive current)
    generalize hw : v.withFlags values progressive current = w at good attester ⊢
    have validators : w.abs.validators = v.abs.validators := by rw [← hw, View.withFlags_abs_validators]
    obtain ⟨raw, b, start, balance, slashed⟩ := attester_start good attester
    have inner := fulu_flag_loop setting start (previous := previous) (now := now)
      (by rw [← hw, View.withFlags_previousEpoch]; exact hprevious) (by rw [← hw, View.withFlags_currentEpoch]; exact hnow) c' target
      (by rw [← hw, total_with_flags setting]; exact sum) flags numerator
    rw [index_cast setting] at inner
    rw [← addAttesterFlags_congr validators]
    simp only [altair_deneb.process_attestation_loop0.body, next, lh, balance, slashed, core.slice.Slice.iter,
      core.iter.traits.iterator.Iterator.enumerate.trait_default,
      core.iter.traits.iterator.Iterator.enumerate.default]
    rcases inner with ⟨r, ⟨flags', n'⟩, run, eth, state', numerator', new, rfl, raw', progressive', rfl, same, good', num, _⟩ | ⟨r, e', run, eth, err, stop⟩
    · rw [attester_flags_ok setting w current start.flagged eth same progressive']
      simp only [run, lh]
      rw [← hw, View.withFlags_flagsOf, View.withFlags_withFlags] at good' ⊢
      exact .both ⟨_, rfl, rest, fun a inside => within a (List.mem_cons_of_mem _ inside), rfl, _, _, rfl, good', rfl, num⟩
    · rw [attester_flags_error setting w current start.flagged eth]
      obtain ⟨state', c'', numerator', ret⟩ := r
      simp only at stop
      subst stop
      simp only [run, lh]
      exact .stop ⟨_, rfl, err, rfl⟩

end Attestations

end LeanLh.Refines
