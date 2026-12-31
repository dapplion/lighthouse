module

public import LeanLh.Refines.Payload.Defs
public import LeanLh.Refines.Committees.Circular

/-!
# The limit on the blobs of a block

Lighthouse takes the first entry that has started from a list with the latest entry first. The spec takes
the latest entry that has started.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs lean_entry
open Committees (vec_deref_val)

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem next_inside {T : Type} (s : Slice T) (i : Nat) (inside : i < s.val.length) :
    core.slice.iter.IteratorSliceIter.next ⟨s, i⟩ = ok (some s.val[i], ⟨s, i + 1⟩) := by
  have : i < s.len.val := by rw [Slice.len_val]; exact inside
  simp only [core.slice.iter.IteratorSliceIter.next, this, ↓reduceDIte]; rfl

theorem next_over {T : Type} (s : Slice T) (i : Nat) (over : s.val.length ≤ i) :
    core.slice.iter.IteratorSliceIter.next ⟨s, i⟩ = ok (none, ⟨s, i⟩) := by
  have : ¬ i < s.len.val := by rw [Slice.len_val]; exact Nat.not_lt.mpr over
  simp only [core.slice.iter.IteratorSliceIter.next, this, ↓reduceDIte]

/-- A search in a slice with a test that does not fail is the search in the list. -/
theorem slice_find {T P : Type} (test : T → Bool) (call : P → T → Result (Bool × P)) (p : P)
    (pure : ∀ x, call p x = ok (test x, p)) (s : Slice T) (i : Nat) :
    ∃ rest, Model.find core.slice.iter.IteratorSliceIter.next call ⟨s, i⟩ p =
      ok ((s.val.drop i).find? test, rest) := by
  generalize size : s.val.length - i = n
  induction n generalizing i with
  | zero =>
    refine ⟨⟨s, i⟩, ?_⟩
    rw [List.drop_eq_nil_of_le (by omega), Model.find, next_over s i (by omega), bind_ok]
    rfl
  | succ n ih =>
    have inside : i < s.val.length := by omega
    obtain ⟨rest, run⟩ := ih (i + 1) (by omega)
    rw [Model.find, List.drop_eq_getElem_cons inside, next_inside s i inside, bind_ok, List.find?_cons]
    simp only [pure, bind_ok, uncurry_apply_pair]
    cases found : test s.val[i] with
    | true => exact ⟨_, by simp only [found, ↓reduceIte]; rfl⟩
    | false => exact ⟨rest, by simp only [found, Bool.false_eq_true, ↓reduceIte, run]⟩

/-- The first entry of the list that has started. -/
theorem entry_for_epoch_eq (schedule : types.core.chain_spec.EpochSchedule types.core.chain_spec.BlobParameters)
    (epoch : types.core.slot_epoch.Epoch) :
    types.core.chain_spec.EpochSchedule.entry_for_epoch
        types.core.chain_spec.BlobParameters.Insts.TypesCoreChain_specScheduleEntry schedule epoch =
      ok (schedule.schedule.val.find? fun entry => decide (u64 entry.epoch ≤ u64 epoch)) := by
  obtain ⟨rest, run⟩ := slice_find (fun entry => decide (u64 entry.epoch ≤ u64 epoch))
    (types.core.chain_spec.EpochSchedule.entry_for_epoch.closure.Insts.CoreOpsFunctionFnMutTupleTBool.call_mut
      types.core.chain_spec.BlobParameters.Insts.TypesCoreChain_specScheduleEntry) epoch
    (fun entry => by
      simp only [types.core.chain_spec.EpochSchedule.entry_for_epoch.closure.Insts.CoreOpsFunctionFnMutTupleTBool.call_mut,
        types.core.chain_spec.BlobParameters.Insts.TypesCoreChain_specScheduleEntry.epoch, lh, ge_iff_le])
    (alloc.vec.Vec.deref schedule.schedule) 0
  simp only [types.core.chain_spec.EpochSchedule.entry_for_epoch, core.slice.Slice.iter, bind_ok,
    core.slice.iter.Iter.Insts.CoreIterTraitsIteratorIterator.find]
  simp only [run, bind_ok, uncurry_apply_pair, List.drop_zero, vec_deref_val]

/-- The limit of the entry that has started, if there is one. -/
theorem max_blobs_for_epoch_eq (schedule : types.core.chain_spec.EpochSchedule types.core.chain_spec.BlobParameters)
    (epoch : types.core.slot_epoch.Epoch) :
    types.core.chain_spec.EpochScheduleBlobParameters.max_blobs_for_epoch schedule epoch =
      ok ((schedule.schedule.val.find? fun entry => decide (u64 entry.epoch ≤ u64 epoch)).map
        (·.max_blobs_per_block)) := by
  simp only [types.core.chain_spec.EpochScheduleBlobParameters.max_blobs_for_epoch, entry_for_epoch_eq, bind_ok,
    core.option.Option.map]
  cases schedule.schedule.val.find? _ with
  | none => rfl
  | some entry =>
    simp only [types.core.chain_spec.EpochScheduleBlobParameters.max_blobs_for_epoch.closure.Insts.CoreOpsFunctionFnOnceTupleBlobParametersU64.call_once,
      bind_tc_ok, Option.map_some]

/-- An epoch that is not the last of 64 bits is after a fork only when Lighthouse has an epoch for the fork. -/
theorem fork_started {fork : Option types.core.slot_epoch.Epoch} {epoch : types.core.slot_epoch.Epoch}
    (known : epoch.val < 2 ^ 64 - 1) (started : forkEpoch fork ≤ u64 epoch) :
    ∃ e, fork = some e ∧ u64 e ≤ u64 epoch := by
  cases fork with
  | some e => exact ⟨e, rfl, started⟩
  | none =>
    have : FAR_FUTURE_EPOCH.toNat ≤ epoch.val := started
    simp [FAR_FUTURE_EPOCH] at this
    omega

theorem max_blobs_per_block_ok (setting : Setting spec config) (epoch : types.core.slot_epoch.Epoch)
    (known : epoch.val < 2 ^ 64 - 1) (blobs : BlobsFit config (u64 epoch)) :
    ∃ most, types.core.chain_spec.ChainSpec.impl.max_blobs_per_block spec epoch = ok most ∧
      (config.getBlobParameters (u64 epoch)).maxBlobsPerBlock = u64 most := by
  obtain ⟨fulu, present, started⟩ := fork_started known (setting.fits.fulu_fork_epoch ▸ blobs.started)
  have distinct := ((Config.blobScheduleValid_iff _).mp blobs.valid).1
  have perm := setting.fits.blob_schedule
  have order := setting.fits.blob_order
  refine ⟨core.option.Option.unwrap_or ((spec.blob_schedule.schedule.val.find? fun entry =>
    decide (u64 entry.epoch ≤ u64 epoch)).map (·.max_blobs_per_block)) spec.max_blobs_per_block_electra, ?_, ?_⟩
  · simp only [types.core.chain_spec.ChainSpec.impl.max_blobs_per_block, present, lh, ge_iff_le, started,
      decide_true, ↓reduceIte, max_blobs_for_epoch_eq]
  · have entries : ∀ entry : BlobScheduleEntry, entry ∈ config.BLOB_SCHEDULE ↔
        ∃ e ∈ spec.blob_schedule.schedule.val, u64 e.epoch = entry.EPOCH ∧
          u64 e.max_blobs_per_block = entry.MAX_BLOBS_PER_BLOCK := by
      intro entry
      have := perm.mem_iff (a := (entry.EPOCH, entry.MAX_BLOBS_PER_BLOCK))
      simp only [List.mem_map, Prod.mk.injEq] at this
      rw [this]
      constructor
      · exact fun member => ⟨entry, member, rfl, rfl⟩
      · rintro ⟨other, member, e1, e2⟩
        obtain rfl : other = entry := by cases other; cases entry; simp_all
        exact member
    cases found : spec.blob_schedule.schedule.val.find? fun entry => decide (u64 entry.epoch ≤ u64 epoch) with
    | none =>
      have early := List.find?_eq_none.mp found
      rcases Config.getBlobParameters_spec (config := config) (u64 epoch) with ⟨entry, member, start, -⟩ | ⟨-, value⟩
      · obtain ⟨e, inside, same, -⟩ := (entries entry).mp member
        exact absurd (decide_eq_true (same ▸ start)) (early e inside)
      · rw [value]; exact setting.fits.max_blobs_per_block_electra.symm
    | some first =>
      obtain ⟨start, before, after, split, earlier⟩ := List.find?_eq_some_iff_append.mp found
      have start : u64 first.epoch ≤ u64 epoch := of_decide_eq_true start
      have member : first ∈ spec.blob_schedule.schedule.val := by rw [split]; simp
      have inside : (⟨u64 first.epoch, u64 first.max_blobs_per_block⟩ : BlobScheduleEntry) ∈ config.BLOB_SCHEDULE :=
        (entries _).mpr ⟨first, member, rfl, rfl⟩
      rcases Config.getBlobParameters_spec (config := config) (u64 epoch) with
        ⟨entry, there, start', value, latest⟩ | ⟨early, -⟩
      · obtain ⟨e, eInside, same, -⟩ := (entries entry).mp there
        have up : u64 first.epoch ≤ entry.EPOCH := latest _ inside start
        have down : entry.EPOCH ≤ u64 first.epoch := by
          rw [← same]
          rw [split] at eInside order
          rcases List.mem_append.mp eInside with early | rest
          · have := earlier e early
            simp only [Bool.not_eq_true', decide_eq_false_iff_not] at this
            exact absurd (same ▸ start') this
          · rcases List.mem_cons.mp rest with rfl | later
            · exact UInt64.le_refl _
            · exact (List.pairwise_cons.mp (List.pairwise_append.mp order).2.1).1 e later
        have equal : entry = ⟨u64 first.epoch, u64 first.max_blobs_per_block⟩ :=
          List.inj_on_of_nodup_map distinct there inside (UInt64.le_antisymm down up)
        rw [value, equal]; rfl
      · exact absurd start (UInt64.not_le.mpr (early _ inside))

/-- The limit of the current epoch of a state from Fulu. -/
theorem max_blobs_now {f : Live} (setting : Setting spec config) (v : View f)
    (blobs : BlobsFit config (getCurrentEpoch v.abs)) :
    ∃ most, types.core.chain_spec.ChainSpec.impl.max_blobs_per_block spec v.currentEpoch = ok most ∧
      (config.getBlobParameters (getCurrentEpoch v.abs)).maxBlobsPerBlock = u64 most := by
  have low := getCurrentEpoch_lt v.abs
  exact max_blobs_per_block_ok setting v.currentEpoch (by simp only [View.currentEpoch, toU64_val]; omega) blobs

end LeanLh.Refines
