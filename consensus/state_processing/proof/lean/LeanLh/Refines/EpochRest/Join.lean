module

public import LeanLh.Refines.EpochRest.Whole
public import LeanLh.Refines.EpochLoop.FromStart

/-!
# The epoch transition of Lighthouse is the one of the spec

The code does justification, the single pass, and then the resets. `epoch_order` moves the resets to their place in the
spec. The theorems here take the theorem of the single pass as `PassCorr`; the area `EpochLoop` proves it.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open lean_entry.state_processing.per_epoch_processing
open lean_entry.state_processing.per_epoch_processing.single_pass
open lean_entry.state_processing.per_epoch_processing.justification_and_finalization_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config} {budget scoreBound : Nat}

/-- The theorem of the single pass: `SinglePass.process_epoch_single_pass_corr`. -/
def PassCorr (spec : types.core.chain_spec.ChainSpec) (config : Config) (budget scoreBound : Nat) (f : Live) : Prop :=
  ∀ v : View f, CachesOk v → SinglePass.Ready config budget scoreBound v.abs → SinglePass.DrawReady config v →
    StepCorr (process_epoch_single_pass v.state spec SinglePass.allOn)
      (SinglePass.runStages config SinglePass.stages v.abs) (SinglePass.Done v)

/-- Two runs of the spec that accept the same states stand for each other. -/
theorem Corr.of_same {α β ε : Type} {x : Result α} {y y' : Except ε β} {Rel : α → β → Prop} {Stop : α → Prop}
    (h : Corr x y Rel Stop) (same : EpochRest.SameOk y' y) : Corr x y' Rel Stop := by
  rcases h with ⟨a, b, run, accept, rel⟩ | ⟨a, err, run, reject, stop⟩
  · exact .inl ⟨a, b, run, (same b).mpr accept, rel⟩
  · cases other : y' with
    | ok b => exact nomatch reject.symm.trans ((same b).mp other)
    | error e => exact .inr ⟨a, e, run, rfl, stop⟩

namespace EpochRest

theorem written_draw {s : JustificationAndFinalizationState} {u : View f} (h : SinglePass.DrawReady config u) :
    SinglePass.DrawReady config (written s u) := by
  have fresh : TotalFresh (written s u) := by
    rcases h.fresh with none_ | ⟨balance, built⟩
    · exact .inl none_
    · exact .inr ⟨balance, by rw [show (written s u).currentEpoch = u.currentEpoch by cases f <;> rfl]; exact built⟩
  cases f <;> exact ⟨h.started, h.lastSlot, h.few, h.slashings, h.progressive, fresh⟩

theorem written_keep {s : JustificationAndFinalizationState} {u w : View f} (h : EpochKeep (written s u) w) : EpochKeep u w := by
  cases f <;> exact ⟨h.caches, h.bits, h.slot, h.header, h.slashings, h.progressive, h.total, h.epoch⟩

end EpochRest

open EpochRest in
/-- `altair::process_epoch`, from the theorem of the single pass. -/
theorem altair_process_epoch_of_pass (setting : Setting spec config) (pass : PassCorr spec config budget scoreBound f)
    (v : View f) (caches : CachesOk v) (bits : BitsShaped v) (ready : EpochReady config budget scoreBound v) :
    StepCorr (altair.process_epoch v.state spec) (processEpoch config .bls v.abs) (fun _ w => EpochKeep v w) := by
  obtain ⟨a, b, c, d, e, u, runA, runB, runC, runD, runE, runU, prepared, cachesU, totalU, inner, builtU, epochU⟩ :=
    prepare_ok setting v caches ready
  have built : Built spec v u := ⟨a, b, c, d, e, runA, runB, runC, runD, runE, runU⟩
  have abs := prepared.abs
  have readyU : EpochReady config budget scoreBound u := prepared.ready ready fun inner' held => by
    obtain rfl := Option.some.inj (builtU.symm.trans held)
    exact epochU
  have bitsU := prepared.bits bits
  refine Corr.of_same ?_ (epoch_order v.abs)
  rw [← abs]
  obtain ⟨bound, start⟩ := readyU.start
  have early := readyU.slot_room
  have justification := process_justification_and_finalization_corr setting u cachesU bitsU.justification readyU.lastSlot
    (by omega) start.within start.shaped.participationMatches readyU.sum totalU builtU epochU
  rcases justification with ⟨_, t, justified, specJ, s, rfl, rfl, four⟩ | ⟨_, err, stopped, specJ, e, rfl⟩
  rotate_left
  · obtain ⟨e, t, run⟩ := code_justification built stopped
    rw [run, show act config .justification u.abs = _ from specJ]
    exact .stop ⟨e, rfl⟩
  rw [show act config .justification u.abs = _ from specJ]
  -- The single pass.
  have cachesP : CachesOk (written s u) := written_caches cachesU
  have drawU := SinglePass.DrawReady.of_epoch readyU (.inr totalU)
  have drawP : SinglePass.DrawReady config (written s u) := written_draw drawU
  have totalP : TotalBuilt (written s u) := by
    obtain ⟨balance, held⟩ := totalU
    exact ⟨balance, by rw [show (written s u).currentEpoch = u.currentEpoch by cases f <;> rfl]; exact held⟩
  obtain ⟨balance, reads, -⟩ := get_total_active_balance_ok setting (written s u) cachesP totalP
  have passed : Passed spec v (written s u) := ⟨u, s, balance, built, justified, rfl, reads⟩
  show StepCorr _ (SinglePass.runStages config SinglePass.stages (written s u).abs >>= SinglePass.runStages config lateStages) _
  rcases pass (written s u) cachesP (readyU.singlePass specJ) drawP with
    ⟨_, _, ran, specP, r, w, rfl, rfl, done⟩ | ⟨⟨_, t⟩, err, ran, specP, e, rfl⟩
  rotate_left
  · obtain ⟨e, t, run⟩ := code_pass passed ran
    rw [run, specP]
    exact .stop ⟨e, rfl⟩
  rw [specP]
  have through := stages_through specP
  have slotW : w.slot = u.slot := done.slot.trans (by cases f <;> rfl)
  have lastW : LastSlot w.abs := by
    have := readyU.lastSlot
    rwa [LastSlot, View.abs_slot, ← slotW, ← View.abs_slot] at this
  obtain ⟨a', b', c', d', y, runA', runB', runC', runD', runE', rest, specY⟩ := resets_ok (config := config) setting w lastW
    (by rw [slotW]; omega) (by rw [through.summaries]; have := start.history (shapella_le f); cases f <;> exact this)
  have cleared : Cleared w y := ⟨a', b', c', d', runA', runB', runC', runD', runE'⟩
  show StepCorr _ (SinglePass.runStages config lateStages w.abs) _
  rw [specY, act_sync]
  -- The sync committees.
  have few : (getActiveValidatorIndices y.abs (getCurrentEpoch y.abs + 1)).length ≤ 2 ^ 24 := by
    have fits := (readyU.singlePass specJ).registry.active .Next
    have epoch : getCurrentEpoch y.abs = getCurrentEpoch (written s u).abs := by
      rw [← SinglePass.step_epoch through.active]; simp only [getCurrentEpoch, View.abs_slot, rest.slot]
    have validators : y.abs.validators = w.abs.validators := by
      rw [View.abs_validators, View.abs_validators, rest.validators]
    have fromW := (ActiveKept.of_validators (congrArg (·.data) validators) (getCurrentEpoch y.abs + 1)).getActiveValidatorIndices_eq
      (UInt64.le_refl _)
    rw [fromW, epoch, through.active.2.getActiveValidatorIndices_eq (near_fixed _ (by rw [next_toNat]; omega))]
    exact fits.few
  rcases process_sync_committee_updates_corr setting y few (altair_le f) with
    ⟨_, _, ranS, specS, ⟨⟩, z, rfl, rfl, wrote⟩ | ⟨⟨_, t⟩, err, ranS, specS, e, rfl⟩
  rotate_left
  · obtain ⟨e, t, run⟩ := code_sync passed ran cleared ranS
    rw [run, specS]
    exact .stop ⟨e, rfl⟩
  rw [specS]
  -- The caches move on.
  have lastP : LastSlot (written s u).abs := by
    have := readyU.lastSlot
    rwa [LastSlot, View.abs_slot] at this ⊢
  have turn : TurnReady (written s u) w z r := ⟨cachesP, lastP, through, done, rest.sync wrote⟩
  obtain ⟨n, x, advance, same, keep, last⟩ := turn.run setting (written_bits bitsU four)
  obtain ⟨summary, run⟩ := code_end passed ran cleared ranS advance last
  rw [run]
  exact .both ⟨summary, x, rfl, same, prepared.keep (written_keep keep)⟩

/-- `per_epoch_processing::process_epoch`, from the theorem of the single pass. -/
theorem process_epoch_of_pass (setting : Setting spec config) (pass : PassCorr spec config budget scoreBound f)
    (v : View f) (caches : CachesOk v) (bits : BitsShaped v) (ready : EpochReady config budget scoreBound v) :
    StepCorr (process_epoch v.state spec) (processEpoch config .bls v.abs) (fun _ w => EpochKeep v w) := by
  have low := getCurrentEpoch_lt v.abs
  have near : getCurrentEpoch v.abs ≠ FAR_FUTURE_EPOCH := fun far => by
    rw [far] at low
    exact absurd low (by decide)
  have label := EpochRest.fork_name_ok setting v ready.scheduled near
  have run : process_epoch v.state spec = altair.process_epoch v.state spec := by
    simp only [process_epoch, label, core.result.Result.map_err, EpochRest.fork_name_unchecked_eq,
      EpochRest.altair_enabled_live, lh, ↓reduceIte]
  rw [run]
  exact altair_process_epoch_of_pass setting pass v caches bits ready

end LeanLh.Refines
