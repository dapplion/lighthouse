module

public import LeanLh.Refines.EpochRest.Resets
public import LeanLh.Refines.EpochRest.Rotation
public import LeanLh.Refines.EpochRest.DrawsSwap
public import LeanLh.Refines.Selection.SyncCommittee
public import LeanLh.Refines.Slots.Moved

/-!
# The steps after the single pass, one after the other

The votes on the deposit contract, the slashings, the mix of the next epoch, the history, the participation and the sync
committees. Only the last one can fail. `Rest` says what they keep.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open lean_entry.state_processing.per_epoch_processing
open lean_entry.state_processing.per_epoch_processing.resets
open lean_entry.state_processing.per_epoch_processing.altair.participation_flag_updates
open lean_entry.state_processing.per_epoch_processing.altair.sync_committee_updates
open lean_entry.state_processing.per_epoch_processing.capella.historical_summaries_update

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace EpochRest

/-- `y` is `w` after the resets: the validators and the caches are the same, one mix is new, and the flags moved to the
previous epoch. -/
structure Rest (w y : View f) : Prop where
  slot : y.slot = w.slot
  header : y.latest_block_header = w.latest_block_header
  validators : y.validators = w.validators
  caches : SameCaches w y
  mixes : MixesKeptBut (getCurrentEpoch w.abs + 1) w.abs y.abs
  previous : y.previous_epoch_participation = w.current_epoch_participation
  current : y.current_epoch_participation = fresh w
  bits : BitsShaped w → BitsShaped y

/-- The state after the resets. -/
def cleared (w : View f) (votes : type_of% w.eth1_data_votes) (slashings : type_of% w.slashings)
    (mix : alloy_primitives.bits.fixed.FixedBytes 32#usize) (summaries : type_of% w.historical_summaries) : View f :=
  rotated { ({ w with eth1_data_votes := votes, slashings := slashings } : View f).withMix
    ((getCurrentEpoch w.abs).toNat + 1) mix with historical_summaries := summaries }

theorem withMix_kept (w : View f) (mix : alloy_primitives.bits.fixed.FixedBytes 32#usize) :
    MixesKeptBut (getCurrentEpoch w.abs + 1) w.abs (w.withMix ((getCurrentEpoch w.abs).toNat + 1) mix).abs := by
  intro epoch apart
  have write := (withMix_abs w (getCurrentEpoch w.abs + 1) mix).1
  rw [next_toNat] at write
  have plain := writeCircularRooted_elements w.abs.randaoMixes (getCurrentEpoch w.abs + 1) (root mix)
  rw [write] at plain
  exact readCircular_writeCircular_of_ne plain.symm (Ne.symm apart)

theorem cleared_rest (w : View f) (votes slashings mix summaries) : Rest w (cleared w votes slashings mix summaries) where
  slot := rfl
  header := rfl
  validators := rfl
  caches := ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩
  mixes := by
    have kept := withMix_kept w mix
    cases f <;> exact kept
  previous := rfl
  current := rfl
  bits := fun h => by cases f <;> exact ⟨h.justification, h.availability⟩

theorem act_votes (before : f.fork < .hegota) (s : State f) : act config .eth1Reset s = processEth1DataReset before s :=
  dite_eq_left (c := f.fork < .hegota) before

theorem act_slashings (s : State f) : act config .slashingsReset s = processSlashingsReset s := rfl

theorem act_mixes (s : State f) : act config .randaoReset s = processRandaoMixesReset s := rfl

theorem act_history (s : State f) : act config .history s = processHistoricalSummariesUpdate s (shapella_le f) :=
  dite_eq_left (c := .shapella ≤ f.fork) (shapella_le f)

theorem act_participation (v : View f) : act config .participation v.abs = .ok (rotated v).abs :=
  (dite_eq_left (c := .altair ≤ f.fork) (altair_le f)).trans (congrArg Except.ok (rotated_abs v (altair_le f)))

theorem act_sync (s : State f) : act config .syncCommittees s = processSyncCommitteeUpdates s (altair_le f) :=
  dite_eq_left (c := .altair ≤ f.fork) (altair_le f)

theorem run_step {stage : EpochStage} {list : List EpochStage} {s t : State f} (step : act config stage s = .ok t) :
    SinglePass.runStages config (stage :: list) s = SinglePass.runStages config list t := by
  rw [SinglePass.runStages, run_cons]
  exact congrArg (· >>= _) step

/-- The resets of the code, and the steps of the spec up to the sync committees. -/
theorem resets_ok (setting : Setting spec config) (w : View f) (last : LastSlot w.abs) (early : w.slot.val + 8192 < 2 ^ 64)
    (room : (w.abs.historicalSummaries (shapella_le f)).data.size < 16777216) :
    ∃ a b c d y : View f,
      process_eth1_data_reset w.state = ok (.Ok (), a.state) ∧
      process_slashings_reset a.state = ok (.Ok (), b.state) ∧
      process_randao_mixes_reset b.state = ok (.Ok (), c.state) ∧
      process_historical_summaries_update c.state = ok (.Ok (), d.state) ∧
      process_participation_flag_updates d.state = ok (.Ok (), y.state) ∧
      Rest w y ∧ SinglePass.runStages config lateStages w.abs = act config .syncCommittees y.abs := by
  have before : f.fork < .hegota := by cases f <;> decide
  obtain ⟨votes, runA, specA⟩ := process_eth1_data_reset_ok w last early before
  obtain ⟨slashings, runB, specB⟩ := process_slashings_reset_ok setting { w with eth1_data_votes := votes }
  obtain ⟨mix, runC, specC⟩ := process_randao_mixes_reset_ok setting
    { w with eth1_data_votes := votes, slashings := slashings }
  have epoch : getCurrentEpoch ({ w with eth1_data_votes := votes, slashings := slashings } : View f).abs =
      getCurrentEpoch w.abs := by simp only [getCurrentEpoch, View.abs_slot]
  rw [epoch] at runC specC
  obtain ⟨summaries, runD, specD⟩ := process_historical_summaries_update_ok setting
    (({ w with eth1_data_votes := votes, slashings := slashings } : View f).withMix
      ((getCurrentEpoch w.abs).toNat + 1) mix) (shapella_le f) (by cases f <;> exact room)
  refine ⟨_, _, _, _, cleared w votes slashings mix summaries, runA, runB, runC, runD,
    process_participation_flag_updates_eq _, cleared_rest .., ?_⟩
  have one := (act_votes (config := config) before w.abs).trans specA
  have four := (act_history (config := config) _).trans specD
  have two := (act_slashings (config := config) _).trans specB
  have three := (act_mixes (config := config) _).trans specC
  exact (run_step one).trans ((run_step two).trans ((run_step three).trans ((run_step four).trans
    ((run_step (act_participation _)).trans (run_one ..)))))

/-- A sync committee step keeps all that the caches read. -/
theorem Rest.sync {w y z : View f} (rest : Rest w y)
    (step : ∃ current next, z = { y with current_sync_committee := current, next_sync_committee := next }) : Rest w z := by
  obtain ⟨current, next, rfl⟩ := step
  exact {
    slot := rest.slot
    header := rest.header
    validators := rest.validators
    caches := ⟨rest.caches.total, rest.caches.committees, rest.caches.progressive, rest.caches.pubkeys, rest.caches.exits,
      rest.caches.slashed, rest.caches.epoch⟩
    mixes := by have := rest.mixes; cases f <;> exact this
    previous := rest.previous
    current := rest.current
    bits := fun h => by have := rest.bits h; cases f <;> exact ⟨this.justification, this.availability⟩ }

end EpochRest

end LeanLh.Refines
