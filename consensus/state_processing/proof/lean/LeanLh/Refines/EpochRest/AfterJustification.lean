module

public import LeanLh.Refines.EpochRest.Justification
public import LeanLh.Refines.EpochLoop.FromStart
import EthLib.Consensus.Proofs.Transition.Totality.Inactivity

/-!
# The state after justification and finalization

This step writes the three checkpoints and the bits. So the caches stay right, and all that the single pass needs still
holds. The step gives one fact more: the finalized epoch is at most the previous one.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open lean_entry.state_processing.per_epoch_processing.justification_and_finalization_state

variable {f : Live} {config : Config} {budget scoreBound : Nat}

namespace EpochRest

/-- The code writes the copy back to the state. -/
@[lh] theorem apply_changes_to_state_eq (s : JustificationAndFinalizationState) (v : View f) :
    JustificationAndFinalizationState.apply_changes_to_state s v.state = ok (written s v).state := by
  simp only [JustificationAndFinalizationState.apply_changes_to_state, lh]
  rfl

theorem written_caches {s : JustificationAndFinalizationState} {v : View f} (h : CachesOk v) : CachesOk (written s v) := by
  cases f <;> exact ⟨h.total, h.committees, h.progressive, h.pubkeys, h.exits, h.slashed, h.epoch⟩

theorem written_bits {s : JustificationAndFinalizationState} {v : View f} (h : BitsShaped v)
    (four : s.justification_bits.bits.length = 4) : BitsShaped (written s v) := by
  cases f <;> exact ⟨four, h.availability⟩

/-- What `SinglePass.Ready` asks does not read the checkpoints, but for the last fact. -/
theorem ready_written {t t' : BeaconState Preset.mainnet f.fork} (ready : SinglePass.Ready config budget scoreBound t)
    {previous current finalized bits} (same : t' = { t with
      previousJustifiedCheckpoint := previous, currentJustifiedCheckpoint := current,
      finalizedCheckpoint := finalized, justificationBits := bits })
    (settled : FinalizedSettled t') : SinglePass.Ready config budget scoreBound t' := by
  have active : ∀ relative, ActiveFits t' (epochOf t' relative) := by
    subst same
    intro relative
    have fits := ready.registry.active relative
    cases relative <;> exact ⟨fits.some, fits.few⟩
  subst same
  exact {
    registry := ⟨ready.registry.registry, fun relative => active relative, ready.registry.total⟩
    load := ready.load
    balances := ready.balances
    participation := ready.participation
    scores := ready.scores
    keys := ready.keys
    flags := ⟨ready.flags.1, ready.flags.2⟩
    ordered := ready.ordered
    finalized := settled
    early := ready.early
    capped := ready.capped
    summed := ready.summed
    funded := ready.funded
    based := ready.based
    scored := ready.scored
    scoreBound := ready.scoreBound
    slashedStarted := ready.slashedStarted
    queued := ready.queued
    slashed := ready.slashed
    consolidations := ready.consolidations
    payments := ready.payments
    supplied := ready.supplied }

end EpochRest

/-- What the single pass needs of the state holds after justification. -/
theorem EpochReady.singlePass {v : View f} (ready : EpochReady config budget scoreBound v)
    {s : JustificationAndFinalizationState}
    (step : processJustificationAndFinalization v.abs = .ok (EpochRest.written s v).abs) :
    SinglePass.Ready config budget scoreBound (EpochRest.written s v).abs := by
  obtain ⟨bound, start⟩ := ready.start
  have before : FinalizedSettled v.abs := UInt64.le_trans (UInt64.le_trans start.ordered.1 start.ordered.2) start.settled
  exact EpochRest.ready_written
    (.of_start start ready.registry ready.flags ready.early before ready.slashedStarted ready.queued ready.payments)
    (EpochRest.written_abs s v) (processJustificationAndFinalization_finalizedSettled start.ordered start.settled step)

end LeanLh.Refines
