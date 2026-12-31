module

public import LeanLh.Refines.Slots.ForkName
public import EthLib.Consensus.Proofs.Transition.ForkBoundary

/-!
# The fork epochs at the first slot of an epoch

The state before was on the schedule. So the only upgrade that can be due is the one to Gloas.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The test of a fork epoch in the code. -/
theorem fork_epoch_test {first : Option types.core.slot_epoch.Epoch} {start : Consensus.Epoch}
    (fits : forkEpoch first = start) {epoch : types.core.slot_epoch.Epoch} (known : epoch.val < 2 ^ 64 - 1) :
    core.option.Option.Insts.CoreCmpPartialEqOption.eq types.core.slot_epoch.Epoch.Insts.CoreCmpPartialEqEpoch
      first (some epoch) = ok (decide (start = u64 epoch)) := by
  subst fits
  cases first with
  | none =>
    have late : ¬ (FAR_FUTURE_EPOCH = u64 epoch) := by
      rw [← UInt64.toNat_inj]
      show ¬ (2 ^ 64 - 1 = epoch.val)
      omega
    simp only [core.option.Option.Insts.CoreCmpPartialEqOption.eq, forkEpoch, late, decide_false]
  | some first => simp only [core.option.Option.Insts.CoreCmpPartialEqOption.eq, forkEpoch, lh]; rfl

/-- The first slot of an epoch, after a state on the schedule. -/
structure Turn (config : Config) (f : Live) (epoch : Consensus.Epoch) : Prop where
  altair : config.ALTAIR_FORK_EPOCH ≠ epoch
  bellatrix : config.BELLATRIX_FORK_EPOCH ≠ epoch
  capella : config.CAPELLA_FORK_EPOCH ≠ epoch
  deneb : config.DENEB_FORK_EPOCH ≠ epoch
  electra : config.ELECTRA_FORK_EPOCH ≠ epoch
  fulu : config.FULU_FORK_EPOCH ≠ epoch
  gloas : f = .gloas → config.GLOAS_FORK_EPOCH ≠ epoch
  heze : config.HEZE_FORK_EPOCH ≠ epoch

theorem OnSchedule.turn {t : BeaconState Preset.mainnet f.fork} (h : OnSchedule config t) (last : LastSlot t)
    {epoch : Consensus.Epoch} (next : epoch.toNat = (t.slot.toNat + 1) / 32) : Turn config f epoch := by
  have now := h.now
  have current : (getCurrentEpoch t).toNat = t.slot.toNat / 32 := getCurrentEpoch_toNat t
  have boundary : (t.slot.toNat + 1) % 32 = 0 := last
  have before : (getCurrentEpoch t).toNat + 1 = epoch.toNat := by omega
  have heze := h.heze
  obtain ⟨a, b, c, d, e, g, i⟩ := h.ordered
  obtain ⟨first, scheduled, started⟩ := Config.activationEpoch_forkAtEpoch (config := config) (getCurrentEpoch t)
  rw [now] at scheduled
  simp only [UInt64.le_iff_toNat_le] at a b c d e g i started
  have fulu : config.FULU_FORK_EPOCH.toNat < epoch.toNat := by
    cases f <;> (cases Option.some.inj scheduled; omega)
  refine ⟨?_, ?_, ?_, ?_, ?_, ?_, ?_, ?_⟩
  all_goals first
    | (intro same; subst same; omega)
    | (rintro rfl same; cases Option.some.inj scheduled; subst same; omega)

/-- No upgrade of a Gloas state is due before Heze. -/
theorem gloas_not_due {t : BeaconState Preset.mainnet .glamsterdam}
    (heze : config.HEZE_FORK_EPOCH ≠ computeEpochAtSlot Preset.mainnet t.slot) :
    processUpgrades config .bls ⟨.glamsterdam, t⟩ = .ok ⟨.glamsterdam, t⟩ := by
  refine processUpgrades_of_not_due ?_
  simp only [upgradeDue, Config.nextConsensusFork, Option.any_some, beq_eq_false_iff_ne.mpr (Ne.symm heze), Bool.and_false]

/-- At the first slot of an epoch, the upgrade of a Fulu state is due when Gloas starts there. -/
theorem fulu_due {t : BeaconState Preset.mainnet .fusaka} (first : t.slot % Preset.mainnet.SLOTS_PER_EPOCH = 0) :
    upgradeDue config ⟨.fusaka, t⟩ =
      decide (config.GLOAS_FORK_EPOCH = computeEpochAtSlot Preset.mainnet t.slot) := by
  simp only [upgradeDue, Config.nextConsensusFork, Option.any_some, first, beq_self_eq_true, Bool.true_and]
  exact Bool.eq_iff_iff.mpr (by simp only [beq_iff_eq, decide_eq_true_eq]; exact eq_comm)

end LeanLh.Refines
