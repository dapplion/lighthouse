module

public import LeanLh.Refines.Selection.Defs
public import LeanLh.Refines.Epochs
public import LeanLh.Refines.Signatures.ForkAt
import all Aeneas.Std.Core.Cmp

/-!
# The order of the forks in the code
-/

@[expose] public section

namespace LeanLh.Refines.EpochRest

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs
open lean_entry
open lean_entry.types.fork.fork_name

local macro "forks" : tactic => `(tactic| (
  simp only [ForkName.altair_enabled, ForkName.electra_enabled, ForkName.gloas_enabled, ForkName.fulu_enabled,
    core.cmp.PartialOrd.ge.trait_default, core.cmp.PartialOrd.ge.default, core.cmp.PartialOrd.ge_body,
    ForkName.Insts.CoreCmpPartialOrdForkName, ForkName.Insts.CoreCmpPartialOrdForkName.partial_cmp,
    ForkName.Insts.CoreCmpOrd.cmp, bind_ok, bind_tc_ok]
  simp [ForkName.read_discriminant, core.cmp.impls.OrdIsize.cmp, compare_gt_iff_gt, compare_eq_iff_eq]))

theorem altair_enabled_live (f : Live) : ForkName.altair_enabled f.forkName = ok true := by cases f <;> forks
theorem electra_enabled_live (f : Live) : ForkName.electra_enabled f.forkName = ok true := by cases f <;> forks

theorem gloas_enabled_live (f : Live) : ForkName.gloas_enabled f.forkName = ok (decide (f = .gloas)) := by
  cases f <;> forks

theorem fork_name_unchecked_eq {f : Live} (v : View f) :
    types.state.beacon_state.BeaconState.fork_name_unchecked v.state = ok f.forkName := by cases f <;> rfl

/-- From the start of Fulu on, the maximum effective balance is the one of Electra. -/
theorem max_effective_balance_ok {spec : types.core.chain_spec.ChainSpec} {config : Config} (fits : SpecFits spec config)
    (f : Live) {epoch : types.core.slot_epoch.Epoch} (near : u64 epoch ≠ FAR_FUTURE_EPOCH) (started : f.start config ≤ u64 epoch) :
    ∃ called, types.core.chain_spec.ChainSpec.fork_name_at_epoch spec epoch = ok called ∧
      ForkName.Insts.CoreCmpPartialEqForkName.eq called .Base = ok false ∧
      types.core.chain_spec.ChainSpec.max_effective_balance_for_fork spec called = ok spec.max_effective_balance_electra := by
  obtain ⟨called, run, same, _⟩ := Signatures.fork_name_at_epoch_ok fits near
  refine ⟨called, run, ?_⟩
  have late : called = .Fulu ∨ called = .Gloas ∨ called = .Heze ∨ called = .Izar := by
    unfold Config.consensusForkAtEpoch at same
    cases f <;> simp only [Live.start] at started <;> simp only [started, ↓reduceIte] at same <;>
      (cases called <;> simp only [Signatures.forkOf, reduceCtorEq, or_false, or_true] at same ⊢ <;>
        (repeat' split at same) <;> cases same)
  have electra : ForkName.electra_enabled called = ok true := by rcases late with rfl | rfl | rfl | rfl <;> forks
  refine ⟨by rcases late with rfl | rfl | rfl | rfl <;>
    simp [ForkName.Insts.CoreCmpPartialEqForkName.eq, ForkName.read_discriminant], ?_⟩
  simp only [types.core.chain_spec.ChainSpec.max_effective_balance_for_fork, electra, bind_ok, ↓reduceIte]

/-- `BeaconState::fork_name` is `Ok` when the schedule has the fork of the state. -/
theorem fork_name_ok {spec : types.core.chain_spec.ChainSpec} {config : Config} (setting : Setting spec config) {f : Live} (v : View f)
    (now : config.consensusForkAtEpoch (getCurrentEpoch v.abs) = f.fork) (near : getCurrentEpoch v.abs ≠ FAR_FUTURE_EPOCH) :
    types.state.beacon_state.BeaconState.fork_name v.state spec = ok (.Ok f.forkName) := by
  obtain ⟨called, run, same, _⟩ := Signatures.fork_name_at_epoch_ok setting.fits (epoch := v.currentEpoch)
    (by rw [u64_currentEpoch]; exact near)
  rw [u64_currentEpoch, now] at same
  have is : called = f.forkName := by
    cases f <;> cases called <;> simp only [Signatures.forkOf, Live.fork, reduceCtorEq] at same <;> rfl
  subst is
  simp only [types.state.beacon_state.BeaconState.fork_name, lh, run, fork_name_unchecked_eq,
    ForkName.Insts.CoreCmpPartialEqForkName.eq, decide_true, ↓reduceIte]

end LeanLh.Refines.EpochRest
