module

public import LeanLh.Refines.Selection.Defs
import all Aeneas.Std.Core.Cmp

/-!
# Selections: which forks are on

The code compares the fork of the state with a named fork. Only Fulu and Gloas states are in scope.
-/

@[expose] public section

namespace LeanLh.Refines.Selection

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec}

theorem pectra_le (f : Live) : Fork.pectra ≤ f.fork := by cases f <;> decide

@[lh] theorem fork_name_state (v : View f) :
    types.state.beacon_state.BeaconState.fork_name_unchecked v.state = ok f.forkName := by cases f <;> rfl

local macro "fork_compare" : tactic => `(tactic| (
  simp only [types.fork.fork_name.ForkName.electra_enabled, types.fork.fork_name.ForkName.gloas_enabled,
    types.fork.fork_name.ForkName.fulu_enabled,
    core.cmp.PartialOrd.ge.trait_default, core.cmp.PartialOrd.ge.default, core.cmp.PartialOrd.ge_body,
    types.fork.fork_name.ForkName.Insts.CoreCmpPartialOrdForkName,
    types.fork.fork_name.ForkName.Insts.CoreCmpPartialOrdForkName.partial_cmp,
    types.fork.fork_name.ForkName.Insts.CoreCmpOrd.cmp, core.cmp.impls.OrdIsize.cmp, bind_ok, bind_tc_ok]
  simp [compare_gt_iff_gt, compare_eq_iff_eq, types.fork.fork_name.ForkName.read_discriminant]))

@[lh] theorem electra_enabled_eq (f : Live) :
    types.fork.fork_name.ForkName.electra_enabled f.forkName = ok true := by cases f <;> fork_compare

@[lh] theorem fulu_enabled_eq (f : Live) :
    types.fork.fork_name.ForkName.fulu_enabled f.forkName = ok true := by cases f <;> fork_compare

@[lh] theorem fulu_enabled_heze : types.fork.fork_name.ForkName.fulu_enabled .Heze = ok true := by fork_compare

@[lh] theorem gloas_enabled_gloas : types.fork.fork_name.ForkName.gloas_enabled .Gloas = ok true := by fork_compare

@[lh] theorem gloas_enabled_fulu : types.fork.fork_name.ForkName.gloas_enabled .Fulu = ok false := by fork_compare

theorem max_effective_balance_eq (f : Live) :
    types.core.chain_spec.ChainSpec.max_effective_balance_for_fork spec f.forkName = ok spec.max_effective_balance_electra := by
  simp only [types.core.chain_spec.ChainSpec.max_effective_balance_for_fork, lh, ↓reduceIte]

end LeanLh.Refines.Selection
