module

public import LeanLh.Refines.Slots.Defs
public import LeanLh.Refines.Withdrawals.Predicates

/-!
# The fork at an epoch

`fork_name_at_epoch` is the spec's `consensusForkAtEpoch`. The state of a view on the schedule passes the check `fork_name`.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry Hashing
open types.fork.fork_name types.core.chain_spec

variable {f : Live} {spec : ChainSpec} {config : Config}

/-- Lighthouse's name of a consensus fork. -/
def nameOf : Fork → ForkName
  | .altair => .Altair
  | .bellatrix => .Bellatrix
  | .shapella => .Capella
  | .dencun => .Deneb
  | .pectra => .Electra
  | .fusaka => .Fulu
  | .glamsterdam => .Gloas
  | .hegota => .Heze
  | _ => .Base

theorem nameOf_live (f : Live) : nameOf f.fork = f.forkName := by cases f <;> rfl

/-- A fork that has started. -/
def started (epoch : types.core.slot_epoch.Epoch) : Option types.core.slot_epoch.Epoch → Bool
  | some first => decide (first.val ≤ epoch.val)
  | none => false

/-- The name of the first fork of the list that has started. -/
def firstStarted (epoch : types.core.slot_epoch.Epoch) : List (Option types.core.slot_epoch.Epoch × ForkName) → ForkName
  | [] => .Base
  | x :: rest => if started epoch x.1 then x.2 else firstStarted epoch rest

theorem fork_name_loop_ok (epoch : types.core.slot_epoch.Epoch)
    (s : Slice (Option types.core.slot_epoch.Epoch × ForkName)) (i : Nat) :
    ChainSpec.fork_name_at_epoch_loop ⟨s, i⟩ epoch = ok (firstStarted epoch (s.val.drop i)) := by
  generalize left : s.val.length - i = n
  induction n generalizing i with
  | zero =>
    have done : ¬ i < s.len.val := by rw [Slice.len_val]; show ¬ i < s.val.length; omega
    have next : core.slice.iter.IteratorSliceIter.next ⟨s, i⟩ = ok (none, ⟨s, i⟩) := by
      simp only [core.slice.iter.IteratorSliceIter.next, done, ↓reduceDIte]
    rw [ChainSpec.fork_name_at_epoch_loop, loop]
    simp only [ChainSpec.fork_name_at_epoch_loop.body, next, lh]
    rw [List.drop_eq_nil_of_le (by omega)]
    rfl
  | succ n ih =>
    have inside : i < s.val.length := by omega
    have more : i < s.len.val := by rw [Slice.len_val]; exact inside
    have next : core.slice.iter.IteratorSliceIter.next ⟨s, i⟩ = ok (some s.val[i], ⟨s, i + 1⟩) := by
      simp only [core.slice.iter.IteratorSliceIter.next, more, ↓reduceDIte]; rfl
    have step : ChainSpec.fork_name_at_epoch_loop.body epoch ⟨s, i⟩ =
        ok (if started epoch s.val[i].1 then .done s.val[i].2 else .cont ⟨s, i + 1⟩) := by
      simp only [ChainSpec.fork_name_at_epoch_loop.body, next, lh]
      generalize s.val[i] = x
      obtain ⟨first, label⟩ := x
      cases first with
      | none => rfl
      | some first =>
        by_cases here : first.val ≤ epoch.val
        · have : u64 epoch ≥ u64 first := here
          simp only [started, here, decide_true, ↓reduceIte]
          exact ite_eq_left this
        · have : ¬ u64 epoch ≥ u64 first := here
          simp only [started, here, decide_false, Bool.false_eq_true, ↓reduceIte]
          exact ite_eq_right this
    have rest := ih (i + 1) (by omega)
    rw [ChainSpec.fork_name_at_epoch_loop] at rest ⊢
    rw [loop, List.drop_eq_getElem_cons inside, firstStarted]
    by_cases here : started epoch s.val[i].1
    · rw [step, ite_eq_left here, bind_ok]
      exact congrArg ok (ite_eq_left here).symm
    · rw [step, ite_eq_right here, bind_ok]
      exact rest.trans (congrArg ok (ite_eq_right here).symm)

theorem started_iff {epoch : types.core.slot_epoch.Epoch} (known : epoch.val < 2 ^ 64 - 1)
    {first : Option types.core.slot_epoch.Epoch} {start : Consensus.Epoch} (fits : forkEpoch first = start) :
    started epoch first = decide (start ≤ u64 epoch) := by
  subst fits
  cases first with
  | none =>
    have late : ¬ (FAR_FUTURE_EPOCH ≤ u64 epoch) := by
      rw [UInt64.le_iff_toNat_le]
      show ¬ (2 ^ 64 - 1 ≤ epoch.val)
      omega
    simp only [started, forkEpoch, late, decide_false]
  | some first => rfl

/-- `fork_name_at_epoch` is the spec's `consensusForkAtEpoch`. -/
theorem fork_name_at_epoch_ok (setting : Setting spec config) {epoch : types.core.slot_epoch.Epoch}
    (known : epoch.val < 2 ^ 64 - 1) :
    ChainSpec.fork_name_at_epoch spec epoch = ok (nameOf (config.consensusForkAtEpoch (u64 epoch))) := by
  have fits := setting.fits
  simp only [ChainSpec.fork_name_at_epoch, lh, core.slice.Slice.iter, fork_name_loop_ok, List.drop_zero, to_slice_val,
    Array.make, Array.from_val]
  simp only [firstStarted, fits.izar_fork_epoch, show started epoch none = false from rfl,
    started_iff known fits.heze_fork_epoch, started_iff known fits.gloas_fork_epoch,
    started_iff known fits.fulu_fork_epoch, started_iff known fits.electra_fork_epoch,
    started_iff known fits.deneb_fork_epoch, started_iff known fits.capella_fork_epoch,
    started_iff known fits.bellatrix_fork_epoch, started_iff known fits.altair_fork_epoch, Bool.false_eq_true,
    ↓reduceIte, decide_eq_true_eq, Config.consensusForkAtEpoch]
  repeat' split
  all_goals rfl

theorem fork_name_eq_self (label : ForkName) : ForkName.Insts.CoreCmpPartialEqForkName.eq label label = ok true := by
  simp [ForkName.Insts.CoreCmpPartialEqForkName.eq]

/-- `fork_name` accepts a state of the fork of the schedule. -/
theorem fork_name_ok (setting : Setting spec config) (v : View f)
    (now : config.consensusForkAtEpoch (getCurrentEpoch v.abs) = f.fork) :
    types.state.beacon_state.BeaconState.fork_name v.state spec = ok (.Ok f.forkName) := by
  have small := getCurrentEpoch_lt v.abs
  have same : u64 v.currentEpoch = getCurrentEpoch v.abs := u64_currentEpoch v
  have known : v.currentEpoch.val < 2 ^ 64 - 1 := by
    have : v.currentEpoch.val = (getCurrentEpoch v.abs).toNat := by rw [← same]; rfl
    omega
  simp only [types.state.beacon_state.BeaconState.fork_name, lh, fork_name_at_epoch_ok setting known, same, now,
    nameOf_live, fork_name_eq_self, ↓reduceIte]

end LeanLh.Refines
