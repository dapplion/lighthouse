module

public import LeanLh.Refines.EpochQueues.TailMoved

/-!
# After the loop, fourth part: the payments of the builders, and the total active balance
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs View
open state_processing.per_epoch_processing.single_pass state_processing.epoch_cache

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The deposits and the consolidations keep the total active balance: a new validator is not active. -/
theorem total_kept {fork : Fork} {s t : BeaconState Preset.mainnet fork} {news : List Validator} (slot : t.slot = s.slot)
    (mixes : t.randaoMixes = s.randaoMixes) (header : t.latestBlockHeader = s.latestBlockHeader)
    (grown : t.validators.data.toList = s.validators.data.toList ++ news) (fresh : ∀ x ∈ news, New x) :
    getTotalActiveBalance t = getTotalActiveBalance s := by
  have long : Lengthened s t := ⟨slot, mixes, header, news.map unstaked, by rw [grown, List.map_append], fun x member => by
    obtain ⟨y, there, rfl⟩ := List.mem_map.mp member
    exact ⟨(fresh y there).slashed, (fresh y there).activation, (fresh y there).exit⟩⟩
  refine DirectSafety.total_active_congr (long.kept _) long.epoch fun i inside => ?_
  have : t.validators.data[i]? = s.validators.data[i]? := by
    rw [← Array.getElem?_toList, grown, List.getElem?_append_left (by simpa using inside), Array.getElem?_toList]
  simp only [effectiveAt, this]

/-- The payments of the builders, after all updates of effective balances. -/
theorem paid_phase (setting : Setting spec config) {y : View f} {t : BeaconState Preset.mainnet f.fork} {context : StateContext}
    (state : y.abs = refreshed (fun _ => true) t) (total : getTotalActiveBalance t = .ok (u64 context.total_active_balance))
    (room : ∀ gloas : .glamsterdam ≤ f.fork, (t.builderPendingWithdrawals gloas).data.size + 32 < 2 ^ 64) :
    ∃ (z : View f) (t' : BeaconState Preset.mainnet f.fork), PaymentsRun spec context y z ∧ builderPayments t = .ok t' ∧
      z.abs = refreshed (fun _ => true) t' ∧ (∃ extra, z = { y with extra }) ∧
      t'.validators = t.validators ∧ t'.balances = t.balances := by
  cases f with
  | fulu =>
    refine ⟨y, t, rfl, ?_, state, ⟨y.extra, rfl⟩, rfl, rfl⟩
    have early : ¬ Fork.glamsterdam ≤ Live.fulu.fork := by decide
    rw [builderPayments, dite_eq_right early]; rfl
  | gloas =>
    have late : Fork.glamsterdam ≤ Live.gloas.fork := by decide
    have here : (y.abs.builderPendingWithdrawals late).data.size = y.extra.builder_pending_withdrawals.vals.length := by
      simp [View.abs, StateAbs.gloas, View.toGloas]
    have length : y.extra.builder_pending_withdrawals.vals.length = (t.builderPendingWithdrawals late).data.size := by
      rw [← here, state]; rfl
    obtain ⟨queue, payments, run, same⟩ := process_builder_pending_payments_ok setting y context late (by
      have := room late
      rw [length, Hashing.usize_max setting.h64]; omega)
    refine ⟨_, settle late (quorumOf (u64 context.total_active_balance)) t, run, ?_, ?_, ⟨{ y.extra with
      builder_pending_withdrawals := queue, builder_pending_payments := payments }, rfl⟩, ?_, ?_⟩
    · rw [builderPayments, dite_eq_left late, builder_payments_settle late total]; rfl
    · rw [← same, state, settle_refreshed]
    · unfold settle; dsimp only
    · unfold settle; dsimp only

end LeanLh.Refines
