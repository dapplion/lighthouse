module

public import LeanLh.Refines.Payload.Defs
public import LeanLh.Refines.Operations.Builders

/-!
# Can a builder pay a bid

`is_active_builder` and `get_pending_balance_to_withdraw_for_builder` are in `Operations/Builders.lean`.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Refines.Hashing lean_entry

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem get_builder_corr (setting : Setting spec config) (v : View .gloas) (i : U64) :
    ReadCorr (types.state.beacon_state.BeaconState.get_builder v.state i) (getBuilder v.abs (by decide) (u64 i))
      (fun b b' => builder b = b') := by
  have entries : (v.abs.builders (by decide)).data[(u64 i).toNat]? = v.extra.builders.vals[i.val]?.map builder := by
    show ((v.extra.builders.vals.map builder).toArray)[i.val]? = _
    simp
  simp only [types.state.beacon_state.BeaconState.get_builder, getBuilder, lh, entries,
    milhouse.progressive_list.ProgressiveList.get, cast_usize_val setting.h64]
  cases v.extra.builders.vals[i.val]? with
  | none => exact .stop ⟨_, rfl⟩
  | some b => exact .both ⟨b, rfl, rfl⟩

theorem can_builder_cover_bid_corr (setting : Setting spec config) (v : View .gloas) (i amount : U64) :
    ReadCorr (types.state.beacon_state.BeaconState.can_builder_cover_bid v.state i amount spec)
      (canBuilderCoverBid v.abs (by decide) (u64 i) (u64 amount)) (fun b b' => b = b') := by
  simp only [types.state.beacon_state.BeaconState.can_builder_cover_bid, canBuilderCoverBid]
  refine Corr.read (get_builder_corr setting v i) (fun b _ same => ?_) fun e => ⟨_, by simp only [lh]; rfl, _, rfl⟩
  subst same
  simp only [lh]
  refine Corr.read (Operations.get_pending_balance_to_withdraw_for_builder_corr setting v (by decide) i) (fun owed _ same => ?_)
    fun e => ⟨_, by simp only [lh]; rfl, _, rfl⟩
  subst same
  simp only [lh, setting.fits.min_deposit_amount]
  cases addChecked Preset.mainnet.MIN_DEPOSIT_AMOUNT (u64 owed) with
  | error e => obtain ⟨e', made⟩ := checked_error e; simp only [made, lh]; exact .stop ⟨_, rfl⟩
  | ok least =>
    simp only [lh]
    show Corr _ (if u64 b.balance < least then _ else _) _ _
    refine .ite (fun _ => .both ⟨_, rfl, rfl⟩) fun enough => ?_
    have enough : least ≤ u64 b.balance := UInt64.not_lt.mp enough
    have sub : subChecked (u64 b.balance) least = .ok (u64 b.balance - least) := by
      simp only [subChecked, enough, ↓reduceIte]
    simp only [lh, u64_toU64, sub]
    exact .both ⟨_, rfl, rfl⟩

end LeanLh.Refines
