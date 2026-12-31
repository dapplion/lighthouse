module

public import LeanLh.Refines.EpochRest.Defs
public import LeanLh.Refines.Committees.Mixes
public import LeanLh.Refines.Slots.CacheState
public import LeanLh.Refines.Registry.Slashings

/-!
# The resets at the end of an epoch

Each of these steps accepts on both sides, and writes one field.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs Committees
open lean_entry.types.state.beacon_state
open lean_entry.state_processing.per_epoch_processing.resets

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace EpochRest

theorem next_checked {fork : Fork} (t : BeaconState Preset.mainnet fork) :
    addChecked (getCurrentEpoch t) 1 = .ok (getCurrentEpoch t + 1) := by
  have := getCurrentEpoch_lt t
  rw [addChecked, ite_eq_left (by rw [UInt64.toNat_one]; omega)]

/-! ## The votes on the deposit contract -/

/-- The votes start anew each 64 epochs. Lighthouse looks at the next slot, and the spec at the next epoch: these
tests agree in the last slot of an epoch. -/
theorem process_eth1_data_reset_ok (v : View f) (last : LastSlot v.abs) (early : v.slot.val + 8192 < 2 ^ 64) :
    ∃ votes, process_eth1_data_reset v.state = ok (.Ok (), View.state { v with eth1_data_votes := votes }) ∧
      processEth1DataReset v.abs = .ok ({ v with eth1_data_votes := votes } : View f).abs := by
  have now := getCurrentEpoch_val v
  have next := next_toNat v.abs
  have ended : (v.slot.val + 1) % 32 = 0 := by simpa only [LastSlot, View.abs_slot, u64_toNat] using last
  have sum : addChecked (u64 v.slot) 1 = .ok (u64 v.slot + 1) := by
    rw [addChecked]; exact ite_eq_left (show v.slot.val + 1 < 2 ^ 64 by omega)
  have value : (u64 v.slot + 1).toNat = v.slot.val + 1 := by
    rw [UInt64.toNat_add]; exact Nat.mod_eq_of_lt (show v.slot.val + 1 < 2 ^ 64 by omega)
  have period : (getCurrentEpoch v.abs + 1) % Preset.mainnet.EPOCHS_PER_ETH1_VOTING_PERIOD = 0 ↔ (v.slot.val + 1) % 2048 = 0 := by
    rw [← UInt64.toNat_inj, UInt64.toNat_mod, next, now]
    show (v.slot.val / 32 + 1) % 64 = 0 ↔ _
    omega
  have voting : ¬ Preset.mainnet.EPOCHS_PER_ETH1_VOTING_PERIOD = 0 := by decide
  have length : typenum.uint.Unsigned.to_u64.U1024_U0 = ok 2048#u64 := rfl
  have rest : remChecked (u64 v.slot + 1) (u64 2048#u64) = .ok ((u64 v.slot + 1) % 2048) := rfl
  have test : (u64 v.slot + 1) % 2048 = 0 ↔ (v.slot.val + 1) % 2048 = 0 := by
    rw [← UInt64.toNat_inj, UInt64.toNat_mod, value]; rfl
  by_cases due : (v.slot.val + 1) % 2048 = 0
  · refine ⟨Model.BoundedList.empty 2048 _, ?_, ?_⟩
    · simp only [process_eth1_data_reset, length, lh, sum, rest, u64_toU64, test, due, ↓reduceIte, milhouse.list.List.empty.U2048]
    · refine Eq.trans ?_ (congrArg Except.ok (View.abs_with_eth1_data_votes v _).symm)
      simp only [processEth1DataReset, next_checked, voting, period, due, ↓reduceIte, lh]
      rfl
  · refine ⟨v.eth1_data_votes, ?_, ?_⟩
    · simp only [process_eth1_data_reset, length, lh, sum, rest, u64_toU64, test, due, ↓reduceIte]
    · simp only [processEth1DataReset, next_checked, voting, period, due, ↓reduceIte, lh]

/-! ## The slashed balances -/

theorem get_slashings_index_next (setting : Setting spec config) (v : View f) :
    ∃ i, BeaconState.get_slashings_index v.state (toU64 (getCurrentEpoch v.abs + 1)) .True = ok (.Ok i) ∧
      i.val = ((getCurrentEpoch v.abs).toNat + 1) % 8192 := by
  have low := getCurrentEpoch_lt v.abs
  have next := next_toNat v.abs
  have small : (getCurrentEpoch v.abs + 1).toNat + 8192 < 2 ^ 64 := by omega
  have sum : addChecked (getCurrentEpoch v.abs + 1) (u64 8192#u64) = .ok (getCurrentEpoch v.abs + 1 + u64 8192#u64) := by
    simp only [addChecked]; exact ite_eq_left small
  have sumv : (getCurrentEpoch v.abs + 1 + u64 8192#u64).toNat = (getCurrentEpoch v.abs + 1).toNat + 8192 := by
    rw [UInt64.toNat_add]; exact Nat.mod_eq_of_lt small
  have after : getCurrentEpoch v.abs < getCurrentEpoch v.abs + 1 + u64 8192#u64 := by
    rw [UInt64.lt_iff_toNat_lt, sumv]; omega
  have bounded : AllowNextEpoch.upper_bound_of .True v.currentEpoch = ok (.Ok (toU64 (getCurrentEpoch v.abs + 1))) := by
    simp only [AllowNextEpoch.upper_bound_of, lh, next_checked]
  refine ⟨usizeOf (((getCurrentEpoch v.abs).toNat + 1) % 8192), ?_, usizeOf_u64 setting.h64 (by omega)⟩
  simp only [BeaconState.get_slashings_index, lh, sum, bounded, u64_toU64, after, UInt64.le_refl, decide_true, ↓reduceIte,
    types.core.slot_epoch.Epoch.as_usize, Hashing.cast_usize_val setting.h64, toU64_val, next,
    show (8192#usize).val = 8192 from rfl, OfNat.ofNat_ne_zero]

/-- The buffer of the slashed balances moves on: the place of the next epoch is empty. -/
theorem process_slashings_reset_ok (setting : Setting spec config) (v : View f) :
    ∃ slashings, process_slashings_reset v.state = ok (.Ok (), View.state { v with slashings := slashings }) ∧
      processSlashingsReset v.abs = .ok ({ v with slashings := slashings } : View f).abs := by
  obtain ⟨i, run, place⟩ := get_slashings_index_next setting v
  obtain ⟨x, entry⟩ := fixed_entry v.slashings (i := ((getCurrentEpoch v.abs).toNat + 1) % 8192) (Nat.mod_lt _ (by decide))
  have write := writeCircularRooted_abs (β := UInt64) u64 (by decide : (8192 : UInt64) ≠ 0) v.slashings
    (getCurrentEpoch v.abs + 1) 0#u64
  rw [next_toNat] at write
  refine ⟨setFixed v.slashings (((getCurrentEpoch v.abs).toNat + 1) % 8192) 0#u64, ?_, ?_⟩
  · simp only [process_slashings_reset, BeaconState.set_slashings, next_checked, run, lh,
      milhouse.vector.Vector.get_mut.U8192, place, entry, Model.writeBack]
    rfl
  · have written : writeCircularRooted v.abs.slashings (getCurrentEpoch v.abs + 1) 0 =
        .ok (rooted u64 (setFixed v.slashings (((getCurrentEpoch v.abs).toNat + 1) % 8192) 0#u64)) := by
      rw [View.abs_slashings]; exact write
    refine Eq.trans ?_ (congrArg Except.ok (View.abs_with_slashings v _).symm)
    simp only [processSlashingsReset, next_checked, written, lh]
    rfl

/-! ## The RANDAO mixes -/

/-- The mix of the next epoch starts as the one of the current epoch. -/
theorem process_randao_mixes_reset_ok (setting : Setting spec config) (v : View f) :
    ∃ mix, process_randao_mixes_reset v.state = ok (.Ok (), (v.withMix ((getCurrentEpoch v.abs).toNat + 1) mix).state) ∧
      processRandaoMixesReset v.abs = .ok (v.withMix ((getCurrentEpoch v.abs).toNat + 1) mix).abs := by
  have low := getCurrentEpoch_lt v.abs
  have next := next_toNat v.abs
  have now : v.currentEpoch.val = (getCurrentEpoch v.abs).toNat := toU64_val _
  obtain ⟨mix, read, same⟩ := get_randao_mix_ok setting v v.currentEpoch (by omega) (by omega)
  have write := set_randao_mix_ok setting v (toU64 (getCurrentEpoch v.abs + 1)) mix (by rw [toU64_val, next])
    (by rw [toU64_val, next]; omega)
  rw [toU64_val, next] at write
  rw [u64_currentEpoch] at same
  obtain ⟨written, whole⟩ := withMix_abs v (getCurrentEpoch v.abs + 1) mix
  rw [next] at written whole
  refine ⟨mix, ?_, ?_⟩
  · simp only [process_randao_mixes_reset, next_checked, read, write, lh]
  · rw [whole]
    simp only [processRandaoMixesReset, next_checked, same, written, lh]

/-! ## The historical summaries -/

theorem tree_root_vector_ok (xs : Model.FixedList 8192 B256) :
    ∃ r, milhouse.vector.TreeHash.tree_hash_root.U8192 (T1 := milhouse.update_map.MaxMap (vec_map.VecMap B256)) xs = ok r ∧
      Serialization.Ssz.SszType.hashTreeRoot (rooted root xs) = .ok (root r) := by
  obtain ⟨r, made⟩ := Serialization.Ssz.SszType.hashTreeRoot_total
    (Serialization.Ssz.SszType.sized_of_countsBounded (by decide) (rooted root xs))
  refine ⟨toRoot r, ?_, by rw [Hashing.root_toRoot, made]⟩
  rw [milhouse.vector.TreeHash.tree_hash_root.U8192, dite_eq_left rfl]
  exact treeRoot_ok made

theorem spec_summaries {fork : Fork} (t : BeaconState Preset.mainnet fork) (capella : .shapella ≤ fork) {a b : Root}
    (blocks : Serialization.Ssz.SszType.hashTreeRoot t.blockRoots = .ok a)
    (states : Serialization.Ssz.SszType.hashTreeRoot t.stateRoots = .ok b)
    (due : (getCurrentEpoch t + 1) % 256 = 0)
    (room : (t.historicalSummaries capella).data.size < Preset.mainnet.HISTORICAL_ROOTS_LIMIT.toNat) :
    processHistoricalSummariesUpdate t capella = .ok { t with
      historicalSummaries := fun _ => ⟨(t.historicalSummaries capella).data.push ⟨a, b⟩, by
        simp only [Array.size_push]; omega⟩ } := by
  simp only [processHistoricalSummariesUpdate, next_checked, lh, liftSsz, Except.mapError, blocks, states]
  exact (ite_eq_left due).trans (dite_eq_left room)

/-- Each 256 epochs the roots of the two buffers of roots join the history. -/
theorem process_historical_summaries_update_ok (setting : Setting spec config) (v : View f) (capella : .shapella ≤ f.fork)
    (room : (v.abs.historicalSummaries capella).data.size < 16777216) :
    ∃ summaries, state_processing.per_epoch_processing.capella.historical_summaries_update.process_historical_summaries_update v.state =
        ok (.Ok (), View.state { v with historical_summaries := summaries }) ∧
      processHistoricalSummariesUpdate v.abs capella = .ok ({ v with historical_summaries := summaries } : View f).abs := by
  have next := next_toNat v.abs
  have slots : types.core.eth_spec.EthSpec.slots_per_historical_root = ok 8192#usize := rfl
  have small : (getCurrentEpoch v.abs).toNat + 1 < 2 ^ 64 := by have := getCurrentEpoch_lt v.abs; omega
  obtain ⟨a, runA, specA⟩ := tree_root_vector_ok v.block_roots
  obtain ⟨b, runB, specB⟩ := tree_root_vector_ok v.state_roots
  rw [← View.abs_block_roots] at specA
  rw [← View.abs_state_roots] at specB
  have quotient : divChecked (u64 (UScalar.cast UScalarTy.U64 8192#usize)) (u64 32#u64) = .ok 256 := by
    rw [show u64 (UScalar.cast UScalarTy.U64 8192#usize) = 8192 from u64_of_val (by
      rw [UScalar.cast_val_eq]; exact Nat.mod_eq_of_lt (by decide))]
    rfl
  have rest : remChecked (getCurrentEpoch v.abs + 1) 256 = .ok ((getCurrentEpoch v.abs + 1) % 256) := rfl
  have zero (x : UInt64) : toU64 x = 0#u64 ↔ x = 0 := by rw [← u64_eq_iff, u64_toU64]; rfl
  by_cases due : (getCurrentEpoch v.abs + 1) % 256 = 0
  · have fits : v.historical_summaries.vals.length + 1 ≤ 16777216 := by
      have := room
      rw [View.abs_historical_summaries] at this
      simpa only [list, List.size_toArray, List.length_map] using Nat.succ_le_of_lt this
    set entry : types.state.historical_summary.HistoricalSummary := ⟨a, b⟩ with entryIs
    have max : (v.historical_summaries.vals ++ [entry]).length ≤ Usize.max := by
      have : Usize.max = 2 ^ 64 - 1 := by simp only [Usize.max, Usize.numBits, UScalarTy.numBits, setting.h64]
      rw [List.length_append, List.length_singleton]; omega
    have limit : (v.historical_summaries.vals ++ [entry]).length ≤ 16777216 := by
      rw [List.length_append, List.length_singleton]; exact fits
    have pushed : milhouse.list.List.push.U16777216 v.historical_summaries entry =
        ok (.Ok (), ⟨_, limit, max⟩) := by
      rw [milhouse.list.List.push.U16777216, Model.BoundedList.push, Model.BoundedList.ofList?, dite_eq_left ⟨limit, max⟩]
    have summary : types.state.historical_summary.HistoricalSummary.new v.state = ok entry := by
      simp only [types.state.historical_summary.HistoricalSummary.new, lh, runA, runB]
      rfl
    refine ⟨⟨_, limit, max⟩, ?_, ?_⟩
    · simp only [state_processing.per_epoch_processing.capella.historical_summaries_update.process_historical_summaries_update,
        lh, next_checked, slots, quotient, rest, zero, due, ↓reduceIte, u64_toU64, milhouse.vector.Vector.apply_updates.U8192,
        summary, pushed]
    · refine (spec_summaries v.abs capella specA specB due room).trans
        (congrArg Except.ok (Eq.trans ?_ (View.abs_with_historical_summaries v _).symm))
      have same : (⟨(v.abs.historicalSummaries capella).data.push ⟨root a, root b⟩, by
          simp only [Array.size_push]; exact room⟩ : Serialization.Ssz.SszList HistoricalSummary Preset.mainnet.HISTORICAL_ROOTS_LIMIT.toNat) =
          list historicalSummary ⟨_, limit, max⟩ := by
        simp only [View.abs_historical_summaries, list]
        congr 1
        simp [historicalSummary, entryIs]
      rw [same]
      rfl
  · refine ⟨v.historical_summaries, ?_, ?_⟩
    · simp only [state_processing.per_epoch_processing.capella.historical_summaries_update.process_historical_summaries_update,
        lh, next_checked, slots, quotient, rest, zero, due, ↓reduceIte, u64_toU64]
    · simp only [processHistoricalSummariesUpdate, next_checked, lh]
      exact ite_eq_right due

end EpochRest

end LeanLh.Refines
