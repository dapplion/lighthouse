module

public import LeanLh.Refines.Attestations.Lists
public import LeanLh.Refines.Committees.Totals
public import LeanLh.Refines.EpochRest.Progressive

/-!
# What the loop over the attesters reads

`EpochRest/EpochCacheReads.lean` has the reads of the epoch cache for a validator that is active in the current epoch. An attester of
the previous epoch can have left since. So the lemmas here ask only that the validator has joined (`Joined`).
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Attestations

/-- The cache is for the current epoch, and the validator `x` at `i` was activated by then. -/
structure Joined (v : View f) (i : Usize) (x : Validator) : Prop where
  built : ∃ inner, v.epoch_cache.inner = some ⟨inner⟩ ∧ inner.key.epoch = v.currentEpoch
  here : v.abs.validators.data[i.val]? = some x
  started : x.activationEpoch ≤ getCurrentEpoch v.abs

theorem cache_get {α : Type} (xs : alloc.vec.Vec α) (i : Usize) :
    core.slice.Slice.get (core.slice.index.SliceIndexUsizeSlice α) (alloc.vec.Vec.deref xs) i = ok xs.val[i.val]? := by
  show ok (alloc.vec.Vec.deref xs).val[i.val]? = _
  simp [alloc.vec.Vec.deref]

theorem cache_copied (o : Option U64) : core.option.OptionShared0T.copied core.marker.CopyU64 o = ok o := by
  cases o <;> rfl

theorem effective_balance_ok {v : View f} (cache : EpochCacheOk v.abs v.epoch_cache) {i : Usize} {x : Validator}
    (joined : Joined v i x) :
    ∃ b, types.state.epoch_cache.EpochCache.get_effective_balance v.epoch_cache i = ok (.Ok b) ∧ u64 b = x.effectiveBalance := by
  obtain ⟨inner, built, epoch⟩ := joined.built
  obtain ⟨_, holds⟩ := cache _ built
  obtain ⟨_, _, balances, _⟩ := holds (.inl (by simp only [epoch, u64_currentEpoch]))
  rcases balances i.val x joined.here with found | ⟨_, late⟩
  · cases e : inner.effective_balances.val[i.val]? with
    | none => rw [e] at found; cases found
    | some b =>
      rw [e] at found
      refine ⟨b, ?_, UInt64.toNat_inj.mp (by simpa using found)⟩
      simp only [types.state.epoch_cache.EpochCache.get_effective_balance, built, lh,
        alloc.rcs.arc.Arc.Insts.CoreOpsDerefDeref.deref, cache_get, cache_copied, e]
  · rw [epoch, u64_currentEpoch] at late
    exact absurd late (UInt64.not_lt.mpr joined.started)

theorem base_reward_ok (setting : Setting spec config) {v : View f} (cache : EpochCacheOk v.abs v.epoch_cache) {i : Usize}
    {x : Validator} (joined : Joined v i x) (capped : x.effectiveBalance.toNat ≤ 2048 * 10 ^ 9) {total : Gwei}
    (sum : getTotalActiveBalance v.abs = .ok total) :
    ∃ reward, BeaconState.get_base_reward v.state i = ok (.Ok reward) ∧
      getBaseReward v.abs total (index i) = .ok (u64 reward) := by
  obtain ⟨b, read, value⟩ := effective_balance_ok cache joined
  obtain ⟨inner, built, epoch⟩ := joined.built
  obtain ⟨_, holds⟩ := cache _ built
  obtain ⟨increment, _, _, per, perOk, table⟩ := holds (.inl (by simp only [epoch, u64_currentEpoch]))
  simp only [epoch, u64_currentEpoch] at increment perOk table
  have unit : u64 inner.effective_balance_increment = 1000000000 := UInt64.toNat_inj.mp increment
  have total_eq : total = (max (10 ^ 9) (activeSum v.abs.validators.data.toList (getCurrentEpoch v.abs))).toUInt64 := by
    rw [getTotalActiveBalance_abs setting] at sum
    split at sum
    · exact (Except.ok.inj sum).symm
    · cases sum
  have big : b.val = x.effectiveBalance.toNat := by rw [← value, u64_toNat]
  obtain ⟨reward, found, amount⟩ := table (b.val / 10 ^ 9) (by omega)
  have quotient : (u64 b / 1000000000).toNat = b.val / 10 ^ 9 := by rw [UInt64.toNat_div, u64_toNat]; rfl
  have cast : (UScalar.cast .Usize (toU64 (u64 b / 1000000000)) : Usize).val = b.val / 10 ^ 9 := by
    rw [Hashing.cast_usize_val setting.h64, toU64_val, quotient]
  refine ⟨reward, ?_, ?_⟩
  · have divided : divChecked (u64 b) (1000000000 : UInt64) = .ok (u64 b / 1000000000) := rfl
    simp only [BeaconState.get_base_reward, types.state.epoch_cache.EpochCache.get_base_reward, built, lh, read,
      alloc.rcs.arc.Arc.Insts.CoreOpsDerefDeref.deref, unit, divided, cache_get, cache_copied, cast, found]
  · have at_i : getValidator v.abs (index i) = .ok x := by rw [getValidator, index_toNat setting.h64, joined.here]
    have fits := reward.hBounds
    have shape : getBaseReward v.abs total (index i) = liftArith (mulChecked (x.effectiveBalance / 1000000000) per) := by
      simp only [getBaseReward, at_i, total_eq, perOk, f.altair, ↓reduceIte]
      rfl
    have product : (x.effectiveBalance / 1000000000).toNat * per.toNat = reward.val := by rw [amount, ← value, quotient]
    rw [shape, mulChecked, ite_eq_left (by rw [product]; exact fits)]
    refine congrArg Except.ok (UInt64.toNat_inj.mp ?_)
    rw [UInt64.toNat_mul, product, u64_toNat]
    exact Nat.mod_eq_of_lt fits

/-- The set of the slashed validators, when it is for the latest block. -/
theorem is_slashed_ok {v : View f} (caches : CachesOk v)
    (built : v.slashings_cache.latest_block_slot = some v.latest_block_header.slot) {i : Usize} {x : Validator}
    (here : v.abs.validators.data[i.val]? = some x) :
    types.state.slashings_cache.SlashingsCache.is_slashed v.slashings_cache i = ok x.slashed := by
  have same := caches.slashed _ built (by rw [View.abs_latest_block_header]; rfl) i
  rw [here] at same
  simp only [types.state.slashings_cache.SlashingsCache.is_slashed, rpds.set.hash_trie_set.HashTrieSet.contains]
  refine congrArg ok (Bool.eq_iff_iff.mpr ?_)
  rw [List.any_eq_true]
  constructor
  · rintro ⟨y, inside, equal⟩
    simp only [decide_eq_true_eq] at equal
    cases equal
    simpa using same.mp inside
  · intro slashed
    exact ⟨i, same.mpr (by simp [slashed]), by simp⟩

/-! ## The flags -/

theorem flag_cases {i : Usize} (inside : i.val < 3) : i = 0#usize ∨ i = 1#usize ∨ i = 2#usize := by
  have cases : i.val = 0 ∨ i.val = 1 ∨ i.val = 2 := by omega
  rcases cases with h | h | h
  · exact .inl (UScalar.eq_of_val_eq h)
  · exact .inr (.inl (UScalar.eq_of_val_eq h))
  · exact .inr (.inr (UScalar.eq_of_val_eq h))

theorem add_flag_ok (p : types.attestation.participation_flags.ParticipationFlags) {i : Usize} (inside : i.val < 3) :
    ∃ p', types.attestation.participation_flags.ParticipationFlags.add_flag p i = ok (.Ok (), p') ∧ participation p' = addFlag (participation p) i.val.toUInt64 := by
  have below : ¬ i ≥ types.core.consts.altair.NUM_FLAG_INDICES := by
    rw [num_flags]; intro h; have : (3#usize).val ≤ i.val := h; simp at this; omega
  obtain ⟨b, shift, bit⟩ : ∃ b : U8, U8.Insts.Safe_arithSafeArithU8.safe_shl 1#u8 (UScalar.cast .U32 i) = ok (.Ok b) ∧
      byte b = flagBit i.val.toUInt64 := by
    have value : (UScalar.cast .U32 i).val = i.val := by
      rw [UScalar.cast_val_eq]
      exact Nat.mod_eq_of_lt (Nat.lt_trans inside (by decide))
    rw [← value] at inside ⊢
    generalize UScalar.cast .U32 i = k at inside
    have small : k = 0#u32 ∨ k = 1#u32 ∨ k = 2#u32 := by
      have cases : k.val = 0 ∨ k.val = 1 ∨ k.val = 2 := by omega
      rcases cases with h | h | h
      · exact .inl (UScalar.eq_of_val_eq h)
      · exact .inr (.inl (UScalar.eq_of_val_eq h))
      · exact .inr (.inr (UScalar.eq_of_val_eq h))
    have run : ∀ {o : Option U8} {b : U8}, o = some b →
        (do let o ← ok o; core.option.Option.ok_or o safe_arith.ArithError.Overflow) = ok (core.result.Result.Ok b) :=
      fun h => by simp only [h, bind_ok, bind_tc_ok]; rfl
    simp only [U8.Insts.Safe_arithSafeArithU8.safe_shl, core.num.U8.checked_shl]
    rcases small with rfl | rfl | rfl
    · exact ⟨1#u8, run rfl, rfl⟩
    · exact ⟨2#u8, run rfl, rfl⟩
    · exact ⟨4#u8, run rfl, rfl⟩
  refine ⟨⟨p.bits ||| b⟩, by simp only [types.attestation.participation_flags.ParticipationFlags.add_flag, below, ↓reduceIte, shift, lh], ?_⟩
  rw [addFlag, ← bit]
  exact UInt8.toNat_inj.mp (by simp [participation, byte])

theorem usize_contains (xs : Slice Usize) (x : Usize) :
    core.slice.Slice.contains core.cmp.PartialEqUsize xs x = ok (decide (x ∈ xs.val)) := by
  have each : ∀ y : Usize, core.cmp.PartialEqUsize.eq x y = ok (decide (x = y)) := fun y => by
    simp
  rw [core.slice.Slice.contains]
  induction xs.val with
  | nil => simp [pure]
  | cons y ys ih =>
    rw [List.anyM_cons, each]
    by_cases same : x = y
    · simp [same, pure]
    · simpa [same] using ih

end Attestations

end LeanLh.Refines
