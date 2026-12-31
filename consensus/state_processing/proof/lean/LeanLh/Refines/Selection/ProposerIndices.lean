module

public import LeanLh.Refines.Selection.ProposerSlots
public import LeanLh.Refines.Committees.ActiveSet
public import LeanLh.Refines.Committees.Seeds
public import LeanLh.Refines.Committees.CacheInit
public import LeanLh.Refines.Signatures.ForkAt

/-!
# The proposers of the epoch after the next one

`get_beacon_proposer_indices` against `getBeaconProposerIndices`, at the end of an epoch. The code checks that the state
is at the slot that fixes the proposers, and reads the slashed validators from their cache.
-/

@[expose] public section

namespace LeanLh.Refines.Selection

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Hashing
open types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- Once the fork of the state has started, each later epoch is in Fulu or after it. -/
theorem fulu_at_epoch (setting : Setting spec config) (epoch : types.core.slot_epoch.Epoch)
    (started : (f.start config).toNat ≤ epoch.val) (low : epoch.val < 2 ^ 64 - 1) :
    ∃ called, types.core.chain_spec.ChainSpec.fork_name_at_epoch spec epoch = ok called ∧
      types.fork.fork_name.ForkName.fulu_enabled called = ok true := by
  have near : u64 epoch ≠ FAR_FUTURE_EPOCH := by
    intro far
    have := congrArg UInt64.toNat far
    rw [u64_toNat] at this
    have max : FAR_FUTURE_EPOCH.toNat = 2 ^ 64 - 1 := rfl
    omega
  obtain ⟨called, run, same, known, -⟩ := Signatures.fork_name_at_epoch_ok setting.fits near
  refine ⟨called, run, ?_⟩
  have le : f.start config ≤ u64 epoch := UInt64.le_iff_toNat_le.mpr (by rw [u64_toNat]; exact started)
  have later : Signatures.forkOf called = .hegota ∨ Signatures.forkOf called = .glamsterdam ∨
      Signatures.forkOf called = .fusaka := by
    rw [same]
    unfold Config.consensusForkAtEpoch
    split
    · exact .inl rfl
    · split
      · exact .inr (.inl rfl)
      · rename_i no
        cases f with
        | gloas => exact absurd le no
        | fulu => rw [ite_eq_left (show config.FULU_FORK_EPOCH ≤ u64 epoch from le)]; exact .inr (.inr rfl)
  cases called with
  | Fulu => exact fulu_enabled_eq .fulu
  | Gloas => exact fulu_enabled_eq .gloas
  | Heze => exact fulu_enabled_heze
  | Izar => exact absurd rfl known
  | Base => rcases later with h | h | h <;> cases h
  | Altair => rcases later with h | h | h <;> cases h
  | Bellatrix => rcases later with h | h | h <;> cases h
  | Capella => rcases later with h | h | h <;> cases h
  | Deneb => rcases later with h | h | h <;> cases h
  | Electra => rcases later with h | h | h <;> cases h

/-- The slot that fixes the proposers of an epoch is the last one before the epoch before it. -/
theorem decision_slot_ok (setting : Setting spec config) (epoch : types.core.slot_epoch.Epoch)
    (started : (f.start config).toNat ≤ epoch.val - 1) (low : epoch.val * 32 < 2 ^ 64) (late : 2 ≤ epoch.val) :
    ∃ slot, types.core.chain_spec.ChainSpec.proposer_shuffling_decision_slot spec epoch = ok slot ∧
      (u64 slot).toNat = (epoch.val - 1) * 32 - 1 := by
  have one : (u64 spec.min_seed_lookahead).toNat = 1 := by rw [setting.fits.min_seed_lookahead]; rfl
  have value : (core.num.U64.saturating_sub epoch 1#u64).val = epoch.val - 1 := by rw [saturating_sub_val]; rfl
  have value' : (core.num.U64.saturating_sub epoch spec.min_seed_lookahead).val = epoch.val - 1 := by
    rw [saturating_sub_val, show spec.min_seed_lookahead.val = 1 from (u64_toNat _).symm.trans one]
  obtain ⟨called, run, enabled⟩ := fulu_at_epoch (f := f) setting (core.num.U64.saturating_sub epoch 1#u64)
    (by rw [value]; exact started) (by rw [value]; omega)
  have size : UInt64.toNat Preset.mainnet.SLOTS_PER_EPOCH = 32 := rfl
  have start : computeStartSlotAtEpoch Preset.mainnet (u64 (core.num.U64.saturating_sub epoch spec.min_seed_lookahead)) =
      .ok (u64 (core.num.U64.saturating_sub epoch spec.min_seed_lookahead) * Preset.mainnet.SLOTS_PER_EPOCH) := by
    simp only [computeStartSlotAtEpoch, mulChecked]
    exact ite_eq_left (by rw [size, u64_toNat, value']; omega)
  rw [u64_saturating_sub] at start
  refine ⟨_, by simp only [types.core.chain_spec.ChainSpec.proposer_shuffling_decision_slot, lh, run, enabled,
    ↓reduceIte, Committees.saturating_sub_same, start]; rfl, ?_⟩
  rw [u64_toNat, saturating_sub_val, ← u64_toNat (toU64 _), u64_toU64, UInt64.toNat_mul, size, ← u64_saturating_sub, u64_toNat, value',
    Nat.mod_eq_of_lt (by omega)]
  rfl

theorem compute_proposer_indices_corr (setting : Setting spec config) (v : View f) (ready : LookaheadReady config v)
    (epoch : types.core.slot_epoch.Epoch) (later : epoch.val = (getCurrentEpoch v.abs).toNat + 2) (seed : Slice U8)
    (hseed : seed.val.length = 32) (indices : Slice Usize) (given : ProposerCandidates v indices) :
    Corr (BeaconState.compute_proposer_indices v.state epoch seed indices spec)
      (computeProposerIndices v.abs (u64 epoch) (sliceBytes seed hseed) (indices.val.map index).toArray)
      (fun r p => ∃ l, r = .Ok l ∧ l.val.map index = p.toList) (fun r => ∃ e, r = .Err e) := by
  have current := getCurrentEpoch_lt v.abs
  have started := UInt64.le_iff_toNat_le.mp ready.started
  have slotv : (getCurrentEpoch v.abs).toNat = (u64 v.slot).toNat / 32 := by
    simp only [getCurrentEpoch, computeEpochAtSlot, UInt64.toNat_div, slots_per_epoch_toNat, View.abs_slot]
  have last := ready.lastSlot
  have small := ready.slotSmall
  rw [View.abs_slot] at last small
  obtain ⟨called, run, enabled⟩ := fulu_at_epoch (f := f) setting epoch (by omega) (by omega)
  obtain ⟨slot, decided, decidedv⟩ := decision_slot_ok (f := f) setting epoch (by omega) (by omega) (by omega)
  have here : u64 v.slot = u64 slot := UInt64.toNat_inj.mp (by rw [decidedv]; omega)
  have past : ¬ u64 epoch < getCurrentEpoch v.abs := by
    rw [UInt64.lt_iff_toNat_lt, u64_toNat]; omega
  have proposers := fun gloas named =>
    slot_proposers_corr setting v seed hseed indices given gloas named epoch (by omega)
  simp only [BeaconState.compute_proposer_indices, lh, past, run, enabled, decided, here, ↓reduceIte, ne_eq,
    not_true_eq_false, types.core.slot_epoch.Epoch.slot_iter, core.iter.traits.iterator.Iterator.map]
  cases f with
  | fulu => simp only [gloas_enabled_fulu, bind_ok]; exact proposers false rfl
  | gloas => simp only [gloas_enabled_gloas, bind_ok]; exact proposers true rfl

theorem retain_eq {T F : Type} (call : F → T → Result (Bool × F)) (c : F) (keep : T → Bool)
    (each : ∀ x, call c x = ok (keep x, c)) : ∀ xs : List T, Model.retain call c xs = ok (xs.filter keep) := by
  intro xs
  induction xs with
  | nil => rfl
  | cons x xs ih =>
    rw [Model.retain, each, bind_ok]
    simp only [ih, lh, List.filter_cons]

/-- From Gloas, the slashed validators are not candidates. -/
theorem retain_candidates (h64 : System.Platform.numBits = 64) (v : View .gloas)
    (slashed : SlashedOk v.abs v.slashings_cache)
    (fresh : v.slashings_cache.latest_block_slot = some v.latest_block_header.slot)
    (active : alloc.vec.Vec Usize) (known : ∀ j ∈ active.val, j.val < v.abs.validators.data.size) :
    ∃ kept, alloc.vec.Vec.retain alloc.alloc.Global
        BeaconState.get_beacon_proposer_indices.closure_1.Insts.CoreOpsFunctionFnMutTupleUsizeBool active
        v.slashings_cache = ok kept ∧
      (kept.val.map index).toArray = proposerCandidates v.abs (active.val.map index).toArray ∧
      (∀ j ∈ kept.val, j ∈ active.val) ∧ kept.val.length ≤ active.val.length := by
  let keep : Usize → Bool := fun j => !(v.slashings_cache.slashed_validators.vals.any fun y =>
    @decide (HEq y j) (Classical.propDecidable _))
  have run := retain_eq
    BeaconState.get_beacon_proposer_indices.closure_1.Insts.CoreOpsFunctionFnMutTupleUsizeBool.call_mut
    v.slashings_cache keep (fun x => by
      simp only [BeaconState.get_beacon_proposer_indices.closure_1.Insts.CoreOpsFunctionFnMutTupleUsizeBool.call_mut,
        types.state.slashings_cache.SlashingsCache.is_slashed, rpds.set.hash_trie_set.HashTrieSet.contains, lh]
      refine congrArg (fun b => ok (b, v.slashings_cache)) ?_
      simp only [keep]
      cases v.slashings_cache.slashed_validators.vals.any _ <;> rfl) active.val
  have short : (active.val.filter keep).length ≤ active.val.length := List.length_filter_le _ _
  have small : (active.val.filter keep).length ≤ Usize.max := Nat.le_trans short active.property
  refine ⟨.from (active.val.filter keep) small, ?_, ?_, ?_, by simpa using short⟩
  · simp only [alloc.vec.Vec.retain, run, bind_ok, small, ↓reduceDIte]
  · rw [proposerCandidates, ite_eq_left (show Fork.glamsterdam ≤ Live.gloas.fork by decide)]
    simp only [List.filter_toArray, List.filter_map, alloc.vec.Vec.from_val]
    refine congrArg List.toArray (congrArg (List.map index) (List.filter_congr fun j mem => ?_))
    have inside := known j mem
    have listed := slashed _ fresh (by rw [View.abs_latest_block_header]; rfl) j
    rw [Array.getElem?_eq_getElem inside] at listed
    simp only [Function.comp_apply, index_toNat h64, Array.getElem?_eq_getElem inside, keep]
    refine congrArg Bool.not (Bool.eq_iff_iff.mpr ?_)
    simp only [List.any_eq_true, decide_eq_true_eq, heq_eq_eq, exists_eq_right]
    exact listed.trans (by simp)
  · intro j mem
    exact List.mem_of_mem_filter (by simpa using mem)

theorem active_known (setting : Setting spec config) (v : View f) (epoch : Epoch) (active : List Usize)
    (same : active.map index = getActiveValidatorIndices v.abs epoch) :
    ∀ j ∈ active, j.val < v.abs.validators.data.size := by
  intro j mem
  have inside := lt_size_of_mem_getActiveValidatorIndices
    (show index j ∈ getActiveValidatorIndices v.abs epoch by rw [← same]; exact List.mem_map_of_mem mem)
  rwa [index_toNat setting.h64] at inside

/-- The candidates of the code, with the seed: the code after it has read the active validators. -/
theorem proposer_candidates_ok (setting : Setting spec config) (v : View f) (ready : LookaheadReady config v)
    (active : alloc.vec.Vec Usize)
    (same : active.val.map index = getActiveValidatorIndices v.abs (getCurrentEpoch v.abs + 2)) :
    ProposerCandidates v (alloc.vec.Vec.deref active) := by
  refine ⟨?_, ?_⟩
  · simpa [alloc.vec.Vec.deref] using active_known setting v _ _ same
  · have := congrArg List.length same
    rw [List.length_map] at this
    have := ready.few
    simp only [alloc.vec.Vec.deref, Slice.from_val]
    omega

end LeanLh.Refines.Selection

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry LeanLh.Refines.Hashing Selection
open types.state.beacon_state

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The proposers of the epoch after the next one. The code draws them at the end of the current epoch only. -/
theorem get_beacon_proposer_indices_corr (setting : Setting spec config) (v : View f) (ready : LookaheadReady config v)
    (epoch : types.core.slot_epoch.Epoch) (later : (u64 epoch).toNat = (getCurrentEpoch v.abs).toNat + 2) :
    ReadCorr (BeaconState.get_beacon_proposer_indices v.state epoch spec)
      (getBeaconProposerIndices v.abs (u64 epoch)) (fun l p => l.val.map index = p.toList) := by
  have low := getCurrentEpoch_lt v.abs
  have next := next_toNat v.abs
  have two : u64 epoch = getCurrentEpoch v.abs + 2 := UInt64.toNat_inj.mp (by
    rw [later, UInt64.toNat_add]; show _ = (_ + 2) % 2 ^ 64; omega)
  obtain ⟨active, activeRun, same⟩ := get_active_validator_indices_ok setting v epoch (by rw [← u64_toNat, later]; omega)
  have seedCorr := get_seed_corr setting v epoch .BeaconProposer DOMAIN_BEACON_PROPOSER spec.domain_beacon_proposer rfl
    setting.fits.domain_beacon_proposer
  have ge : u64 epoch ≥ getCurrentEpoch v.abs := by rw [ge_iff_le, UInt64.le_iff_toNat_le]; omega
  have sum : addChecked (getCurrentEpoch v.abs) 1 = .ok (getCurrentEpoch v.abs + 1) :=
    ite_eq_left (by show _ + 1 < 2 ^ 64; omega)
  have past : ¬ u64 epoch ≤ getCurrentEpoch v.abs + 1 := by rw [UInt64.le_iff_toNat_le]; omega
  unfold BeaconState.get_beacon_proposer_indices getBeaconProposerIndices
  have tail : ∀ kept : alloc.vec.Vec Usize, ProposerCandidates v (alloc.vec.Vec.deref kept) →
      (kept.val.map index).toArray = proposerCandidates v.abs (getActiveValidatorIndices v.abs (u64 epoch)).toArray →
      ReadCorr (do
          let r4 ← BeaconState.get_seed v.state epoch .BeaconProposer spec
          let cf3 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r4
          match cf3 with
          | .Continue val3 =>
            let s ← alloy_primitives.bits.fixed.FixedBytes.as_slice val3
            BeaconState.compute_proposer_indices v.state epoch s (alloc.vec.Vec.deref kept) spec
          | .Break residual =>
            core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual (alloc.vec.Vec Usize)
              (core.convert.FromSame BeaconStateError) residual)
        (do
          let seed ← getSeed v.abs (u64 epoch) DOMAIN_BEACON_PROPOSER
          computeProposerIndices v.abs (u64 epoch) seed
            (proposerCandidates v.abs (getActiveValidatorIndices v.abs (u64 epoch)).toArray))
        (fun l p => l.val.map index = p.toList) := by
    intro kept given candidates
    rcases seedCorr with ⟨_, seed', run, value, seed, rfl, rfl⟩ | ⟨_, err, run, value, e, rfl⟩
    · have size : (Array.to_slice seed).val.length = 32 := by simp
      have draws := compute_proposer_indices_corr setting v ready epoch (by rw [← u64_toNat]; exact later)
        (Array.to_slice seed) size _ given
      rw [sliceBytes_root _ size seed (by simp)] at draws
      simp only [run, value, lh, alloy_primitives.bits.fixed.FixedBytes.as_slice]
      rw [← candidates]
      simpa [alloc.vec.Vec.deref] using draws
    · simp only [run, value, lh]
      exact .inr ⟨_, err, rfl, rfl, e, rfl⟩
  simp only [active_checked setting v, activeRun]
  simp only [lh, ge, sum, u64_toU64, past, ↓reduceIte] at tail ⊢
  cases f with
  | fulu =>
    simp only [gloas_enabled_fulu, bind_ok, Bool.false_eq_true, ↓reduceIte]
    exact tail active (proposer_candidates_ok setting v ready active (by rw [same, two]))
      (by rw [same, proposerCandidates, ite_eq_right (by decide)])
  | gloas =>
    obtain ⟨slashed, fresh⟩ := ready.slashed rfl
    obtain ⟨kept, retained, candidates, fromActive, short⟩ := retain_candidates setting.h64 v slashed fresh active
      (active_known setting v _ _ same)
    have given := proposer_candidates_ok setting v ready active (by rw [same, two])
    simp only [gloas_enabled_gloas, bind_ok, ↓reduceIte, types.state.slashings_cache.SlashingsCache.check_initialized,
      types.state.slashings_cache.SlashingsCache.is_initialized, fresh, retained,
      core.option.Option.Insts.CoreCmpPartialEqOption.eq, lh, decide_true]
    refine tail kept ⟨?_, ?_⟩ (by rw [candidates, same])
    · intro j mem
      refine given.known j ?_
      simp only [alloc.vec.Vec.deref, Slice.from_val] at mem ⊢
      exact fromActive j mem
    · have := given.few
      simp only [alloc.vec.Vec.deref, Slice.from_val] at this ⊢
      omega

end LeanLh.Refines
