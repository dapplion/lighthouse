module

public import LeanLh.Refines.Bulk.Defs

/-!
# The cache of checked deposit signatures

At its first slot, Gloas turns some pending deposits into builders, and that needs the signature of each one. The import passes a
cache of answers, `builder_onboarding_cache`, to each function that can cross this slot. The proofs about the translated functions
have no cache. Here is the same for any cache.

This rests on the trusted model of `is_valid_deposit_signature_cached` in `FunsExternal.lean`: the answer is the one of the check
itself, for any cache. That is right when the cache only holds right answers. In the Rust each entry is the result of this check
for the deposit with this root (`builder_deposits_cache.rs`), but no theorem says so, as the cache is behind a lock and is not
translated.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open lean_entry
open state_processing.upgrade.gloas state_processing.state_advance

variable {spec : types.core.chain_spec.ChainSpec}

abbrev BuildersCache := state_processing.builder_deposits_cache.OnboardBuildersCache

/-- The trusted model does not read the cache. -/
theorem is_valid_deposit_signature_any (cache : Option BuildersCache) (deposit : types.deposit.pending_deposit.PendingDeposit) :
    state_processing.builder_deposits_cache.is_valid_deposit_signature_cached cache deposit spec =
      state_processing.builder_deposits_cache.is_valid_deposit_signature_cached none deposit spec := rfl

theorem onboard_builders_any (cache : Option BuildersCache) (state : types.state.beacon_state.BeaconState) :
    onboard_builders_from_pending_deposits state cache spec = onboard_builders_from_pending_deposits state none spec := by
  have body : onboard_builders_from_pending_deposits_loop.body cache spec =
      onboard_builders_from_pending_deposits_loop.body none spec := by
    funext iter state pending keys builders indices
    simp only [onboard_builders_from_pending_deposits_loop.body, is_valid_deposit_signature_any cache]
  simp only [onboard_builders_from_pending_deposits, onboard_builders_from_pending_deposits_loop, body]

/-- The read of the cache never fails. -/
theorem cache_dropped {α : Type} (context : GloasVerificationContext) (rest : Result α) :
    (do let _ ← GloasVerificationContext.cache context; rest) = rest := by
  cases context <;> simp only [GloasVerificationContext.cache, bind_ok]

/-- The upgrade does not depend on the cache. -/
theorem upgrade_to_gloas_any (context : GloasVerificationContext) (state : types.state.beacon_state.BeaconState) :
    upgrade_to_gloas state context spec = upgrade_to_gloas state .FullVerification spec := by
  have states : upgrade_state_to_gloas state context spec = upgrade_state_to_gloas state .FullVerification spec := by
    simp only [upgrade_state_to_gloas, onboard_builders_any, cache_dropped]
  simp only [upgrade_to_gloas, states]

/-- No slot depends on the cache. -/
theorem per_slot_processing_any (context : GloasVerificationContext) (state : types.state.beacon_state.BeaconState)
    (root : Option (alloy_primitives.bits.fixed.FixedBytes 32#usize)) :
    state_processing.per_slot_processing.per_slot_processing state root context spec =
      state_processing.per_slot_processing.per_slot_processing state root .FullVerification spec := by
  simp only [state_processing.per_slot_processing.per_slot_processing, upgrade_to_gloas_any context]

theorem from_cache_ok (cache : Option BuildersCache) :
    ∃ context, GloasVerificationContext.from_cache cache = ok context := by
  cases cache <;> exact ⟨_, rfl⟩

theorem complete_state_advance_any (cache : Option BuildersCache) (state : types.state.beacon_state.BeaconState)
    (root : Option (alloy_primitives.bits.fixed.FixedBytes 32#usize)) (slot : types.core.slot_epoch.Slot) :
    complete_state_advance state root slot cache spec = complete_state_advance state root slot none spec := by
  have body : complete_state_advance_loop.body slot cache spec = complete_state_advance_loop.body slot none spec := by
    funext state root
    obtain ⟨context, made⟩ := from_cache_ok cache
    simp only [complete_state_advance_loop.body, made, show GloasVerificationContext.from_cache none = ok .FullVerification from rfl,
      bind_ok, per_slot_processing_any context]
  simp only [complete_state_advance, complete_state_advance_loop, body]

theorem partial_state_advance_any (cache : Option BuildersCache) (state : types.state.beacon_state.BeaconState)
    (root : Option (alloy_primitives.bits.fixed.FixedBytes 32#usize)) (slot : types.core.slot_epoch.Slot) :
    partial_state_advance state root slot cache spec = partial_state_advance state root slot none spec := by
  obtain ⟨context, made⟩ := from_cache_ok cache
  have none_ : GloasVerificationContext.from_cache none = ok .FullVerification := rfl
  have body0 : partial_state_advance_loop0.body slot cache spec = partial_state_advance_loop0.body slot none spec := by
    funext state root
    simp only [partial_state_advance_loop0.body, made, none_, bind_ok, per_slot_processing_any context]
  have body1 : partial_state_advance_loop1.body slot cache spec = partial_state_advance_loop1.body slot none spec := by
    funext state root
    simp only [partial_state_advance_loop1.body, made, none_, bind_ok, per_slot_processing_any context]
  have body2 : partial_state_advance_loop2.body slot cache spec = partial_state_advance_loop2.body slot none spec := by
    funext state root
    simp only [partial_state_advance_loop2.body, made, none_, bind_ok, per_slot_processing_any context]
  have body3 : partial_state_advance_loop3.body slot cache spec = partial_state_advance_loop3.body slot none spec := by
    funext state root
    simp only [partial_state_advance_loop3.body, made, none_, bind_ok, per_slot_processing_any context]
  simp only [partial_state_advance, partial_state_advance_loop0, partial_state_advance_loop1, partial_state_advance_loop2,
    partial_state_advance_loop3, body0, body1, body2, body3]

/-- `cheap_state_advance_to_obtain_committees` of the import, line by line. The translated `signature_state_mainnet` is a copy of it
with no cache. The first state of the result is the one to check the signatures on. The second is the loaded state, with more
caches when the block is in its epoch. -/
noncomputable def signature_state_cached (cache : Option BuildersCache) (state : types.state.beacon_state.BeaconState)
    (state_root : Option (alloy_primitives.bits.fixed.FixedBytes 32#usize)) (block_slot : types.core.slot_epoch.Slot)
    (spec : types.core.chain_spec.ChainSpec) :
    Result (core.result.Result types.state.beacon_state.BeaconState StateTransitionError × types.state.beacon_state.BeaconState) := do
  let block_epoch ← types.core.slot_epoch.Slot.epoch block_slot 32#u64
  let epoch ← types.state.beacon_state.BeaconState.current_epoch state
  if epoch.val = block_epoch.val then
    -- The committees of the previous and of the current epoch, on the state itself.
    let (built, state) ← types.state.beacon_state.BeaconState.build_committee_cache state .Previous spec
    match built with
    | .Err e => ok (.Err (.Caches e), state)
    | .Ok _ =>
      let (built, state) ← types.state.beacon_state.BeaconState.build_committee_cache state .Current spec
      match built with
      | .Err e => ok (.Err (.Caches e), state)
      | .Ok _ => ok (.Ok state, state)
  else
    let slot ← types.state.beacon_state.BeaconState.slot state
    if block_slot.val < slot.val then ok (.Err .BlockNotAfterState, state) else do
    -- A copy goes to the first slot of the epoch of the block.
    let target_slot ← types.core.slot_epoch.Epoch.start_slot block_epoch 32#u64
    let (advanced, copy) ← partial_state_advance state state_root target_slot cache spec
    match advanced with
    | .Err e => ok (.Err (.Advance e), state)
    | .Ok _ =>
      let (built, copy) ← types.state.beacon_state.BeaconState.build_committee_cache copy .Previous spec
      match built with
      | .Err e => ok (.Err (.Caches e), state)
      | .Ok _ =>
        let (built, copy) ← types.state.beacon_state.BeaconState.build_committee_cache copy .Current spec
        match built with
        | .Err e => ok (.Err (.Caches e), state)
        | .Ok _ => ok (.Ok copy, state)

/-- With no cache it is the translated function. -/
theorem signature_state_cached_none (state : types.state.beacon_state.BeaconState)
    (root : Option (alloy_primitives.bits.fixed.FixedBytes 32#usize)) (slot : types.core.slot_epoch.Slot) :
    signature_state_cached none state root slot spec = signature_state_mainnet state root slot spec := by
  unfold signature_state_cached signature_state_mainnet
  have epochs : ∀ a b : types.core.slot_epoch.Epoch, a.val = b.val ↔ StateAbs.u64 a = StateAbs.u64 b := fun a b =>
    ⟨fun same => congrArg _ (UScalar.eq_of_val_eq same), fun same => congrArg _ (u64_injective same)⟩
  have slots : ∀ a b : types.core.slot_epoch.Slot, a.val < b.val ↔ StateAbs.u64 a < StateAbs.u64 b := fun a b => by
    rw [UInt64.lt_iff_toNat_lt, u64_toNat, u64_toNat]
  simp only [types.state.beacon_state.Clone.clone, lh, epochs, slots, decide_eq_true_eq, gt_iff_lt]
  refine congrArg _ (funext fun epoch => ?_)
  split
  · refine congrArg _ (funext fun ⟨built, one⟩ => ?_)
    cases built with
    | Err e => simp only [StateTransitionError.Caches.constructor, StateTransitionError.Advance.constructor, lh]
    | Ok _ =>
      simp only [lh]
      refine congrArg _ (funext fun ⟨built, two⟩ => ?_)
      cases built <;> simp only [StateTransitionError.Caches.constructor, StateTransitionError.Advance.constructor, lh]
  · refine congrArg _ (funext fun here => ?_)
    split
    · rfl
    · refine congrArg _ (funext fun ⟨advanced, copy⟩ => ?_)
      cases advanced with
      | Err e => simp only [StateTransitionError.Caches.constructor, StateTransitionError.Advance.constructor, lh]
      | Ok _ =>
        simp only [lh]
        refine congrArg _ (funext fun ⟨built, one⟩ => ?_)
        cases built with
        | Err e => simp only [StateTransitionError.Caches.constructor, StateTransitionError.Advance.constructor, lh]
        | Ok _ =>
          simp only [lh]
          refine congrArg _ (funext fun ⟨built, two⟩ => ?_)
          cases built <;> simp only [StateTransitionError.Caches.constructor, StateTransitionError.Advance.constructor, lh]

/-- And with any cache too. -/
theorem signature_state_cached_eq (cache : Option BuildersCache) (state : types.state.beacon_state.BeaconState)
    (root : Option (alloy_primitives.bits.fixed.FixedBytes 32#usize)) (slot : types.core.slot_epoch.Slot) :
    signature_state_cached cache state root slot spec = signature_state_mainnet state root slot spec := by
  rw [← signature_state_cached_none]
  simp only [signature_state_cached, partial_state_advance_any cache]

end LeanLh.Refines
