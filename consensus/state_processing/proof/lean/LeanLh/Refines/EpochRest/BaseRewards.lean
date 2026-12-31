module

public import LeanLh.Refines.EpochRest.Forks
public import LeanLh.Refines.EpochRest.Sums
public import LeanLh.Refines.EpochLoop.Basics
public import LeanLh.Spec.IncrementsCache

/-!
# The table of base rewards

`PreEpochCache::into_epoch_cache` computes the base reward for each whole number of increments, from 0 to 2048.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs
open lean_entry.state_processing.epoch_cache
open lean_entry.state_processing.common

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace EpochRest

theorem push_ok {T : Type} (xs : alloc.vec.Vec T) (x : T) (room : xs.val.length < Usize.max) :
    ∃ ys, alloc.vec.Vec.push xs x = ok ys ∧ ys.val = xs.val ++ [x] := by
  have := alloc.vec.Vec.push_spec xs x room
  revert this
  cases alloc.vec.Vec.push xs x <;> simp

/-! ## The base reward of one increment -/

theorem integer_sqrt_ok (x : U64) :
    ∃ r : U64, integer_sqrt.IntegerSquareRoot.integer_sqrt x = ok r ∧ r.val = Nat.sqrt x.val :=
  ⟨_, by simp only [integer_sqrt.IntegerSquareRoot.integer_sqrt, ↓reduceDIte]; rfl, rfl⟩

/-- `BaseRewardPerIncrement::new` is `getBaseRewardPerIncrement`. -/
theorem base_reward_per_increment_ok (setting : Setting spec config) (total : U64) (low : 10 ^ 9 ≤ total.val) :
    ∃ per : U64, altair.BaseRewardPerIncrement.new total spec = ok (.Ok per) ∧
      getBaseRewardPerIncrement Preset.mainnet (u64 total) = .ok (u64 per) ∧ per.val = 64000000000 / Nat.sqrt total.val := by
  obtain ⟨root, run, value⟩ := integer_sqrt_ok total
  have same : integerSquareroot (u64 total) = u64 root := (u64_of_val (by
    rw [value, integerSquareroot, u64_toNat, UInt64.toNat_ofNat_of_lt' (Nat.lt_of_le_of_lt (Nat.sqrt_le_self _) (by have := total.hBounds; simpa using this))])).symm
  have big : 31622 ≤ root.val := by rw [value]; exact Nat.le_sqrt.2 (by omega)
  have some_ : u64 root ≠ 0 := fun zero => by
    have := congrArg UInt64.toNat zero; rw [u64_toNat, UInt64.toNat_zero] at this; omega
  have product : mulChecked Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT Preset.mainnet.BASE_REWARD_FACTOR =
      .ok 64000000000 := rfl
  have quotient : divChecked 64000000000 (u64 root) = .ok (64000000000 / u64 root) := by
    rw [divChecked, ite_eq_right some_]
  refine ⟨toU64 (64000000000 / u64 root), ?_, ?_, ?_⟩
  · simp only [altair.BaseRewardPerIncrement.new, altair.get_base_reward_per_increment,
      altair.BaseRewardPerIncrement.constructor, lh, setting.fits.effective_balance_increment,
      setting.fits.base_reward_factor, product, run, u64_toU64, quotient]
  · rw [getBaseRewardPerIncrement, product, same, u64_toU64]
    show liftArith (divChecked 64000000000 (u64 root)) = _
    rw [quotient]; rfl
  · rw [toU64_val, UInt64.toNat_div, u64_toNat, value]; rfl

/-! ## The loop -/

/-- One turn of the loop. The translation passes each field of `spec` on its own. -/
def rewardsTurn (spec : types.core.chain_spec.ChainSpec) (key : types.state.epoch_cache.EpochCacheKey)
    (balances : alloc.vec.Vec U64) (queue : types.state.activation_queue.ActivationQueue) (sqrt : base.SqrtTotalActiveBalance)
    (per : altair.BaseRewardPerIncrement) (x : core.ops.range.RangeInclusive U64 × alloc.vec.Vec U64) :=
  PreEpochCache.into_epoch_cache_loop.body key.epoch key.decision_block_root balances queue
    spec.config_name spec.genesis_slot spec.far_future_epoch spec.base_rewards_per_epoch
    spec.deposit_contract_tree_depth spec.max_committees_per_slot spec.target_committee_size
    spec.min_per_epoch_churn_limit spec.max_per_epoch_activation_churn_limit spec.churn_limit_quotient
    spec.shuffle_round_count spec.min_genesis_active_validator_count spec.min_genesis_time spec.hysteresis_quotient
    spec.hysteresis_downward_multiplier spec.hysteresis_upward_multiplier spec.proportional_slashing_multiplier
    spec.min_deposit_amount spec.max_effective_balance spec.ejection_balance spec.effective_balance_increment
    spec.genesis_fork_version spec.bls_withdrawal_prefix_byte spec.eth1_address_withdrawal_prefix_byte
    spec.compounding_withdrawal_prefix_byte spec.builder_withdrawal_prefix_byte spec.genesis_delay
    spec.seconds_per_slot spec.slot_duration_ms spec.min_attestation_inclusion_delay spec.min_seed_lookahead
    spec.max_seed_lookahead spec.min_epochs_to_inactivity_penalty spec.min_validator_withdrawability_delay
    spec.shard_committee_period spec.proposer_reorg_cutoff_bps spec.attestation_due_bps spec.attestation_due_bps_gloas
    spec.payload_due_bps spec.payload_attestation_due_bps spec.aggregate_due_bps spec.aggregate_due_bps_gloas
    spec.sync_message_due_bps spec.sync_message_due_bps_gloas spec.contribution_due_bps
    spec.contribution_due_bps_gloas spec.unaggregated_attestation_due spec.unaggregated_attestation_due_gloas
    spec.payload_due spec.payload_attestation_due spec.aggregate_attestation_due spec.aggregate_attestation_due_gloas
    spec.sync_message_due spec.sync_message_due_gloas spec.contribution_and_proof_due
    spec.contribution_and_proof_due_gloas spec.builder_bid_deadline spec.base_reward_factor
    spec.whistleblower_reward_quotient spec.proposer_reward_quotient spec.inactivity_penalty_quotient
    spec.min_slashing_penalty_quotient spec.domain_beacon_proposer spec.domain_beacon_attester spec.domain_randao
    spec.domain_deposit spec.domain_voluntary_exit spec.domain_selection_proof spec.domain_aggregate_and_proof
    spec.domain_beacon_builder spec.domain_ptc_attester spec.domain_proposer_preferences spec.domain_builder_deposit
    spec.domain_execution_proof spec.proposer_score_boost spec.reorg_head_weight_threshold
    spec.reorg_parent_weight_threshold spec.reorg_max_epochs_since_finalization spec.confirmation_byzantine_threshold
    spec.eth1_follow_distance spec.seconds_per_eth1_block spec.deposit_chain_id spec.deposit_network_id
    spec.deposit_contract_address spec.gas_limit_adjustment_factor spec.inactivity_penalty_quotient_altair
    spec.min_slashing_penalty_quotient_altair spec.proportional_slashing_multiplier_altair
    spec.epochs_per_sync_committee_period spec.inactivity_score_bias spec.inactivity_score_recovery_rate
    spec.min_sync_committee_participants spec.update_timeout spec.domain_sync_committee
    spec.domain_sync_committee_selection_proof spec.domain_contribution_and_proof spec.altair_fork_version
    spec.altair_fork_epoch spec.inactivity_penalty_quotient_bellatrix spec.min_slashing_penalty_quotient_bellatrix
    spec.proportional_slashing_multiplier_bellatrix spec.bellatrix_fork_version spec.bellatrix_fork_epoch
    spec.terminal_total_difficulty spec.terminal_block_hash spec.terminal_block_hash_activation_epoch
    spec.capella_fork_version spec.capella_fork_epoch spec.max_validators_per_withdrawals_sweep
    spec.deneb_fork_version spec.deneb_fork_epoch spec.electra_fork_version spec.electra_fork_epoch
    spec.unset_deposit_requests_start_index spec.full_exit_request_amount spec.min_activation_balance
    spec.max_effective_balance_electra spec.min_slashing_penalty_quotient_electra
    spec.whistleblower_reward_quotient_electra spec.max_pending_partials_per_withdrawals_sweep
    spec.min_per_epoch_churn_limit_electra spec.max_per_epoch_activation_exit_churn_limit spec.fulu_fork_version
    spec.fulu_fork_epoch spec.number_of_custody_groups spec.data_column_sidecar_subnet_count spec.samples_per_slot
    spec.custody_requirement spec.validator_custody_requirement spec.balance_per_additional_custody_group
    spec.gloas_fork_version spec.gloas_fork_epoch spec.builder_payment_threshold_numerator
    spec.builder_payment_threshold_denominator spec.min_builder_withdrawability_delay spec.churn_limit_quotient_gloas
    spec.consolidation_churn_limit_quotient spec.max_per_epoch_activation_churn_limit_gloas spec.gas_limit_schedule
    spec.heze_fork_version spec.heze_fork_epoch spec.izar_fork_version spec.izar_fork_epoch
    spec.attester_slashings_disabled_epoch spec.boot_nodes spec.network_id spec.target_aggregators_per_committee
    spec.max_payload_size spec.max_request_blocks spec.min_epochs_for_block_requests spec.ttfb_timeout
    spec.resp_timeout spec.attestation_propagation_slot_range spec.maximum_gossip_clock_disparity
    spec.message_domain_invalid_snappy spec.message_domain_valid_snappy spec.subnets_per_node
    spec.epochs_per_subnet_subscription spec.attestation_subnet_count spec.attestation_subnet_extra_bits
    spec.attestation_subnet_prefix_bits spec.max_request_blocks_deneb spec.max_request_blob_sidecars
    spec.max_request_data_column_sidecars spec.min_epochs_for_blob_sidecars_requests spec.blob_sidecar_subnet_count
    spec.max_blobs_per_block spec.max_blobs_per_block_electra spec.blob_sidecar_subnet_count_electra
    spec.max_request_blob_sidecars_electra spec.blob_schedule spec.min_epochs_for_data_column_sidecars_requests
    spec.max_request_payloads spec.min_transaction_gas spec.max_blocks_by_root_request
    spec.max_blocks_by_root_request_deneb spec.max_blobs_by_root_request spec.max_data_columns_by_root_request
    spec.max_payload_envelopes_by_root_request spec.domain_application_mask spec.domain_bls_to_execution_change
    key.epoch sqrt per spec.effective_balance_increment x.1 x.2

/-- The next number of a closed range. -/
theorem closed_next_some {i last : U64} (le : i.val ≤ last.val) :
    ∃ range : core.ops.range.RangeInclusive U64,
      core.ops.range.RangeInclusive.Insts.CoreIterTraitsIteratorIterator.next core.iter.range.StepU64 ⟨i, last, false⟩ =
        ok (some i, range) ∧ range.end = last ∧
      ((i.val < last.val ∧ range.start.val = i.val + 1 ∧ range.exhausted = false) ∨ (i.val = last.val ∧ range.exhausted = true)) := by
  have lower : core.iter.range.StepU64.partialOrdInst.le i last = ok (decide (i.val ≤ last.val)) := rfl
  have less : core.iter.range.StepU64.partialOrdInst.lt i last = ok (decide (i.val < last.val)) := rfl
  have same : core.iter.range.StepU64.cloneInst.clone i = ok i := rfl
  have open_ : core.ops.range.RangeInclusive.is_empty core.iter.range.StepU64.partialOrdInst ⟨i, last, false⟩ = ok false := by
    simp only [core.ops.range.RangeInclusive.is_empty, Bool.false_eq_true, ↓reduceIte, lower, le, decide_true, bind_ok]
    rfl
  by_cases inside : i.val < last.val
  · obtain ⟨k, value, forward⟩ : ∃ k : U64, k.val = i.val + 1 ∧
        (core.iter.range.StepU64).forward_checked i 1#usize = ok (some k) := by
      have one : (1#usize).val = 1 := rfl
      have small := last.hBounds
      have fits : i.val + (1#usize).val ≤ UScalar.max .U64 := by
        have := last.hmax; simp only [UScalar.max] at this ⊢; omega
      refine ⟨UScalar.ofNatCore (i.val + (1#usize).val) (by omega), by simp, ?_⟩
      show core.iter.range.UScalarStep.forward_checked i 1#usize = _
      simp only [core.iter.range.UScalarStep.forward_checked, dite_eq_left fits]
    refine ⟨⟨k, last, false⟩, ?_, rfl, .inl ⟨inside, value, rfl⟩⟩
    simp only [core.ops.range.RangeInclusive.Insts.CoreIterTraitsIteratorIterator.next, open_, less, inside, decide_true, bind_ok,
      Bool.false_eq_true, ↓reduceIte]
    exact (congrArg (Aeneas.Std.bind · _) forward).trans (by simp only [bind_ok])
  · refine ⟨⟨i, last, true⟩, ?_, rfl, .inr ⟨by omega, rfl⟩⟩
    simp only [core.ops.range.RangeInclusive.Insts.CoreIterTraitsIteratorIterator.next, open_, less, inside, decide_false, bind_ok,
      Bool.false_eq_true, ↓reduceIte, same]

/-- A turn adds the base reward of the next number of increments. -/
theorem rewardsTurn_some (setting : Setting spec config) (f : Live) {key : types.state.epoch_cache.EpochCacheKey}
    (near : u64 key.epoch ≠ FAR_FUTURE_EPOCH) (started : f.start config ≤ u64 key.epoch)
    (balances : alloc.vec.Vec U64) (queue : types.state.activation_queue.ActivationQueue) (sqrt : base.SqrtTotalActiveBalance)
    (per : U64) (small : per.val ≤ 2023908) (i last : U64) (le : i.val ≤ last.val) (bound : last.val ≤ 2048)
    (rewards : alloc.vec.Vec U64) (size : rewards.val.length ≤ 2048) (range : core.ops.range.RangeInclusive U64)
    (next : core.ops.range.RangeInclusive.Insts.CoreIterTraitsIteratorIterator.next core.iter.range.StepU64 ⟨i, last, false⟩ =
        ok (some i, range)) :
    ∃ rewards' : alloc.vec.Vec U64, rewardsTurn spec key balances queue sqrt per (⟨i, last, false⟩, rewards) =
        ok (cont (range, rewards')) ∧
      ∃ reward : U64, rewards'.val = rewards.val ++ [reward] ∧ reward.val = i.val * per.val := by
  obtain ⟨called, named, notBase, _⟩ := max_effective_balance_ok setting.fits f near started
  have product : mulChecked (u64 i) (u64 spec.effective_balance_increment) = .ok (u64 i * 1000000000) := by
    rw [setting.fits.effective_balance_increment, mulChecked, ite_eq_left]
    · rfl
    · have : Preset.mainnet.EFFECTIVE_BALANCE_INCREMENT.toNat = 1000000000 := rfl
      rw [this, u64_toNat]; omega
  have quotient : divChecked (u64 i * 1000000000) (u64 spec.effective_balance_increment) = .ok (u64 i) := by
    rw [setting.fits.effective_balance_increment, divChecked, ite_eq_right (by decide)]
    refine congrArg Except.ok (UInt64.toNat_inj.mp ?_)
    rw [UInt64.toNat_div, UInt64.toNat_mul, u64_toNat]
    show i.val * 1000000000 % 2 ^ 64 / 1000000000 = i.val
    rw [Nat.mod_eq_of_lt (by omega)]; omega
  have least : i.val * per.val < 2 ^ 64 := Nat.lt_of_le_of_lt (Nat.mul_le_mul (by omega : _ ≤ 2048) small) (by decide)
  have reward : mulChecked (u64 i) (u64 per) = .ok (u64 i * u64 per) := by
    rw [mulChecked, ite_eq_left (by simpa using least)]
  have room : rewards.val.length < Usize.max := by
    have : 2 ^ 32 - 1 ≤ Usize.max := by scalar_tac
    omega
  obtain ⟨rewards', push, content⟩ := push_ok rewards (toU64 (u64 i * u64 per)) room
  refine ⟨rewards', ?_, _, content, ?_⟩
  · simp only [rewardsTurn, PreEpochCache.into_epoch_cache_loop.body, next, named, notBase, Bool.false_eq_true, ↓reduceIte,
      altair.get_base_reward,
      altair.BaseRewardPerIncrement.as_u64, lh, product, quotient, reward, u64_toU64, push]
  · rw [toU64_val, UInt64.toNat_mul, u64_toNat, u64_toNat, Nat.mod_eq_of_lt least]

/-- The cache with its table. -/
def cacheOf (spec : types.core.chain_spec.ChainSpec) (key : types.state.epoch_cache.EpochCacheKey) (balances : alloc.vec.Vec U64)
    (queue : types.state.activation_queue.ActivationQueue) (rewards : alloc.vec.Vec U64) : types.state.epoch_cache.EpochCache :=
  ⟨some ⟨⟨key, balances, rewards, queue, spec.effective_balance_increment⟩⟩⟩

/-- The turn after the last number builds the cache. -/
theorem rewardsTurn_none (spec : types.core.chain_spec.ChainSpec) (key : types.state.epoch_cache.EpochCacheKey) (balances : alloc.vec.Vec U64)
    (queue : types.state.activation_queue.ActivationQueue) (sqrt : base.SqrtTotalActiveBalance) (per : U64)
    (range : core.ops.range.RangeInclusive U64) (over : range.exhausted = true) (rewards : alloc.vec.Vec U64) :
    rewardsTurn spec key balances queue sqrt per (range, rewards) =
      ok (done (.Ok (cacheOf spec key balances queue rewards))) := by
  have next : core.ops.range.RangeInclusive.Insts.CoreIterTraitsIteratorIterator.next core.iter.range.StepU64 range =
      ok (none, range) := by
    simp only [core.ops.range.RangeInclusive.Insts.CoreIterTraitsIteratorIterator.next, core.ops.range.RangeInclusive.is_empty,
      over, ↓reduceIte, bind_ok]
  simp only [rewardsTurn, PreEpochCache.into_epoch_cache_loop.body, next, types.state.epoch_cache.EpochCache.new,
    alloc.rcs.arc.Arc.new, lh, cacheOf]

/-- The entry for `i` increments is `i` times the base reward of one. -/
def TableOk (per : U64) (rewards : List U64) : Prop :=
  ∀ (i : Nat) (reward : U64), rewards[i]? = some reward → reward.val = i * per.val

/-- The whole loop, from the entry `i` on. -/
theorem rewards_loop (setting : Setting spec config) (f : Live) {key : types.state.epoch_cache.EpochCacheKey}
    (near : u64 key.epoch ≠ FAR_FUTURE_EPOCH) (started : f.start config ≤ u64 key.epoch)
    (balances : alloc.vec.Vec U64) (queue : types.state.activation_queue.ActivationQueue) (sqrt : base.SqrtTotalActiveBalance)
    (per : U64) (small : per.val ≤ 2023908) (last : U64) (bound : last.val ≤ 2048) (left : Nat) :
    ∀ (i : U64) (rewards : alloc.vec.Vec U64), last.val - i.val = left → i.val ≤ last.val → rewards.val.length = i.val →
      TableOk per rewards.val →
      ∃ rewards' : alloc.vec.Vec U64, loop (rewardsTurn spec key balances queue sqrt per) (⟨i, last, false⟩, rewards) =
          ok (.Ok (cacheOf spec key balances queue rewards')) ∧
        rewards'.val.length = last.val + 1 ∧ TableOk per rewards'.val := by
  have more : ∀ (i : Nat) (rewards : List U64) (reward : U64), rewards.length = i → TableOk per rewards →
      reward.val = i * per.val → TableOk per (rewards ++ [reward]) := fun i rewards reward size table value j x at_ => by
    by_cases old : j < rewards.length
    · rw [List.getElem?_append_left old] at at_; exact table j x at_
    · rw [List.getElem?_append_right (by omega)] at at_
      have here : j - rewards.length = 0 := by
        have := (List.getElem?_eq_some_iff.mp at_).1; simpa using this
      rw [here] at at_
      simp only [List.getElem?_cons_zero, Option.some.injEq] at at_
      rw [← at_, value, ← size, show j = rewards.length by omega]
  induction left with
  | zero =>
    intro i rewards size le count table
    obtain ⟨range, next, _, ⟨inside, _⟩ | ⟨same, over⟩⟩ := closed_next_some le
    · omega
    obtain ⟨rewards', turn, reward, content, value⟩ := rewardsTurn_some setting f near started balances queue sqrt per small i last le
      bound rewards (by omega) range next
    refine ⟨rewards', ?_, by rw [content, List.length_append, count, same]; rfl, content ▸ more i.val _ _ count table value⟩
    rw [loop.eq_1, turn, bind_ok]
    show loop _ _ = _
    rw [loop.eq_1, rewardsTurn_none _ _ _ _ _ _ _ over, bind_ok]
  | succ left ih =>
    intro i rewards size le count table
    obtain ⟨⟨start, stop, exhausted⟩, next, ends, ⟨_, value, open_⟩ | ⟨same, _⟩⟩ := closed_next_some le
    case inr => omega
    simp only at ends value open_
    subst ends open_
    obtain ⟨rewards', turn, reward, content, amount⟩ := rewardsTurn_some setting f near started balances queue sqrt per small i stop le
      bound rewards (by omega) _ next
    obtain ⟨rewards'', rest, count', table'⟩ := ih start rewards' (by omega) (by omega)
      (by rw [content, List.length_append, count, value]; rfl) (content ▸ more i.val _ _ count table amount)
    exact ⟨rewards'', by rw [loop.eq_1, turn, bind_ok]; exact rest, count', table'⟩

end EpochRest

end LeanLh.Refines
