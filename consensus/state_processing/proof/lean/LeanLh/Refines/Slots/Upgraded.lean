module

public import LeanLh.Refines.Slots.UpgradeCopy
public import LeanLh.Refines.Selection.Defs
public import LeanLh.Spec.GloasBlockNeeds

/-!
# The upgrade to Gloas: the new state

`upgraded` is the state that `upgrade_state_to_gloas` makes before the builders and the window of the payload
committees. `upgrade_to_gloas_eq` says that the function makes it, then onboards the builders, then makes the window.
-/

@[expose] public section

namespace LeanLh.Refines.Upgrade

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry LeanLh.Refines.Onboard LeanLh.Refines.Hashing

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- Each recent payload counts as available, but not the one of this slot. -/
noncomputable def allButNow (slot : types.core.slot_epoch.Slot) : ssz.bitfield.Bitfield ssz.bitfield.Fixed.U8192 :=
  ⟨(List.replicate 8192 true).set (slot.val % 8192) false⟩

def emptyPayment : types.builder.builder_pending_payment.BuilderPendingPayment :=
  { weight := 0#u64, withdrawal := { fee_recipient := Array.repeat 20#usize 0#u8, amount := 0#u64, builder_index := 0#u64 },
    proposer_index := 0#u64 }

/-- `n` copies in a Rust vector. -/
def copies {T : Type} (n : Nat) (x : T) (h : n ≤ Usize.max) : alloc.vec.Vec T :=
  .from (List.replicate n x) (List.length_replicate.trans_le h)

theorem copies_val {T : Type} (n : Nat) (x : T) (h : n ≤ Usize.max) : (copies n x h).val = List.replicate n x := by
  simp [copies]

theorem copies_length {T : Type} (n : Nat) (x : T) (h : n ≤ Usize.max) : (copies n x h).val.length = n :=
  (congrArg List.length (copies_val n x h)).trans List.length_replicate

theorem small_512 : 512 ≤ Usize.max := by scalar_tac

noncomputable def emptyCommittee : ssz_types.fixed_vector.FixedVector.U512 U64 :=
  ⟨copies 512 0#u64 small_512, copies_length ..⟩

noncomputable def noPayments : Model.FixedList 64 types.builder.builder_pending_payment.BuilderPendingPayment :=
  ⟨List.replicate 64 emptyPayment, List.length_replicate⟩

noncomputable def noWindow : Model.FixedList 96 (ssz_types.fixed_vector.FixedVector.U512 U64) :=
  ⟨List.replicate 96 emptyCommittee, List.length_replicate⟩

/-- The bid of the latest block, as if its proposer built the payload. -/
noncomputable def firstBid (v : View .fulu) (requestsRoot : B256) : types.execution.execution_payload_bid.ExecutionPayloadBid where
  parent_block_hash := v.extra.parent_hash
  parent_block_root := v.latest_block_header.parent_root
  block_hash := v.extra.block_hash
  prev_randao := v.extra.prev_randao
  fee_recipient := Array.repeat 20#usize 0#u8
  gas_limit := v.extra.gas_limit
  builder_index := types.core.consts.gloas.BUILDER_INDEX_SELF_BUILD
  slot := v.latest_block_header.slot
  value := 0#u64
  execution_payment := 0#u64
  blob_kzg_commitments := ⟨.new _, Nat.zero_le _⟩
  execution_requests_root := requestsRoot

/-- The new state, before the builders and the window of the payload committees. -/
noncomputable def upgraded (spec : types.core.chain_spec.ChainSpec) (v : View .fulu) (requestsRoot : B256) : View .gloas where
  genesis_time := v.genesis_time
  genesis_validators_root := v.genesis_validators_root
  slot := v.slot
  fork := { previous_version := v.fork.current_version, current_version := spec.gloas_fork_version, epoch := v.currentEpoch }
  latest_block_header := v.latest_block_header
  block_roots := v.block_roots
  state_roots := v.state_roots
  historical_roots := v.historical_roots
  eth1_data := v.eth1_data
  eth1_data_votes := v.eth1_data_votes
  eth1_deposit_index := v.eth1_deposit_index
  validators := grown v.validators
  balances := grown v.balances
  randao_mixes := v.randao_mixes
  slashings := v.slashings
  previous_epoch_participation := grown v.previous_epoch_participation
  current_epoch_participation := grown v.current_epoch_participation
  justification_bits := v.justification_bits
  previous_justified_checkpoint := v.previous_justified_checkpoint
  current_justified_checkpoint := v.current_justified_checkpoint
  finalized_checkpoint := v.finalized_checkpoint
  inactivity_scores := grown v.inactivity_scores
  current_sync_committee := v.current_sync_committee
  next_sync_committee := v.next_sync_committee
  next_withdrawal_index := v.next_withdrawal_index
  next_withdrawal_validator_index := v.next_withdrawal_validator_index
  historical_summaries := v.historical_summaries
  deposit_requests_start_index := v.deposit_requests_start_index
  deposit_balance_to_consume := v.deposit_balance_to_consume
  exit_balance_to_consume := v.exit_balance_to_consume
  earliest_exit_epoch := v.earliest_exit_epoch
  consolidation_balance_to_consume := v.consolidation_balance_to_consume
  earliest_consolidation_epoch := v.earliest_consolidation_epoch
  pending_deposits := grown v.pending_deposits
  pending_partial_withdrawals := grown v.pending_partial_withdrawals
  pending_consolidations := grown v.pending_consolidations
  proposer_lookahead := v.proposer_lookahead
  total_active_balance := v.total_active_balance
  committee_caches := v.committee_caches
  progressive_balances_cache := v.progressive_balances_cache
  pubkey_cache := v.pubkey_cache
  exit_cache := v.exit_cache
  slashings_cache := v.slashings_cache
  epoch_cache := v.epoch_cache
  extra :=
    { latest_block_hash := v.extra.block_hash
      builders := Model.BoundedList.empty Usize.max _
      next_withdrawal_builder_index := 0#u64
      execution_payload_availability := allButNow v.slot
      builder_pending_payments := noPayments
      builder_pending_withdrawals := Model.BoundedList.empty Usize.max _
      latest_execution_payload_bid := firstBid v requestsRoot
      payload_expected_withdrawals := Model.BoundedList.empty Usize.max _
      ptc_window := noWindow }

/-! ## The constants of the function -/

/-- A closure of the source that turns an error of the bitfield into one of the state. -/
theorem bits_error {E F O : Type} {T : Type} (f : core.ops.function.FnOnce O E F) (a : T) (o : O) :
    core.result.Result.map_err f (.Ok a) o = ok (.Ok a) := rfl

theorem bytes_of_bits : (8192#usize / 8#usize : Result Usize) = ok 1024#usize := by
  obtain ⟨q, run, val⟩ := spec_imp_exists (Usize.div_spec 8192#usize (y := 8#usize) (by scalar_tac))
  rw [run]; congr 1; scalar_tac

/-- `1024` bytes of ones. -/
theorem ones_ok : ∃ v, alloc.vec.from_elem_global core.clone.CloneU8 255#u8 1024#usize = ok v ∧
    ssz.bitfield.Bitfield.from_bytes.U8192 ⟨v⟩ = ok (.Ok ⟨List.replicate 8192 true⟩) := by
  obtain ⟨v, made, value, -⟩ := spec_imp_exists (alloc.vec.from_elem_global_spec core.clone.CloneU8 255#u8 1024#usize rfl)
  have size : v.val.length = 1024 := by rw [value, List.length_replicate]; rfl
  have byte : (List.range 8).map (255#u8).val.testBit = List.replicate 8 true := by decide
  have flat : ∀ n, (List.replicate n 255#u8).flatMap (fun x => (List.range 8).map x.val.testBit) =
      List.replicate (n * 8) true := by
    intro n
    induction n with
    | zero => rfl
    | succ n ih => rw [List.replicate_succ, List.flatMap_cons, ih, byte, List.replicate_append_replicate]; congr 1; omega
  refine ⟨v, made, ?_⟩
  simp only [ssz.bitfield.Bitfield.from_bytes.U8192, size, ↓reduceIte]
  rw [value, show (1024#usize).val = 1024 from rfl, flat]

/-- The execution requests with no request. -/
def noRequests : types.execution.execution_requests.ExecutionRequestsGloas :=
  ⟨⟨.new _, Nat.zero_le _⟩, ⟨.new _, Nat.zero_le _⟩, ⟨.new _, Nat.zero_le _⟩, ⟨.new _, Nat.zero_le _⟩, ⟨.new _, Nat.zero_le _⟩⟩

theorem no_requests_ok : types.execution.execution_requests.Default.default = ok noRequests := by
  simp only [types.execution.execution_requests.Default.default, lh,
    ssz_types.progressive_variable_list.Default.default.U18446744073709551615, ssz_types.progressive_variable_list.Default.default.U16,
    ssz_types.progressive_variable_list.Default.default.U2, ssz_types.progressive_variable_list.Default.default.U64]
  rfl

theorem no_requests_root : ∃ r, SszType.hashTreeRoot (ExecutionRequests.empty Preset.mainnet .glamsterdam) = .ok (root r) ∧
    types.execution.execution_requests.TreeHash.tree_hash_root noRequests = ok r := by
  obtain ⟨r, made⟩ := LeanLh.Spec.empty_requests_root
  have same : requestsGloas noRequests = ExecutionRequests.empty Preset.mainnet .glamsterdam := by
    simp only [requestsGloas, noRequests, ExecutionRequests.empty]
    rfl
  exact ⟨toRoot r, by rw [root_toRoot, made], by
    rw [types.execution.execution_requests.TreeHash.tree_hash_root, same, treeRoot_ok made]⟩

theorem committee_ok : ssz_types.fixed_vector.FixedVector.from_elem.U512 0#u64 = ok emptyCommittee := by
  rw [ssz_types.fixed_vector.FixedVector.from_elem.U512, dite_eq_left (by rw [List.length_replicate]; exact small_512)]
  rfl

theorem bind_same {α β : Type} {x y : Result α} {f g : α → Result β} (same : x = y) (next : ∀ a, f a = g a) :
    (x >>= f) = (y >>= g) := by
  rw [same, funext next]

theorem nested_same {α β γ : Type} {x y : Result α} {f : α → Result β} {g : β → Result γ} {h : α → Result γ} (same : x = y)
    (next : ∀ a, (f a >>= g) = h a) : ((x >>= f) >>= g) = (y >>= h) := by
  rw [same, bind_assoc_eq, funext next]

/-- `upgrade_to_gloas` makes the new state, onboards the builders, then makes the window of the payload committees. If
one of the last two fails, it returns the error. -/
theorem upgrade_to_gloas_eq (h64 : System.Platform.numBits = 64) (v : View .fulu) (context : state_processing.upgrade.gloas.GloasVerificationContext) :
    ∃ requestsRoot cache s s',
      SszType.hashTreeRoot (ExecutionRequests.empty Preset.mainnet .glamsterdam) = .ok (root requestsRoot) ∧
      state_processing.upgrade.gloas.upgrade_to_gloas v.state context spec = (do
        let (r, post) ← state_processing.upgrade.gloas.onboard_builders_from_pending_deposits
          (upgraded spec v requestsRoot).state cache spec
        match r with
        | .Err e => ok (.Err e, s)
        | .Ok _ => do
          let (r, post) ← state_processing.upgrade.gloas.initialize_ptc_window post spec
          match r with
          | .Err e => ok (.Err e, s')
          | .Ok _ => ok (.Ok (), post)) := by
  obtain ⟨requestsRoot, rooted, hashed⟩ := no_requests_root
  obtain ⟨ones, made, bits⟩ := ones_ok
  have open_ : types.state.beacon_state.BeaconState.as_fulu_mut v.state = ok (.Ok v.toFulu, fun r =>
      types.state.beacon_state.BeaconState.Fulu (match r with | .Ok s => s | .Err _ => v.toFulu)) :=
    ok_back fun x => by cases x <;> rfl
  have cached : ∃ cache, state_processing.upgrade.gloas.GloasVerificationContext.cache context = ok cache := by
    cases context <;> exact ⟨_, rfl⟩
  obtain ⟨cache, cached⟩ := cached
  have inside : v.slot.val % 8192 < (List.replicate 8192 true).length := by
    rw [List.length_replicate]; exact Nat.mod_lt _ (by decide)
  have index : (if (8192#usize).val = 0 then core.result.Result.Err safe_arith.ArithError.DivisionByZero
      else core.result.Result.Ok (usizeOf ((UScalar.cast UScalarTy.Usize v.toFulu.slot).val % (8192#usize).val)) :
      core.result.Result Usize safe_arith.ArithError) = .Ok (usizeOf (v.slot.val % 8192)) := by
    rw [if_neg (by decide), cast_usize_val h64]; rfl
  have index_val : (usizeOf (v.slot.val % 8192)).val = v.slot.val % 8192 :=
    usizeOf_val ((Nat.mod_lt _ (by decide)).trans (by rw [h64]; decide : 8192 < 2 ^ System.Platform.numBits))
  refine ⟨requestsRoot, cache, ?_, ?_, rooted, ?_⟩
  rotate_right
  · simp only [state_processing.upgrade.gloas.upgrade_to_gloas, state_processing.upgrade.gloas.upgrade_state_to_gloas, lh,
      open_, take_ok,
      types.block.beacon_block_header.BeaconBlockHeader.Insts.CoreCloneClone.clone,
      types.execution.eth1_data.Eth1Data.Insts.CoreCloneClone.clone, milhouse.vector.Clone.clone.U8192,
      milhouse.vector.Clone.clone.U65536, milhouse.list.Clone.clone.U16777216,
      alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCloneClone.clone, core.clone.impls.CloneU64.clone,
      ssz.bitfield.Bitfield.Insts.CoreCloneClone.clone, alloc.rcs.arc.Arc.Insts.CoreCloneClone.clone,
      milhouse.list.List.iter.U1099511627776, milhouse.list.List.iter.U134217728, milhouse.list.List.iter.U262144,
      core.iter.traits.iterator.Iterator.cloned, core.iter.traits.iterator.Iterator.copied, cloned_list, copied_list,
      milhouse.progressive_list.ProgressiveList.Insts.CoreDefaultDefault.default, bytes_of_bits, made, bits, committee_ok,
      smallvec.SmallVec.Insts.CoreConvertFromVec.from, ssz_types.progressive_variable_list.Default.default.U4096,
      no_requests_ok, hashed, alloy_primitives.bits.address.Address.ZERO, cached,
      types.builder.builder_pending_payment.BuilderPendingPayment.Insts.CoreDefaultDefault.default,
      types.builder.builder_pending_withdrawal.BuilderPendingWithdrawal.Insts.CoreDefaultDefault.default,
      milhouse.vector.Vector.from_elem.U64, milhouse.vector.Vector.from_elem.U96,
      types.state.beacon_state.BeaconState.slot, types.state.beacon_state.BeaconState.execution_payload_availability_mut,
      ssz.bitfield.Bitfield.set, alloy_primitives.bits.address.Address.Insts.CoreDefaultDefault.default, index, index_val, inside,
      ↓reduceIte]
    refine nested_same rfl fun out => ?_
    obtain ⟨r, post⟩ := out
    cases r with
    | Err e => simp only [lh]; rfl
    | Ok u =>
      simp only [lh]
      refine nested_same rfl fun out => ?_
      obtain ⟨r, post⟩ := out
      cases r with
      | Err e => simp only [lh]; rfl
      | Ok u => simp only [lh]

end LeanLh.Refines.Upgrade
