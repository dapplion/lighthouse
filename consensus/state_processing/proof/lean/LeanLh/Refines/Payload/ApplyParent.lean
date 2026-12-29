module

public import LeanLh.Refines.Payload.ParentSpec
public import LeanLh.Refines.Payload.RequestLengths
public import LeanLh.Refines.Payload.SettlePayment
public import LeanLh.Refines.Payload.BidSpec
public import LeanLh.Refines.Operations.DepositRequests
public import LeanLh.Refines.Operations.BuilderDeposits
public import LeanLh.Refines.Operations.BuilderExits
public import LeanLh.Refines.Operations.WithdrawalRequests
public import LeanLh.Refines.Operations.Consolidations

/-!
# `apply_parent_execution_payload`

The code settles the payment of the builder in one of four ways, and each way ends with the same steps: the
requests, the bit of the slot of the parent, and the latest block hash.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry Hashing
open state_processing.per_block_processing

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- What a step keeps, with the value of the spec too. -/
theorem StepCorr.with_spec {R E ε : Type} {f : Live}
    {run : Result (core.result.Result R E × types.state.beacon_state.BeaconState)}
    {y : Except ε (BeaconState Preset.mainnet f.fork)} {Keep : R → View f → Prop} (h : StepCorr run y Keep) :
    StepCorr run y (fun x w => Keep x w ∧ y = .ok w.abs) :=
  (Corr.with_spec h).mono (fun _ _ ⟨⟨x, w, value, same, keep⟩, ran⟩ => ⟨x, w, value, same, keep, same ▸ ran⟩) fun _ h => h

/-- What the payment, the requests and the two last writes leave as it was. -/
theorem ParentKeep.of_requests {v u w : View .gloas} (kept : SettleKeep v u) (run : RequestsKeep u w)
    (available : ssz.bitfield.Bitfield ssz.bitfield.Fixed.U8192) (sized : available.bits.length = 8192)
    (hash : types.core.execution_block_hash.ExecutionBlockHash) :
    ParentKeep v { w with extra := { w.extra with
      execution_payload_availability := available, latest_block_hash := hash } } := by
  have ready := requestsReady_with_extra run.ready { w.extra with
    execution_payload_availability := available, latest_block_hash := hash }
  obtain ⟨payments, queue, rfl⟩ := kept
  obtain ⟨⟨_, _, _, _, _, _, _, _, _, _, _, rfl⟩, ⟨_, extraEq⟩, -, -⟩ := run
  dsimp only at extraEq
  subst extraEq
  exact ⟨⟨_, _, _, _, _, _, _, _, _, _, _, _, _, _, _, rfl⟩, ready, sized⟩

/-- The place of a payment as a machine word, for a number below 64. -/
theorem payment_index (setting : Setting spec config) (n : UInt64) : index (UScalar.cast .Usize (toU64 n)) = n := by
  apply UInt64.toNat_inj.mp
  rw [index_toNat setting.h64, cast_usize_val setting.h64, toU64_val]

theorem slot_rem (s : UInt64) : remChecked s (u64 32#u64) = .ok (s % Preset.mainnet.SLOTS_PER_EPOCH) := by
  have nonzero : ¬ Preset.mainnet.SLOTS_PER_EPOCH = 0 := by decide
  have same : u64 32#u64 = Preset.mainnet.SLOTS_PER_EPOCH := by decide
  simp only [remChecked, same, nonzero, ↓reduceIte]

theorem slot_rem_add (s : UInt64) : addChecked (u64 32#u64) (s % Preset.mainnet.SLOTS_PER_EPOCH) =
    .ok (Preset.mainnet.SLOTS_PER_EPOCH + s % Preset.mainnet.SLOTS_PER_EPOCH) := by
  have same : u64 32#u64 = Preset.mainnet.SLOTS_PER_EPOCH := by decide
  have slots : Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 := by decide
  rw [same]
  refine ite_eq_left ?_
  rw [UInt64.toNat_mod, slots]
  omega

theorem apply_parent_execution_payload_corr (setting : Setting spec config) (v : View .gloas) (ready : RequestsReady v)
    (bits : AvailabilityShaped v)
    (requests : types.execution.execution_requests.ExecutionRequestsGloas) (fit : RequestsFit config v requests)
    (parent : BidOfLatestBlock v.abs (by decide)) (room : BuilderQueueRoom v.abs (by decide)) :
    StepCorr (state_processing.per_block_processing.apply_parent_execution_payload v.state (.Gloas requests) spec)
      (applyParentExecutionPayload config .bls v.abs (by decide) (requestsGloas requests))
      (fun _ w => ParentKeep v w) := by
  have slot : v.abs.latestBlockHeader.slot = u64 v.extra.latest_execution_payload_bid.slot := parent.symm
  rw [applyParentExecutionPayload_eq, slot]
  apply share_tail (P := fun T : View .gloas → Result (core.result.Result Unit errors.BlockProcessingError × _) =>
    ∀ u, SettleKeep v u → StepCorr (T u) (parentTail config (u64 v.extra.latest_execution_payload_bid.slot)
      (root v.extra.latest_execution_payload_bid.block_hash) (requestsGloas requests) u.abs) (fun _ w => ParentKeep v w))
  case main =>
    intro tail
    simp only [apply_parent_execution_payload, lh]
    refine Corr.read (verify_execution_request_list_lengths_corr requests) (fun _ _ _ => ?_)
      fun e => ⟨_, by simp only [lh]; rfl, _, rfl⟩
    simp only [settleParentPayment, parentPaymentPosition, slotPaymentPosition, slot, lh]
    by_cases now : computeEpochAtSlot Preset.mainnet (u64 v.extra.latest_execution_payload_bid.slot) = getCurrentEpoch v.abs
    · simp only [u64_toU64, now, ↓reduceIte, slot_rem, slot_rem_add, checked, lh]
      have settle := (settle_builder_payment_corr setting v (UScalar.cast .Usize (toU64 (Preset.mainnet.SLOTS_PER_EPOCH +
        u64 v.extra.latest_execution_payload_bid.slot % Preset.mainnet.SLOTS_PER_EPOCH))) room).lifted
      rw [payment_index setting] at settle
      refine Corr.step settle (fun _ u kept => ?_) fun e s => ⟨_, by simp only [lh]; rfl, _, rfl⟩
      simp only [lh]
      exact tail u kept
    by_cases before : computeEpochAtSlot Preset.mainnet (u64 v.extra.latest_execution_payload_bid.slot) = getPreviousEpoch v.abs
    · simp only [u64_toU64, now, before, before ▸ now, ↓reduceIte, slot_rem, checked, lh]
      have settle := (settle_builder_payment_corr setting v (UScalar.cast .Usize (toU64 (
        u64 v.extra.latest_execution_payload_bid.slot % Preset.mainnet.SLOTS_PER_EPOCH))) room).lifted
      rw [payment_index setting] at settle
      refine Corr.step settle (fun _ u kept => ?_) fun e s => ⟨_, by simp only [lh]; rfl, _, rfl⟩
      simp only [lh]
      exact tail u kept
    have paidBid : (v.abs.latestExecutionPayloadBid (by decide)).value = u64 v.extra.latest_execution_payload_bid.value := rfl
    simp only [u64_toU64, now, before, ↓reduceIte, lh, paidBid]
    by_cases paid : v.extra.latest_execution_payload_bid.value > 0#u64
    · have pays : 0 < u64 v.extra.latest_execution_payload_bid.value := by
        rw [UInt64.lt_iff_toNat_lt, u64_toNat]; exact paid
      have fits : v.extra.builder_pending_withdrawals.vals.length < Usize.max := by
        have room : (v.extra.builder_pending_withdrawals.vals.map builderPendingWithdrawal).toArray.size + 1 < 2 ^ 64 := room
        have max := Hashing.usize_max setting.h64
        simp only [List.size_toArray, List.length_map] at room; omega
      obtain ⟨queue, pushed, vals⟩ := push_ok (x := (⟨v.extra.latest_execution_payload_bid.fee_recipient,
        v.extra.latest_execution_payload_bid.value, v.extra.latest_execution_payload_bid.builder_index⟩ :
          types.builder.builder_pending_withdrawal.BuilderPendingWithdrawal)) fits fits
      simp only [paid, pays, ↓reduceIte, milhouse.progressive_list.ProgressiveList.push, pushed, lh]
      have done := tail { v with extra := { v.extra with builder_pending_withdrawals := queue } } ⟨_, _, rfl⟩
      rw [View.abs_with_builder_pending_withdrawals, vals, List.map_append, List.map_cons, List.map_nil,
        ← List.push_toArray] at done
      exact done
    · have pays : ¬ 0 < u64 v.extra.latest_execution_payload_bid.value := by
        rw [UInt64.lt_iff_toNat_lt, u64_toNat]; exact paid
      simp only [paid, pays, ↓reduceIte, lh]
      exact tail v ⟨_, _, rfl⟩
  case tail =>
    intro u kept
    have uReady := kept.requests ready
    have uPending : u.pending_deposits = v.pending_deposits := by obtain ⟨_, _, rfl⟩ := kept; rfl
    have uBuilders : u.extra.builders = v.extra.builders := by obtain ⟨_, _, rfl⟩ := kept; rfl
    have uBits : u.extra.execution_payload_availability = v.extra.execution_payload_availability := by
      obtain ⟨_, _, rfl⟩ := kept; rfl
    have deposits := fit.deposits
    have builders := fit.builders
    have deposited := StepCorr.with_spec (process_deposit_requests_corr setting u uReady (by decide)
      (alloc.vec.Vec.deref requests.deposits.vec) fun _ => by rw [Committees.vec_deref_val, uPending]; omega)
    rw [Committees.vec_deref_val] at deposited
    simp only [parentTail, ssz_types.progressive_variable_list.Deref.deref.U18446744073709551615, lh]
    refine Corr.step deposited (fun _ w₁ ⟨⟨keep₁, _, same₁, count₁⟩, ran₁⟩ => ?_) fun e s => ⟨_, by simp only [lh]; rfl, _, rfl⟩
    have builders₁ : w₁.extra.builders = u.extra.builders := by rw [same₁]
    have pending₁ : w₁.pending_deposits.vals.length = v.pending_deposits.vals.length + requests.deposits.vec.val.length := by
      rw [same₁]; exact count₁.trans (by rw [uPending])
    have withdrawn := StepCorr.with_spec (process_withdrawal_requests_corr setting fit.delay w₁ keep₁.ready (by decide)
      (alloc.vec.Vec.deref requests.withdrawals.vec))
    rw [Committees.vec_deref_val] at withdrawn
    simp only [ssz_types.progressive_variable_list.Deref.deref.U16, lh]
    refine Corr.step withdrawn (fun _ w₂ ⟨⟨keep₂, pending₂⟩, ran₂⟩ => ?_) fun e s => ⟨_, by simp only [lh]; rfl, _, rfl⟩
    have builders₂ := builders_length (foldlM_keeps (·.builders) Spec.builders_withdrawalRequest _ ran₂)
    have consolidated := StepCorr.with_spec (process_consolidation_requests_corr setting fit.delay w₂ keep₂.ready (by decide)
      (alloc.vec.Vec.deref requests.consolidations.vec) fun _ => by
        rw [Committees.vec_deref_val, pending₂, pending₁]; omega)
    rw [Committees.vec_deref_val] at consolidated
    simp only [ssz_types.progressive_variable_list.Deref.deref.U2, lh]
    refine Corr.step consolidated (fun _ w₃ ⟨keep₃, ran₃⟩ => ?_) fun e s => ⟨_, by simp only [lh]; rfl, _, rfl⟩
    have builders₃ := builders_length (foldlM_keeps (·.builders) Spec.builders_consolidationRequest _ ran₃)
    have added := process_builder_deposit_requests_corr setting w₃ keep₃.ready (by decide)
      (alloc.vec.Vec.deref requests.builder_deposits.vec) (by
        rw [Committees.vec_deref_val, builders₃, builders₂, builders₁, uBuilders]; omega)
    rw [Committees.vec_deref_val] at added
    simp only [ssz_types.progressive_variable_list.Deref.deref.U64, lh]
    refine Corr.step added (fun _ w₄ ⟨keep₄, _⟩ => ?_) fun e s => ⟨_, by simp only [lh]; rfl, _, rfl⟩
    have exited := process_builder_exit_requests_corr setting w₄ keep₄.ready (by decide)
      (alloc.vec.Vec.deref requests.builder_exits.vec)
    rw [Committees.vec_deref_val] at exited
    simp only [lh]
    refine Corr.step exited (fun _ w₅ ⟨keep₅, _⟩ => ?_) fun e s => ⟨_, by simp only [lh]; rfl, _, rfl⟩
    have keep : RequestsKeep u w₅ := (((keep₁.trans keep₂).trans keep₃).trans keep₄).trans keep₅
    have sized : w₅.extra.execution_payload_availability.bits.length = 8192 := by
      obtain ⟨_, extraEq⟩ := keep.extra
      rw [extraEq]
      show u.extra.execution_payload_availability.bits.length = 8192
      rw [uBits]
      exact bits
    have big : 8192 < 2 ^ System.Platform.numBits := by rw [setting.h64]; decide
    have low : (UScalar.cast .Usize v.extra.latest_execution_payload_bid.slot).val % 8192 < 8192 := Nat.mod_lt _ (by decide)
    have place : (UScalar.cast .Usize v.extra.latest_execution_payload_bid.slot).val =
        v.extra.latest_execution_payload_bid.slot.val := cast_usize_val setting.h64 _
    have number : (8192#usize).val = 8192 := rfl
    simp only [lh, number, OfNat.ofNat_ne_zero, ↓reduceIte, ssz.bitfield.Bitfield.set,
      usizeOf_val (Nat.lt_trans low big), sized, low]
    refine Corr.spec_eq (available_abs w₅ sized v.extra.latest_execution_payload_bid.slot
      v.extra.latest_execution_payload_bid.block_hash) ?_
    refine Corr.both ⟨_, ({ w₅ with extra := { w₅.extra with
      execution_payload_availability := ⟨w₅.extra.execution_payload_availability.bits.set
        ((UScalar.cast .Usize v.extra.latest_execution_payload_bid.slot).val % 8192) true⟩
      latest_block_hash := v.extra.latest_execution_payload_bid.block_hash } } : View .gloas), rfl, by rw [place],
      .of_requests kept keep _ (by rw [List.length_set]; exact sized) _⟩

end LeanLh.Refines
