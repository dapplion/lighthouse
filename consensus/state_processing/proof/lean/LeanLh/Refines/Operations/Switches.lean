module

public import LeanLh.Refines.Operations.Keys
public import LeanLh.Refines.Operations.Addresses
public import LeanLh.Refines.Operations.BuilderExits
public import LeanLh.Refines.Registry.Exit
public import LeanLh.Refines.Withdrawals.Predicates
import all Aeneas.Std.Core.Cmp

/-!
# Consolidation requests: the check of a switch, and the parts of a consolidation

A request with one key for source and target can switch that validator to compounding credentials. Any other
request makes the source leave, and puts the pair in a queue.
-/

@[expose] public section

namespace LeanLh.Refines.Operations

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry Registry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The check of a switch -/

theorem pubkey_ne_eq (a b : bls.generic_public_key_bytes.GenericPublicKeyBytes blst.min_pk.PublicKey) :
    core.cmp.PartialEq.ne.trait_default
      (bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreCmpPartialEqGenericPublicKeyBytes blst.min_pk.PublicKey)
      a b = ok (!(pubkey a == pubkey b)) := by
  simp only [core.cmp.PartialEq.ne.trait_default, core.cmp.PartialEq.ne.default,
    bls.generic_public_key_bytes.GenericPublicKeyBytes.Insts.CoreCmpPartialEqGenericPublicKeyBytes.eq, lh, ← key_eq]
  by_cases h : a.bytes.val = b.bytes.val <;> simp [h]

/-- The address in the credentials of a validator. -/
theorem switch_address_ok (x : types.validator.validator.Validator) :
    core.bool.Bool.then state_processing.per_block_processing.process_operations.is_valid_switch_to_compounding_request.closure.Insts.CoreOpsFunctionFnOnceTupleOptionAddress true x =
      ok (some (some (Withdrawals.addressOf x))) := by
  have size : x.withdrawal_credentials.val.length = 32 := by simp
  have inside : (12#usize) ≤ (Std.Array.to_slice x.withdrawal_credentials).length := by
    simp [Std.Array.to_slice]
  have twenty : ((Std.Array.to_slice x.withdrawal_credentials).drop 12#usize).val.length = 20 := by
    simp [Std.Array.to_slice]
  simp only [core.bool.Bool.then_true, core.slice.Slice.get, twenty, inside, ↓reduceIte, ↓reduceDIte,
    state_processing.per_block_processing.process_operations.is_valid_switch_to_compounding_request.closure.Insts.CoreOpsFunctionFnOnceTupleOptionAddress.call_once,
    alloy_primitives.bits.fixed.FixedBytes.as_slice, core.slice.index.SliceIndexRangeFromUsizeSlice.get, lh,
    alloy_primitives.bits.address.Address.from_slice.as_FnOnce.call_once,
    alloy_primitives.bits.address.Address.from_slice]
  refine congrArg (fun a => ok (some (some a))) (Aeneas.Std.Array.ext _ _ ?_)
  simp [Withdrawals.addressOf, Std.Array.to_slice]

/-- What the check says of a request: the keys are the same, and the validator of the key may switch. -/
def switches (v : View f) (request : types.consolidation.consolidation_request.ConsolidationRequest) : Bool :=
  pubkey request.source_pubkey == pubkey request.target_pubkey &&
    match findValidatorByPubkey v.abs (pubkey request.source_pubkey) with
    | none => false
    | some i => isValidSwitchToCompoundingRequest v.abs (consolidationRequest request) v.abs.validators.data[i]

theorem is_valid_switch_ok (setting : Setting spec config) (v : View f) (ready : RequestsReady v)
    (request : types.consolidation.consolidation_request.ConsolidationRequest) :
    state_processing.per_block_processing.process_operations.is_valid_switch_to_compounding_request v.state request spec =
      ok (.Ok (switches v request)) := by
  simp only [state_processing.per_block_processing.process_operations.is_valid_switch_to_compounding_request,
    pubkey_ne_eq, switches]
  cases same : (pubkey request.source_pubkey == pubkey request.target_pubkey) with
  | false => simp only [lh, Bool.false_and, Bool.not_false, ↓reduceIte]
  | true =>
    simp only [lh, Bool.true_and, Bool.not_true, Bool.false_eq_true, ↓reduceIte]
    rcases find_validator ready request.source_pubkey with ⟨get, found⟩ | ⟨i, x, h, get, entry, at_, found⟩
    · simp only [get, found, lh]
    · have there : v.abs.validators.data[(⟨i.val, h⟩ : Fin _)] = validator x := at_
      simp only [get, found, lh, entry]
      rw [there]
      simp only [has_eth1_withdrawal_credential_eq setting, lh, isValidSwitchToCompoundingRequest]
      cases named : hasEth1WithdrawalCredential (validator x) with
      | false => simp only [core.bool.Bool.then_false, core.option.OptionOption.flatten, lh, Bool.and_false, Bool.false_and]
      | true =>
        simp only [switch_address_ok, core.option.OptionOption.flatten, lh, address_ne_eq, Bool.and_true]
        rw [Withdrawals.addressOf_bytes, setting.fits.far_future_epoch,
          show (consolidationRequest request).sourceAddress = bytes request.source_address from rfl,
          show (validator x).exitEpoch = u64 x.exit_epoch from rfl]
        by_cases a : credentialAddress (validator x).withdrawalCredentials = bytes (k := 20) request.source_address <;>
          by_cases b : isActiveValidator (validator x) (getCurrentEpoch v.abs) = true <;>
          by_cases c : u64 x.exit_epoch = FAR_FUTURE_EPOCH <;> simp [a, b, c]

/-! ## The exit of the source -/

theorem consolidation_epoch_le {t t' : BeaconState Preset.mainnet f.fork} {electra : .pectra ≤ f.fork} {balance : Gwei}
    {epoch : Epoch} (computed : computeConsolidationEpochAndUpdateChurn config t electra balance = .ok (t', epoch)) :
    (getCurrentEpoch t).toNat + 1 < epoch.toNat := by
  obtain ⟨run, same⟩ := computeConsolidationEpochAndUpdateChurn_steps computed
  have first := (computeActivationExitEpoch_ok_iff.mp run.firstEpochOk).2
  have later := UInt64.le_iff_toNat_le.mp (placeInChurnQueue_spend run.placed).1
  have bound := toNat_max' (t.earliestConsolidationEpoch electra) run.firstEpoch
  have seed : Preset.mainnet.MAX_SEED_LOOKAHEAD.toNat = 4 := by decide
  have : epoch = run.epoch := congrArg Prod.snd same
  rw [this]
  omega

/-- The exit of the source. The exit cache does not count it, and it may count fewer exits than there are. -/
theorem leaving_ready {v : View f} {i : Nat} {x : types.validator.validator.Validator}
    (found : v.validators.vals[i]? = some x) (far : u64 x.exit_epoch = FAR_FUTURE_EPOCH) (ready : RegistryReady v)
    (epoch withdrawable) (later : (getCurrentEpoch v.abs).toNat + 1 < (u64 epoch).toNat)
    (notFar : u64 epoch ≠ FAR_FUTURE_EPOCH) :
    RegistryReady { v with validators := setAt v.validators i (leaving x epoch withdrawable) } := by
  have written := written_of_view (v := v)
    (w := { v with validators := setAt v.validators i (leaving x epoch withdrawable), exit_cache := v.exit_cache })
    (y := leaving x epoch withdrawable) found rfl rfl rfl rfl rfl rfl fun e near => by
      have farMax : FAR_FUTURE_EPOCH.toNat = 2 ^ 64 - 1 := rfl
      have := (u64 epoch).toNat_lt
      have a : e < u64 epoch := UInt64.lt_iff_toNat_lt.mpr (by omega)
      have b : e < FAR_FUTURE_EPOCH := UInt64.lt_iff_toNat_lt.mpr (by omega)
      show (decide (u64 x.activation_epoch ≤ e) && decide (e < u64 epoch)) =
        (decide (u64 x.activation_epoch ≤ e) && decide (e < u64 x.exit_epoch))
      rw [far, decide_eq_true a, decide_eq_true b]
  refine ready_of_written ready v.exit_cache written rfl ((exitsOk_iff _ _).mpr fun initialized => ?_)
  show _ ≤ exits (v.validators.vals.set i _)
  rw [exits_set (y := leaving x epoch withdrawable) found far notFar]
  exact Nat.le_succ_of_le ((exitsOk_iff v _).mp ready.caches.exits initialized)

/-- A new entry of the queue of consolidations. The limit holds in the state, so Lighthouse has room for it. -/
theorem push_consolidation (h64 : System.Platform.numBits = 64) (v : View f) (electra : .pectra ≤ f.fork)
    (fit : QueuesFit v.abs electra) (p : types.consolidation.pending_consolidation.PendingConsolidation) :
    (∃ ys, v.pending_consolidations.push p = (.Ok (), ys) ∧
      appendWithinLimit (v.abs.pendingConsolidations electra) (pendingConsolidation p) =
        .ok (View.vals pendingConsolidation ys)) ∨
    (∃ e err, v.pending_consolidations.push p = (.Err e, v.pending_consolidations) ∧
      appendWithinLimit (v.abs.pendingConsolidations electra) (pendingConsolidation p) = .error err) := by
  have small : v.pending_consolidations.vals.length ≤ 2 ^ 18 := by
    have := fit.2
    rw [View.abs_pending_consolidations] at this
    simpa using this
  rw [View.abs_pending_consolidations]
  rcases push_append h64 (by decide) pendingConsolidation v.pending_consolidations p (fun _ => by omega) with
    ⟨ys, run, -, spec⟩ | ⟨e, run, spec⟩
  · exact .inl ⟨ys, run, spec⟩
  · exact .inr ⟨e, _, run, spec⟩

/-! ## The size of the queue of deposits -/

theorem consolidation_deposits {s t : BeaconState Preset.mainnet f.fork} {electra : .pectra ≤ f.fork}
    {request : ConsolidationRequest} (ok : processConsolidationRequest config s electra request = .ok t) :
    (t.pendingDeposits electra).data.size ≤ (s.pendingDeposits electra).data.size + 1 := by
  rcases consolidationRequest_cases ok with rfl | ⟨_, _, _, switched⟩ | ⟨_, _, _, _, accepted, queued⟩
  · exact Nat.le_succ _
  · obtain ⟨run, rfl⟩ := switchToCompoundingValidator_steps switched
    obtain ⟨inside, written⟩ := setValidator_ok run.switchedOk
    have before : run.switched.pendingDeposits = s.pendingDeposits := by rw [written]; rfl
    have queued := run.queuedOk
    rw [← before]
    simp only [queueExcessActiveBalance, bind_ok_iff] at queued
    obtain ⟨balance, -, queued⟩ := queued
    split at queued
    · simp only [bind_ok_iff, pure, Except.pure, Except.ok.injEq] at queued
      obtain ⟨x, -, pending, pushed, u, set, same⟩ := queued
      rw [SwitchToCompoundingValidatorRun.result, ← same, appendWithinLimit_data pushed, Array.size_push]
    · have same : run.switched = run.queued := Except.ok.inj queued
      rw [SwitchToCompoundingValidatorRun.result, ← same]
      exact Nat.le_succ _
  · obtain ⟨run, rfl⟩ := queueConsolidation_steps queued
    obtain ⟨inside, written⟩ := setValidator_ok run.writtenOk
    show (run.written.pendingDeposits electra).data.size ≤ _
    rw [written]
    exact Nat.le_succ _

end LeanLh.Refines.Operations
