module

public import LeanLh.Refines.Payload.Defs
public import LeanLh.Refines.Slots.NextBit
public import LeanLh.Spec.ApplyParentPayload

/-!
# The payload of the parent in the spec

`applyParentExecutionPayload` in the parts of the code: the limits, the payment, and `parentTail`.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs lean_entry

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The relation, with the value of the spec too. -/
theorem Corr.with_spec {α β ε : Type} {x : Result α} {y : Except ε β} {Rel : α → β → Prop} {Stop : α → Prop}
    (h : Corr x y Rel Stop) : Corr x y (fun a b => Rel a b ∧ y = .ok b) Stop := by
  rcases h with ⟨a, b, run, value, rel⟩ | ⟨a, err, run, value, stop⟩
  · exact .inl ⟨a, b, run, value, rel, value⟩
  · exact .inr ⟨a, err, run, value, stop⟩

theorem Corr.spec_eq {α β ε : Type} {x : Result α} {y y' : Except ε β} {Rel : α → β → Prop} {Stop : α → Prop}
    (same : y = y') (h : Corr x y' Rel Stop) : Corr x y Rel Stop := same ▸ h

/-- The end of `applyParentExecutionPayload`: the requests, the bit of the slot, and the hash. -/
def parentTail (config : Config) (slot : Slot) (hash : Hash32) (requests : ExecutionRequests Preset.mainnet .glamsterdam)
    (t : BeaconState Preset.mainnet .glamsterdam) : Except TransitionError (BeaconState Preset.mainnet .glamsterdam) := do
  let t ← requests.deposits.data.foldlM (processDepositRequest · (by decide) ·) t
  let t ← requests.withdrawals.data.foldlM (processWithdrawalRequest config · (by decide) ·) t
  let t ← requests.consolidations.data.foldlM (processConsolidationRequest config · (by decide) ·) t
  let t ← (requests.builderDeposits (by decide)).data.foldlM
    (processBuilderDepositRequest config .bls · (by decide) ·) t
  let t ← (requests.builderExits (by decide)).data.foldlM (processBuilderExitRequest config · (by decide) ·) t
  let bits ← liftAccessor (writeCircular (t.executionPayloadAvailability (by decide)).bits slot true)
  return { t with executionPayloadAvailability := fun _ => ⟨bits⟩, latestBlockHash := fun _ => hash }

theorem applyParentExecutionPayload_eq (t : BeaconState Preset.mainnet .glamsterdam)
    (requests : ExecutionRequests Preset.mainnet .glamsterdam) :
    applyParentExecutionPayload config .bls t (by decide) requests =
      checkRequestCounts requests (by decide) >>= fun _ => settleParentPayment t (by decide) >>=
        parentTail config t.latestBlockHeader.slot (t.latestExecutionPayloadBid (by decide)).blockHash requests := by
  simp only [applyParentExecutionPayload, checkRequestCounts, processParentRequests, bind_assoc]
  rfl

/-- A fold over requests keeps a field when each request does. -/
theorem foldlM_keeps {α σ β ε : Type} {step : σ → α → Except ε σ} (field : σ → β)
    (one : ∀ {s x t}, step s x = .ok t → field t = field s) (xs : List α) {s t : σ}
    (run : xs.toArray.foldlM step s = .ok t) : field t = field s := by
  rw [List.foldlM_toArray] at run
  induction xs generalizing s with
  | nil => cases run; rfl
  | cons x xs ih =>
    rw [List.foldlM_cons] at run
    cases first : step s x with
    | error e => rw [first] at run; cases run
    | ok u => rw [first] at run; exact (ih run).trans (one first)

/-- The number of builders is the one of the spec. -/
theorem builders_length {v w : View .gloas} (same : w.abs.builders = v.abs.builders) :
    w.extra.builders.vals.length = v.extra.builders.vals.length := by
  have := congrArg (fun b => (b (by decide)).data.size) same
  simpa [View.abs_builders] using this

/-- The write of the bit of a slot. -/
theorem available_abs (v : View .gloas) (sized : AvailabilityShaped v) (slot : types.core.slot_epoch.Slot)
    (hash : types.core.execution_block_hash.ExecutionBlockHash) :
    (liftAccessor (writeCircular (v.abs.executionPayloadAvailability (by decide)).bits (u64 slot) true) >>= fun bits =>
      (pure { v.abs with executionPayloadAvailability := fun _ => ⟨bits⟩, latestBlockHash := fun _ => root hash } :
        Except TransitionError (BeaconState Preset.mainnet .glamsterdam))) =
      .ok ({ v with extra := { v.extra with
        execution_payload_availability := ⟨v.extra.execution_payload_availability.bits.set (slot.val % 8192) true⟩
        latest_block_hash := hash } } : View .gloas).abs := by
  have nonzero : Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT ≠ 0 := by decide
  have place : (u64 slot % Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT).toNat = slot.val % 8192 := by
    rw [UInt64.toNat_mod]; rfl
  have written := bitsOf_set (T := ssz.bitfield.Fixed.U8192) v.extra.execution_payload_availability.bits
    (slot.val % 8192) true sized (Nat.mod_lt _ (by decide))
  simp only [writeCircular, nonzero, ↓reduceDIte, liftAccessor, Except.mapError]
  refine congrArg Except.ok (congrArg (fun bits : Vector Bool 8192 =>
    ({ v.abs with executionPayloadAvailability := fun _ => ⟨bits⟩, latestBlockHash := fun _ => root hash } :
      BeaconState Preset.mainnet .glamsterdam)) ?_)
  refine Eq.trans ?_ written.symm
  simp only [place]
  rfl

end LeanLh.Refines
