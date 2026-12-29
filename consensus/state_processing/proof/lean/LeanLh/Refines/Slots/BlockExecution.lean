module

public import LeanLh.Refines.Slots.BlockTail
public import LeanLh.Refines.Withdrawals.Process
public import LeanLh.Refines.Payload.Bid
public import LeanLh.Refines.Payload.ExecutionPayload
public import LeanLh.Refines.Selection.ForkNames

/-!
# The withdrawals, and the payload of the block or the bid of Gloas
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The withdrawals only drop entries of the queue. -/
theorem partials_withdrawals {s t : BeaconState Preset.mainnet f.fork} {capella : .shapella ≤ f.fork}
    {payload : Until .glamsterdam f.fork (ExecutionPayload Preset.mainnet f.fork)}
    (ok : processWithdrawals s capella payload = .ok t) (validators : t.validators = s.validators)
    (held : PartialsHaveAddress s) : PartialsHaveAddress t := by
  intro electra entry member x found
  have found' : getValidator s entry.validatorIndex = .ok x := by
    unfold getValidator at found ⊢
    rw [← validators]
    exact found
  rcases (CompoundStep.withdrawals ok).queue electra electra entry member with old | ⟨y, there, compounding⟩
  · exact held electra entry old x found'
  · rw [getValidator_eq_ok_iff.mp found] at there
    cases there
    simp only [hasExecutionWithdrawalCredential, compounding, Bool.or_true]

theorem Midway.withdrawals {v w : View f} {p : U64} (h : Midway config v p) (keep : WithdrawalsKeep v w)
    {capella : .shapella ≤ f.fork} {payload : Until .glamsterdam f.fork (ExecutionPayload Preset.mainnet f.fork)}
    (ok : processWithdrawals v.abs capella payload = .ok w.abs) : Midway config w p := by
  have writes : MidwayWrites v w := by
    obtain ⟨_, _, _, _, _, rfl⟩ := keep.same
    exact ⟨_, _, _, _, _, _, _, _, rfl⟩
  refine h.step keep.caches writes ?_ ?_ (fun electra => queuesStep_processWithdrawals electra ok (h.state.queues electra))
    (partials_withdrawals ok writes.same.validators h.state.partials)
    (pendingStep_processWithdrawals f.electra ok h.state.pending)
  · have := (sameSizes_processWithdrawals ok).2
    simpa using this
  · intro shaped
    have extra := keep.extra
    cases f with
    | fulu => trivial
    | gloas =>
      obtain ⟨_, _, _, _, same⟩ := extra
      show w.extra.execution_payload_availability.bits.length = 8192
      rw [same]
      exact shaped

/-- The payload of the block, or the bid, changes only the fields of the fork. -/
theorem Midway.extra_step {v w : View f} {p : U64} (h : Midway config v p) (same : ∃ extra, w = { v with extra := extra })
    (availability : AvailabilityShaped v → AvailabilityShaped w) : Midway config w p := by
  obtain ⟨extra, rfl⟩ := same
  refine h.step (h.ready.caches.with_extra _) ⟨_, _, _, _, _, _, _, _, rfl⟩ rfl availability ?_ ?_ ?_
  · have := h.state.queues
    cases f <;> exact this
  · have := h.state.partials
    cases f <;> exact this
  · have := h.state.pending
    cases f <;> exact this

theorem MidwayWrites.extra {u v w : View f} (h : MidwayWrites u v) (same : ∃ extra, w = { v with extra := extra }) :
    MidwayWrites u w := by
  obtain ⟨_, _, _, _, _, _, _, _, rfl⟩ := h
  obtain ⟨_, rfl⟩ := same
  exact ⟨_, _, _, _, _, _, _, _, rfl⟩

/-- What `codeExecution` gives when it does not stop. -/
def ExecutionDone (config : Config) (p : U64) (v : View f) (parentSlot : Slot)
    (r : types.state.beacon_state.BeaconState × Option types.core.slot_epoch.Slot ×
      Option (core.result.Result Unit state_processing.per_block_processing.errors.BlockProcessingError))
    (t : BeaconState Preset.mainnet f.fork) : Prop :=
  ∃ (w : View f) (slot : Option types.core.slot_epoch.Slot), r = (w.state, slot, none) ∧ w.abs = t ∧ Midway config w p ∧
    MidwayWrites v w ∧ (f = .gloas → slot.map u64 = some parentSlot)

def ExecutionStop
    (r : types.state.beacon_state.BeaconState × Option types.core.slot_epoch.Slot ×
      Option (core.result.Result Unit state_processing.per_block_processing.errors.BlockProcessingError)) : Prop :=
  ∃ state slot e, r = (state, slot, some (.Err e))

theorem codeExecution_fulu (setting : Setting spec config) (v : View .fulu) (p : U64) (h : Midway config v p)
    (body : BodyOf .fulu) (time : SlotTimeFits config v.abs.genesisTime v.abs.slot)
    (bound : WithdrawalsBound v.abs (StateAbs.withdrawals body.execution_payload.execution_payload.withdrawals))
    (parentSlot : Slot) :
    Corr (BlockCode.codeExecution true v.state body.ref .True spec)
      (processBlockExecution config .bls (.constant true) v.abs body.abs (Live.bellatrix .fulu))
      (ExecutionDone config p v parentSlot) ExecutionStop := by
  have early : types.fork.fork_name.ForkName.gloas_enabled (Live.forkName .fulu) = ok false := Selection.gloas_enabled_fulu
  have capella : types.fork.fork_name.ForkName.capella_enabled (Live.forkName .fulu) = ok true := capella_enabled_eq
  unfold BlockCode.codeExecution
  have execution : processBlockExecution config .bls (.constant true) v.abs body.abs (Live.bellatrix .fulu) =
      processWithdrawals v.abs (by decide) (fun _ => StateAbs.payload body.execution_payload.execution_payload) >>=
        fun t => processExecutionPayload config (.constant true) t body.abs (by decide) := rfl
  rw [execution]
  rcases capella_electra_process_withdrawals_corr setting v h.ready.caches body.execution_payload h.state.partials bound with
    ⟨_, t, run, value, x, w, rfl, rfl, keep⟩ | ⟨⟨r, s⟩, err, run, value, e, failed⟩
  · have h1 := h.withdrawals keep value
    have writes : MidwayWrites v w := by
      obtain ⟨_, _, _, _, _, rfl⟩ := keep.same
      exact ⟨_, _, _, _, _, _, _, _, rfl⟩
    have genesis : w.abs.genesisTime = v.abs.genesisTime := by
      obtain ⟨_, _, _, _, _, rfl⟩ := keep.same
      rfl
    have time' : SlotTimeFits config w.abs.genesisTime w.abs.slot := by
      rw [genesis, writes.same.slot]; exact time
    rw [value]
    simp only [run, early, capella, lh, ↓reduceIte, Bool.false_eq_true]
    rcases process_execution_payload_corr setting w body (.constant true) (by rfl) h1.state.blobs time' with
      ⟨_, t, run2, value2, x2, w2, rfl, rfl, header, changed⟩ | ⟨⟨r, s⟩, err, run2, value2, e, failed⟩
    · simp only [run2, lh]
      refine .inl ⟨_, _, rfl, value2, w2, none, rfl, rfl, h1.extra_step ⟨header, changed⟩ id,
        writes.extra ⟨header, changed⟩, nofun⟩
    · subst failed
      simp only [run2, lh]
      exact .inr ⟨_, _, rfl, value2, _, _, _, rfl⟩
  · subst failed
    simp only [run, early, capella, lh, ↓reduceIte, Bool.false_eq_true]
    exact .inr ⟨_, _, rfl, by rw [value]; rfl, _, _, _, rfl⟩

theorem codeExecution_gloas (setting : Setting spec config) (v : View .gloas) (p : U64) (h : Midway config v p)
    (body : BodyOf .gloas) (parentSlot : Slot)
    (parent : (v.abs.latestExecutionPayloadBid (by decide)).slot = parentSlot) :
    Corr (BlockCode.codeExecution true v.state body.ref .True spec)
      (processBlockExecution config .bls (.constant true) v.abs body.abs (Live.bellatrix .gloas))
      (ExecutionDone config p v parentSlot) ExecutionStop := by
  have enabled : types.fork.fork_name.ForkName.gloas_enabled (Live.forkName .gloas) = ok true := Selection.gloas_enabled_gloas
  unfold BlockCode.codeExecution
  have execution : processBlockExecution config .bls (.constant true) v.abs body.abs (Live.bellatrix .gloas) =
      processWithdrawals v.abs (by decide) (fun before => absurd before (by decide)) >>=
        fun t => processExecutionPayloadBid config .bls t (by decide) (signedBid body.signed_execution_payload_bid) := rfl
  have theBid : types.block.beacon_block_body.BeaconBlockBodyRef.signed_execution_payload_bid body.ref =
      ok (.Ok body.signed_execution_payload_bid) := rfl
  rw [execution]
  rcases gloas_process_withdrawals_corr setting v h.ready.caches h.state.partials (fun before => absurd before (by decide)) with
    ⟨_, t, run, value, x, w, rfl, rfl, keep⟩ | ⟨⟨r, s⟩, err, run, value, e, failed⟩
  · have h1 := h.withdrawals keep value
    have writes : MidwayWrites v w := by
      obtain ⟨_, _, _, _, _, rfl⟩ := keep.same
      exact ⟨_, _, _, _, _, _, _, _, rfl⟩
    have latest : u64 w.extra.latest_execution_payload_bid.slot = parentSlot := by
      obtain ⟨_, _, _, _, same⟩ := keep.extra
      rw [same]
      exact parent
    rw [value]
    simp only [run, theBid, View.latest_execution_payload_bid_state, enabled, lh, ↓reduceIte]
    rcases process_execution_payload_bid_corr setting w body.signed_execution_payload_bid .True h1.state.blobs h1.state.current with
      ⟨_, t, run2, value2, x2, w2, rfl, rfl, ⟨payments, changed⟩, -⟩ | ⟨⟨r, s⟩, err, run2, value2, e, failed⟩
    · simp only [run2, lh]
      refine .inl ⟨_, _, rfl, value2, w2, _, rfl, rfl, h1.extra_step ⟨_, changed⟩ (fun shaped => by rw [changed]; exact shaped),
        writes.extra ⟨_, changed⟩, fun _ => by simp only [Option.map_some, latest]⟩
    · subst failed
      simp only [run2, lh]
      exact .inr ⟨_, _, rfl, value2, _, _, _, rfl⟩
  · subst failed
    simp only [run, enabled, lh, ↓reduceIte]
    exact .inr ⟨_, _, rfl, by rw [value]; rfl, _, _, _, rfl⟩

end LeanLh.Refines
