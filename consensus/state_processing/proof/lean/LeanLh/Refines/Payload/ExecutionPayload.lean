module

public import LeanLh.Refines.Payload.Blobs
public import LeanLh.Refines.Payload.Header
public import LeanLh.Refines.Payload.Timestamp
public import LeanLh.Refines.Committees.Seeds

/-!
# The execution payload of a block of Fulu

`partially_verify_execution_payload` makes the checks of the spec that do not ask the execution engine. The
engine is a condition of the theorem of `process_execution_payload`.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Refines.Hashing lean_entry

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The mix of the current epoch is always there. -/
theorem randao_now {f : Live} (setting : Setting spec config) (v : View f) :
    ∃ mix, types.state.beacon_state.BeaconState.get_randao_mix v.state v.currentEpoch = ok (.Ok mix) ∧
      getRandaoMix v.abs (getCurrentEpoch v.abs) = .ok (root mix) :=
  get_randao_mix_ok setting v v.currentEpoch (Nat.le_refl _) (by
    simp only [View.currentEpoch, toU64_val]; omega)

/-- A check of the spec against an `if` of the code with the same condition. -/
theorem Corr.check {α β ε : Type} {c : Prop} [Decidable c] {c' : Prop} [Decidable c'] {x y : Result α} {err : ε}
    {l : Unit → Except ε β} {Rel : α → β → Prop} {Stop : α → Prop} (same : c ↔ c')
    (yes : c' → Corr x (l ()) Rel Stop) (no : ¬ c' → ∃ a, y = ok a ∧ Stop a) :
    Corr (if c then x else y) (ensure c' err >>= l) Rel Stop := by
  by_cases h : c'
  · rw [if_pos (same.mpr h)]; simp only [ensure, h, ↓reduceIte]; exact yes h
  · obtain ⟨a, run, stopped⟩ := no h
    rw [if_neg (fun k => h (same.mp k)), run]; simp only [ensure, h, ↓reduceIte]
    exact .inr ⟨a, err, rfl, rfl, stopped⟩

/-- The last check of a function that returns nothing. -/
theorem Corr.check_last {α ε : Type} {c : Prop} [Decidable c] {c' : Prop} [Decidable c'] {a : α} {y : Result α}
    {err : ε} {Rel : α → Unit → Prop} {Stop : α → Prop} (same : c ↔ c') (yes : Rel a ())
    (no : ∃ a, y = ok a ∧ Stop a) : Corr (if c then ok a else y) (ensure c' err) Rel Stop := by
  obtain ⟨b, run, stopped⟩ := no
  by_cases h : c'
  · rw [if_pos (same.mpr h)]; simp only [ensure, h, ↓reduceIte]; exact .both yes
  · rw [if_neg (fun k => h (same.mp k)), run]; simp only [ensure, h, ↓reduceIte]; exact .stop stopped

/-! ## Reads -/

@[lh] theorem latest_header_state (v : View .fulu) :
    types.state.beacon_state.BeaconState.latest_execution_payload_header v.state = ok (.Ok (.Fulu v.extra)) := rfl

@[lh] theorem body_payload (body : BodyOf .fulu) :
    types.block.beacon_block_body.BeaconBlockBodyRef.execution_payload body.ref = ok (.Ok (.Fulu body.execution_payload)) := by
  simp only [BodyOf.ref, types.block.beacon_block_body.BeaconBlockBodyRef.execution_payload,
    types.execution.payload.From.from.FullPayloadRef_FullPayloadFulu, bind_ok]

@[lh] theorem body_commitments (body : BodyOf .fulu) :
    types.block.beacon_block_body.BeaconBlockBodyRef.blob_kzg_commitments body.ref = ok (.Ok body.blob_kzg_commitments) := rfl

/-- Two hashes are equal in Lighthouse when they are equal in the spec. -/
@[lh] theorem hash_eq (a b : alloy_primitives.bits.fixed.FixedBytes 32#usize) :
    alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCmpPartialEqFixedBytes.eq a b = ok (decide (root a = root b)) := by
  simp only [alloy_primitives.bits.fixed.FixedBytes.Insts.CoreCmpPartialEqFixedBytes.eq, Result.ok.injEq,
    decide_eq_decide]
  exact ⟨fun h => congrArg root (Aeneas.Std.Array.ext _ _ h), fun h => by rw [root_injective h]⟩

@[lh] theorem block_hash_eq (a b : types.core.execution_block_hash.ExecutionBlockHash) :
    types.core.execution_block_hash.ExecutionBlockHash.Insts.CoreCmpPartialEqExecutionBlockHash.eq a b =
      ok (decide (root a = root b)) := hash_eq a b

theorem maxBlobsPerBlock_fulu (t : BeaconState Preset.mainnet .fusaka) :
    maxBlobsPerBlock config t = (config.getBlobParameters (getCurrentEpoch t)).maxBlobsPerBlock := rfl

theorem partially_verify_execution_payload_corr (setting : Setting spec config) (v : View .fulu) (body : BodyOf .fulu)
    (blobs : BlobsFit config (getCurrentEpoch v.abs)) (time : SlotTimeFits config v.abs.genesisTime v.abs.slot) :
    ReadCorr (state_processing.per_block_processing.partially_verify_execution_payload v.state v.slot body.ref spec)
      (checkExecutionPayload config v.abs body.abs (by decide)) (fun _ _ => True) := by
  obtain ⟨mix, mixRun, mixSpec⟩ := randao_now setting v
  obtain ⟨t, timeRun, timeSpec⟩ := compute_timestamp_at_slot_ok setting v v.slot time
  obtain ⟨most, mostRun, mostSpec⟩ := max_blobs_now setting v blobs
  simp only [state_processing.per_block_processing.partially_verify_execution_payload, checkExecutionPayload,
    is_merge_transition_complete_eq, lh, ↓reduceIte, types.execution.payload.ExecPayload.parent_hash,
    types.execution.payload.ExecPayload.prev_randao, types.execution.payload.ExecPayload.timestamp,
    types.execution.execution_payload_header.ExecutionPayloadHeaderRef.block_hash, mixRun, mixSpec, timeRun,
    maxBlobsPerBlock_fulu, mostSpec]
  have same : v.abs.slot = u64 v.slot := View.abs_slot v
  rw [same, timeSpec]
  have epoch : toU64 (computeEpochAtSlot Preset.mainnet (u64 v.slot)) = v.currentEpoch := by
    simp only [View.currentEpoch, getCurrentEpoch, same]
  rw [epoch, mostRun]
  have shapella : Fork.shapella ≤ Live.fulu.fork := by decide
  refine .check ⟨fun h _ => h, fun h => h (.inl shapella)⟩ (fun _ => ?_) fun _ => ⟨_, rfl, _, rfl⟩
  refine .check Iff.rfl (fun _ => ?_) fun _ => ⟨_, rfl, _, rfl⟩
  refine .check (u64_eq_iff _ _).symm (fun _ => ?_) fun _ => ⟨_, rfl, _, rfl⟩
  simp only [ssz_types.variable_list.VariableList.len.U4096, lh]
  refine .check_last ?_ ⟨(), rfl, trivial⟩ ⟨_, rfl, _, rfl⟩
  have count : (body.abs.blobCommitments (by decide)).size = body.blob_kzg_commitments.vec.val.length := by
    show ((body.blob_kzg_commitments.vec.val.map _).toArray).size = _
    simp
  rw [count, u64_toNat, UScalar.le_equiv, cast_usize_val setting.h64]
  exact Iff.rfl

/-! ## The step -/

/-- The write of the header. -/
theorem write_header_ok (v : View .fulu) : ∃ back,
    types.state.beacon_state.BeaconState.latest_execution_payload_header_mut v.state = ok (.Ok (.Fulu v.extra), back) ∧
      ∀ header, back (.Ok (.Fulu header)) = View.state { v with extra := header } :=
  ⟨_, rfl, fun _ => rfl⟩

theorem processExecutionPayload_eq {fork : Base.Fork} (engine : ExecutionEngine Preset.mainnet fork)
    (t : BeaconState Preset.mainnet fork) (body : BeaconBlockBody Preset.mainnet fork)
    (bellatrix : .bellatrix ≤ fork ∧ fork < .glamsterdam) :
    processExecutionPayload config engine t body bellatrix = (do
      checkExecutionPayload config t body bellatrix
      let valid ← liftSsz (engine.verifyAndNotifyNewPayload (body.newPayloadRequest t bellatrix))
      ensure (valid = true) (.invalidExecutionPayload (body.executionPayload bellatrix).blockHash)
      let header ← liftSsz (body.executionPayload bellatrix).header
      return { t with latestExecutionPayloadHeader := fun _ => header }) := by
  simp only [processExecutionPayload, checkExecutionPayload, bind_assoc]

theorem process_execution_payload_corr (setting : Setting spec config) (v : View .fulu) (body : BodyOf .fulu)
    (engine : ExecutionEngine Preset.mainnet Live.fulu.fork) (accepts : EngineAccepts engine v.abs body.abs (by decide))
    (blobs : BlobsFit config (getCurrentEpoch v.abs)) (time : SlotTimeFits config v.abs.genesisTime v.abs.slot) :
    StepCorr (state_processing.per_block_processing.process_execution_payload v.state body.ref spec)
      (processExecutionPayload config engine v.abs body.abs (by decide)) (fun _ w => PayloadKeep v w) := by
  obtain ⟨header, headerRun, headerSpec⟩ := to_execution_payload_header_ok body.execution_payload
  obtain ⟨back, open_, close⟩ := write_header_ok v
  rw [processExecutionPayload_eq]
  simp only [state_processing.per_block_processing.process_execution_payload, View.slot_state, bind_ok]
  refine Corr.read (partially_verify_execution_payload_corr setting v body blobs time) (fun _ _ _ => ?_)
    fun e => ⟨_, by simp only [lh]; rfl, _, rfl⟩
  have headerSpec' : (body.abs.executionPayload (by decide)).header = .ok (payloadHeader header) := headerSpec
  have valid : engine.verifyAndNotifyNewPayload (body.abs.newPayloadRequest v.abs (by decide)) = .ok true := accepts
  rw [valid, headerSpec']
  simp only [lh, open_, headerRun, close]
  exact StepCorr.ok (f := .fulu) (w := { v with extra := header }) ⟨header, rfl⟩

/-! ## The engine -/

/-- The spec accepts a payload when its checks pass and the engine accepts it. -/
theorem processExecutionPayload_iff (engine : ExecutionEngine Preset.mainnet .fusaka)
    (t after : BeaconState Preset.mainnet .fusaka) (body : BeaconBlockBody Preset.mainnet .fusaka) :
    processExecutionPayload (fork := .fusaka) config engine t body (by decide) = .ok after ↔
      EngineAccepts engine t body (by decide) ∧
        processExecutionPayload (fork := .fusaka) config (.constant true) t body (by decide) = .ok after := by
  simp only [processExecutionPayload_eq, EngineAccepts, ExecutionEngine.constant]
  cases checkExecutionPayload config t body (by decide) with
  | error e => simp [Bind.bind, Except.bind]
  | ok _ =>
    cases answer : engine.verifyAndNotifyNewPayload (body.newPayloadRequest t (by decide)) with
    | error e => simp [Bind.bind, Except.bind, liftSsz, Except.mapError]
    | ok valid => cases valid <;> simp [Bind.bind, Except.bind, liftSsz, Except.mapError, ensure]

/-- The engine sees the state only through the parent root of the latest header. -/
theorem engineAccepts_congr {fork : Base.Fork} (engine : ExecutionEngine Preset.mainnet fork)
    {t t' : BeaconState Preset.mainnet fork} (body : BeaconBlockBody Preset.mainnet fork)
    (bellatrix : .bellatrix ≤ fork ∧ fork < .glamsterdam)
    (same : t'.latestBlockHeader.parentRoot = t.latestBlockHeader.parentRoot) :
    EngineAccepts engine t' body bellatrix ↔ EngineAccepts engine t body bellatrix := by
  simp only [EngineAccepts, BeaconBlockBody.newPayloadRequest, same]

end LeanLh.Refines
