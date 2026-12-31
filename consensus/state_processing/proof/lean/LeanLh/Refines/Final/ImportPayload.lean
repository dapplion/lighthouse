module

public import LeanLh.Refines.Final.GenesisTime
public import LeanLh.Refines.Final.BlockReady
public import LeanLh.Refines.Payload.ExecutionPayload
public import LeanLh.Refines.Payload.Timestamp
public import LeanLh.Refines.Signatures.Proposal
public import LeanLh.Refines.Selection.ForkNames
public import LeanLh.Refines.Bulk.ImportDefs
import EthLib.Consensus.Proofs.Transition.PayloadInputs

/-!
# The check of the payload before the slots

`PayloadNotifier::new` checks the payload of a Fulu block against the state that the import loaded, and block processing makes the
same checks again after the slots. Both have one answer: no slot before a block changes the latest payload header, the genesis time, or
the mix of the current epoch. At an epoch end the mix of the new epoch is a copy of the last one.

So the first check rejects only a block that the spec rejects too: `earlyPayload_ok`.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Signatures lean_entry

variable {config : Config} {spec : types.core.chain_spec.ChainSpec} {f : Live} {fork : Base.Fork} {checks : SignatureChecks}

/-! ## The spec -/

/-- The two states have what the checks of a payload read, but for the slot. -/
structure PayloadSource (a b : BeaconState Preset.mainnet fork) : Prop where
  time : b.genesisTime = a.genesisTime
  header : b.latestExecutionPayloadHeader = a.latestExecutionPayloadHeader
  mix : getRandaoMix b (getCurrentEpoch b) = getRandaoMix a (getCurrentEpoch a)

theorem PayloadSource.refl (a : BeaconState Preset.mainnet fork) : PayloadSource a a := ⟨rfl, rfl, rfl⟩

theorem PayloadSource.trans {a b c : BeaconState Preset.mainnet fork} (one : PayloadSource a b) (two : PayloadSource b c) :
    PayloadSource a c := ⟨two.time.trans one.time, two.header.trans one.header, two.mix.trans one.mix⟩

/-- An epoch end copies the mix of its epoch to the next one. -/
theorem processEpoch_payload {a b : BeaconState Preset.mainnet fork} (ok : processEpoch config checks a = .ok b) :
    b.genesisTime = a.genesisTime ∧ b.latestExecutionPayloadHeader = a.latestExecutionPayloadHeader ∧
      ∀ next : Epoch, next.toNat = (getCurrentEpoch a).toNat + 1 → getRandaoMix b next = getRandaoMix a (getCurrentEpoch a) := by
  -- Each stage but the reset of the mix keeps the three fields.
  let Same (a b : BeaconState Preset.mainnet fork) : Prop := b.genesisTime = a.genesisTime ∧
    b.latestExecutionPayloadHeader = a.latestExecutionPayloadHeader ∧ b.randaoMixes = a.randaoMixes ∧ b.slot = a.slot
  have keeps : ∀ {stage : EpochStage} {a b : BeaconState Preset.mainnet fork}, stage ≠ .randaoReset →
      EpochStage.action config checks stage a = .ok b → Same a b := by
    intro stage a b other ok
    have edge := EpochStage.action_cases.mp ok
    by_cases look : stage = .proposerLookahead
    · subst look
      simp only [EpochStage.Edge] at edge
      split at edge
      · simp only [processProposerLookahead, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at edge
        obtain ⟨_, _, _, _, rfl⟩ := edge
        exact ⟨rfl, rfl, rfl, rfl⟩
      · exact edge ▸ ⟨rfl, rfl, rfl, rfl⟩
    · have := edge.payloadInputs ⟨other, look⟩
      exact ⟨this.genesisTime, this.latestExecutionPayloadHeader, this.randaoMixes, this.slot⟩
  have refl : ∀ a, Same a a := fun _ => ⟨rfl, rfl, rfl, rfl⟩
  have trans : ∀ {a b c}, Same a b → Same b c → Same a c := fun one two =>
    ⟨two.1.trans one.1, two.2.1.trans one.2.1, two.2.2.1.trans one.2.2.1, two.2.2.2.trans one.2.2.2⟩
  obtain ⟨cleared, mixed, head, reset, tail⟩ := processEpoch_cut .randaoReset ok
  have before : Same a cleared := head.transport Same refl trans fun _ member _ _ ok =>
    keeps (ne_of_mem_of_not_mem member (by decide)) ok
  have after : Same mixed b := tail.transport Same refl trans fun _ member _ _ ok =>
    keeps (ne_of_mem_of_not_mem member (by decide)) ok
  have reset : processRandaoMixesReset cleared = .ok mixed := EpochStage.action_cases.mp reset
  obtain ⟨next, mix, mixes, number, read, written, rfl⟩ := processRandaoMixesReset_eq reset
  obtain ⟨time1, header1, mixes1, slot1⟩ := before
  obtain ⟨time2, header2, mixes2, -⟩ := after
  refine ⟨time2.trans time1, header2.trans header1, fun next' number' => ?_⟩
  have epoch : getCurrentEpoch cleared = getCurrentEpoch a := by simp only [getCurrentEpoch, slot1]
  obtain rfl : next' = next := UInt64.toNat_inj.mp (by rw [number', number, epoch])
  have plain := writeCircularRooted_elements cleared.randaoMixes next' mix
  rw [written] at plain
  rw [epoch] at read
  have old : getRandaoMix a (getCurrentEpoch a) = .ok mix := by
    rw [← read]; simp only [getRandaoMix, mixes1]
  rw [old]
  simp only [getRandaoMix, mixes2]
  exact readCircular_writeCircular plain.symm

theorem payloadSource_advanceSlot {a b : BeaconState Preset.mainnet fork} (ok : advanceSlot config checks a = .ok b) :
    PayloadSource a b := by
  obtain ⟨run, rfl⟩ := advanceSlot_steps ok
  have number := run.next_toNat
  obtain ⟨_, same⟩ := processSlot_ok run.cachedOk
  have cached : run.cached.genesisTime = a.genesisTime ∧ run.cached.latestExecutionPayloadHeader = a.latestExecutionPayloadHeader ∧
      run.cached.randaoMixes = a.randaoMixes ∧ run.cached.slot = a.slot := by rw [same]; exact ⟨rfl, rfl, rfl, rfl⟩
  obtain ⟨time, header, mixes, slot⟩ := cached
  have was : (getCurrentEpoch a).toNat = a.slot.toNat / 32 := getCurrentEpoch_toNat a
  have now : (getCurrentEpoch run.result).toNat = run.next.toNat / 32 := getCurrentEpoch_toNat run.result
  have epoch : getCurrentEpoch run.cached = getCurrentEpoch a := by simp only [getCurrentEpoch, slot]
  rcases processEpochIfLastSlot_cases run.epochedOk with ⟨boundary, epoched⟩ | ⟨inside, epoched⟩
  · obtain ⟨time2, header2, mix⟩ := processEpoch_payload epoched
    have boundary := congrArg UInt64.toNat boundary
    rw [UInt64.toNat_mod, show Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 from rfl, UInt64.toNat_zero] at boundary
    refine ⟨time2.trans time, header2.trans header, (mix _ ?_).trans ?_⟩
    · rw [now, epoch, was]; omega
    · simp only [getRandaoMix, epoch, mixes]
  · have inside : ¬ run.next.toNat % 32 = 0 := fun zero => inside (UInt64.toNat_inj.mp (by
      rw [UInt64.toNat_mod, show Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 from rfl, UInt64.toNat_zero]; exact zero))
    have same : getCurrentEpoch run.result = getCurrentEpoch a := UInt64.toNat_inj.mp (by rw [now, was]; omega)
    refine ⟨?_, ?_, ?_⟩
    · show run.epoched.genesisTime = _; rw [epoched, time]
    · show run.epoched.latestExecutionPayloadHeader = _; rw [epoched, header]
    · rw [same]
      show readCircular run.epoched.randaoMixes.elements _ = readCircular a.randaoMixes.elements _
      rw [epoched, mixes]

/-- The slots before a Fulu block start at a Fulu state, and keep what the checks of the payload read. -/
theorem payloadSource_slots {s : ForkedBeaconState Preset.mainnet} {b : BeaconState Preset.mainnet .fusaka} {slot : Consensus.Slot}
    (fulu : .fusaka ≤ s.fork) (ok : processSlotsAcross config checks s slot = .ok ⟨.fusaka, b⟩) :
    ∃ a, s = ⟨.fusaka, a⟩ ∧ PayloadSource a b := by
  refine (processSlotsAcross_walk (property := fun x => ∀ b, x = ⟨.fusaka, b⟩ → ∃ a, s = ⟨.fusaka, a⟩ ∧ PayloadSource a b)
    ?_ ?_ fulu ok fun b same => ⟨b, same, .refl b⟩).2 b rfl
  · intro f u v _ step held b same
    cases same
    obtain ⟨a, start, source⟩ := held u rfl
    exact ⟨a, start, source.trans (payloadSource_advanceSlot step)⟩
  · intro pre post late _ _ _ b same
    have := post.property
    rw [same] at this
    exact absurd (Nat.lt_of_le_of_lt late this) (Nat.lt_irrefl _)

/-- A Fulu block that the spec accepts passes the checks of its payload on the state after the slots. -/
theorem checkPayload_of_accept {b after : BeaconState Preset.mainnet .fusaka} {block : BeaconBlock Preset.mainnet .fusaka}
    {engine : ExecutionEngine Preset.mainnet .fusaka} (ok : processBlock config checks engine b block = .ok after) :
    checkExecutionPayload config b block.body (by decide) = .ok () := by
  obtain ⟨headed, withdrawn, paid, headedOk, withdrawnOk, paidOk⟩ :=
    processBlock_steps_of_lt_gloas (by decide : Fork.shapella ≤ Fork.fusaka) (by decide) ok
  have one := payloadInputs_processBlockHeader headedOk
  have two := payloadInputs_processWithdrawals withdrawnOk
  have slot : withdrawn.slot = b.slot := two.slot.trans one.slot
  -- The checks read four fields of the state.
  let checks (header) (mixes) (time) (slot) := checkExecutionPayload config
    { b with latestExecutionPayloadHeader := header, randaoMixes := mixes, genesisTime := time, slot := slot } block.body (by decide)
  have same : checks withdrawn.latestExecutionPayloadHeader withdrawn.randaoMixes withdrawn.genesisTime withdrawn.slot =
      checks b.latestExecutionPayloadHeader b.randaoMixes b.genesisTime b.slot := by
    rw [slot, show withdrawn.latestExecutionPayloadHeader = b.latestExecutionPayloadHeader from
        two.latestExecutionPayloadHeader.trans one.latestExecutionPayloadHeader,
      show withdrawn.randaoMixes = b.randaoMixes from two.randaoMixes.trans one.randaoMixes,
      show withdrawn.genesisTime = b.genesisTime from two.genesisTime.trans one.genesisTime]
  have same : checkExecutionPayload config withdrawn block.body (by decide) = checkExecutionPayload config b block.body (by decide) := same
  rw [← same]
  rw [processExecutionPayload_eq] at paidOk
  obtain ⟨_, checked, _⟩ := bind_ok_iff.mp paidOk
  exact checked

/-! ## The code -/

/-- The check on the loaded state `v` is the check of the spec on a state `b` after the slots. -/
theorem partially_verify_early (setting : Setting spec config) (v : View .fulu) (slot : types.core.slot_epoch.Slot) (body : BodyOf .fulu)
    {b : BeaconState Preset.mainnet .fusaka} (source : PayloadSource v.abs b) (there : b.slot = u64 slot)
    (blobs : BlobsFit config (computeEpochAtSlot Preset.mainnet (u64 slot))) (time : SlotTimeFits config v.abs.genesisTime (u64 slot)) :
    ReadCorr (state_processing.per_block_processing.partially_verify_execution_payload v.state slot body.ref spec)
      (checkExecutionPayload config b body.abs (by decide)) (fun _ _ => True) := by
  obtain ⟨mix, mixRun, mixSpec⟩ := randao_now setting v
  obtain ⟨t, timeRun, timeSpec⟩ := compute_timestamp_at_slot_ok setting v slot time
  have size : (computeEpochAtSlot Preset.mainnet (u64 slot)).toNat = slot.val / 32 := by
    rw [← u64_toNat]; exact UInt64.toNat_div _ _
  obtain ⟨most, mostRun, mostSpec⟩ := max_blobs_per_block_ok setting (toU64 (computeEpochAtSlot Preset.mainnet (u64 slot)))
    (by rw [toU64_val, size]; have := (u64 slot).toNat_lt; rw [u64_toNat] at this; omega) (by rw [u64_toU64]; exact blobs)
  rw [u64_toU64] at mostSpec
  rw [← source.mix] at mixSpec
  rw [← source.time, ← there] at timeSpec
  have limit : maxBlobsPerBlock config b = u64 most := by
    rw [maxBlobsPerBlock_fulu, ← mostSpec, ← there]; rfl
  have header : b.latestExecutionPayloadHeader = v.abs.latestExecutionPayloadHeader := source.header
  simp only [state_processing.per_block_processing.partially_verify_execution_payload, checkExecutionPayload,
    is_merge_transition_complete_eq, lh, ↓reduceIte, types.execution.payload.ExecPayload.parent_hash,
    types.execution.payload.ExecPayload.prev_randao, types.execution.payload.ExecPayload.timestamp,
    types.execution.execution_payload_header.ExecutionPayloadHeaderRef.block_hash, mixRun, mixSpec, timeRun, timeSpec, mostRun]
  have shapella : Fork.shapella ≤ Live.fulu.fork := by decide
  refine .check ⟨fun h _ => ?_, fun h => ?_⟩ (fun _ => ?_) fun _ => ⟨_, rfl, _, rfl⟩
  · rw [header]; exact h
  · have := h (.inl shapella); rw [header] at this; exact this
  refine .check Iff.rfl (fun _ => ?_) fun _ => ⟨_, rfl, _, rfl⟩
  refine .check (u64_eq_iff _ _).symm (fun _ => ?_) fun _ => ⟨_, rfl, _, rfl⟩
  simp only [ssz_types.variable_list.VariableList.len.U4096, lh]
  refine .check_last ?_ ⟨(), rfl, trivial⟩ ⟨_, rfl, _, rfl⟩
  have count : (body.abs.blobCommitments (by decide)).size = body.blob_kzg_commitments.vec.val.length := by
    show ((body.blob_kzg_commitments.vec.val.map _).toArray).size = _
    simp
  rw [count, limit, u64_toNat, UScalar.le_equiv, LeanLh.Refines.Hashing.cast_usize_val setting.h64]
  exact Iff.rfl

theorem Live.late (f : Live) : .fusaka ≤ f.fork := by cases f <;> decide

/-- A Gloas block has no payload to check. -/
theorem earlyPayload_gloas (state : types.state.beacon_state.BeaconState) (block : BlockOf .gloas) :
    earlyPayload state block.message.ref spec = ok (.Ok ()) := by
  have fork : types.block.beacon_block.BeaconBlockRef.fork_name_unchecked block.message.ref = ok .Gloas := rfl
  have late : types.fork.fork_name.ForkName.gloas_enabled .Gloas = ok true := Selection.gloas_enabled_gloas
  simp only [earlyPayload, fork, late, bind_ok, ↓reduceIte]

/-- The first check of the payload does not panic, and it rejects only a block that the spec rejects on `b`. -/
theorem earlyPayload_fulu (setting : Setting spec config) (v : View .fulu) (block : BlockOf .fulu)
    {b : BeaconState Preset.mainnet .fusaka} (source : PayloadSource v.abs b) (there : b.slot = block.abs.message.slot)
    (blobs : BlobsFit config (computeEpochAtSlot Preset.mainnet block.abs.message.slot))
    (time : SlotTimeFits config v.abs.genesisTime block.abs.message.slot) :
    earlyPayload v.state block.message.ref spec = ok (.Ok ()) ∨
      ∃ e err, earlyPayload v.state block.message.ref spec = ok (.Err e) ∧ blockOnState (f := .fulu) config b block = .error err := by
  have code : earlyPayload v.state block.message.ref spec =
      state_processing.per_block_processing.partially_verify_execution_payload v.state (blockSlot block.message) block.message.body.ref spec := by
    have fork : types.block.beacon_block.BeaconBlockRef.fork_name_unchecked block.message.ref = ok .Fulu := rfl
    have early : types.fork.fork_name.ForkName.gloas_enabled .Fulu = ok false := Selection.gloas_enabled_fulu
    simp only [earlyPayload, fork, early, bind_ok, Bool.false_eq_true, ↓reduceIte]
    have body : types.block.beacon_block.BeaconBlockRef.body block.message.ref = ok block.message.body.ref := rfl
    have slot : types.block.beacon_block.BeaconBlockRef.slot block.message.ref = ok (blockSlot block.message) := rfl
    rw [body, slot]
    simp only [bind_ok, is_execution_enabled_eq, ↓reduceIte]
  rw [code]
  rcases partially_verify_early setting v (blockSlot block.message) block.message.body source there blobs time with
    ⟨r, _, run, checked, _, rfl, _⟩ | ⟨r, err, run, bad, e, rfl⟩
  · exact .inl run
  · refine .inr ⟨e, ?_⟩
    cases result : blockOnState (f := .fulu) config b block with
    | error err => exact ⟨err, run, rfl⟩
    | ok after =>
      simp only [blockOnState, bind_ok_iff] at result
      obtain ⟨_, _, accepted⟩ := result
      have := checkPayload_of_accept accepted
      exact nomatch this.symm.trans bad

/-- **The first check of the payload, on the state that the import loaded.** `u` is the state after the slots. -/
theorem earlyPayload_corr (setting : Setting spec config) {y : AnyView} (block : BlockOf f) {u : BeaconState Preset.mainnet f.fork}
    (way : y.forked = ⟨f.fork, u⟩ ∨ processSlotsAcross config .bls y.forked block.abs.message.slot = .ok ⟨f.fork, u⟩)
    (there : u.slot = block.abs.message.slot)
    (blobs : BlobsFit config (computeEpochAtSlot Preset.mainnet block.abs.message.slot))
    (time : SlotTimeFits config u.genesisTime block.abs.message.slot) :
    earlyPayload y.state block.message.ref spec = ok (.Ok ()) ∨
      ∃ e err, earlyPayload y.state block.message.ref spec = ok (.Err e) ∧ blockOnState config u block = .error err := by
  cases f with
  | gloas => exact .inl (earlyPayload_gloas _ block)
  | fulu =>
    obtain ⟨a, start, source⟩ : ∃ a, y.forked = ⟨.fusaka, a⟩ ∧ PayloadSource a u := by
      rcases way with same | slots
      · exact ⟨u, same, .refl u⟩
      · exact payloadSource_slots y.live.late slots
    obtain ⟨live, v⟩ := y
    cases live with
    | gloas => cases congrArg ForkedBeaconState.fork start
    | fulu =>
      obtain rfl : v.abs = a := eq_of_heq (ForkedBeaconState.mk.inj start).2
      exact earlyPayload_fulu setting v block source there blobs (by rw [← source.time]; exact time)

end LeanLh.Refines
