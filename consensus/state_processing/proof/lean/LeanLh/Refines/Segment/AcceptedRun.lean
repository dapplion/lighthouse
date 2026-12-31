module

public import LeanLh.Refines.Segment.EarlyState
public import LeanLh.Refines.Segment.SignedLater
public import LeanLh.Refines.Segment.Conditions
public import EthLib.Consensus.Proofs.Transition.PayloadInputs
public import EthLib.Consensus.Proofs.Containers.Block

/-!
# A segment that the spec accepts

If the spec accepts all the blocks of a segment, then the filter of range sync finds them linked (`linked_of_accepted`), over all epochs
and forks. And in each epoch the batch is good (`accepted_signed`). So when the filter or a batch rejects, the spec rejects a block.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Bulk lean_entry

variable {config : Config} {budget scoreBound : Nat} {f g : Live}
variable {disabledEpoch : types.core.slot_epoch.Epoch}

/-! ## One block after the other -/

theorem specBlocks_cons {b : AnyBlock} {rest : List AnyBlock} {s : ForkedBeaconState Preset.mainnet}
    {after : BeaconState Preset.mainnet b.live.fork}
    (accepted : stateTransitionAcross config .bls (.constant true) s b.block.abs true = .ok after) :
    specBlocks config (b :: rest) s = specBlocks config rest ⟨b.live.fork, after⟩ := by
  rw [specBlocks]
  exact congrArg (· >>= _) accepted

theorem specBlocks_error {b : AnyBlock} {rest : List AnyBlock} {s : ForkedBeaconState Preset.mainnet} {err}
    (rejected : stateTransitionAcross config .bls (.constant true) s b.block.abs true = .error err) :
    specBlocks config (b :: rest) s = .error err := by
  rw [specBlocks]
  exact congrArg (· >>= _) rejected

theorem StopsAt.here {b : AnyBlock} {rest : List AnyBlock} {s : ForkedBeaconState Preset.mainnet} {err}
    (rejected : stateTransitionAcross config .bls (.constant true) s b.block.abs true = .error err) :
    StopsAt config s (b :: rest) 0 := ⟨⟨s, rfl⟩, err, specBlocks_error rejected⟩

theorem StopsAt.next {b : AnyBlock} {rest : List AnyBlock} {s : ForkedBeaconState Preset.mainnet}
    {after : BeaconState Preset.mainnet b.live.fork}
    (accepted : stateTransitionAcross config .bls (.constant true) s b.block.abs true = .ok after) {j : Nat}
    (stops : StopsAt config ⟨b.live.fork, after⟩ rest j) : StopsAt config s (b :: rest) (j + 1) := by
  obtain ⟨⟨t, good⟩, err, bad⟩ := stops
  exact ⟨⟨t, (specBlocks_cons accepted).trans good⟩, err, (specBlocks_cons accepted).trans bad⟩

/-- The errors of the blocks after a good one are errors of the whole list. -/
theorem StoppedFrom.next {b : AnyBlock} {rest : List AnyBlock} {s : ForkedBeaconState Preset.mainnet}
    {after : BeaconState Preset.mainnet b.live.fork}
    (accepted : stateTransitionAcross config .bls (.constant true) s b.block.abs true = .ok after) {n : Nat} {e : SegmentError}
    (stopped : StoppedFrom config ⟨b.live.fork, after⟩ rest (n + 1) e) : StoppedFrom config s (b :: rest) n e := by
  cases e with
  | block imported e =>
    obtain ⟨j, rfl, stops⟩ := stopped
    exact ⟨j + 1, by omega, stops.next accepted⟩
  | attesterSlashingsDisabled => exact stopped
  | _ => trivial

theorem not_empty_val {r : B256} (h : NotEmpty (root r)) : r.val ≠ List.replicate 32 0#u8 :=
  fun empty => h ((root_eq_zero r).mpr empty)

/-- A block with its root is the parent of the next one, and comes before it. -/
def LinkedTo (b c : SyncBlock) : Prop :=
  c.block.block.abs.message.parentRoot = root b.root ∧ b.block.block.abs.message.slot < c.block.block.abs.message.slot

/-- What the filter of range sync checks, but for the attester slashings. -/
structure Linked (config : Config) (blocks : List SyncBlock) : Prop where
  forks : ∀ b ∈ blocks, config.consensusForkAtEpoch b.block.epoch = b.block.live.fork
  chain : blocks.IsChain LinkedTo

/-- The state right after a good block: the slot, the root and the header are the ones of the block. -/
structure RightAfter (x : BeaconState Preset.mainnet f.fork) (block : BlockOf f) : Prop where
  slot : x.slot = block.abs.message.slot
  hashed : Serialization.Ssz.SszType.hashTreeRoot x = .ok block.abs.message.stateRoot
  header : ∃ bodyRoot, Serialization.Ssz.SszType.hashTreeRoot block.abs.message.body = .ok bodyRoot ∧
    x.latestBlockHeader = BeaconBlockHeader.mk block.abs.message.slot block.abs.message.proposerIndex
      block.abs.message.parentRoot (Vector.replicate 32 0) bodyRoot

/-- The parts of a good transition. -/
theorem transition_parts {s : ForkedBeaconState Preset.mainnet} {block : BlockOf f} {after : BeaconState Preset.mainnet f.fork}
    (accepted : stateTransitionAcross config .bls (.constant true) s block.abs true = .ok after) :
    ∃ u, processSlotsAcross config .bls s block.abs.message.slot = .ok ⟨f.fork, u⟩ ∧ blockOnState config u block = .ok after ∧
      processBlock config .bls (.constant true) u block.abs.message = .ok after ∧ RightAfter after block := by
  obtain ⟨u, slots, applied⟩ := stateTransitionAcross_ok accepted
  have reached : u.slot = block.abs.message.slot := processSlotsAcross_slot slots
  obtain ⟨blockRun, same⟩ := applySignedBlock_steps applied
  have processed := blockRun.processedOk
  have hashed := blockRun.rootOk rfl
  rw [show blockRun.processed = after from same.symm] at processed hashed
  refine ⟨u, slots, ?_, processed, (frame_processBlock processed).slot.trans reached, hashed, latestBlockHeader_processBlock processed⟩
  rw [applySignedBlock_eq] at applied
  obtain ⟨after', done, rest⟩ := bind_ok_iff.mp applied
  obtain ⟨_, _, same⟩ := bind_ok_iff.mp rest
  cases Except.ok.inj same
  exact done

theorem root_of_treeRoot {block : BlockOf f} {r : B256} (hashed : treeRoot block.message.abs = ok r) :
    Serialization.Ssz.SszType.hashTreeRoot block.abs.message = .ok (root r) := by
  have same : block.abs.message = block.message.abs := by cases f <;> rfl
  rw [same]
  unfold treeRoot at hashed
  cases made : Serialization.Ssz.SszType.hashTreeRoot block.message.abs with
  | error e => rw [made] at hashed; simp at hashed
  | ok r' =>
    rw [made] at hashed
    simp only [ok.injEq] at hashed
    rw [← hashed, Hashing.root_toRoot]

/-! ## The header over slots and forks -/

theorem header_unmoved {checks : SignatureChecks} : ∀ (count : Nat) {s t : ForkedBeaconState Preset.mainnet},
    advanceSlotsAcross config checks count s = .ok t → NotEmpty s.state.latestBlockHeader.stateRoot →
    t.state.latestBlockHeader = s.state.latestBlockHeader
  | 0, s, t, ran, _ => by
    simp only [advanceSlotsAcross, pure, Except.pure, Except.ok.injEq] at ran
    rw [ran]
  | count + 1, s, t, ran, filled => by
    simp only [advanceSlotsAcross, bind_ok_iff] at ran
    obtain ⟨next, one, rest⟩ := ran
    obtain ⟨-, -, -, r, -, header⟩ := advanceSlotAcross_cases one
    rw [ite_eq_right filled] at header
    exact (header_unmoved count rest (by rw [header]; exact filled)).trans header

/-- The first slot after a block writes the root of the state into the header of the block. -/
theorem header_of_slots {checks : SignatureChecks} {count : Nat} {s t : ForkedBeaconState Preset.mainnet} {r : Root}
    (ran : advanceSlotsAcross config checks count s = .ok t) (some_ : 0 < count)
    (empty : s.state.latestBlockHeader.stateRoot = Vector.replicate 32 0)
    (hashed : Serialization.Ssz.SszType.hashTreeRoot s.state = .ok r) (nonzero : NotEmpty r) :
    t.state.latestBlockHeader = { s.state.latestBlockHeader with stateRoot := r } := by
  obtain ⟨count, rfl⟩ := Nat.exists_eq_succ_of_ne_zero (Nat.ne_of_gt some_)
  simp only [Nat.succ_eq_add_one, advanceSlotsAcross, bind_ok_iff] at ran
  obtain ⟨next, one, rest⟩ := ran
  obtain ⟨-, -, -, r', same, header⟩ := advanceSlotAcross_cases one
  cases same.symm.trans hashed
  rw [ite_eq_left empty] at header
  exact (header_unmoved count rest (by rw [header]; exact nonzero)).trans header

/-- The next good block names the block before it. An epoch and a fork can lie between them. -/
theorem RightAfter.parent {x : BeaconState Preset.mainnet f.fork} {block : BlockOf f} (h : RightAfter x block)
    (filled : NotEmpty block.abs.message.stateRoot) {next : BlockOf g} {u after : BeaconState Preset.mainnet g.fork} {slot : Consensus.Slot}
    (slots : processSlotsAcross config .bls ⟨f.fork, x⟩ slot = .ok ⟨g.fork, u⟩)
    (processed : processBlock config .bls (.constant true) u next.abs.message = .ok after) :
    Serialization.Ssz.SszType.hashTreeRoot block.abs.message = .ok next.abs.message.parentRoot := by
  obtain ⟨bodyRoot, body, header⟩ := h.header
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at slots
  obtain ⟨_, later, slots⟩ := slots
  have now := header_of_slots slots (Nat.sub_pos_of_lt (UInt64.lt_iff_toNat_lt.mp later))
    (by show x.latestBlockHeader.stateRoot = _; rw [header]) h.hashed filled
  have now : u.latestBlockHeader = { x.latestBlockHeader with stateRoot := block.abs.message.stateRoot } := now
  have named := (processBlock_parentRoot processed).2.2
  rw [now, header] at named
  exact (BeaconBlock.hashTreeRoot_header body).symm.trans named

/-! ## The conditions, on the next state -/

/-- The state after a good block is one of the chain, at the same genesis time. -/
theorem after_accept (ready : ConfigReady config budget scoreBound) {s : ForkedBeaconState Preset.mainnet} (held : ChainSpecState config s)
    {b : AnyBlock} (needs : BlockStepNeeds config budget scoreBound s b) {after : BeaconState Preset.mainnet b.live.fork}
    (accepted : stateTransitionAcross config .bls (.constant true) s b.block.abs true = .ok after) :
    ChainSpecState config ⟨b.live.fork, after⟩ ∧ after.genesisTime = s.state.genesisTime := by
  refine ⟨held.after_transition ready needs.slots accepted needs.hands, ?_⟩
  obtain ⟨u, slots, -, processed, -⟩ := transition_parts accepted
  exact (frame_processBlock processed).genesisTime.trans (genesisTime_processSlotsAcross held.fulu slots)

theorem SegmentNeeds.here {s : ForkedBeaconState Preset.mainnet} {b : SyncBlock} {rest : List SyncBlock}
    (needs : SegmentNeeds config disabledEpoch budget scoreBound s (b :: rest)) :
    SyncStepNeeds config disabledEpoch budget scoreBound s b :=
  needs.steps [] b rest s rfl rfl

theorem SegmentNeeds.next (ready : ConfigReady config budget scoreBound) {s : ForkedBeaconState Preset.mainnet}
    (held : ChainSpecState config s) {b : SyncBlock} {rest : List SyncBlock}
    (needs : SegmentNeeds config disabledEpoch budget scoreBound s (b :: rest))
    {after : BeaconState Preset.mainnet b.block.live.fork}
    (accepted : stateTransitionAcross config .bls (.constant true) s b.block.block.abs true = .ok after) :
    SegmentNeeds config disabledEpoch budget scoreBound ⟨b.block.live.fork, after⟩ rest where
  hashed c member := needs.hashed c (List.mem_cons_of_mem _ member)
  shaped c member := needs.shaped c (List.mem_cons_of_mem _ member)
  nonzero c member := needs.nonzero c (List.mem_cons_of_mem _ member)
  time c member := by
    show 1000 * after.genesisTime.toNat + _ < _
    rw [(after_accept ready held needs.here.block accepted).2]
    exact needs.time c (List.mem_cons_of_mem _ member)
  steps before c rest' t split reached := needs.steps (b :: before) c rest' t (by rw [split]; rfl) (by
    rw [List.map_cons, specBlocks_cons accepted]; exact reached)

/-! ## The filter -/

theorem accepted_chain (ready : ConfigReady config budget scoreBound) (blocks : List SyncBlock) :
    ∀ (b : SyncBlock) (x : BeaconState Preset.mainnet b.block.live.fork) {t : ForkedBeaconState Preset.mainnet},
      RightAfter x b.block.block → treeRoot b.block.block.message.abs = ok b.root → NotEmpty b.block.block.abs.message.stateRoot →
      ChainSpecState config ⟨b.block.live.fork, x⟩ → SegmentNeeds config disabledEpoch budget scoreBound ⟨b.block.live.fork, x⟩ blocks →
      specBlocks config (blocks.map (·.block)) ⟨b.block.live.fork, x⟩ = .ok t →
      (∀ c ∈ blocks, config.consensusForkAtEpoch c.block.epoch = c.block.live.fork) ∧ (b :: blocks).IsChain LinkedTo := by
  induction blocks with
  | nil =>
    intro b x t _ _ _ _ _ _
    exact ⟨fun _ member => (nomatch member), .singleton _⟩
  | cons c rest ih =>
    intro b x t right hashed filled held needs accepted
    rw [List.map_cons, specBlocks] at accepted
    obtain ⟨after, one, more⟩ := bind_ok_iff.mp accepted
    obtain ⟨u, slots, -, processed, right'⟩ := transition_parts one
    have named := right.parent filled slots processed
    have later := slotNotAfter_lt slots
    rw [show (ForkedBeaconState.mk b.block.live.fork x).state.slot = b.block.block.abs.message.slot from right.slot] at later
    obtain ⟨forks, chain⟩ := ih c after right' (needs.hashed c List.mem_cons_self) (needs.nonzero c List.mem_cons_self)
      (after_accept ready held needs.here.block one).1 (needs.next ready held one) more
    refine ⟨fun d member => ?_, .cons_cons ⟨Except.ok.inj (named.symm.trans (root_of_treeRoot hashed)), later⟩ chain⟩
    rcases List.mem_cons.mp member with rfl | member
    · exact scheduled_after_slots held needs.here.block.slots slots
    · exact forks d member

/-- **The filter finds each segment linked that the spec accepts.** -/
theorem linked_of_accepted (ready : ConfigReady config budget scoreBound) {s t : ForkedBeaconState Preset.mainnet}
    (held : ChainSpecState config s) {blocks : List SyncBlock} (needs : SegmentNeeds config disabledEpoch budget scoreBound s blocks)
    (accepted : specBlocks config (blocks.map (·.block)) s = .ok t) : Linked config blocks := by
  cases blocks with
  | nil => exact ⟨fun _ member => (nomatch member), .nil⟩
  | cons b rest =>
    rw [List.map_cons, specBlocks] at accepted
    obtain ⟨after, one, more⟩ := bind_ok_iff.mp accepted
    obtain ⟨u, slots, -, -, right⟩ := transition_parts one
    obtain ⟨forks, chain⟩ := accepted_chain ready rest b after right (needs.hashed b List.mem_cons_self) (needs.nonzero b List.mem_cons_self)
      (after_accept ready held needs.here.block one).1 (needs.next ready held one) more
    refine ⟨fun d member => ?_, chain⟩
    rcases List.mem_cons.mp member with rfl | member
    · exact scheduled_after_slots held needs.here.block.slots slots
    · exact forks d member

/-! ## The batch -/

/-- The signatures of a block are good on the early state `t1`, at the slot of the block, and its counts of attesters fit. -/
def SignedAt (config : Config) (t1 : BeaconState Preset.mainnet f.fork) (block : BlockOf f) : Prop :=
  BlockSigned config { t1 with slot := block.abs.message.slot } block.abs ∧
    ∀ a ∈ block.abs.message.body.attestations.data.toList, Countable { t1 with slot := block.abs.message.slot } a

/-- A good block of the epoch has good signatures on `t1`, and the epoch goes on. -/
theorem accepted_step {t1 : BeaconState Preset.mainnet f.fork} (versions : Signatures.VersionsOk config t1)
    (old : t1.finalizedCheckpoint.epoch ≤ getCurrentEpoch t1) {s : ForkedBeaconState Preset.mainnet} {block : BlockOf f}
    {u after : BeaconState Preset.mainnet f.fork} (early : block.abs.message.slot.toNat < 2 ^ 61)
    (slots : processSlotsAcross config .bls s block.abs.message.slot = .ok ⟨f.fork, u⟩) (inside : InsideEpoch t1 u)
    (accepted : stateTransitionAcross config .bls (.constant true) s block.abs true = .ok after) :
    SignedAt config t1 block ∧ InsideEpoch t1 after := by
  obtain ⟨u', slots', onState, processed, -⟩ := transition_parts accepted
  cases slots.symm.trans slots'
  have reached : u.slot = block.abs.message.slot := processSlotsAcross_slot slots
  have later : s.state.slot < block.abs.message.slot := by
    have first := slots
    simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at first
    obtain ⟨_, later, _⟩ := first
    exact later
  have rooted : ParentRooted u := parentRooted_processSlotsAcross later (by
    rw [show Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT.toNat = 8192 from rfl]; omega) slots
  have versionsU : Signatures.VersionsOk config u := by
    have previous : getPreviousEpoch u = getPreviousEpoch t1 := by simp only [getPreviousEpoch, inside.epoch]
    intro epoch after before
    rw [inside.signers.versions]
    exact versions epoch (previous ▸ after) (inside.epoch ▸ before)
  have signed := inside.signed_of_accept (by rw [inside.finalized, inside.epoch]; exact old) block rooted versionsU onState
  rw [reached] at signed
  exact ⟨signed, inside.trans (.of_block processed)⟩

/-- **All the blocks of a good run have good signatures on the early state.** -/
theorem accepted_signed {t1 : BeaconState Preset.mainnet f.fork} (versions : Signatures.VersionsOk config t1)
    (old : t1.finalizedCheckpoint.epoch ≤ getCurrentEpoch t1) :
    ∀ (blocks : List (B256 × BlockOf f)) (x : BeaconState Preset.mainnet f.fork) {t : ForkedBeaconState Preset.mainnet},
      InsideEpoch t1 x → (∀ b ∈ blocks, computeEpochAtSlot Preset.mainnet b.2.abs.message.slot = getCurrentEpoch t1) →
      (∀ b ∈ blocks, b.2.abs.message.slot.toNat < 2 ^ 61) →
      specBlocks config (blocks.map fun b => ⟨f, b.2⟩) ⟨f.fork, x⟩ = .ok t → ∀ b ∈ blocks, SignedAt config t1 b.2
  | [], _, _, _, _, _, _ => fun _ member => nomatch member
  | b :: rest, x, t, inside, epochs, early, accepted => by
    rw [List.map_cons, specBlocks] at accepted
    obtain ⟨after, one, more⟩ := bind_ok_iff.mp accepted
    obtain ⟨u, slots, -⟩ := transition_parts one
    obtain ⟨u', same, -, moved⟩ := InsideEpoch.of_across ((epochs _ List.mem_cons_self).trans inside.epoch.symm) slots
    obtain rfl : u = u' := eq_of_heq (ForkedBeaconState.mk.inj same).2
    obtain ⟨signed, inside'⟩ := accepted_step versions old (early _ List.mem_cons_self) slots (inside.trans moved) one
    intro b' member
    rcases List.mem_cons.mp member with rfl | member
    · exact signed
    · exact accepted_signed versions old rest after inside' (fun b member => epochs b (List.mem_cons_of_mem _ member))
        (fun b member => early b (List.mem_cons_of_mem _ member)) more b' member

end LeanLh.Refines
