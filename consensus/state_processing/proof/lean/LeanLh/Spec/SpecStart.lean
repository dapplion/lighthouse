module

public import LeanLh.Spec.CarriedFacts
public import LeanLh.Spec.ChainInside
public import LeanLh.Spec.TransitionKeeps
import LeanLh.Spec.LookaheadBound

/-!
# What a block theorem needs of the state it starts on, and proves of the state it ends on

`SpecStart` collects the facts about the spec state between two blocks. `SpecStart.after_slots` gives the facts about
the state that the block runs on, and `SpecStart.after_transition` gives `SpecStart` again after the block.

It is the part about the spec of `BlockStart` in `Refines/BlockStart.lean` of the Silver proof. There, the fork after
the slots comes from the proof about the client. Here `processSlotsAcross_consensus` proves it for the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

variable {config : Config}

/-! ## The slots before a block -/

/-- From Fulu or Gloas, the slots before a block end at Fulu or at Gloas. -/
theorem processSlotsAcross_consensus {checks : SignatureChecks} {s t : ForkedBeaconState Preset.mainnet} {slot : Slot}
    (consensus : s.fork = .fusaka ∨ s.fork = .glamsterdam) (ok : processSlotsAcross config checks s slot = .ok t) :
    t.fork = .fusaka ∨ t.fork = .glamsterdam := by
  have fulu : .fusaka ≤ s.fork := by rcases consensus with same | same <;> rw [same] <;> decide
  exact (processSlotsAcross_walk (property := fun st => st.fork = .fusaka ∨ st.fork = .glamsterdam)
    (fun _ _ held => held)
    (fun {pre post} _ _ step held => by
      have next := upgradeNext_fork step
      rcases held with same | same <;> rw [congrArg config.nextConsensusFork same] at next
      · exact .inr (Option.some.inj next).symm
      · cases next)
    fulu ok consensus).2

/-- The slots before a block keep the slot of the latest header. -/
theorem processSlotsAcross_headerSlot {checks : SignatureChecks} {s t : ForkedBeaconState Preset.mainnet} {slot : Slot}
    (ok : processSlotsAcross config checks s slot = .ok t) :
    t.state.latestBlockHeader.slot = s.state.latestBlockHeader.slot := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at ok
  obtain ⟨_, _, advanced⟩ := ok
  exact advanceSlotsAcross_headerSlot advanced

/-- The slots before a block keep `Carried`, from Fulu.

`EpochChain` holds at each epoch boundary on the way. -/
theorem Carried.after_slots {fork bf : Fork} {budget scoreBound : Nat} {s : BeaconState Preset.mainnet fork}
    {st : BeaconState Preset.mainnet bf} {slot : Slot} (held : Carried ⟨fork, s⟩)
    (slots : processSlotsAcross config .bls ⟨fork, s⟩ slot = .ok ⟨bf, st⟩) (fulu : .fusaka ≤ fork) (load : registryLoad s < 2 ^ 32)
    (chains : ∀ m f w (c : BeaconState Preset.mainnet f), advanceSlotsAcross config .bls m ⟨fork, s⟩ = .ok ⟨f, w⟩ →
      processSlot w = .ok c → (c.slot.toNat + 1) % 32 = 0 → c.slot.toNat < slot.toNat →
      ∃ bound, EpochChain config budget scoreBound bound c) : Carried ⟨bf, st⟩ := by
  have local_ := processSlotsAcross_localShaped slots held.shaped held.keys load (Nat.le_trans (by decide) fulu)
  have within : st.RegistryWithinLimit := Nat.le_trans (Nat.le_of_lt local_.1) (by decide)
  have walked := slots
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at walked
  obtain ⟨_, later, advanced⟩ := walked
  refine ⟨processSlotsAcross_shaped slots held.shaped, advanceSlotsAcross_keys advanced held.keys,
    advanceSlotsAcross_invariant advanced held.invariant, processSlotsAcross_windowOk slots within held.nonempty held.window,
    processSlotsAcross_effectiveFits slots rfl fulu held.effective held.shaped held.keys load held.invariant chains,
    Nat.lt_of_lt_of_le held.nonempty (processSlotsAcross_registryGrows slots),
    processSlotsAcross_paymentsOk slots held.payments, processSlotsAcross_queuesOk slots held.queues,
    processSlotsAcross_lookaheadActive slots held.lookahead, processSlotsAcross_envelopeOk slots held.envelope, ?_,
    keysValid_processSlotsAcross slots held.valid, processSlotsAcross_pendingOk slots held.pending,
    processSlotsAcross_votesOk slots held.votes, processSlotsAcross_countedOk slots held.counted⟩
  have header : st.latestBlockHeader.slot = s.latestBlockHeader.slot := processSlotsAcross_headerSlot slots
  have landed : st.slot = slot := processSlotsAcross_slot slots
  show st.latestBlockHeader.slot ≤ st.slot
  rw [header, landed]
  exact UInt64.le_trans held.header (UInt64.le_of_lt later)

/-- The slots before a block keep `ForkTracks`. -/
theorem ForkTracks.after_slots {checks : SignatureChecks} {s t : ForkedBeaconState Preset.mainnet} {slot : Slot}
    (held : ForkTracks config s) (slots : processSlotsAcross config checks s slot = .ok t) : ForkTracks config t := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at slots
  obtain ⟨_, _, advanced⟩ := slots
  exact ⟨advanceSlotsAcross_forkSlotOk advanced held.late, advanceSlotsAcross_notGloasYet advanced held.early⟩

/-! ## The state between two blocks -/

/-- What a block theorem needs of the spec state it starts on, and proves of the one it ends on.

`spent` is what the blocks of the chain spent so far, and each block adds what it spends. -/
structure SpecStart (config : Config) (frame : ChainFrame) (spent : ChainSpend) (fork : Fork)
    (s : BeaconState Preset.mainnet fork) : Prop where
  carried : Carried ⟨fork, s⟩
  facts : CarriedFacts config ⟨fork, s⟩
  tracks : ForkTracks config ⟨fork, s⟩
  consensus : fork = .fusaka ∨ fork = .glamsterdam
  schedule : config.blobScheduleValid Preset.mainnet = true
  electraBlobs : config.MAX_BLOBS_PER_BLOCK_ELECTRA ≤ Preset.mainnet.MAX_BLOB_COMMITMENTS_PER_BLOCK
  chain : ChainStart config frame spent s

/-- What holds of the state that a block runs on, after the slots before the block. -/
structure SpecAt (config : Config) (frame : ChainFrame) (spent : ChainSpend) (slot : Slot) (fork : Fork)
    (st : BeaconState Preset.mainnet fork) : Prop where
  slot : st.slot = slot
  carried : Carried ⟨fork, st⟩
  facts : CarriedFacts config ⟨fork, st⟩
  tracks : ForkTracks config ⟨fork, st⟩
  consensus : fork = .fusaka ∨ fork = .glamsterdam
  shaped : Shaped st
  newer : st.latestBlockHeader.slot < st.slot
  proposer : ∃ p, getBeaconProposerIndex st = .ok p ∧ p.toNat < st.validators.data.size
  chain : ChainAt config frame spent st

variable {frame : ChainFrame} {spent : ChainSpend} {fork bf : Fork} {s : BeaconState Preset.mainnet fork}

theorem SpecStart.fulu (start : SpecStart config frame spent fork s) : .fusaka ≤ fork := start.tracks.late.1

/-- The slots before a block succeed. -/
theorem SpecStart.slots_ok {slot : Slot} (start : SpecStart config frame spent fork s) (later : s.slot < slot)
    (inside : slot.toNat / 32 ≤ frame.startEpoch + frame.epochs)
    (signers : SignersAtEnds config .bls ⟨fork, s⟩ (slot.toNat - s.slot.toNat))
    (draws : DrawsEnd config .bls ⟨fork, s⟩ (slot.toNat - s.slot.toNat))
    (sized : StatesSized config .bls ⟨fork, s⟩ (slot.toNat - s.slot.toNat)) :
    ∃ after, processSlotsAcross config .bls ⟨fork, s⟩ slot = .ok after :=
  start.chain.slots_ok (Nat.le_trans (by decide) start.fulu) later inside signers draws sized

/-- The fork after the slots before a block is Gloas from the Gloas fork epoch, and Fulu before it. -/
theorem SpecStart.slots_fork {checks : SignatureChecks} {slot : Slot} {after : ForkedBeaconState Preset.mainnet}
    (start : SpecStart config frame spent fork s)
    (slots : processSlotsAcross config checks ⟨fork, s⟩ slot = .ok after) :
    (config.GLOAS_FORK_EPOCH.toNat ≤ slot.toNat / 32 → after.fork = .glamsterdam) ∧
      (slot.toNat / 32 < config.GLOAS_FORK_EPOCH.toNat → after.fork = .fusaka) := by
  have two := processSlotsAcross_consensus start.consensus slots
  have tracks := start.tracks.after_slots slots
  have late := tracks.late.2
  have early := tracks.early.2
  rw [processSlotsAcross_slot slots] at late early
  refine ⟨fun reached => ?_, fun before => ?_⟩
  · rcases two with fulu | gloas
    · have := early fulu
      omega
    · exact gloas
  · rcases two with fulu | gloas
    · exact fulu
    · have := late (by rw [gloas]; decide)
      omega

/-- The facts about the state that a block runs on, from those about the state before its slots.

`EpochSupply` holds at each epoch boundary on the way. -/
theorem SpecStart.after_slots {budget scoreBound : Nat} {st : BeaconState Preset.mainnet bf} {slot : Slot}
    (start : SpecStart config frame spent fork s)
    (load : registryLoad s < 2 ^ 32)
    (supplies : ∀ m f w (c : BeaconState Preset.mainnet f) (altair : .altair ≤ f),
      advanceSlotsAcross config .bls m ⟨fork, s⟩ = .ok ⟨f, w⟩ →
      processSlot w = .ok c → (c.slot.toNat + 1) % 32 = 0 → c.slot.toNat < slot.toNat →
      ∃ bound, EpochSupply config budget scoreBound bound c altair)
    (inside : slot.toNat / 32 ≤ frame.startEpoch + frame.epochs)
    (signers : SignersAtEnds config .bls ⟨fork, s⟩ (slot.toNat - s.slot.toNat))
    (draws : DrawsEnd config .bls ⟨fork, s⟩ (slot.toNat - s.slot.toNat))
    (sized : StatesSized config .bls ⟨fork, s⟩ (slot.toNat - s.slot.toNat))
    (slots : processSlotsAcross config .bls ⟨fork, s⟩ slot = .ok ⟨bf, st⟩) : SpecAt config frame spent slot bf st := by
  have held := start.carried
  have consensus : bf = .fusaka ∨ bf = .glamsterdam := processSlotsAcross_consensus start.consensus slots
  have landed : st.slot = slot := processSlotsAcross_slot slots
  have later : s.slot < slot := by
    simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at slots
    obtain ⟨_, later, _⟩ := slots
    exact later
  have carried := held.after_slots slots start.fulu load
    (chains_of_supplies held start.facts.floor start.fulu supplies)
  have header : st.latestBlockHeader.slot = s.latestBlockHeader.slot := processSlotsAcross_headerSlot slots
  have tracks := start.tracks.after_slots slots
  exact ⟨landed, carried, start.facts.processSlotsAcross start.fulu held.invariant slots, tracks, consensus,
    processSlotsAcross_localShaped slots held.shaped held.keys load (Nat.le_trans (by decide) start.fulu),
    by rw [header, landed]; exact UInt64.lt_of_le_of_lt held.header later,
    proposer_of_lookaheadActive st tracks.late.1 carried.lookahead,
    start.chain.at_block (Nat.le_trans (by decide) start.fulu) later inside signers draws sized slots landed⟩

/-- The slots and the block of one transition keep `SpecStart`.

The block carries no deposit. From Gloas, `builderRoom` keeps the registry of builders within `2 ^ 40` entries. -/
theorem SpecStart.after_transition {budget scoreBound : Nat} {st d : BeaconState Preset.mainnet bf}
    {engine : ExecutionEngine Preset.mainnet bf} {block : BeaconBlock Preset.mainnet bf}
    (start : SpecStart config frame spent fork s)
    (load : registryLoad s < 2 ^ 32)
    (supplies : ∀ m f w (c : BeaconState Preset.mainnet f) (altair : .altair ≤ f),
      advanceSlotsAcross config .bls m ⟨fork, s⟩ = .ok ⟨f, w⟩ →
      processSlot w = .ok c → (c.slot.toNat + 1) % 32 = 0 → c.slot.toNat < block.slot.toNat →
      ∃ bound, EpochSupply config budget scoreBound bound c altair)
    (none : block.body.deposits.data.size = 0)
    (builderRoom : ∀ gloas : .glamsterdam ≤ bf, (st.builders gloas).data.size +
      ((block.body.parentExecutionRequests gloas).builderDeposits gloas).data.size ≤ 2 ^ 40)
    (inside : block.slot.toNat / 32 ≤ frame.startEpoch + frame.epochs) (bounded : BlockBounded frame.limits block.body)
    (spends : spent + blockSpend block.body ≤ frame.step.allowance)
    (signers : SignersAtEnds config .bls ⟨fork, s⟩ (block.slot.toNat - s.slot.toNat))
    (slots : processSlotsAcross config .bls ⟨fork, s⟩ block.slot = .ok ⟨bf, st⟩)
    (applied : processBlock config .bls engine st block = .ok d) :
    SpecStart config frame (spent + blockSpend block.body) bf d := by
  have held := start.carried
  have consensus : bf = .fusaka ∨ bf = .glamsterdam := processSlotsAcross_consensus start.consensus slots
  exact ⟨held.after_transition slots applied start.fulu none load
      (chains_of_supplies held start.facts.floor start.fulu supplies) builderRoom
      (fun _ => ⟨start.schedule, start.electraBlobs⟩),
    start.facts.after_transition start.fulu held.invariant (held.within start.fulu load slots) slots applied, start.tracks.after_transition slots applied, consensus,
    start.schedule, start.electraBlobs,
    start.chain.after_transition bounded spends inside signers (by rcases consensus with rfl | rfl <;> rfl) slots applied⟩

end LeanLh.Spec
