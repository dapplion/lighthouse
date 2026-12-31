module

public import LeanLh.Refines.Bulk.SignedCongr
public import EthLib.Consensus.Proofs.Transition.BlockRoots
public import EthLib.Consensus.Proofs.Transition.RootLinks
public import LeanLh.Spec.Transition
public import LeanLh.Refines.Saturating

/-!
# Slots with no block

`parentRooted_processSlots`: the spec gives `ParentRooted` to each state before a block, and `parentRooted_processSlotsAcross`
says it when a fork starts on the way. `sameSigners_processSlots`: inside of an epoch, a block from gossip can be checked on
a state of an older slot, when the slot is set to the one of the block.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls EthLib.Serialization.Ssz
open LeanLh.Spec lean_entry

variable {f : Live} {config : Config} {checks : SignatureChecks}

/-- The spec can read the root of the slot before when `slot + 8192` does not overflow. -/
theorem ParentRooted.of_read {t : BeaconState Preset.mainnet f.fork} {root : Root} (positive : 0 < t.slot.toNat)
    (fits : t.slot.toNat + Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT.toNat ≤ 2 ^ 64)
    (hashed : SszType.hashTreeRoot t.latestBlockHeader = .ok root)
    (read : readCircular t.blockRoots.elements (t.slot - 1) = .ok root) : ParentRooted t := by
  intro r same _
  cases hashed.symm.trans same
  have size : Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT.toNat = 8192 := rfl
  have less : (t.slot - 1).toNat = t.slot.toNat - 1 := UInt64.toNat_sub_of_le _ _ (UInt64.le_iff_toNat_le.mpr positive)
  have before : saturatingSub t.slot 1 = t.slot - 1 := by
    apply UInt64.toNat_inj.mp
    rw [saturatingSub_toNat, less]
    rfl
  have sum : addChecked (t.slot - 1) Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT =
      .ok ((t.slot - 1) + Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT) := addChecked_of_lt (by omega)
  have top := (addChecked_ok_iff.mp sum).2
  have low : t.slot - 1 < t.slot := by rw [UInt64.lt_iff_toNat_lt]; omega
  have high : t.slot ≤ (t.slot - 1) + Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT := by
    rw [UInt64.le_iff_toNat_le]; omega
  rw [before]
  simp only [getBlockRootAtSlot, low, sum, high, liftArith, Except.mapError, ↓reduceIte, Bind.bind, Except.bind, pure, Except.pure]
  exact read

/-- After at least one slot, the root of the slot before is the root of the latest header. -/
theorem parentRooted_processSlots {s t : BeaconState Preset.mainnet f.fork} {slot : Consensus.Slot} (later : s.slot < slot)
    (fits : slot.toNat + Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT.toNat ≤ 2 ^ 64)
    (ran : processSlots config .bls s slot = .ok t) : ParentRooted t := by
  obtain ⟨root, hashed, read⟩ := processSlots_latestBlockRoot ran
  have reached := (processSlots_slot ran).2
  have := UInt64.lt_iff_toNat_lt.mp later
  exact .of_read (by rw [reached]; omega) (by rw [reached]; exact fits) hashed (by rw [reached]; exact read)

theorem advanceSlotsAcross_rooted : ∀ (count : Nat) {s t : ForkedBeaconState Preset.mainnet},
    advanceSlotsAcross config checks (count + 1) s = .ok t →
    ∃ root, SszType.hashTreeRoot t.state.latestBlockHeader = .ok root ∧
      readCircular t.state.blockRoots.elements (t.state.slot - 1) = .ok root
  | 0, s, t, ran => by
    simp only [advanceSlotsAcross, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at ran
    obtain ⟨_, first, rfl⟩ := ran
    exact (advanceSlotAcross_cases first).2.1
  | count + 1, s, t, ran => by
    rw [advanceSlotsAcross, bind_ok_iff] at ran
    obtain ⟨_, _, rest⟩ := ran
    exact advanceSlotsAcross_rooted count rest

/-- The same when a fork starts on the way: an upgrade keeps the slot, the block roots and the latest header. -/
theorem parentRooted_processSlotsAcross {s : ForkedBeaconState Preset.mainnet} {t : BeaconState Preset.mainnet f.fork}
    {slot : Consensus.Slot} (later : s.state.slot < slot)
    (fits : slot.toNat + Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT.toNat ≤ 2 ^ 64)
    (ran : processSlotsAcross config .bls s slot = .ok ⟨f.fork, t⟩) : ParentRooted t := by
  have reached : t.slot = slot := processSlotsAcross_slot ran
  have later := UInt64.lt_iff_toNat_lt.mp later
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at ran
  obtain ⟨_, _, ran⟩ := ran
  rw [show slot.toNat - s.state.slot.toNat = slot.toNat - s.state.slot.toNat - 1 + 1 by omega] at ran
  obtain ⟨root, hashed, read⟩ := advanceSlotsAcross_rooted _ ran
  exact .of_read (by rw [reached]; omega) (by rw [reached]; exact fits) hashed read

/-- Slots inside of an epoch write only roots, the header and the payload bits. -/
theorem advanceSlots_inside {fork : Base.Fork} : ∀ (count : Nat) {s t : BeaconState Preset.mainnet fork},
    (s.slot.toNat + count) / 32 = s.slot.toNat / 32 → advanceSlots config checks count s = .ok t →
    ∃ w : SlotWrites Preset.mainnet fork, t = { w.apply s with slot := t.slot }
  | 0, s, t, _, ran => by
    simp only [advanceSlots, pure, Except.pure, Except.ok.injEq] at ran
    subst ran
    exact ⟨⟨s.stateRoots, s.blockRoots, s.latestBlockHeader, s.executionPayloadAvailability⟩, rfl⟩
  | count + 1, s, t, inside, ran => by
    simp only [advanceSlots, advanceSlot, bind_ok_iff, Consensus.liftAccessor_ok, liftArith, mapError_ok_iff,
      addChecked_ok_iff, pure, Except.pure, Except.ok.injEq] at ran
    obtain ⟨_, ⟨next, ⟨_, sum⟩, cached, cachedOk, same, epoch, rfl⟩, rest⟩ := ran
    have one : (1 : UInt64).toNat = 1 := rfl
    have length : Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 := rfl
    have middle : ¬ next % Preset.mainnet.SLOTS_PER_EPOCH = 0 := by
      intro zero
      have zero := congrArg UInt64.toNat zero
      rw [UInt64.toNat_mod, length] at zero
      have : (0 : UInt64).toNat = 0 := rfl
      omega
    simp only [processEpochIfLastSlot, middle, ↓reduceIte, pure, Except.pure, Except.ok.injEq] at epoch
    subst epoch
    obtain ⟨w, rfl⟩ := processSlot_ok cachedOk
    obtain ⟨w', written⟩ := advanceSlots_inside count (by
      show (next.toNat + count) / 32 = next.toNat / 32
      omega) rest
    exact ⟨w', written⟩

/-- Inside of an epoch, more slots change no field that says who signs. -/
theorem signerFields_processSlots {fork : Base.Fork} {s t : BeaconState Preset.mainnet fork} {slot : Consensus.Slot}
    (epoch : computeEpochAtSlot Preset.mainnet slot = getCurrentEpoch s) (ran : processSlots config checks s slot = .ok t) :
    SignerFields { s with slot := slot } t ∧ t.builders = s.builders := by
  obtain ⟨later, reached⟩ := processSlots_slot ran
  simp only [processSlots, bind_ok_iff, ensure_ok_iff] at ran
  obtain ⟨_, _, ran⟩ := ran
  have later := UInt64.lt_iff_toNat_lt.mp later
  have same := congrArg UInt64.toNat epoch
  simp only [computeEpochAtSlot, getCurrentEpoch, UInt64.toNat_div, show Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 from rfl] at same
  obtain ⟨w, written⟩ := advanceSlots_inside _ (by rw [show s.slot.toNat + (slot.toNat - s.slot.toNat) = slot.toNat by omega]; exact same) ran
  rw [reached] at written
  subst written
  exact ⟨⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl, .of_validators rfl _, fun _ _ => rfl⟩, rfl⟩

/-- The signatures move with the fields and the builders. The block root can differ: no signature reads it. -/
theorem SignerFields.signed {s t : BeaconState Preset.mainnet f.fork} (fields : SignerFields s t) (builders : t.builders = s.builders)
    {block : SignedBeaconBlock Preset.mainnet f.fork} :
    (BodySigned config s block → BodySigned config t block) ∧ (BlockSigned config s block → BlockSigned config t block) := by
  have facts : SignerFacts config s t := fields.facts
  have body (signed : BodySigned config s block) : BodySigned config t block :=
    facts.body (fun gloas other => facts.bid (fun b found => ⟨b, by simpa only [getBuilder, builders] using found, rfl⟩)
      (signed.bid gloas other)) signed
  exact ⟨body, fun signed => ⟨body signed.toBodySigned, by rw [facts.proposer]; exact signed.proposer,
    by rw [facts.block]; exact signed.block⟩⟩

/-- Inside of an epoch, more slots change no signer. -/
theorem sameSigners_processSlots {s t : BeaconState Preset.mainnet f.fork} {slot : Consensus.Slot}
    (epoch : computeEpochAtSlot Preset.mainnet slot = getCurrentEpoch s) (ran : processSlots config .bls s slot = .ok t)
    {block : SignedBeaconBlock Preset.mainnet f.fork} :
    (BodySigned config { s with slot := slot } block ↔ BodySigned config t block) ∧
      (BlockSigned config { s with slot := slot } block ↔ BlockSigned config t block) := by
  obtain ⟨fields, builders⟩ := signerFields_processSlots epoch ran
  have onto := fields.signed (config := config) (block := block) builders
  have back := fields.symm.signed (config := config) (block := block) builders.symm
  exact ⟨⟨onto.1, back.1⟩, ⟨onto.2, back.2⟩⟩

end LeanLh.Refines.Bulk
