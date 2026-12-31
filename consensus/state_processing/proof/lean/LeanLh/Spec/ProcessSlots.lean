module

public import LeanLh.Spec.Lemmas
public import LeanLh.Spec.Shuffling
public import LeanLh.Spec.TargetTotal
public import EthLib.Base.Proofs.Bytes
public import EthLib.Base.Proofs.Uint64
public import EthLib.Consensus.Proofs.Accessors
public import EthLib.Consensus.Proofs.Builders
public import EthLib.Consensus.Proofs.Participation
public import EthLib.Consensus.Proofs.Shuffle
public import EthLib.Consensus.Proofs.ShufflePermutation
public import EthLib.Consensus.Proofs.Transition.ActiveKept
public import EthLib.Consensus.Proofs.Transition.Block
public import EthLib.Consensus.Proofs.Transition.BuilderPayments
public import EthLib.Consensus.Proofs.Transition.EffectiveKept
public import EthLib.Consensus.Proofs.Transition.EpochDecomposition
public import EthLib.Consensus.Proofs.Transition.EpochJustification
public import EthLib.Consensus.Proofs.Transition.EpochParticipation
public import EthLib.Consensus.Proofs.Transition.EpochPending
public import EthLib.Consensus.Proofs.Transition.EpochReads
public import EthLib.Consensus.Proofs.Transition.EpochUpdates
public import EthLib.Consensus.Proofs.Transition.FfgStake
public import EthLib.Consensus.Proofs.Transition.ForkBoundary
public import EthLib.Consensus.Proofs.Transition.InactivityLeakVoter
public import EthLib.Consensus.Proofs.Transition.Invariants
public import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
public import EthLib.Consensus.Proofs.Transition.RewardDeltas
public import EthLib.Consensus.Proofs.Transition.StateTransition
public import EthLib.Consensus.Proofs.Transition.Totality.Bound
public import EthLib.Consensus.Proofs.Transition.Totality.Inactivity
public import EthLib.Consensus.Proofs.Transition.Totality.Justification
public import EthLib.Consensus.Proofs.Transition.Totality.RegistryLoadBlock
public import EthLib.Consensus.Proofs.Transition.Totality.Rewards
public import EthLib.Consensus.Proofs.Transition.Upgrade
public import EthLib.Consensus.Proposers
public import EthLib.Consensus.Transition.StateTransition
public import EthLib.Cryptography.Bls.Signatures
public import EthLib.Serialization.Proofs.Ssz.Merkle.Hasher
public import EthLib.Serialization.Proofs.Ssz.Merkle.Tree
public import EthLib.Serialization.Proofs.Ssz.Typed.Rooted

/-!
# The slots before a block, epoch by epoch

`advanceSlotsAcross_inside` covers the slots inside an epoch, and `advanceSlotsAcross_through` the slots up to the end of an epoch.

Source: `Refines/ProcessSlots.lean` of the Silver proof, the part about the spec alone.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

variable {fork : Fork} {config : Config}

section Spec

theorem advanceSlotsAcross_add (m n : Nat) (f : ForkedBeaconState Preset.mainnet) :
    advanceSlotsAcross config .bls (m + n) f =
      advanceSlotsAcross config .bls m f >>= advanceSlotsAcross config .bls n := by
  induction m generalizing f with
  | zero => simp only [Nat.zero_add, advanceSlotsAcross, pure_bind]
  | succ m ih =>
    rw [Nat.add_right_comm]
    simp only [advanceSlotsAcross, ih, bind_assoc]

theorem addChecked_slot {t : BeaconState Preset.mainnet fork} {next : Consensus.Slot} (hnext : next.toNat = t.slot.toNat + 1) :
    Uint64.addChecked t.slot 1 = .ok next :=
  Uint64.addChecked_ok_iff.mpr ⟨by have := UInt64.toNat_lt next; simp only [UInt64.toNat_one]; omega,
    by simp only [UInt64.toNat_one]; omega⟩

theorem slot_mod_iff (next : Consensus.Slot) : next % Preset.mainnet.SLOTS_PER_EPOCH = 0 ↔ next.toNat % 32 = 0 := by
  rw [← UInt64.toNat_inj, UInt64.toNat_mod]
  rfl

theorem advanceSlot_inside {t : BeaconState Preset.mainnet fork} {next : Consensus.Slot}
    (hnext : next.toNat = t.slot.toNat + 1) (inside : next.toNat % 32 ≠ 0) :
    advanceSlot config .bls t = processSlot t >>= fun c => pure { c with slot := next } := by
  have hin : next % Preset.mainnet.SLOTS_PER_EPOCH ≠ 0 := fun h => inside ((slot_mod_iff next).mp h)
  cases h : processSlot t with
  | error e =>
    simp only [advanceSlot, liftAccessor, liftArith, Except.mapError, addChecked_slot hnext, h]
    rfl
  | ok c => simp [advanceSlot, liftAccessor, liftArith, Except.mapError, addChecked_slot hnext, h,
      processEpochIfLastSlot_of_inside hin]

theorem advanceSlot_last {t : BeaconState Preset.mainnet fork} {next : Consensus.Slot}
    (hnext : next.toNat = t.slot.toNat + 1) (last : next.toNat % 32 = 0) :
    advanceSlot config .bls t =
      processSlot t >>= fun c => processEpoch config .bls c >>= fun e => pure { e with slot := next } := by
  have hb : next % Preset.mainnet.SLOTS_PER_EPOCH = 0 := (slot_mod_iff next).mpr last
  cases h : processSlot t with
  | error e =>
    simp only [advanceSlot, liftAccessor, liftArith, Except.mapError, addChecked_slot hnext, h]
    rfl
  | ok c => simp [advanceSlot, liftAccessor, liftArith, Except.mapError, addChecked_slot hnext, h,
      processEpochIfLastSlot_of_boundary hb]

/-- EthLib's side of `process_slots_to_boundary`, `d` slots before the target and `b` before the epoch's last slot. -/
def toBoundary (config : Config) (d b : Nat) (t : BeaconState Preset.mainnet fork) :
    Except TransitionError (BeaconState Preset.mainnet fork) :=
  if d ≤ b then advanceSlots config .bls d t else advanceSlots config .bls b t >>= processSlot

theorem toBoundary_zero (b : Nat) (t : BeaconState Preset.mainnet fork) : toBoundary config 0 b t = pure t := by
  simp [toBoundary, advanceSlots]

theorem toBoundary_last (d : Nat) (t : BeaconState Preset.mainnet fork) :
    toBoundary config (d + 1) 0 t = processSlot t := by
  simp [toBoundary, advanceSlots]

theorem toBoundary_succ {d b : Nat} {t : BeaconState Preset.mainnet fork} {next : Consensus.Slot}
    (hnext : next.toNat = t.slot.toNat + 1) (inside : next.toNat % 32 ≠ 0) :
    toBoundary config (d + 1) (b + 1) t = processSlot t >>= fun c => toBoundary config d b { c with slot := next } := by
  unfold toBoundary
  by_cases h : d ≤ b
  · simp only [h, Nat.add_le_add_iff_right, ↓reduceIte, advanceSlots, advanceSlot_inside hnext inside, bind_assoc,
      pure_bind]
  · simp only [h, Nat.add_le_add_iff_right, ↓reduceIte, advanceSlots, advanceSlot_inside hnext inside, bind_assoc,
      pure_bind]

theorem bind_congr_ok {ε α β : Type} {x : Except ε α} {f g : α → Except ε β} (h : ∀ a, x = .ok a → f a = g a) :
    x >>= f = x >>= g := by
  cases x with
  | error e => rfl
  | ok a => exact h a rfl

theorem processEpoch_slot {c e : BeaconState Preset.mainnet fork} (h : processEpoch config .bls c = .ok e) :
    e.slot = c.slot := by
  obtain ⟨j, hj, frame⟩ := processEpoch_frame h
  rw [frame.slot, processJustificationAndFinalization_slot hj]

/-- Inside an epoch no upgrade is due, so the walk across forks stays at the state's fork. -/
theorem advanceSlotsAcross_inside (count : Nat) (t : BeaconState Preset.mainnet fork)
    (inside : ∀ j, 0 < j → j ≤ count → (t.slot.toNat + j) % 32 ≠ 0) :
    advanceSlotsAcross config .bls count ⟨fork, t⟩ = advanceSlots config .bls count t >>= fun u => pure ⟨fork, u⟩ := by
  induction count generalizing t with
  | zero => simp only [advanceSlotsAcross, advanceSlots, pure_bind]
  | succ k ih =>
    simp only [advanceSlotsAcross, advanceSlots, advanceSlotAcross, bind_assoc]
    cases h : advanceSlot config .bls t with
    | error e => rfl
    | ok u =>
      have hu := advanceSlot_slot h
      have hfirst : u.slot % Preset.mainnet.SLOTS_PER_EPOCH ≠ 0 := fun h0 =>
        inside 1 (by omega) (by omega) (by rw [← hu]; exact (slot_mod_iff _).mp h0)
      simp only [except_ok_bind,
        processUpgrades_of_not_due (upgradeDue_of_not_first (config := config) (forked := ⟨fork, u⟩) hfirst)]
      exact ih u fun j hj hjk => by have := inside (j + 1) (by omega) (by omega); omega

/-- After `b` slots `x` is at the epoch's last slot: its caching, the epoch transition and any upgrade come next. -/
theorem advanceSlotsAcross_through (b k : Nat) (x : BeaconState Preset.mainnet fork) {next : Consensus.Slot}
    (hnext : next.toNat = x.slot.toNat + b + 1) (last : next.toNat % 32 = 0)
    (inside : ∀ j, 0 < j → j ≤ b → (x.slot.toNat + j) % 32 ≠ 0) :
    advanceSlotsAcross config .bls (b + 1 + k) ⟨fork, x⟩ =
      (advanceSlots config .bls b x >>= processSlot) >>= fun c => processEpoch config .bls c >>= fun e =>
        processUpgrades config .bls ⟨fork, { e with slot := next }⟩ >>= advanceSlotsAcross config .bls k := by
  rw [Nat.add_assoc, advanceSlotsAcross_add, advanceSlotsAcross_inside b x inside]
  simp only [bind_assoc]
  refine bind_congr_ok fun u hu => ?_
  have hus := advanceSlots_slot b hu
  rw [Nat.add_comm 1 k]
  simp only [pure_bind, advanceSlotsAcross, advanceSlotAcross,
    advanceSlot_last (config := config) (t := u) (by omega) last, bind_assoc]

theorem processUpgrades_fusaka {x : BeaconState Preset.mainnet .fusaka} (due : upgradeDue config ⟨.fusaka, x⟩ = true) :
    processUpgrades config .bls ⟨.fusaka, x⟩ =
      upgradeToGloas config .bls x >>= fun g => processUpgrades config .bls ⟨.glamsterdam, g⟩ := by
  rw [processUpgrades]
  simp only [due, ↓reduceIte, upgradeNext, bind_assoc, pure_bind]

end Spec

section Cache

theorem getTotalActiveBalance_congr {s s' : BeaconState Preset.mainnet fork} (hv : s'.validators = s.validators)
    (he : getCurrentEpoch s' = getCurrentEpoch s) : getTotalActiveBalance s' = getTotalActiveBalance s := by
  simp only [getTotalActiveBalance, getActiveValidatorIndicesChecked, getTotalBalance, he, hv]

theorem rawTarget_congr {s s' : BeaconState Preset.mainnet fork} (hv : s'.validators = s.validators)
    (flags : Array ParticipationFlags) (ep : Epoch) : rawTarget s' flags ep = rawTarget s flags ep := by
  unfold rawTarget inTarget Consensus.balanceAt
  rw [hv]

end Cache

theorem processSlotsAcross_of_lt {s : BeaconState Preset.mainnet fork} {slot : Consensus.Slot} (hlt : s.slot < slot) :
    processSlotsAcross config .bls ⟨fork, s⟩ slot =
      advanceSlotsAcross config .bls (slot.toNat - s.slot.toNat) ⟨fork, s⟩ := by
  simp [processSlotsAcross, ensure, hlt]

end LeanLh.Spec
