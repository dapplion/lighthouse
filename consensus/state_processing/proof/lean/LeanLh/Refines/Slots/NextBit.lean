module

public import LeanLh.Refines.Slots.Availability
public import LeanLh.Refines.Slots.CacheState
public import LeanLh.Refines.Slots.Moved
public import LeanLh.Spec.ProcessSlots

/-!
# The availability bit of the next slot

Lighthouse clears it after the epoch transition, and the spec before it. The result is the same.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The state with the bit of the next slot cleared. A Fulu state has no such bits. -/
def View.nextUnset : {f : Live} → View f → View f
  | .fulu, v => v
  | .gloas, v => { v with extra := { v.extra with execution_payload_availability :=
      ⟨v.extra.execution_payload_availability.bits.set ((v.slot.val + 1) % 8192) false⟩ } }

theorem bitsOf_set {T : Type} (bits : List Bool) (i : Nat) (value : Bool) {n : Nat} (length : bits.length = n)
    (inside : i < n) : bitsOf (T := T) ⟨bits.set i value⟩ n = (bitsOf (T := T) ⟨bits⟩ n).set i value inside := by
  subst length
  ext j hj
  simp only [bitsOf, Vector.getElem_ofFn, Vector.getElem_set, List.getD_eq_getElem?_getD, List.getElem?_set]
  by_cases same : i = j
  · subst same; simp [inside]
  · simp [same]

theorem nextUnset_abs (v : View f) (bits : BitsShaped v) (room : v.slot.val + 1 < 2 ^ 64) :
    processNextPayloadAvailability v.abs = .ok v.nextUnset.abs := by
  cases f with
  | fulu => rfl
  | gloas =>
    obtain ⟨next, up, value, -⟩ := next_slot (slot := v.slot) room
    have length : v.extra.execution_payload_availability.bits.length = 8192 := bits.availability.1
    have sum : addChecked (v.abs).slot 1 = .ok (u64 next) := by
      have small : (u64 v.slot).toNat + (1 : UInt64).toNat < 2 ^ 64 := room
      rw [addChecked, ite_eq_left small, checked_ok] at up
      rw [show v.abs.slot = u64 v.slot from rfl, addChecked, ite_eq_left small, ← core.result.Result.Ok.inj up]
      rfl
    have nonzero : Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT ≠ 0 := by decide
    have gloas : Fork.glamsterdam ≤ Live.gloas.fork := by decide
    unfold processNextPayloadAvailability
    simp only [gloas, ↓reduceDIte, unsetNextPayloadAvailability, sum, liftArith, Except.mapError, except_ok_bind,
      writeCircular, nonzero]
    have place : (u64 next % Preset.mainnet.SLOTS_PER_HISTORICAL_ROOT).toNat = (v.slot.val + 1) % 8192 := by
      rw [UInt64.toNat_mod]; show next.val % 8192 = _; rw [value]
    have written := bitsOf_set (T := ssz.bitfield.Fixed.U8192) v.extra.execution_payload_availability.bits
      ((v.slot.val + 1) % 8192) false length (Nat.mod_lt _ (by decide))
    refine congrArg Except.ok ?_
    rw [View.nextUnset, View.abs_with_execution_payload_availability]
    refine congrArg (fun bits : Vector Bool 8192 => ({ v.abs with executionPayloadAvailability := fun _ => ⟨bits⟩ } :
      BeaconState Preset.mainnet .glamsterdam)) ?_
    refine Eq.trans ?_ written.symm
    simp only [place]
    rfl

theorem nextUnset_slot (v : View f) : v.nextUnset.slot = v.slot := by cases f <;> rfl

theorem nextUnset_bits {v : View f} (bits : BitsShaped v) : BitsShaped v.nextUnset := by
  cases f with
  | fulu => exact bits
  | gloas => exact ⟨bits.justification, (List.length_set ..).trans bits.availability.1, bits.availability.2⟩

theorem nextUnset_caches {v : View f} (caches : CachesOk v) : CachesOk v.nextUnset := by
  cases f with
  | fulu => exact caches
  | gloas =>
    have any : ∀ extra, CachesOk ({ v with extra := extra } : View .gloas) := fun extra =>
      caches.moved ⟨rfl, rfl, rfl, rfl, rfl, rfl, rfl⟩ ⟨rfl, rfl, rfl, rfl, rfl, Nat.le_refl _⟩
    exact any _

theorem nextUnset_slashings {v : View f} (built : SlashingsBuilt v) : SlashingsBuilt v.nextUnset := by
  cases f <;> exact built

theorem nextUnset_total (v : View f) : v.nextUnset.total_active_balance = v.total_active_balance := by
  cases f <;> rfl

/-- The write of the bit reads only the slot and the bits. -/
theorem nextUnset_congr {s t : BeaconState Preset.mainnet .glamsterdam} (slot : t.slot = s.slot)
    (bits : t.executionPayloadAvailability = s.executionPayloadAvailability) :
    processNextPayloadAvailability t =
      (processNextPayloadAvailability s).map fun r => Availability.withAvail r.executionPayloadAvailability t := by
  have gloas : Fork.glamsterdam ≤ .glamsterdam := by decide
  unfold processNextPayloadAvailability unsetNextPayloadAvailability
  simp only [gloas, ↓reduceDIte, show addChecked t.slot 1 = addChecked s.slot 1 by rw [slot], bits]
  cases liftArith (addChecked s.slot 1) with
  | error e => rfl
  | ok next =>
    simp only [except_ok_bind]
    cases writeCircular (s.executionPayloadAvailability gloas).bits next false <;> rfl

/-- The next bit does not change the epoch transition. So the spec's order gives the same as Lighthouse's order. -/
theorem processEpoch_nextUnset (config : Config) (c : View f) (bits : BitsShaped c)
    (room : c.slot.val + 1 < 2 ^ 64) :
    processNextPayloadAvailability c.abs >>= processEpoch config .bls =
      processEpoch config .bls c.abs >>= processNextPayloadAvailability := by
  cases f with
  | fulu =>
    have same : ∀ t : BeaconState Preset.mainnet .fusaka, processNextPayloadAvailability t = pure t := fun t => rfl
    show _ = processEpoch config .bls c.abs >>= _
    rw [show (processNextPayloadAvailability : BeaconState Preset.mainnet .fusaka → _) = pure from funext same, bind_pure]
    exact pure_bind _ _
  | gloas =>
    have gloas : Fork.glamsterdam ≤ Live.gloas.fork := by decide
    have kept := Availability.epoch (a := c.abs.executionPayloadAvailability) (s := c.abs) (config := config)
      (checks := .bls) gloas
    have written := Availability.epoch (a := c.nextUnset.abs.executionPayloadAvailability) (s := c.abs)
      (config := config) (checks := .bls) gloas
    rw [show Availability.withAvail c.abs.executionPayloadAvailability c.abs = c.abs from rfl] at kept
    rw [show Availability.withAvail c.nextUnset.abs.executionPayloadAvailability c.abs = c.nextUnset.abs from rfl] at written
    rw [nextUnset_abs c bits room, except_ok_bind, written]
    cases ran : processEpoch config .bls c.abs with
    | error e => rfl
    | ok t =>
      rw [ran] at kept
      have same : t = Availability.withAvail c.abs.executionPayloadAvailability t := Except.ok.inj kept
      have slot : t.slot = c.abs.slot := processEpoch_slot (config := config) ran
      rw [except_ok_bind, nextUnset_congr slot (congrArg (·.executionPayloadAvailability) same),
        nextUnset_abs c bits room]
      generalize c.nextUnset.abs = next
      rfl

end LeanLh.Refines
