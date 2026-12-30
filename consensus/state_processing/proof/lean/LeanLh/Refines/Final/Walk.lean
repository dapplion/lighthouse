module

public import LeanLh.Refines.Final.Defs

/-!
# What Lighthouse needs of each state on the way to a block

`SlotNeeds` asks for three things at each slot: the fork is the one of the schedule, the caches of the new epoch can be
built, and no two validators have the same key. Each follows from `ChainState` of the first state.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {fork f : Base.Fork} {config : Config} {budget scoreBound : Nat}

/-- One slot, with the end of its epoch, keeps the effective balances small. -/
theorem effectiveFits_advanceSlot {t d : BeaconState Preset.mainnet fork} (computed : advanceSlot config .bls t = .ok d)
    (fits : EffectiveFits t)
    (epochs : ∀ c e, processSlot t = .ok c → (c.slot.toNat + 1) % 32 = 0 → processEpoch config .bls c = .ok e →
      EffectiveFits e) : EffectiveFits d := by
  obtain ⟨run, rfl⟩ := advanceSlot_steps computed
  obtain ⟨writes, cachedEq⟩ := processSlot_ok run.cachedOk
  have epoched : EffectiveFits run.epoched := by
    obtain ⟨boundary, epochedOk⟩ | ⟨_, same⟩ := epochIfLast_cases run.epochedOk
    · refine epochs run.cached run.epoched run.cachedOk ?_ epochedOk
      have summed := Uint64.addChecked_ok_iff.mp run.nextOk
      have slotEq : run.cached.slot = t.slot := by rw [cachedEq]
      have mod := congrArg UInt64.toNat boundary
      rw [UInt64.toNat_mod] at mod
      have last : run.next.toNat % 32 = 0 := mod
      have next : run.next.toNat = t.slot.toNat + 1 := summed.2
      rw [slotEq]
      omega
    · rw [same]
      exact fits.of_data (by rw [cachedEq])
  exact epoched.of_data rfl

/-- A state on the way from the state `s` to the slot `limit`. -/
structure OnWay (config : Config) (s : ForkedBeaconState Preset.mainnet) (limit m : Nat)
    (t : ForkedBeaconState Preset.mainnet) : Prop where
  walked : advanceSlotsAcross config .bls m s = .ok t
  before : s.state.slot.toNat + m < limit

section
variable {s t : ForkedBeaconState Preset.mainnet} {limit m : Nat}

theorem OnWay.slot (way : OnWay config s limit m t) : t.state.slot.toNat = s.state.slot.toNat + m :=
  advanceSlotsAcross_slot m way.walked

/-- At each epoch end on the way, the effective balances after the epoch are small. -/
theorem effectiveFits_epochs (held : Carried s) (floor : BalanceFloor config s.state) (fulu : .fusaka ≤ s.fork) (load : registryLoad s.state < 2 ^ 32)
    (supplies : Supplies config budget scoreBound s limit) {w : BeaconState Preset.mainnet f}
    (way : OnWay config s limit m ⟨f, w⟩) {c e : BeaconState Preset.mainnet f} (cached : processSlot w = .ok c) (boundary : (c.slot.toNat + 1) % 32 = 0)
    (epochOk : processEpoch config .bls c = .ok e) : EffectiveFits e := by
  have slotEq : c.slot = w.slot := by
    obtain ⟨writes, rfl⟩ := processSlot_ok cached
    rfl
  have small : c.slot.toNat < limit := by
    rw [slotEq]
    have := way.slot
    have := way.before
    dsimp only at *
    omega
  obtain ⟨bound, chain⟩ := chains_of_supplies held floor fulu supplies
    m f w c way.walked cached boundary small
  have start := chain.start held.shaped held.keys load held.invariant (Nat.le_trans (by decide) fulu) way.walked cached
  exact (EpochNeeds.of_start start).reseed e (processEpoch_trace epochOk)

theorem OnWay.effective (held : Carried s) (floor : BalanceFloor config s.state) (fulu : .fusaka ≤ s.fork) (load : registryLoad s.state < 2 ^ 32)
    (supplies : Supplies config budget scoreBound s limit) (way : OnWay config s limit m t) (notHeze : t.fork < .hegota) :
    EffectiveFits t.state := by
  refine advanceSlotsAcross_effectiveFits way.walked fulu notHeze held.effective ?_
  intro k f w c e small walked cached boundary epochOk
  exact effectiveFits_epochs held floor fulu load supplies ⟨walked, by have := way.before; omega⟩ cached boundary epochOk

theorem size_le_registryLoad (d : BeaconState Preset.mainnet fork) : d.validators.data.size ≤ registryLoad d := by
  unfold registryLoad
  omega

/-- After each slot on the way, Lighthouse can build the caches of the state. -/
theorem registryFits_onWay (held : Carried s) (floor : BalanceFloor config s.state) (previous : PreviousActive s.state) (fulu : .fusaka ≤ s.fork)
    (few : registryLoad s.state ≤ 2 ^ 24) (supplies : Supplies config budget scoreBound s limit)
    {w d : BeaconState Preset.mainnet f} (way : OnWay config s limit m ⟨f, w⟩) (notHeze : f < .hegota)
    (stepped : advanceSlot config .bls w = .ok d) : RegistryFits d := by
  have load : registryLoad s.state < 2 ^ 32 := Nat.lt_of_le_of_lt few (by decide)
  have later : .fusaka ≤ f := Nat.le_trans fulu (advanceSlotsAcross_fork_le way.walked)
  have look : LookaheadActive w := advanceSlotsAcross_lookaheadActive way.walked held.lookahead
  have loaded : registryLoad d ≤ registryLoad s.state := Nat.le_trans (advanceSlot_registryLoad_le stepped)
    (advanceSlotsAcross_registryLoad_le way.walked (Nat.le_trans (by decide) fulu))
  have active : PreviousActive w :=
    previousActive_advanceSlotsAcross (after := ⟨f, w⟩) way.walked fulu held.lookahead previous
  have fits : EffectiveFits w := way.effective held floor fulu load supplies notHeze
  have effective : EffectiveFits d := effectiveFits_advanceSlot stepped fits
    fun c e cached boundary epochOk => effectiveFits_epochs held floor fulu load supplies way cached boundary epochOk
  have next : LookaheadActive d := LookaheadActive.advanceSlot (preset := Preset.mainnet) (by decide) look stepped
  exact registryFits_of later next (previousActive_advanceSlot later stepped look active) effective
    (Nat.le_trans (size_le_registryLoad d) (Nat.le_trans loaded few))

/-- After each slot on the way, no two validators have the same key. -/
theorem keys_onWay (held : Carried s) {w d : BeaconState Preset.mainnet f} (way : OnWay config s limit m ⟨f, w⟩)
    (stepped : advanceSlot config .bls w = .ok d) : (validatorKeys d).Nodup :=
  advanceSlot_keys stepped (advanceSlotsAcross_keys way.walked held.keys)

end

/-- Each state on the way has the fork of the schedule. -/
theorem onSchedule_onWay {s : ForkedBeaconState Preset.mainnet} {limit m : Nat} {live : Live}
    {t : BeaconState Preset.mainnet live.fork} (ordered : config.ForkEpochsOrdered) (tracks : ForkTracks config s)
    (started : config.FULU_FORK_EPOCH.toNat ≤ (getCurrentEpoch s.state).toNat)
    (heze : limit < config.HEZE_FORK_EPOCH.toNat * 32) (way : OnWay config s limit m ⟨live.fork, t⟩) :
    LeanLh.Refines.OnSchedule config t := by
  have reached : t.slot.toNat = s.state.slot.toNat + m := way.slot
  have before := way.before
  have now : (getCurrentEpoch t).toNat = t.slot.toNat / 32 := getCurrentEpoch_toNat t
  have first : (getCurrentEpoch s.state).toNat = s.state.slot.toNat / 32 := getCurrentEpoch_toNat s.state
  exact onSchedule_of_tracks ordered
    ⟨advanceSlotsAcross_forkSlotOk way.walked tracks.late, advanceSlotsAcross_notGloasYet way.walked tracks.early⟩
    ⟨by omega, by omega⟩ (by omega)

end LeanLh.Refines
