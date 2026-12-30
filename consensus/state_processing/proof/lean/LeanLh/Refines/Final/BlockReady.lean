module

public import LeanLh.Refines.Final.Epochs
public import LeanLh.Refines.Signatures.Reachable
public import LeanLh.Refines.Withdrawals.Address
public import LeanLh.Spec.FlagsActive
public import LeanLh.Spec.SpecStart

/-!
# What a block needs, from what the chain keeps

`ChainSpecState` holds again after the slots before a block, and with `BlockWellFormed` it gives `BlockNeeds`.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {config : Config} {budget scoreBound : Nat}

theorem ChainSpecState.fulu {s : ForkedBeaconState Preset.mainnet} (held : ChainSpecState config s) : .fusaka ≤ s.fork :=
  held.tracks.late.1

/-- `EpochChain` at each epoch end on the way. -/
theorem ChainSpecState.chains {s : ForkedBeaconState Preset.mainnet} {limit : Nat} (held : ChainSpecState config s)
    (supplies : Supplies config budget scoreBound s limit) :
    ∀ m f w (c : BeaconState Preset.mainnet f), advanceSlotsAcross config .bls m s = .ok ⟨f, w⟩ →
      processSlot w = .ok c → (c.slot.toNat + 1) % 32 = 0 → c.slot.toNat < limit →
      ∃ bound, EpochChain config budget scoreBound bound c :=
  chains_of_supplies held.carried held.facts.floor held.fulu supplies

theorem started_of_later {fork post : Base.Fork} {s : BeaconState Preset.mainnet fork} {t : BeaconState Preset.mainnet post}
    {epoch : Epoch} (started : epoch.toNat ≤ (getCurrentEpoch s).toNat) (later : s.slot.toNat ≤ t.slot.toNat) :
    epoch.toNat ≤ (getCurrentEpoch t).toNat := by
  have one : (getCurrentEpoch s).toNat = s.slot.toNat / 32 := getCurrentEpoch_toNat s
  have two : (getCurrentEpoch t).toNat = t.slot.toNat / 32 := getCurrentEpoch_toNat t
  omega

/-- The slots before a block keep the facts of the chain. -/
theorem ChainSpecState.after_slots {s t : ForkedBeaconState Preset.mainnet} {slot : Consensus.Slot}
    (held : ChainSpecState config s) (needs : SlotsNeeds config budget scoreBound s slot) (notHeze : t.fork < .hegota)
    (slots : processSlotsAcross config .bls s slot = .ok t) : ChainSpecState config t := by
  have load : registryLoad s.state < 2 ^ 32 := Nat.lt_of_le_of_lt needs.few (by decide)
  have landed : t.state.slot = slot := processSlotsAcross_slot slots
  have walked := slots
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at walked
  obtain ⟨_, later, advanced⟩ := walked
  exact {
    started := started_of_later held.started (by
      rw [landed]; exact Nat.le_of_lt (UInt64.lt_iff_toNat_lt.mp later))
    previous := previousActive_advanceSlotsAcross advanced held.fulu held.carried.lookahead held.previous
    carried := held.carried.after_slots slots held.fulu notHeze load (held.chains needs.supplies)
    tracks := held.tracks.after_slots slots
    facts := held.facts.processSlotsAcross held.fulu held.carried.invariant slots
    deposits := depositsEnded_processSlotsAcross held.fulu slots held.deposits }

/-- After the slots before a block, Lighthouse can build the caches of the state. -/
theorem ChainSpecState.registry {s t : ForkedBeaconState Preset.mainnet} {slot : Consensus.Slot}
    (held : ChainSpecState config s) (after : ChainSpecState config t) (few : registryLoad s.state ≤ 2 ^ 24)
    (slots : processSlotsAcross config .bls s slot = .ok t) : RegistryFits t.state := by
  simp only [processSlotsAcross, bind_ok_iff, ensure_ok_iff] at slots
  obtain ⟨_, _, advanced⟩ := slots
  exact registryFits_of after.fulu after.carried.lookahead after.previous after.carried.effective
    (Nat.le_trans (size_le_registryLoad t.state) (Nat.le_trans
      (advanceSlotsAcross_registryLoad_le advanced (Nat.le_trans (by decide) held.fulu)) few))

/-- What the block needs, for the state after the slots before it. -/
theorem blockNeeds_of {f : Live} {v : View f} {block : BlockOf f} (ready : ConfigReady config budget scoreBound)
    (held : ChainSpecState config ⟨f.fork, v.abs⟩) (registry : RegistryFits v.abs)
    (load : registryLoad v.abs ≤ 2 ^ 24) (early : v.abs.slot.toNat < 2 ^ 61)
    (time : 1000 * v.abs.genesisTime.toNat + v.abs.slot.toNat * config.SLOT_DURATION_MS.toNat < 2 ^ 64)
    (heze : v.abs.slot.toNat < config.HEZE_FORK_EPOCH.toNat * 32)
    (formed : BlockWellFormed config v.abs block) : BlockNeeds config v block := by
  have consensus : f.fork = .fusaka ∨ f.fork = .glamsterdam := by cases f; exact .inl rfl; exact .inr rfl
  have now : (getCurrentEpoch v.abs).toNat = v.abs.slot.toNat / 32 := getCurrentEpoch_toNat v.abs
  have started : config.FULU_FORK_EPOCH.toNat ≤ (getCurrentEpoch v.abs).toNat := held.started
  have notHeze : (getCurrentEpoch v.abs).toNat < config.HEZE_FORK_EPOCH.toNat := by omega
  have delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0 := by
    intro zero
    have := ready.constants.delay
    rw [zero] at this
    exact absurd this (by decide)
  have sum : effectiveBalanceSum v.abs * 3 < 2 ^ 64 := by
    have := held.carried.effective
    unfold EffectiveFits at this
    dsimp only at this
    omega
  exact {
    body := formed.body
    votes := {
      slot := by omega
      schedule := forkAtEpoch_of_tracks held.tracks ⟨started, notHeze⟩
      capped := effective_le_of_capped held.facts.capped
      total := by omega }
    registry
    shaped := {
      balances := held.carried.shaped.balancesMatch
      previous := (held.carried.shaped.participationMatches f.altair).1
      current := (held.carried.shaped.participationMatches f.altair).2
      scores := held.carried.shaped.inactivityScoresMatch f.altair
      keys := held.carried.keys
      flags := (flagsActive_iff f.altair).mpr held.facts.flags }
    versionsOk := Signatures.versionsOk_of_kept consensus held.tracks held.facts.versions
      (UInt64.lt_iff_toNat_lt.mpr notHeze) ready.electra ready.apart
    pending := held.carried.pending f.electra
    blobs := ⟨ready.schedule, UInt64.le_iff_toNat_le.mpr started⟩
    queues := held.carried.queues
    partials := PartialsHaveAddress.of_compound held.facts.partials
    delay
    deposits := held.deposits
    syncKeys := (held.facts.committees f.altair).1
    roots := formed.roots
    payloadRoots := formed.payloadRoots
    fork := by
      cases f with
      | fulu => exact ⟨⟨ready.seconds, time⟩, formed.fork⟩
      | gloas =>
        obtain ⟨builders, deposits, consolidations, builderDeposits⟩ := formed.fork
        have late : Fork.glamsterdam ≤ Live.gloas.fork := by decide
        have electra : Fork.pectra ≤ Live.gloas.fork := by decide
        have pending : v.pending_deposits.vals.length ≤ registryLoad v.abs := by
          have same : ((v.abs.pendingDeposits electra).data).size = v.pending_deposits.vals.length := by
            simp [View.abs, StateAbs.gloas, View.toGloas, StateAbs.progressive]
          unfold registryLoad
          rw [dite_eq_left electra, same]
          omega
        have count : v.extra.builders.vals.length ≤ 2 ^ 40 := by
          have same : (v.abs.builders late).data.size = v.extra.builders.vals.length := by
            simp [View.abs, StateAbs.gloas, View.toGloas]
          rw [← same]; exact builders
        refine ⟨held.facts.bid late, held.facts.queue.room late held.carried.header (by
          show v.abs.slot.toNat < 2 ^ 62
          omega), delay, by omega, by omega⟩ }

end LeanLh.Refines
