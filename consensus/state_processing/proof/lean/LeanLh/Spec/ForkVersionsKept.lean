module

public import LeanLh.Spec.NotGloasWalk
public import LeanLh.Spec.SlotsWalk
public import EthLib.Consensus.Proofs.Transition.ForkVersions
public import EthLib.Consensus.Proofs.ForkSchedule
import EthLib.Consensus.Proofs.Transition.TargetSlots

/-!
# From Fulu, the fork versions of a state are those of the schedule

An upgrade writes the version of its fork and its epoch, and moves the version before it to the previous version.
Slots and blocks keep all three. So a signature has the domain of the schedule in the current and in the previous
epoch of a state.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus

variable {fork : Fork} {config : Config} {checks : SignatureChecks}

/-- The fork versions of a state of Fulu or of Gloas are those of the schedule, and their epoch has started. -/
structure VersionsKept (config : Config) (st : ForkedBeaconState Preset.mainnet) : Prop where
  fulu : st.fork = .fusaka →
    st.state.forkVersions = ⟨config.ELECTRA_FORK_VERSION, config.FULU_FORK_VERSION, config.FULU_FORK_EPOCH⟩
  gloas : st.fork = .glamsterdam →
    st.state.forkVersions = ⟨config.FULU_FORK_VERSION, config.GLOAS_FORK_VERSION, config.GLOAS_FORK_EPOCH⟩
  since : st.state.forkVersions.epoch ≤ getCurrentEpoch st.state

theorem currentEpoch_le_of_slot_le {f g : Fork} {s : BeaconState Preset.mainnet f} {t : BeaconState Preset.mainnet g}
    (le : s.slot.toNat ≤ t.slot.toNat) : getCurrentEpoch s ≤ getCurrentEpoch t := by
  rw [UInt64.le_iff_toNat_le]
  simp only [getCurrentEpoch, computeEpochAtSlot, UInt64.toNat_div]
  exact Nat.div_le_div_right le

/-- One slot, with its epoch transition, keeps the versions. -/
theorem versionsKept_advanceSlot {s t : BeaconState Preset.mainnet fork}
    (ok : advanceSlot config checks s = .ok t) (held : VersionsKept config ⟨fork, s⟩) :
    VersionsKept config ⟨fork, t⟩ := by
  have versions : t.forkVersions = s.forkVersions := (advanceSlot_kept ok).1
  have moved := advanceSlot_slot ok
  refine ⟨fun fulu => versions.trans (held.fulu fulu), fun gloas => versions.trans (held.gloas gloas), ?_⟩
  show t.forkVersions.epoch ≤ getCurrentEpoch t
  rw [versions]
  exact UInt64.le_trans held.since (currentEpoch_le_of_slot_le (by dsimp only; omega))

/-- The upgrade to Gloas writes the versions and the epoch of Gloas, and an upgrade writes the current epoch. -/
theorem versionsKept_upgradeNext {pre : ForkedBeaconState Preset.mainnet}
    {post : {post : ForkedBeaconState Preset.mainnet // pre.fork < post.fork}} (fulu : .fusaka ≤ pre.fork)
    (due : upgradeDue config pre = true) (ok : upgradeNext config checks pre = .ok post)
    (held : VersionsKept config pre) : VersionsKept config post.val := by
  have versions := upgradeNext_forkVersions ok
  have next := upgradeNext_fork ok
  have slot := (upgradeFrame_upgradeNext ok).slot
  refine ⟨fun same => ?_, fun same => ?_, ?_⟩
  · have later := post.property
    rw [same] at later
    exact absurd fulu (Nat.not_le_of_lt later)
  · have before : pre.fork = .fusaka := by
      rw [same] at next
      cases found : pre.fork <;> rw [found] at next fulu <;> first
        | exact absurd fulu (by decide)
        | exact absurd next (by simp [Config.nextConsensusFork])
    have epoch : getCurrentEpoch pre.state = config.GLOAS_FORK_EPOCH := by
      simp only [upgradeDue, before, Config.nextConsensusFork, Bool.and_eq_true, Option.any_some, beq_iff_eq] at due
      exact due.2
    rw [versions, held.fulu before, same, epoch]
    rfl
  · rw [versions]
    exact currentEpoch_le_of_slot_le (Nat.le_of_eq (congrArg UInt64.toNat slot.symm))

/-- The slots before a block keep the versions, across epochs and upgrades. -/
theorem versionsKept_processSlotsAcross {s t : ForkedBeaconState Preset.mainnet} {slot : Slot}
    (fulu : .fusaka ≤ s.fork) (ok : processSlotsAcross config checks s slot = .ok t)
    (held : VersionsKept config s) : VersionsKept config t :=
  (processSlotsAcross_walk (property := VersionsKept config) (fun _ step held => versionsKept_advanceSlot step held)
    (fun fulu due step held => versionsKept_upgradeNext fulu due step held) fulu ok held).2

/-- A block keeps the versions. -/
theorem versionsKept_processBlock {s t : BeaconState Preset.mainnet fork}
    {engine : ExecutionEngine Preset.mainnet fork} {block : BeaconBlock Preset.mainnet fork}
    (ok : processBlock config checks engine s block = .ok t) (held : VersionsKept config ⟨fork, s⟩) :
    VersionsKept config ⟨fork, t⟩ := by
  have frame := frame_processBlock ok
  have versions : t.forkVersions = s.forkVersions := frame.forkVersions
  refine ⟨fun fulu => versions.trans (held.fulu fulu), fun gloas => versions.trans (held.gloas gloas), ?_⟩
  show t.forkVersions.epoch ≤ getCurrentEpoch t
  rw [versions]
  exact UInt64.le_trans held.since (currentEpoch_le_of_slot_le (Nat.le_of_eq (congrArg UInt64.toNat frame.slot.symm)))

/-! ## What the signature domains read -/

theorem currentEpoch_toNat (s : BeaconState Preset.mainnet fork) : (getCurrentEpoch s).toNat = s.slot.toNat / 32 := by
  simp only [getCurrentEpoch, computeEpochAtSlot, UInt64.toNat_div]
  rfl

/-- Before Heze, the fork of a state of Fulu or of Gloas is the fork of the schedule at its epoch. -/
theorem forkAtEpoch_current {s : BeaconState Preset.mainnet fork} (consensus : fork = .fusaka ∨ fork = .glamsterdam)
    (tracks : ForkTracks config ⟨fork, s⟩) (held : VersionsKept config ⟨fork, s⟩)
    (heze : getCurrentEpoch s < config.HEZE_FORK_EPOCH) : config.consensusForkAtEpoch (getCurrentEpoch s) = fork := by
  have notHeze := UInt64.not_le.mpr heze
  have epoch := currentEpoch_toNat s
  unfold Config.consensusForkAtEpoch
  rcases consensus with rfl | rfl
  · have early := tracks.early.2 rfl
    dsimp only at early
    have notGloas : ¬ config.GLOAS_FORK_EPOCH ≤ getCurrentEpoch s := by
      rw [UInt64.le_iff_toNat_le, epoch]
      omega
    have started : config.FULU_FORK_EPOCH ≤ getCurrentEpoch s := by
      have since := held.since
      dsimp only at since
      rwa [held.fulu rfl] at since
    simp only [notHeze, notGloas, started, ↓reduceIte]
  · have started : config.GLOAS_FORK_EPOCH ≤ getCurrentEpoch s := by
      have since := held.since
      dsimp only at since
      rwa [held.gloas rfl] at since
    simp only [notHeze, started, ↓reduceIte]

/-- The current version of a state is the version of its fork. -/
theorem VersionsKept.current {s : BeaconState Preset.mainnet fork} (held : VersionsKept config ⟨fork, s⟩)
    (consensus : fork = .fusaka ∨ fork = .glamsterdam) :
    s.forkVersions.currentVersion = config.forkVersion fork := by
  rcases consensus with rfl | rfl
  · exact congrArg ForkVersions.currentVersion (held.fulu rfl)
  · exact congrArg ForkVersions.currentVersion (held.gloas rfl)

/-- In its current and its previous epoch, a state has the fork version of the schedule.

Electra must start before Fulu, and Fulu before Gloas. Otherwise the epoch before an upgrade is of an older fork
than the previous version of the state. -/
theorem versionAt_schedule {s : BeaconState Preset.mainnet fork} (consensus : fork = .fusaka ∨ fork = .glamsterdam)
    (tracks : ForkTracks config ⟨fork, s⟩) (held : VersionsKept config ⟨fork, s⟩)
    (heze : getCurrentEpoch s < config.HEZE_FORK_EPOCH) (electra : config.ELECTRA_FORK_EPOCH < config.FULU_FORK_EPOCH)
    (apart : config.FULU_FORK_EPOCH < config.GLOAS_FORK_EPOCH) {epoch : Epoch} (from_ : getPreviousEpoch s ≤ epoch)
    (upTo : epoch ≤ getCurrentEpoch s) : s.forkVersions.versionAt epoch = config.computeForkVersion epoch := by
  have now := currentEpoch_toNat s
  have since : s.forkVersions.epoch ≤ getCurrentEpoch s := held.since
  have back : (getCurrentEpoch s).toNat ≤ epoch.toNat + 1 := by
    have le := UInt64.le_iff_toNat_le.mp from_
    have one : (1 : UInt64).toNat = 1 := rfl
    rw [getPreviousEpoch, Uint64.toNat_saturatingSub, one] at le
    omega
  rw [UInt64.le_iff_toNat_le] at upTo since
  rw [UInt64.lt_iff_toNat_lt] at heze electra apart
  have notHeze : ¬ config.HEZE_FORK_EPOCH ≤ epoch := by
    rw [UInt64.le_iff_toNat_le]
    omega
  unfold ForkVersions.versionAt Config.computeForkVersion Config.consensusForkAtEpoch
  rcases consensus with rfl | rfl
  · have early := tracks.early.2 rfl
    dsimp only at early
    rw [held.fulu rfl] at since ⊢
    dsimp only at since ⊢
    have notGloas : ¬ config.GLOAS_FORK_EPOCH ≤ epoch := by
      rw [UInt64.le_iff_toNat_le]
      omega
    by_cases old : epoch < config.FULU_FORK_EPOCH
    · have notFulu := UInt64.not_le.mpr old
      have reached : config.ELECTRA_FORK_EPOCH ≤ epoch := by
        rw [UInt64.le_iff_toNat_le]
        rw [UInt64.lt_iff_toNat_lt] at old
        omega
      simp only [old, notHeze, notGloas, notFulu, reached, ↓reduceIte]
      rfl
    · have reached := UInt64.not_lt.mp old
      simp only [old, notHeze, notGloas, reached, ↓reduceIte]
      rfl
  · rw [held.gloas rfl] at since ⊢
    dsimp only at since ⊢
    by_cases old : epoch < config.GLOAS_FORK_EPOCH
    · have notGloas := UInt64.not_le.mpr old
      have reached : config.FULU_FORK_EPOCH ≤ epoch := by
        rw [UInt64.le_iff_toNat_le]
        rw [UInt64.lt_iff_toNat_lt] at old
        omega
      simp only [old, notHeze, notGloas, reached, ↓reduceIte]
      rfl
    · have reached := UInt64.not_lt.mp old
      simp only [old, notHeze, reached, ↓reduceIte]
      rfl

end LeanLh.Spec
