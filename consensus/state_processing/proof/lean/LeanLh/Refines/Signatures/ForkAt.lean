module

public import LeanLh.Refines.Signatures.Domains
public import EthLib.Consensus.Proofs.ForkSchedule

/-!
# The fork at an epoch

`fork_name_at_epoch` is the fork of the schedule, and `fork_at_epoch` has the version of that fork. The epoch
must not be the far future epoch: Lighthouse has no epoch for a fork that the spec schedules there.
-/

@[expose] public section

namespace LeanLh.Refines.Signatures

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry

open types.fork.fork_name (ForkName)

/-- The fork of the spec. EthLib has no Heze and no Izar: these names get a fork that no state has. -/
def forkOf : ForkName → Fork
  | .Base => .phase0
  | .Altair => .altair
  | .Bellatrix => .bellatrix
  | .Capella => .shapella
  | .Deneb => .dencun
  | .Electra => .pectra
  | .Fulu => .fusaka
  | .Gloas => .glamsterdam
  | .Heze => .frontier
  | .Izar => .frontier

/-- The name of a fork that EthLib has. -/
def Known (called : ForkName) : Prop := called ≠ .Heze ∧ called ≠ .Izar

/-- The first fork of the list that has started. -/
def firstStarted (epoch : types.core.slot_epoch.Epoch) : List (Option types.core.slot_epoch.Epoch × ForkName) → ForkName
  | [] => .Base
  | (none, _) :: rest => firstStarted epoch rest
  | (some first, called) :: rest => if u64 first ≤ u64 epoch then called else firstStarted epoch rest

theorem fork_name_at_epoch_loop_eq (epoch : types.core.slot_epoch.Epoch)
    (s : Slice (Option types.core.slot_epoch.Epoch × ForkName)) (i : Nat) :
    types.core.chain_spec.ChainSpec.fork_name_at_epoch_loop ⟨s, i⟩ epoch = ok (firstStarted epoch (s.val.drop i)) := by
  induction left : s.val.length - i generalizing i with
  | zero =>
    have over : ¬ i < s.val.length := by omega
    have run : types.core.chain_spec.ChainSpec.fork_name_at_epoch_loop.body epoch ⟨s, i⟩ = ok (done .Base) := by
      simp only [types.core.chain_spec.ChainSpec.fork_name_at_epoch_loop.body, core.slice.iter.IteratorSliceIter.next, Slice.len]
      rw [dite_eq_right (by simpa using over)]
      simp only [lh]
    rw [types.core.chain_spec.ChainSpec.fork_name_at_epoch_loop, loop.eq_1, run, bind_ok, List.drop_eq_nil_of_le (by omega)]
    rfl
  | succ n ih =>
    have small : i < s.val.length := by omega
    have next : core.slice.iter.IteratorSliceIter.next ⟨s, i⟩ = ok (some s.val[i], ⟨s, i + 1⟩) := by
      simp only [core.slice.iter.IteratorSliceIter.next, Slice.len]
      rw [dite_eq_left (by simpa using small)]
      rfl
    have rest := ih (i + 1) (by omega)
    rw [types.core.chain_spec.ChainSpec.fork_name_at_epoch_loop] at rest ⊢
    rw [loop.eq_1, List.drop_eq_getElem_cons small]
    rcases item : s.val[i] with ⟨_ | first, called⟩
    · have run : types.core.chain_spec.ChainSpec.fork_name_at_epoch_loop.body epoch ⟨s, i⟩ = ok (cont ⟨s, i + 1⟩) := by
        simp only [types.core.chain_spec.ChainSpec.fork_name_at_epoch_loop.body, next, item, lh]
      rw [run, bind_ok, firstStarted]
      exact rest
    · have run : types.core.chain_spec.ChainSpec.fork_name_at_epoch_loop.body epoch ⟨s, i⟩ =
          ok (if u64 first ≤ u64 epoch then done called else cont ⟨s, i + 1⟩) := by
        simp only [types.core.chain_spec.ChainSpec.fork_name_at_epoch_loop.body, next, item, lh, ge_iff_le]
        split <;> rfl
      rw [run, bind_ok, firstStarted]
      by_cases started : u64 first ≤ u64 epoch
      · simp only [started, ↓reduceIte]
      · simp only [started, ↓reduceIte]
        exact rest

/-- The epoch of a fork that Lighthouse does not schedule is the far future epoch. -/
theorem forkEpoch_le_iff {first : Option types.core.slot_epoch.Epoch} {epoch : types.core.slot_epoch.Epoch}
    (near : u64 epoch ≠ FAR_FUTURE_EPOCH) :
    forkEpoch first ≤ u64 epoch ↔ ∃ e, first = some e ∧ u64 e ≤ u64 epoch := by
  cases first with
  | none =>
    simp only [forkEpoch, reduceCtorEq, false_and, exists_false, iff_false]
    intro le
    apply near
    apply UInt64.toNat_inj.mp
    have := UInt64.le_iff_toNat_le.mp le
    have max : FAR_FUTURE_EPOCH.toNat = 2 ^ 64 - 1 := rfl
    have := (u64 epoch).toNat_lt
    omega
  | some e => simp [forkEpoch]

theorem firstStarted_cons {epoch : types.core.slot_epoch.Epoch} (near : u64 epoch ≠ FAR_FUTURE_EPOCH)
    (first : Option types.core.slot_epoch.Epoch) (called : ForkName) (rest : List (Option types.core.slot_epoch.Epoch × ForkName)) :
    firstStarted epoch ((first, called) :: rest) =
      if forkEpoch first ≤ u64 epoch then called else firstStarted epoch rest := by
  simp only [forkEpoch_le_iff near]
  cases first with
  | none => simp [firstStarted]
  | some e => simp [firstStarted]

/-- `fork_name_at_epoch` is `consensusForkAtEpoch`. The fork has started. -/
theorem fork_name_at_epoch_ok {config : Config} {spec : types.core.chain_spec.ChainSpec} (fits : SpecFits spec config)
    {epoch : types.core.slot_epoch.Epoch} (near : u64 epoch ≠ FAR_FUTURE_EPOCH) :
    ∃ called, types.core.chain_spec.ChainSpec.fork_name_at_epoch spec epoch = ok called ∧
      forkOf called = config.consensusForkAtEpoch (u64 epoch) ∧ Known called ∧
      ∃ first, types.core.chain_spec.ChainSpec.fork_epoch spec called = ok (some first) ∧ u64 first ≤ u64 epoch := by
  have never : ¬ FAR_FUTURE_EPOCH ≤ u64 epoch := mt (forkEpoch_le_iff (first := none) near).mp (by simp)
  have run : types.core.chain_spec.ChainSpec.fork_name_at_epoch spec epoch =
      ok (if config.GLOAS_FORK_EPOCH ≤ u64 epoch then .Gloas
        else if config.FULU_FORK_EPOCH ≤ u64 epoch then .Fulu
        else if config.ELECTRA_FORK_EPOCH ≤ u64 epoch then .Electra
        else if config.DENEB_FORK_EPOCH ≤ u64 epoch then .Deneb
        else if config.CAPELLA_FORK_EPOCH ≤ u64 epoch then .Capella
        else if config.BELLATRIX_FORK_EPOCH ≤ u64 epoch then .Bellatrix
        else if config.ALTAIR_FORK_EPOCH ≤ u64 epoch then .Altair
        else .Base) := by
    simp only [types.core.chain_spec.ChainSpec.fork_name_at_epoch, core.slice.Slice.iter, lh]
    refine (fork_name_at_epoch_loop_eq epoch _ 0).trans (congrArg Result.ok ?_)
    rw [List.drop_zero, Hashing.to_slice_val]
    show firstStarted epoch [_, _, _, _, _, _, _, _, _] = _
    simp only [firstStarted_cons near, fits.izar_fork_epoch, fits.heze_fork_epoch, fits.gloas_fork_epoch,
      fits.fulu_fork_epoch, fits.electra_fork_epoch, fits.deneb_fork_epoch, fits.capella_fork_epoch,
      fits.bellatrix_fork_epoch, fits.altair_fork_epoch]
    simp only [forkEpoch, never, ↓reduceIte]
    rfl
  have start (o : Option types.core.slot_epoch.Epoch) (e : Epoch) (same : forkEpoch o = e) (le : e ≤ u64 epoch) :
      ∃ first, o = some first ∧ u64 first ≤ u64 epoch :=
    (forkEpoch_le_iff near).mp (same ▸ le)
  refine ⟨_, run, ?_⟩
  unfold Config.consensusForkAtEpoch
  repeat' split
  all_goals refine ⟨rfl, ⟨nofun, nofun⟩, ?_⟩
  all_goals simp only [types.core.chain_spec.ChainSpec.fork_epoch, lh, Result.ok.injEq]
  · exact start _ _ fits.gloas_fork_epoch ‹_›
  · exact start _ _ fits.fulu_fork_epoch ‹_›
  · exact start _ _ fits.electra_fork_epoch ‹_›
  · exact start _ _ fits.deneb_fork_epoch ‹_›
  · exact start _ _ fits.capella_fork_epoch ‹_›
  · exact start _ _ fits.bellatrix_fork_epoch ‹_›
  · exact start _ _ fits.altair_fork_epoch ‹_›
  · exact ⟨_, rfl, by simp [u64_zero, UInt64.le_iff_toNat_le]⟩

/-- `fork_version_for_name` is `forkVersion`. -/
theorem fork_version_for_name_ok {config : Config} {spec : types.core.chain_spec.ChainSpec} (fits : SpecFits spec config)
    {called : ForkName} (known : Known called) :
    ∃ version, types.core.chain_spec.ChainSpec.fork_version_for_name spec called = ok version ∧
      bytes version = config.forkVersion (forkOf called) := by
  cases called with
  | Base => exact ⟨_, rfl, fits.genesis_fork_version⟩
  | Altair => exact ⟨_, rfl, fits.altair_fork_version⟩
  | Bellatrix => exact ⟨_, rfl, fits.bellatrix_fork_version⟩
  | Capella => exact ⟨_, rfl, fits.capella_fork_version⟩
  | Deneb => exact ⟨_, rfl, fits.deneb_fork_version⟩
  | Electra => exact ⟨_, rfl, fits.electra_fork_version⟩
  | Fulu => exact ⟨_, rfl, fits.fulu_fork_version⟩
  | Gloas => exact ⟨_, rfl, fits.gloas_fork_version⟩
  | Heze => exact absurd rfl known.1
  | Izar => exact absurd rfl known.2

/-- `fork_at_epoch`: at the epoch itself, the version is that of the schedule. -/
theorem fork_at_epoch_ok {config : Config} {spec : types.core.chain_spec.ChainSpec} (fits : SpecFits spec config)
    {epoch : types.core.slot_epoch.Epoch} (near : u64 epoch ≠ FAR_FUTURE_EPOCH) :
    ∃ fork, types.core.chain_spec.ChainSpec.fork_at_epoch spec epoch = ok fork ∧
      u64 fork.epoch ≤ u64 epoch ∧ bytes fork.current_version = config.computeForkVersion (u64 epoch) := by
  obtain ⟨called, at_epoch, same, known, first, epoch_eq, started⟩ := fork_name_at_epoch_ok fits near
  obtain ⟨version, version_eq, version_same⟩ := fork_version_for_name_ok fits known
  have total : ∀ other, ∃ version, types.core.chain_spec.ChainSpec.fork_version_for_name spec other = ok version := by
    intro other
    cases other <;> exact ⟨_, rfl⟩
  have before : ∃ other, types.fork.fork_name.ForkName.previous_fork called = ok other := by
    cases called <;> exact ⟨_, rfl⟩
  obtain ⟨other, before⟩ := before
  by_cases zero : u64 first = 0
  · refine ⟨⟨version, version, first⟩, ?_, started, by rw [version_same, same]; rfl⟩
    simp only [types.core.chain_spec.ChainSpec.fork_at_epoch, at_epoch, epoch_eq, version_eq,
      core.option.Option.unwrap_or_else, lh, zero, ↓reduceIte]
  · obtain ⟨past, past_eq⟩ := total (core.option.Option.unwrap_or other .Base)
    refine ⟨⟨past, version, first⟩, ?_, started, by rw [version_same, same]; rfl⟩
    simp only [types.core.chain_spec.ChainSpec.fork_at_epoch, at_epoch, epoch_eq, before, version_eq, past_eq,
      core.option.Option.unwrap_or_else, lh, zero, ↓reduceIte]

/-! ## The versions of the state -/

/-- In its current and its previous epoch, the state has the fork version of the schedule. -/
def VersionsOk (config : Config) {fork : Fork} (t : BeaconState Preset.mainnet fork) : Prop :=
  ∀ epoch, getPreviousEpoch t ≤ epoch → epoch ≤ getCurrentEpoch t →
    t.forkVersions.versionAt epoch = config.computeForkVersion epoch

/-- `get_domain` with the fork of `fork_at_epoch`, where the state has the version of the schedule. -/
theorem get_domain_fork_at_epoch_ok {config : Config} {spec : types.core.chain_spec.ChainSpec}
    {kind : types.core.chain_spec.Domain} {constant : U32} {domainType : DomainType} {f : Live} (fits : SpecFits spec config)
    (is : types.core.chain_spec.ChainSpec.get_domain_constant spec kind = ok constant)
    (le : ByteOrder.toLE 4 constant.val = domainType) (v : View f) {epoch : types.core.slot_epoch.Epoch}
    (near : u64 epoch ≠ FAR_FUTURE_EPOCH)
    (version : v.abs.forkVersions.versionAt (u64 epoch) = config.computeForkVersion (u64 epoch)) :
    ∃ fork domain, types.core.chain_spec.ChainSpec.fork_at_epoch spec epoch = ok fork ∧
      getDomain config v.abs domainType (some (u64 epoch)) = .ok domain ∧
      types.core.chain_spec.ChainSpec.get_domain spec epoch kind fork v.genesis_validators_root = ok (toRoot domain) := by
  obtain ⟨fork, run, started, current⟩ := fork_at_epoch_ok fits near
  obtain ⟨domain, same, run'⟩ := compute_domain_ok (config := config) is le fork.current_version v.genesis_validators_root
  refine ⟨fork, domain, run, ?_, ?_⟩
  · simp only [getDomain, Option.getD_some, View.abs_genesis_validators_root, version]
    rw [← current, same]
    rfl
  · have late : ¬ u64 epoch < u64 fork.epoch := UInt64.not_lt.mpr started
    simp only [types.core.chain_spec.ChainSpec.get_domain, lh, late, ↓reduceIte, run']

end LeanLh.Refines.Signatures
