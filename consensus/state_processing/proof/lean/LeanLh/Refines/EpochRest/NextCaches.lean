module

public import LeanLh.Refines.EpochRest.LateRun
public import LeanLh.Refines.EpochRest.ProgressiveInit
public import LeanLh.Refines.EpochRest.Defs
public import LeanLh.Refines.EpochLoop.Kept
import EthLib.Consensus.Proofs.Transition.SlashingsHistory
import EthLib.Consensus.Proofs.Transition.RegistryLifecycle
import EthLib.Consensus.Proofs.Frames

/-!
# The committees of the next epoch

No step of the epoch transition changes who is active up to the epoch after the next one, and only the mix of the next
epoch is new. So the committees that the code builds at the start are right at the end, when the slot has moved on.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus
open lean_entry LeanLh.StateAbs

variable {fork fork' : Base.Fork} {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace EpochRest

/-! ## What the passes keep -/

theorem mixes_action {stage : EpochStage} {a b : BeaconState Preset.mainnet fork} (other : stage ≠ .randaoReset)
    (step : EpochStage.action config .bls stage a = .ok b) : b.randaoMixes = a.randaoMixes := by
  have edge := EpochStage.action_cases.mp step
  by_cases look : stage = .proposerLookahead
  · subst look
    simp only [EpochStage.Edge] at edge
    split at edge
    · simp only [processProposerLookahead, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at edge
      obtain ⟨_, _, _, _, rfl⟩ := edge
      rfl
    · exact edge ▸ rfl
  · exact (edge.payloadInputs ⟨other, look⟩).randaoMixes

/-- What the late steps and the caches read of the state after the single pass. -/
structure Through (a b : BeaconState Preset.mainnet fork) : Prop where
  active : ActiveStep a b
  mixes : b.randaoMixes = a.randaoMixes
  summaries : b.historicalSummaries = a.historicalSummaries

theorem stages_through {a b : BeaconState Preset.mainnet fork}
    (ok : SinglePass.runStages config SinglePass.stages a = .ok b) : Through a b := by
  refine (EpochTrace.run_ok_iff.mp ok).transport Through (fun a => ⟨.refl a, rfl, rfl⟩)
    (fun one two => ⟨one.1.trans two.1, two.2.trans one.2, two.3.trans one.3⟩) fun stage member a b step => ?_
  have edge := EpochStage.action_cases.mp step
  refine ⟨?_, mixes_action (ne_of_mem_of_not_mem member (by decide)) step,
    (edge.slashingsHistory ⟨ne_of_mem_of_not_mem member (by decide), ne_of_mem_of_not_mem member (by decide)⟩).2.2⟩
  rcases List.mem_append.mp member with early | draw
  · exact SinglePass.activeStep_action early step
  · exact .of_validators (congrArg (·.data) (edge.validators_eq ⟨ne_of_mem_of_not_mem draw (by decide),
      ne_of_mem_of_not_mem draw (by decide), ne_of_mem_of_not_mem draw (by decide)⟩)) edge.slot_eq

/-! ## Seeds and committees -/

/-- The mix of the next epoch is not read by the seed of the epoch after it. -/
theorem getSeed_later {s : BeaconState Preset.mainnet fork} {t : BeaconState Preset.mainnet fork'} {written epoch : Epoch}
    (mixes : MixesKeptBut written s t) (later : epoch.toNat = written.toNat + 1) (domain : DomainType) :
    getSeed t epoch domain = getSeed s epoch domain := by
  refine getSeed_eq_of_mix domain fun shifted place => mixes shifted fun same => ?_
  have e := congrArg UInt64.toNat same
  have h1 : Preset.mainnet.MIN_SEED_LOOKAHEAD.toNat = 1 := rfl
  have h2 : Preset.mainnet.EPOCHS_PER_HISTORICAL_VECTOR.toNat = 65536 := rfl
  rw [UInt64.toNat_mod, UInt64.toNat_mod, h2] at e
  rw [h1, h2, later] at place
  omega

/-- The shuffle of an epoch, and its number of committees, in two states with the same seed and active validators. -/
theorem shuffle_same {s : BeaconState Preset.mainnet fork} {t : BeaconState Preset.mainnet fork'} {bound epoch : Epoch}
    (kept : ActiveKept bound s t) (near : epoch ≤ bound)
    (seed : getSeed t epoch DOMAIN_BEACON_ATTESTER = getSeed s epoch DOMAIN_BEACON_ATTESTER) :
    attesterShuffle t epoch = attesterShuffle s epoch ∧ getCommitteeCountPerSlot t epoch = getCommitteeCountPerSlot s epoch :=
  ⟨by simp only [attesterShuffle, seed, kept.getActiveValidatorIndicesChecked_eq near],
    by simp only [getCommitteeCountPerSlot, kept.getActiveValidatorIndices_eq near]⟩

/-- What the committees read, in the state before the single pass (or after it) and in the state of the next epoch. -/
structure Ahead (s : BeaconState Preset.mainnet fork) (t : BeaconState Preset.mainnet fork') : Prop where
  epoch : (getCurrentEpoch t).toNat = (getCurrentEpoch s).toNat + 1
  active : ActiveKept (activityFixedEpoch s) s t
  mixes : MixesKeptBut (getCurrentEpoch s + 1) s t

theorem near_fixed (s : BeaconState Preset.mainnet fork) {epoch : Epoch} (near : epoch.toNat ≤ (getCurrentEpoch s).toNat + 2) :
    epoch ≤ activityFixedEpoch s := by
  have low := getCurrentEpoch_lt s
  rw [UInt64.le_iff_toNat_le, activityFixedEpoch_toNat, show Preset.mainnet.MAX_SEED_LOOKAHEAD.toNat = 4 from rfl]
  omega

/-- A cache of the old state is right in the next epoch. -/
theorem Ahead.committees {s : BeaconState Preset.mainnet fork} {t : BeaconState Preset.mainnet fork'} (h : Ahead s t)
    {cache : types.state.committee_cache.CommitteeCache} (good : CommitteesOk s cache) : CommitteesOk t cache := by
  refine good.of_same (by rw [h.epoch]; omega) fun epoch early late => shuffle_same h.active (near_fixed s (by omega)) ?_
  have next := next_toNat s
  rw [getPreviousEpoch_toNat, h.epoch] at early
  refine getSeed_eq_of_mix _ fun shifted place => h.mixes shifted fun same => ?_
  have e := congrArg UInt64.toNat same
  have h1 : Preset.mainnet.MIN_SEED_LOOKAHEAD.toNat = 1 := rfl
  have h2 : Preset.mainnet.EPOCHS_PER_HISTORICAL_VECTOR.toNat = 65536 := rfl
  rw [UInt64.toNat_mod, UInt64.toNat_mod, h2, next] at e
  rw [h1, h2] at place
  omega

/-- The committees of the epoch after the next one, built at the end of the single pass, are those of the next epoch of
the new state. -/
theorem Ahead.lookahead {s : BeaconState Preset.mainnet fork} {t : BeaconState Preset.mainnet fork'} (h : Ahead s t)
    {cache : types.state.committee_cache.CommitteeCache} (good : CacheFor s (getCurrentEpoch s + 2) cache) :
    CommitteesOk t cache := by
  have low := getCurrentEpoch_lt s
  have value : (getCurrentEpoch s + 2).toNat = (getCurrentEpoch s).toNat + 2 := by
    rw [UInt64.toNat_add, show (2 : UInt64).toNat = 2 from rfl]; omega
  obtain ⟨shuffle, count⟩ := shuffle_same h.active (near_fixed s (Nat.le_of_eq value))
    (getSeed_later h.mixes (by rw [value, next_toNat]) _)
  intro epoch keyed
  obtain rfl : toU64 (getCurrentEpoch s + 2) = epoch := Option.some.inj (good.key.symm.trans keyed)
  rw [u64_toU64]
  exact ⟨by rw [NotAhead, value, h.epoch], fun _ => ⟨good.slots, by rw [count]; exact good.count, by rw [shuffle]; exact good.shuffle⟩⟩

end EpochRest

end LeanLh.Refines
