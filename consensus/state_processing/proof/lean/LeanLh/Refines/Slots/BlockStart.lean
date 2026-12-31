module

public import LeanLh.Refines.Slots.BlockRest
public import LeanLh.Refines.EpochRest.EpochCacheInit
public import LeanLh.Refines.EpochRest.ProgressiveInit
public import LeanLh.Refines.Registry.Slashings

/-!
# The caches at the start of a block
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

theorem started_of_schedule {epoch : Epoch} (schedule : config.consensusForkAtEpoch epoch = f.fork) : f.start config ≤ epoch := by
  unfold Config.consensusForkAtEpoch at schedule
  cases f <;> simp only [Live.start] <;> (repeat' split at schedule) <;>
    first | assumption | exact absurd schedule (by decide)

/-- The three caches of the start change nothing that the spec sees. -/
def CachesOnly (v w : View f) : Prop :=
  ∃ total epoch progressive slashings, w = { v with
    total_active_balance := total, epoch_cache := epoch, progressive_balances_cache := progressive,
    slashings_cache := slashings }

theorem CachesOnly.abs {v w : View f} (h : CachesOnly v w) : w.abs = v.abs := by
  obtain ⟨_, _, _, _, rfl⟩ := h
  cases f <;> rfl

theorem epoch_of_current {v w : View f} {epoch : types.core.slot_epoch.Epoch} (now : u64 epoch = getCurrentEpoch v.abs)
    (same : w.abs = v.abs) : epoch = w.currentEpoch := by rw [View.currentEpoch, same, ← now, toU64_u64]

theorem start_ok (setting : Setting spec config) (v : View f) (state : BlockState config v.abs) (ready : RegistryReady v)
    (bits : BitsShaped v) (progressive : ProgressiveCurrent v) :
    ∃ w1 w2 w3 : View f, state_processing.epoch_cache.initialize_epoch_cache v.state spec = ok (.Ok (), w1.state) ∧
      state_processing.common.update_progressive_balances_cache.initialize_progressive_balances_cache w1.state spec =
        ok (.Ok (), w2.state) ∧
      types.state.beacon_state.BeaconState.build_slashings_cache w2.state = ok (.Ok (), w3.state) ∧
      CachesOnly v w3 ∧ Prepared config w3 := by
  have early : v.slot.val + 8192 < 2 ^ 64 := by
    have := state.votes.slot
    rw [View.abs_slot, u64_toNat] at this
    exact this
  obtain ⟨w1, total, cache, run1, changed1, caches1, total1, -, inner, epoch, now⟩ := initialize_epoch_cache_ok setting v
    ready.caches ⟨started_of_schedule state.votes.schedule, early, state.registry.total⟩
  have total1 := total1 ready.total
  have abs1 : w1.abs = v.abs := by subst changed1; cases f <;> rfl
  have current1 : ProgressiveCurrent w1 := by
    subst changed1
    intro inner built
    exact epoch_of_slot (progressive inner built) rfl
  obtain ⟨w2, cache2, run2, changed2, caches2, inner2, built2, now2⟩ := initialize_progressive_balances_cache_ok setting w1
    caches1 current1 (by rw [abs1]; exact fun _ => ⟨ready.shaped.previous, ready.shaped.current⟩)
    (by rw [abs1]; exact state.votes.total)
  obtain ⟨cache3, run3, slashings, caches3⟩ := build_slashings_cache_ok setting w2 caches2
  have onlyCaches : CachesOnly v { w2 with slashings_cache := cache3 } := by
    subst changed2
    subst changed1
    exact ⟨_, _, _, _, rfl⟩
  have abs3 := onlyCaches.abs
  have state3 := state
  have shaped3 := ready.shaped
  rw [← abs3] at state3 shaped3
  refine ⟨w1, w2, _, run1, run2, run3, onlyCaches, state3, ⟨caches3, ⟨?_, ?_, slashings⟩, shaped3⟩, ?_, ?_⟩
  · refine Registry.total_congr total1 ?_ ?_ <;> subst changed2 <;> rfl
  · exact ⟨inner2, built2, epoch_of_current now2 (by rw [abs3, abs1])⟩
  · subst changed2
    subst changed1
    exact ⟨bits.justification, by have := bits.availability; cases f <;> exact this⟩
  · refine ⟨inner, ?_, epoch_of_current now abs3⟩
    subst changed2
    exact epoch

theorem codeStart_corr (setting : Setting spec config) (operations : OperationsCorr spec config)
    (delay : config.MIN_VALIDATOR_WITHDRAWABILITY_DELAY ≠ 0)
    (v : View f) (state : BlockState config v.abs) (ready : RegistryReady v) (bits : BitsShaped v)
    (progressive : ProgressiveCurrent v) (block : BlockOf f) (shaped : BodyShaped block.message.body)
    (roots : RootsDiffer (block.message.body.attestations.map AttestationOf.abs))
    (payloadRoots : RootsDiffer (block.message.body.payloadVotes.map payloadAttestation))
    (parentSlot : Slot) (needs : ExecutionNeeds config v block.message.body parentSlot)
    (ctxt : state_processing.consensus_context.ConsensusContext) (fresh : FreshContext v ctxt) :
    BlockStepCorr
      (BlockCode.codeStart v.state block.signed block.message.ref .VerifyIndividual .True ctxt spec)
      (do
        let headed ← processBlockHeader v.abs block.abs.message
        checkBlockSignature true config .bls headed block.abs
        afterHeader config headed block.abs.message.body parentSlot)
      (fun _ w _ => BlockKeep w) := by
  obtain ⟨w1, w2, w3, run1, run2, run3, onlyCaches, prepared⟩ := start_ok setting v state ready bits progressive
  have same := onlyCaches.abs
  have fresh3 : FreshContext w3 ctxt := by
    refine ⟨fresh.context.moved ?_ ?_, fresh.proposer, fresh.root, fresh.attestations, fresh.payloadAttestations⟩ <;>
    · obtain ⟨_, _, _, _, rfl⟩ := onlyCaches
      rfl
  unfold BlockCode.codeStart
  simp only [run1, run2, run3, lh]
  rw [← same]
  exact codeRest_corr setting operations delay w3 prepared block shaped roots payloadRoots parentSlot (needs.of_abs same) ctxt fresh3

end LeanLh.Refines
