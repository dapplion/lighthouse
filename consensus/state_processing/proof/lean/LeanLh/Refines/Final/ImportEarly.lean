module

public import LeanLh.Refines.Final.ImportStart
public import LeanLh.Refines.Final.ImportPayload
public import LeanLh.Refines.Final.WrongFork
public import LeanLh.Refines.Bulk.ImportCore

/-!
# A block that is not after its parent

The import compares the slot of a block with the one of its parent only after it has checked the signatures. So a block that is not
after its parent goes through that check, on a state that can be after the block. The check does not panic there: the block is in an
older epoch, and the import stops before the check, or it is in the epoch of the state, and the check reads only that epoch.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs LeanLh.Spec LeanLh.Refines.Bulk LeanLh.Refines.Signatures lean_entry

variable {config : Config} {spec : types.core.chain_spec.ChainSpec} {budget scoreBound : Nat} {f : Live}

/-- What a decoded block says of itself, with no state: the lengths that the Rust types give, and no collision of SHA-256. -/
structure BlockShaped (block : BlockOf f) : Prop where
  body : BodyShaped block.message.body
  roots : RootsDiffer (block.message.body.attestations.map AttestationOf.abs)
  payloadRoots : RootsDiffer (block.message.body.payloadVotes.map payloadAttestation)

theorem BlockWellFormed.shape {t : BeaconState Preset.mainnet f.fork} {block : BlockOf f} (formed : BlockWellFormed config t block) :
    BlockShaped block := ⟨formed.body, formed.roots, formed.payloadRoots⟩

/-- The slot of the block, as the code reads it. -/
theorem block_slot_abs (block : BlockOf f) : block.abs.message.slot = u64 (blockSlot block.message) := by cases f <;> rfl

/-- **The steps before the comparison of slots do not panic for a block that is not after the loaded state.** `x` is the state right
after the parent. -/
theorem early_steps (setting : Setting spec config) (ready : ConfigReady config budget scoreBound) (cache : Option BuildersCache)
    {x : AnyView} (held : ChainSpecState config x.forked) (block : BlockOf f) {limit : Nat} (keep : SlotsKeep limit x.view)
    (few : registryLoad x.forked.state ≤ 2 ^ 24) (shaped : BlockShaped block)
    (before : block.abs.message.slot ≤ x.view.abs.slot)
    (heze : block.abs.message.slot.toNat < config.HEZE_FORK_EPOCH.toNat * 32)
    (time : 1000 * x.view.abs.genesisTime.toNat + block.abs.message.slot.toNat * config.SLOT_DURATION_MS.toNat < 2 ^ 64)
    (scheduled : config.consensusForkAtEpoch (computeEpochAtSlot Preset.mainnet block.abs.message.slot) = f.fork)
    (known : Option B256) {blockRoot : B256} (hashed : treeRoot block.message.abs = ok blockRoot) (proposer : U64) :
    (∃ e after, signature_state_cached cache x.state known (blockSlot block.message) spec = ok (.Err e, after)) ∨
    ∃ w y ctxt r ctxt1 paid, signature_state_cached cache x.state known (blockSlot block.message) spec = ok (.Ok w, y) ∧
      state_processing.consensus_context.ConsensusContext.new (blockSlot block.message) = ok ctxt ∧
      Route.whole.check w block.signed (Route.whole.context blockRoot proposer ctxt) spec = ok (r, ctxt1) ∧
      earlyPayload y block.message.ref spec = ok paid := by
  simp only [signature_state_cached_eq]
  obtain ⟨live, z⟩ := x
  have at_slot := block_slot_abs block
  have size : block.abs.message.slot.toNat = (blockSlot block.message).val := by rw [at_slot, u64_toNat]
  have below : (blockSlot block.message).val ≤ z.slot.val := by
    have := UInt64.le_iff_toNat_le.mp before
    rwa [size, show (AnyView.view ⟨live, z⟩).abs.slot = u64 z.slot from View.abs_slot z, u64_toNat] at this
  have blockEpoch : (computeEpochAtSlot Preset.mainnet (u64 (blockSlot block.message))).toNat = (blockSlot block.message).val / 32 := by
    rw [← u64_toNat (blockSlot block.message)]; exact UInt64.toNat_div _ _
  have stateEpoch : (getCurrentEpoch z.abs).toNat = z.slot.val / 32 := by
    rw [getCurrentEpoch_toNat z.abs, View.abs_slot, u64_toNat]; rfl
  by_cases epoch : computeEpochAtSlot Preset.mainnet (u64 (blockSlot block.message)) = getCurrentEpoch z.abs
  swap
  · -- An older epoch.
    refine .inl ⟨.BlockNotAfterState, z.state, ?_⟩
    have apart : ¬ getCurrentEpoch z.abs = computeEpochAtSlot Preset.mainnet (u64 (blockSlot block.message)) := fun same => epoch same.symm
    have after : u64 (blockSlot block.message) < u64 z.slot := by
      rw [UInt64.lt_iff_toNat_lt, u64_toNat, u64_toNat]
      have : ¬ (blockSlot block.message).val / 32 = z.slot.val / 32 := fun same =>
        epoch (UInt64.toNat_inj.mp (by rw [blockEpoch, stateEpoch]; exact same))
      omega
    show signature_state_mainnet z.state known (blockSlot block.message) spec = _
    simp [signature_state_mainnet, lh, apart, after]
  -- The epoch of the state: the block is of its fork.
  have number := congrArg UInt64.toNat epoch
  rw [blockEpoch, stateEpoch] at number
  have started : config.FULU_FORK_EPOCH.toNat ≤ (getCurrentEpoch z.abs).toNat := held.started
  have notHeze : (getCurrentEpoch z.abs).toNat < config.HEZE_FORK_EPOCH.toNat := by omega
  have schedule : config.consensusForkAtEpoch (getCurrentEpoch z.abs) = live.fork := forkAtEpoch_of_tracks held.tracks ⟨started, notHeze⟩
  rw [at_slot, epoch] at scheduled
  obtain rfl : live = f := Live.fork_injective (schedule.symm.trans scheduled)
  obtain ⟨w₁, w₂, run₁, run₂, -, same, -, -, both⟩ := build_both_ok setting z (ChainSpecState.registryFits held few) keep
  -- The state of the check, at the slot of the block.
  let m : View live := { w₂ with slot := blockSlot block.message }
  have epoch₂ : computeEpochAtSlot Preset.mainnet (u64 (blockSlot block.message)) = getCurrentEpoch w₂.abs := by rw [same]; exact epoch
  have moved : m.abs = { z.abs with slot := u64 (blockSlot block.message) } := by
    rw [show m.abs = { w₂.abs with slot := u64 (blockSlot block.message) } from with_slot_abs w₂ _, same]
  have now : getCurrentEpoch m.abs = getCurrentEpoch z.abs := by rw [moved]; exact epoch
  have last : getPreviousEpoch m.abs = getPreviousEpoch z.abs := by simp only [getPreviousEpoch, now]
  have consensus : live.fork = .fusaka ∨ live.fork = .glamsterdam := by cases live; exact .inl rfl; exact .inr rfl
  have versions : VersionsOk config z.abs := Signatures.versionsOk_of_kept consensus held.tracks held.facts.versions
    (UInt64.lt_iff_toNat_lt.mpr notHeze) ready.electra ready.apart
  have needs : SignNeeds config m.abs block := {
    body := shaped.body
    schedule := by rw [now]; exact schedule
    versionsOk := fun e from_ upTo => by
      rw [last] at from_
      rw [now] at upTo
      rw [moved]
      exact versions e from_ upTo
    syncKeys := by rw [moved]; exact (held.facts.committees live.altair).1
    roots := shaped.roots
    payloadRoots := shaped.payloadRoots }
  obtain ⟨ctxt, made, fresh⟩ := context_new_ok m
  have start : StartContext m block (Route.whole.context blockRoot proposer ctxt) :=
    ⟨⟨fresh.context.slot, fresh.context.current, fresh.context.previous, fun i found => fresh.context.proposer i found⟩,
      fun r known => by rw [← Option.some.inj known]; exact hashed, fresh.attestations, fresh.payloadAttestations⟩
  have own : SameDuties m.abs m.abs := ⟨rfl, rfl, rfl, rfl, rfl⟩
  obtain ⟨r, ctxt1, checked⟩ : ∃ r ctxt1, Route.whole.check w₂.state block.signed (Route.whole.context blockRoot proposer ctxt) spec =
      ok (r, ctxt1) := by
    show ∃ r ctxt1, verifyAll w₂ block (Route.whole.context blockRoot proposer ctxt) spec = ok (r, ctxt1)
    rw [verify_entire_block_at_slot w₂ block (blockSlot block.message) epoch₂]
    rcases verify_entire_block_corr setting m (both.with_slot epoch₂) block needs (by
        rw [moved]; cases live <;> rfl) _ (.start own start) with ⟨ctxt1, ran, -⟩ | ⟨e, ctxt1, ran, -⟩
    · exact ⟨_, _, ran⟩
    · exact ⟨_, _, ran⟩
  -- The first check of the payload.
  obtain ⟨paid, payload⟩ : ∃ paid, earlyPayload w₂.state block.message.ref spec = ok paid := by
    cases live with
    | gloas => exact ⟨_, earlyPayload_gloas _ block⟩
    | fulu =>
      have source : PayloadSource w₂.abs m.abs := by
        refine ⟨by rw [moved, same], by rw [moved, same], ?_⟩
        rw [now, moved, same]
        rfl
      rcases earlyPayload_fulu setting w₂ block source (by rw [moved]; exact at_slot.symm)
          ⟨ready.schedule, UInt64.le_iff_toNat_le.mpr (by rw [at_slot, epoch]; exact started)⟩
          ⟨ready.seconds, by rw [same]; exact time⟩ with ran | ⟨e, _, ran, -⟩
      · exact ⟨_, ran⟩
      · exact ⟨_, ran⟩
  refine .inr ⟨w₂.state, w₂.state, ctxt, r, ctxt1, paid, ?_, made, checked, payload⟩
  show signature_state_mainnet z.state known (blockSlot block.message) spec = _
  simp [signature_state_mainnet, types.state.beacon_state.Clone.clone, lh, epoch.symm, run₁, run₂]

end LeanLh.Refines
