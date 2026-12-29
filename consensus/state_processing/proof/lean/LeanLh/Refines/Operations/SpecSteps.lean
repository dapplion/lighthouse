module

public import LeanLh.Refines.Operations.ListLengths

/-!
# The spec's `processOperations` on a block of Lighthouse

At Fulu the block holds no deposit, or the spec rejects it. At Gloas the lists are within the limits, or the spec rejects
the block. In the other case the operations run in sequence.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs lean_entry

variable {f : Live} {config : Config}

namespace Operations

/-- The operations of both forks: the slashings, the attestations, the exits and the changes. -/
def sharedSteps (config : Config) (s : BeaconState Preset.mainnet f.fork) (body : BodyOf f) (parentSlot : Consensus.Slot) :
    Except TransitionError (BeaconState Preset.mainnet f.fork) := do
  let s ← body.abs.proposerSlashings.data.foldlM (processProposerSlashing config .bls) s
  let s ← body.abs.attesterSlashings.data.foldlM (processAttesterSlashing config .bls) s
  let s ← body.abs.attestations.data.foldlM (fun s a => processAttestation config .bls s parentSlot a) s
  let s ← (body.exits.val.map signedVoluntaryExit).toArray.foldlM (processVoluntaryExit config .bls) s
  (body.changes.val.map signedBlsChange).toArray.foldlM (processBlsToExecutionChange config .bls) s

/-- The last step of the spec: the requests at Fulu, the payload attestations at Gloas. -/
def lastStep (config : Config) : {f : Live} → BodyOf f → BeaconState Preset.mainnet f.fork →
    Except TransitionError (BeaconState Preset.mainnet f.fork)
  | .fulu, body, s => do
    let requests := types.block.beacon_block_body.BeaconBlockBodyFulu.execution_requests body
    let s ← (requests.deposits.vec.val.map depositRequest).toArray.foldlM (processDepositRequest · Live.fulu.electra ·) s
    let s ← (requests.withdrawals.vec.val.map withdrawalRequest).toArray.foldlM
      (processWithdrawalRequest config · Live.fulu.electra ·) s
    (requests.consolidations.vec.val.map consolidationRequest).toArray.foldlM
      (processConsolidationRequest config · Live.fulu.electra ·) s
  | .gloas, body, s =>
    (body.payloadVotes.map payloadAttestation).toArray.foldlM
      (fun s a => processPayloadAttestation config .bls s (by decide) a) s

/-- What the spec checks before any operation. -/
def Accepted : {f : Live} → BodyOf f → Prop
  | .fulu, body => body.deposits.val = []
  | .gloas, body => WithinLimits body

theorem Accepted.deposits {body : BodyOf f} (accepted : Accepted body) : body.deposits.val = [] := by
  cases f with
  | fulu => exact accepted
  | gloas => exact WithinLimits.deposits accepted

/-- The checks of the spec at Gloas. -/
theorem withinLimits_iff (body : BodyOf .gloas) : WithinLimits body ↔
    body.deposits.val = [] ∧ body.abs.proposerSlashings.data.size ≤ Preset.mainnet.MAX_PROPOSER_SLASHINGS.toNat ∧
    body.abs.attesterSlashings.data.size ≤ Preset.mainnet.MAX_ATTESTER_SLASHINGS_ELECTRA.toNat ∧
    body.abs.attestations.data.size ≤ Preset.mainnet.MAX_ATTESTATIONS_ELECTRA.toNat ∧
    body.exits.val.length ≤ Preset.mainnet.MAX_VOLUNTARY_EXITS.toNat ∧
    body.changes.val.length ≤ Preset.mainnet.MAX_BLS_TO_EXECUTION_CHANGES.toNat ∧
    body.payloadVotes.length ≤ Preset.mainnet.MAX_PAYLOAD_ATTESTATIONS.toNat := by
  have one : body.abs.proposerSlashings.data.size = body.proposerSlashings.val.length := by
    simp [BodyOf.abs, bodyGloas, progressive, BodyOf.proposerSlashings, alloc.vec.Vec.deref]
  have two : body.abs.attesterSlashings.data.size = body.attesterSlashings.length := by
    simp [BodyOf.abs, bodyGloas, progressive, BodyOf.attesterSlashings]; rfl
  have three : body.abs.attestations.data.size = body.attestations.length := by
    simp [BodyOf.abs, bodyGloas, progressive, BodyOf.attestations]; rfl
  rw [one, two, three]
  exact ⟨fun ⟨a, b, c, d, e, g, h⟩ => ⟨d, a, b, c, e, g, h⟩, fun ⟨d, a, b, c, e, g, h⟩ => ⟨a, b, c, d, e, g, h⟩⟩

/-- The spec's operations as checks, then the steps. -/
theorem processOperations_eq (s : BeaconState Preset.mainnet f.fork) (body : BodyOf f) (parentSlot : Consensus.Slot) :
    (Accepted body → processOperations config .bls s body.abs parentSlot =
      sharedSteps config s body parentSlot >>= lastStep config body) ∧
    (¬ Accepted body → ∃ e, processOperations config .bls s body.abs parentSlot = .error e) := by
  cases f with
  | fulu =>
    have before : Live.fulu.fork < Fork.hegota := by decide
    have size : (body.abs.deposits before).data.size = 0 ↔ body.deposits.val = [] := by
      rw [BodyOf.abs_deposits]; simp
    unfold processOperations
    simp only [show ¬ Fork.glamsterdam ≤ Live.fulu.fork by decide, show Fork.pectra ≤ Live.fulu.fork by decide, ↓reduceDIte,
      expectedDepositCount, show Fork.fusaka ≤ Live.fulu.fork by decide, ↓reduceIte, sharedSteps, processBlsToExecutionChanges,
      show Fork.shapella ≤ Live.fulu.fork by decide, processExecutionRequests, BodyOf.abs_exits, BodyOf.abs_changes, lh]
    constructor
    · intro accepted
      have accepted : body.deposits.val = [] := accepted
      simp only [ensure, lh, Array.eq_empty_of_size_eq_zero (size.mpr accepted), bind_assoc]
      rfl
    · intro rejected
      simp only [ensure, show ¬ (body.abs.deposits before).data.size = 0 from fun h => rejected (size.mp h), ↓reduceIte, lh]
      exact ⟨_, rfl⟩
  | gloas =>
    have before : Live.gloas.fork < Fork.hegota := by decide
    have size : (body.abs.deposits before).data.size = 0 ↔ body.deposits.val = [] := by
      rw [BodyOf.abs_deposits]; simp
    have votes (gloas) : (body.abs.payloadAttestations gloas).data = (body.payloadVotes.map payloadAttestation).toArray := by
      simp [BodyOf.abs, bodyGloas, BodyOf.payloadVotes]
    have limits := withinLimits_iff body
    unfold processOperations processOperationsGloas
    simp only [show Fork.glamsterdam ≤ Live.gloas.fork by decide, ↓reduceDIte, before, sharedSteps, BodyOf.abs_exits,
      BodyOf.abs_changes, votes, size, ensure, checkCount, List.size_toArray, List.length_map]
    constructor
    · intro accepted
      obtain ⟨a, b, c, d, e, g, h⟩ := limits.mp accepted
      have last : lastStep config body = fun s => (body.payloadVotes.map payloadAttestation).toArray.foldlM
          (fun s a => processPayloadAttestation config .bls s (by decide) a) s := rfl
      simp only [a, b, c, d, e, g, h, ↓reduceIte, lh, bind_assoc, last, List.size_toArray, List.length_map]
    · intro rejected
      rw [Accepted, limits] at rejected
      simp only [not_and_or] at rejected
      repeat' split
      all_goals first
        | exact ⟨_, rfl⟩
        | (exfalso; simp_all; done)

end Operations

end LeanLh.Refines
