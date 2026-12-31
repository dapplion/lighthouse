module

public import LeanLh.Refines.Operations.ListLengths

/-!
# The spec's `processOperations` on a block of Lighthouse

A block with no deposit runs its operations in sequence. The spec rejects a block of Fulu with a deposit. The type of a block of
Gloas has no deposit.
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

/-- The spec's operations as a check of the deposits, then the steps. -/
theorem processOperations_eq (s : BeaconState Preset.mainnet f.fork) (body : BodyOf f) (parentSlot : Consensus.Slot) :
    (body.deposits.val = [] → processOperations config .bls s body.abs parentSlot =
      sharedSteps config s body parentSlot >>= lastStep config body) ∧
    (body.deposits.val ≠ [] → ∃ e, processOperations config .bls s body.abs parentSlot = .error e) := by
  cases f with
  | fulu =>
    have size : body.abs.deposits.data.size = 0 ↔ body.deposits.val = [] := by
      rw [BodyOf.abs_deposits]; simp
    unfold processOperations
    simp only [show ¬ Fork.glamsterdam ≤ Live.fulu.fork by decide, show Fork.pectra ≤ Live.fulu.fork by decide, ↓reduceDIte,
      expectedDepositCount, show Fork.fusaka ≤ Live.fulu.fork by decide, ↓reduceIte, sharedSteps, processBlsToExecutionChanges,
      show Fork.shapella ≤ Live.fulu.fork by decide, processExecutionRequests, BodyOf.abs_exits, BodyOf.abs_changes, lh]
    constructor
    · intro accepted
      simp only [ensure, lh, Array.eq_empty_of_size_eq_zero (size.mpr accepted), bind_assoc]
      rfl
    · intro rejected
      simp only [ensure, show ¬ body.abs.deposits.data.size = 0 from fun h => rejected (size.mp h), ↓reduceIte, lh]
      exact ⟨_, rfl⟩
  | gloas =>
    refine ⟨fun _ => ?_, fun some => absurd (no_deposits body) some⟩
    have votes (gloas) : (body.abs.payloadAttestations gloas).data = (body.payloadVotes.map payloadAttestation).toArray := by
      simp [BodyOf.abs, bodyGloas, limitedVec, BodyOf.payloadVotes]
    have last : lastStep config body = fun s => (body.payloadVotes.map payloadAttestation).toArray.foldlM
        (fun s a => processPayloadAttestation config .bls s (by decide) a) s := rfl
    unfold processOperations processOperationsGloas
    simp only [show Fork.glamsterdam ≤ Live.gloas.fork by decide, ↓reduceDIte, sharedSteps, BodyOf.abs_exits,
      BodyOf.abs_changes, votes, last, bind_assoc]

end Operations

end LeanLh.Refines
