module

public import LeanLh.Refines.Bulk.SignedSteps

/-!
# No step of the block of the spec changes who signs

One lemma `sameSigners_<spec function>` for each step. No step needs a condition on the state. `checks` is free: the lemmas
hold for a block that runs with other checks too. The only step that adds a key is a deposit of a new key, and a block of
Fulu or Gloas has no deposits (`deposits_empty`).

`processParentExecutionPayload` at Gloas is not here: it can add a builder. See `SignedParent.lean`.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls
open LeanLh.Spec lean_entry

variable {f : Live} {config : Config} {checks : SignatureChecks} {s t u : BeaconState Preset.mainnet f.fork}

theorem SameSigners.refl (config : Config) (s : BeaconState Preset.mainnet f.fork) : SameSigners config s s := (SignerStep.refl s).same

theorem SameSigners.trans (one : SameSigners config s t) (two : SameSigners config t u) : SameSigners config s u where
  slot := two.slot.trans one.slot
  genesis := two.genesis.trans one.genesis
  versions := two.versions.trans one.versions
  keys := two.keys.trans one.keys
  proposer := two.proposer.trans one.proposer
  committee := two.committee.trans one.committee
  root := two.root.trans one.root
  builders := fun gloas i b found => by
    obtain ⟨b', found', same⟩ := one.builders gloas i b found
    obtain ⟨b'', found'', same'⟩ := two.builders gloas i b' found'
    exact ⟨b'', found'', same'.trans same⟩
  countable := fun a => (two.countable a).trans (one.countable a)
  indexed := fun a counted => (two.indexed a ((one.countable a).mpr counted)).trans (one.indexed a counted)
  payloadIndexed := fun gloas a => (two.payloadIndexed gloas a).trans (one.payloadIndexed gloas a)

/-- A list of steps, from the lemma of one step. -/
theorem SameSigners.foldlM {α ε : Type} {step : BeaconState Preset.mainnet f.fork → α → Except ε (BeaconState Preset.mainnet f.fork)}
    (each : ∀ s x t, step s x = .ok t → SameSigners config s t) {items : List α} (ran : items.foldlM step s = .ok t) :
    SameSigners config s t :=
  foldlM_ok_rel (SameSigners config) (.refl config) .trans each ran

theorem sameSigners_processBlockHeader {block : BeaconBlock Preset.mainnet f.fork} (ran : processBlockHeader s block = .ok t) :
    SameSigners config s t :=
  (signerStep_processBlockHeader ran).same

theorem sameSigners_processWithdrawals {capella : .shapella ≤ f.fork}
    {payload : Until .glamsterdam f.fork (ExecutionPayload Preset.mainnet f.fork)}
    (ran : processWithdrawals s capella payload = .ok t) : SameSigners config s t :=
  (signerStep_processWithdrawals ran).same

theorem sameSigners_processExecutionPayload {engine : ExecutionEngine Preset.mainnet f.fork}
    {body : BeaconBlockBody Preset.mainnet f.fork} {execution : .bellatrix ≤ f.fork ∧ f.fork < .glamsterdam}
    (ran : processExecutionPayload config engine s body execution = .ok t) : SameSigners config s t :=
  (signerStep_processExecutionPayload ran).same

theorem sameSigners_processExecutionPayloadBid {gloas : .glamsterdam ≤ f.fork}
    {bid : SignedExecutionPayloadBid Preset.mainnet f.fork}
    (ran : processExecutionPayloadBid config checks s gloas bid = .ok t) : SameSigners config s t :=
  (signerStep_processExecutionPayloadBid ran).same

/-- The withdrawals, then the payload or the bid. -/
theorem sameSigners_processBlockExecution {engine : ExecutionEngine Preset.mainnet f.fork}
    {body : BeaconBlockBody Preset.mainnet f.fork} {bellatrix : .bellatrix ≤ f.fork}
    (ran : processBlockExecution config checks engine s body bellatrix = .ok t) : SameSigners config s t :=
  (signerStep_processBlockExecution ran).same

/-- The reveal writes the mix of the current epoch. The committees read the mixes of two epochs before and older. -/
theorem sameSigners_processRandao {body : BeaconBlockBody Preset.mainnet f.fork}
    (ran : processRandao config checks s body = .ok t) : SameSigners config s t :=
  (signerStep_processRandao ran).same

theorem sameSigners_processEth1Data {before : f.fork < .hegota} {body : BeaconBlockBody Preset.mainnet f.fork}
    (ran : processEth1Data before s body = .ok t) : SameSigners config s t :=
  (signerStep_processEth1Data ran).same

theorem sameSigners_processProposerSlashing {slashing : ProposerSlashing}
    (ran : processProposerSlashing config checks s slashing = .ok t) : SameSigners config s t :=
  (signerStep_processProposerSlashing ran).same

theorem sameSigners_processAttesterSlashing {slashing : AttesterSlashing Preset.mainnet f.fork}
    (ran : processAttesterSlashing config checks s slashing = .ok t) : SameSigners config s t :=
  (signerStep_processAttesterSlashing ran).same

theorem sameSigners_processAttestation {parentSlot : Slot} {attestation : Attestation Preset.mainnet f.fork}
    (ran : processAttestation config checks s parentSlot attestation = .ok t) : SameSigners config s t :=
  (signerStep_processAttestation f.altair ran).same

/-- A deposit of a known key waits in the queue. A deposit of a new key adds a validator, so it is not here. -/
theorem sameSigners_processDeposit {before : f.fork < .hegota} {deposit : Deposit}
    (known : ∃ v ∈ s.validators.data, v.pubkey = deposit.data.pubkey)
    (ran : processDeposit config checks before s deposit = .ok t) : SameSigners config s t :=
  (signerStep_processDeposit f.electra known ran).same

/-- A block with a deposit is not valid from Fulu on. -/
theorem deposits_empty {before : f.fork < .hegota} {body : BeaconBlockBody Preset.mainnet f.fork} {parentSlot : Slot}
    (ran : processOperations config checks s body parentSlot = .ok t) : (body.deposits before).data = #[] :=
  Array.eq_empty_of_size_eq_zero (processOperations_no_deposit (fulu_le f) ran before)

theorem sameSigners_processVoluntaryExit {signed : SignedVoluntaryExit}
    (ran : processVoluntaryExit config checks s signed = .ok t) : SameSigners config s t :=
  (signerStep_processVoluntaryExit ran).same

theorem sameSigners_processBlsToExecutionChange {signed : SignedBLSToExecutionChange}
    (ran : processBlsToExecutionChange config checks s signed = .ok t) : SameSigners config s t :=
  (signerStep_processBlsToExecutionChange ran).same

theorem sameSigners_processPayloadAttestation {gloas : .glamsterdam ≤ f.fork} {attestation : PayloadAttestation Preset.mainnet}
    (ran : processPayloadAttestation config checks s gloas attestation = .ok t) : SameSigners config s t :=
  (signerStep_processPayloadAttestation ran).same

theorem sameSigners_processDepositRequest {electra : .pectra ≤ f.fork} {request : DepositRequest}
    (ran : processDepositRequest s electra request = .ok t) : SameSigners config s t :=
  (signerStep_processDepositRequest ran).same

theorem sameSigners_processWithdrawalRequest {electra : .pectra ≤ f.fork} {request : WithdrawalRequest}
    (ran : processWithdrawalRequest config s electra request = .ok t) : SameSigners config s t :=
  (signerStep_processWithdrawalRequest ran).same

theorem sameSigners_processConsolidationRequest {electra : .pectra ≤ f.fork} {request : ConsolidationRequest}
    (ran : processConsolidationRequest config s electra request = .ok t) : SameSigners config s t :=
  (signerStep_processConsolidationRequest ran).same

/-- The requests of a payload at Fulu, all of them. -/
theorem sameSigners_processExecutionRequests {body : BeaconBlockBody Preset.mainnet f.fork}
    {electra : .pectra ≤ f.fork ∧ f.fork < .glamsterdam}
    (ran : processExecutionRequests config s body electra = .ok t) : SameSigners config s t :=
  (signerStep_processExecutionRequests ran).same

/-- All the operations of a block, at Fulu and at Gloas. -/
theorem sameSigners_processOperations {body : BeaconBlockBody Preset.mainnet f.fork} {parentSlot : Slot}
    (ran : processOperations config checks s body parentSlot = .ok t) : SameSigners config s t :=
  (signerStep_processOperations (fulu_le f) ran).same

theorem sameSigners_processSyncAggregate {altair : .altair ≤ f.fork} {aggregate : SyncAggregate Preset.mainnet}
    (ran : processSyncAggregate config checks s altair aggregate = .ok t) : SameSigners config s t :=
  (signerStep_processSyncAggregate ran).same

end LeanLh.Refines.Bulk
