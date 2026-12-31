module

public import LeanLh.Refines.Bulk.SignedSame

/-!
# A good signature on one state is good on another

`SignerFacts` is `SameSigners` without the block root and the builders, which most signatures do not read. Each lemma `.move`
takes one signature of the block from one state to the other. `BodySigned.move` takes all, and asks for the bid apart.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls EthLib.Serialization.Ssz
open LeanLh.Spec lean_entry

variable {f : Live} {config : Config}

structure SignerFacts (config : Config) (s t : BeaconState Preset.mainnet f.fork) : Prop where
  slot : t.slot = s.slot
  genesis : t.genesisValidatorsRoot = s.genesisValidatorsRoot
  versions : t.forkVersions = s.forkVersions
  keys : validatorKeys t = validatorKeys s
  proposer : getBeaconProposerIndex t = getBeaconProposerIndex s
  committee : t.currentSyncCommittee f.altair = s.currentSyncCommittee f.altair
  countable : ∀ a, Countable t a ↔ Countable s a
  indexed : ∀ a, Countable s a → getIndexedAttestation t a = getIndexedAttestation s a
  payloadIndexed : ∀ gloas a, getIndexedPayloadAttestation config t gloas a = getIndexedPayloadAttestation config s gloas a

variable {s t : BeaconState Preset.mainnet f.fork}

theorem SignerFields.facts (h : SignerFields s t) : SignerFacts config s t where
  slot := h.slot
  genesis := h.genesis
  versions := h.versions
  keys := h.keys
  proposer := h.proposer (fulu_le f)
  committee := by rw [h.committee]
  countable := fun a => ⟨h.symm.countable a, h.countable a⟩
  indexed := fun _ counted => h.indexed (counted.2.1 ▸ counted.1)
  payloadIndexed := h.payloadIndexed

theorem SameSigners.facts (h : SameSigners config s t) : SignerFacts config s t where
  slot := h.slot
  genesis := h.genesis
  versions := h.versions
  keys := by simpa [validatorKeys] using congrArg Array.toList h.keys
  proposer := h.proposer
  committee := h.committee
  countable := h.countable
  indexed := h.indexed
  payloadIndexed := h.payloadIndexed

namespace SignerFacts

variable (h : SignerFacts config s t)
include h

theorem epoch : getCurrentEpoch t = getCurrentEpoch s := epoch_of_slot' h.slot

theorem domain (kind : DomainType) (epoch : Option Epoch) : getDomain config t kind epoch = getDomain config s kind epoch := by
  simp only [getDomain, h.epoch, h.versions, h.genesis]

theorem scheduled (kind : DomainType) (slot : Consensus.Slot) :
    scheduledDomain config t kind slot = scheduledDomain config s kind slot := by
  simp only [scheduledDomain, h.genesis]

theorem versionsOk (known : Signatures.VersionsOk config s) : Signatures.VersionsOk config t := by
  have previous : getPreviousEpoch t = getPreviousEpoch s := by simp only [getPreviousEpoch, h.epoch]
  intro epoch after before
  rw [h.versions]
  exact known epoch (previous ▸ after) (h.epoch ▸ before)

theorem key (i : ValidatorIndex) : (·.pubkey) <$> getValidator t i = (·.pubkey) <$> getValidator s i :=
  getValidator_key h.keys i

theorem validator {i : ValidatorIndex} {v : Validator} (found : getValidator s i = .ok v) :
    ∃ v', getValidator t i = .ok v' ∧ v'.pubkey = v.pubkey := by
  have same := h.key i
  rw [found] at same
  rcases there : getValidator t i with e | v'
  · rw [there] at same
    cases same
  · rw [there] at same
    exact ⟨v', rfl, Except.ok.inj same⟩

theorem signedBy {α : Type} [SszType α] {kind : DomainType} {epoch : Option Epoch} {indices : List ValidatorIndex} {object : α}
    {signature : BLSSignature} (signed : SignedBy config s kind epoch indices object signature) :
    SignedBy config t kind epoch indices object signature := by
  simpa only [SignedBy, h.key, h.domain] using signed

theorem header {pubkey : BLSPubkey} {signed : SignedBeaconBlockHeader} :
    checkHeaderSignature config .bls t pubkey signed = checkHeaderSignature config .bls s pubkey signed := by
  simp only [checkHeaderSignature, h.domain]

theorem slashing {x : ProposerSlashing}
    (signed : ∃ proposer, getValidator s x.signedHeader1.message.proposerIndex = .ok proposer ∧
      checkHeaderSignature config .bls s proposer.pubkey x.signedHeader1 = .ok () ∧
      checkHeaderSignature config .bls s proposer.pubkey x.signedHeader2 = .ok ()) :
    ∃ proposer, getValidator t x.signedHeader1.message.proposerIndex = .ok proposer ∧
      checkHeaderSignature config .bls t proposer.pubkey x.signedHeader1 = .ok () ∧
      checkHeaderSignature config .bls t proposer.pubkey x.signedHeader2 = .ok () := by
  obtain ⟨v, found, one, two⟩ := signed
  obtain ⟨v', found', same⟩ := h.validator found
  exact ⟨v', found', by rw [h.header, same]; exact one, by rw [h.header, same]; exact two⟩

theorem exit {x : SignedVoluntaryExit}
    (signed : ∃ validator domain r, getValidator s x.message.validatorIndex = .ok validator ∧
      voluntaryExitDomain config s x.message.epoch = .ok domain ∧ computeSigningRoot x.message domain = .ok r ∧
      SignatureChecks.bls.verify validator.pubkey (bytesOfVector r) x.signature = true) :
    ∃ validator domain r, getValidator t x.message.validatorIndex = .ok validator ∧
      voluntaryExitDomain config t x.message.epoch = .ok domain ∧ computeSigningRoot x.message domain = .ok r ∧
      SignatureChecks.bls.verify validator.pubkey (bytesOfVector r) x.signature = true := by
  obtain ⟨v, domain, r, found, domainOk, rootOk, good⟩ := signed
  obtain ⟨v', found', same⟩ := h.validator found
  refine ⟨v', domain, r, found', ?_, rootOk, by rw [same]; exact good⟩
  simpa only [voluntaryExitDomain, h.genesis, h.domain] using domainOk

theorem attestation {a : Attestation Preset.mainnet f.fork} (counted : Countable s a)
    (signed : ∃ indexed, getIndexedAttestation s a = .ok indexed ∧
      indexed.attestingIndices.data.toList.length ≤ maxAttesters Preset.mainnet f.fork ∧
      SignedBy config s DOMAIN_BEACON_ATTESTER (some indexed.data.target.epoch) indexed.attestingIndices.data.toList
        indexed.data indexed.signature) :
    ∃ indexed, getIndexedAttestation t a = .ok indexed ∧
      indexed.attestingIndices.data.toList.length ≤ maxAttesters Preset.mainnet f.fork ∧
      SignedBy config t DOMAIN_BEACON_ATTESTER (some indexed.data.target.epoch) indexed.attestingIndices.data.toList
        indexed.data indexed.signature := by
  obtain ⟨indexed, read, few, good⟩ := signed
  exact ⟨indexed, by rw [h.indexed a counted]; exact read, few, h.signedBy good⟩

theorem payloadAttestation {gloas : .glamsterdam ≤ f.fork} {a : PayloadAttestation Preset.mainnet}
    (signed : ∃ indexed keys domain r, getIndexedPayloadAttestation config s gloas a = .ok indexed ∧
      indexed.attestingIndices.data.toList.mapM (fun i => (·.pubkey) <$> getValidator s i) = .ok keys ∧
      scheduledDomain config s DOMAIN_PTC_ATTESTER indexed.data.slot = .ok domain ∧
      computeSigningRoot indexed.data domain = .ok r ∧
      SignatureChecks.bls.fastAggregateVerify keys.toArray (bytesOfVector r) indexed.signature = true) :
    ∃ indexed keys domain r, getIndexedPayloadAttestation config t gloas a = .ok indexed ∧
      indexed.attestingIndices.data.toList.mapM (fun i => (·.pubkey) <$> getValidator t i) = .ok keys ∧
      scheduledDomain config t DOMAIN_PTC_ATTESTER indexed.data.slot = .ok domain ∧
      computeSigningRoot indexed.data domain = .ok r ∧
      SignatureChecks.bls.fastAggregateVerify keys.toArray (bytesOfVector r) indexed.signature = true := by
  simpa only [h.payloadIndexed, h.key, h.scheduled] using signed

/-- A bid moves when its builder has the same key. -/
theorem bid {gloas : .glamsterdam ≤ f.fork} {x : SignedExecutionPayloadBid Preset.mainnet f.fork}
    (builder : ∀ b, getBuilder s gloas x.message.builderIndex = .ok b →
      ∃ b', getBuilder t gloas x.message.builderIndex = .ok b' ∧ b'.pubkey = b.pubkey)
    (signed : ∃ builder domain r, getBuilder s gloas x.message.builderIndex = .ok builder ∧
      scheduledDomain config s DOMAIN_BEACON_BUILDER x.message.slot = .ok domain ∧ computeSigningRoot x.message domain = .ok r ∧
      SignatureChecks.bls.verify builder.pubkey (bytesOfVector r) x.signature = true) :
    ∃ builder domain r, getBuilder t gloas x.message.builderIndex = .ok builder ∧
      scheduledDomain config t DOMAIN_BEACON_BUILDER x.message.slot = .ok domain ∧ computeSigningRoot x.message domain = .ok r ∧
      SignatureChecks.bls.verify builder.pubkey (bytesOfVector r) x.signature = true := by
  obtain ⟨b, domain, r, found, domainOk, rootOk, good⟩ := signed
  obtain ⟨b', found', same⟩ := builder b found
  exact ⟨b', domain, r, found', by rw [h.scheduled]; exact domainOk, rootOk, by rw [same]; exact good⟩

theorem block (x : SignedBeaconBlock Preset.mainnet f.fork) :
    checkBlockSignature true config .bls t x = checkBlockSignature true config .bls s x := by
  simp only [checkBlockSignature, ↓reduceIte]
  rw [verifyBlockSignature_congr x h.slot h.versions h.genesis h.keys]

/-- All the signatures but the one of the block. The builders can differ, so the bid is asked apart. -/
theorem body {x : SignedBeaconBlock Preset.mainnet f.fork}
    (bid : ∀ gloas, (x.message.body.signedExecutionPayloadBid gloas).message.builderIndex ≠ BUILDER_INDEX_SELF_BUILD →
      ∃ builder domain r,
        getBuilder t gloas (x.message.body.signedExecutionPayloadBid gloas).message.builderIndex = .ok builder ∧
        scheduledDomain config t DOMAIN_BEACON_BUILDER (x.message.body.signedExecutionPayloadBid gloas).message.slot = .ok domain ∧
        computeSigningRoot (x.message.body.signedExecutionPayloadBid gloas).message domain = .ok r ∧
        SignatureChecks.bls.verify builder.pubkey (bytesOfVector r) (x.message.body.signedExecutionPayloadBid gloas).signature = true)
    (signed : BodySigned config s x) : BodySigned config t x where
  randao := by
    obtain ⟨i, read, good⟩ := signed.randao
    exact ⟨i, by rw [h.proposer]; exact read, by rw [h.epoch]; exact h.signedBy good⟩
  proposerSlashings := fun x listed => h.slashing (signed.proposerSlashings x listed)
  attesterSlashings := fun x listed a one => h.signedBy (signed.attesterSlashings x listed a one)
  attestations := fun a listed counted =>
    have counted := (h.countable a).mp counted
    h.attestation counted (signed.attestations a listed counted)
  exits := fun x listed => h.exit (signed.exits x listed)
  changes := by rw [h.genesis]; exact signed.changes
  sync := by rw [h.committee, h.slot]; simpa only [h.domain] using signed.sync
  bid := bid
  payloadAttestations := fun gloas a listed => h.payloadAttestation (signed.payloadAttestations gloas a listed)

end SignerFacts

theorem BodySigned.congr {s t : BeaconState Preset.mainnet f.fork} (same : SameSigners config s t)
    {block : SignedBeaconBlock Preset.mainnet f.fork} (signed : BodySigned config s block) : BodySigned config t block :=
  same.facts.body (fun gloas other => same.facts.bid (same.builders gloas _) (signed.bid gloas other)) signed

theorem BlockSigned.congr {s t : BeaconState Preset.mainnet f.fork} (same : SameSigners config s t)
    {block : SignedBeaconBlock Preset.mainnet f.fork} (signed : BlockSigned config s block) : BlockSigned config t block where
  toBodySigned := signed.toBodySigned.congr same
  proposer := by rw [same.proposer]; exact signed.proposer
  block := by rw [same.facts.block]; exact signed.block

end LeanLh.Refines.Bulk
