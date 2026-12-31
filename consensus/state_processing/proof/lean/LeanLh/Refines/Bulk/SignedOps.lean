module

public import LeanLh.Refines.Bulk.SignedParent
public import LeanLh.Spec.AttestationSpec
public import LeanLh.Refines.Signatures.Bls

/-!
# The signatures of the operations of a block, all on the state before them

`operationsSigned`: when the operations of a block pass, each signature that they check is good on the first state. Each
operation finds the state that the ones before it leave, and `SignerStep` takes the signature back.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls EthLib.Serialization.Ssz
open LeanLh.Spec lean_entry

variable {f : Live} {config : Config}

/-- Each item of a list of steps passes on some state with the same signers as the first one. -/
theorem fold_each {fork : Base.Fork} {α ε : Type}
    {step : BeaconState Preset.mainnet fork → α → Except ε (BeaconState Preset.mainnet fork)}
    (each : ∀ s x t, step s x = .ok t → SignerStep s t) :
    ∀ {items : List α} {s t : BeaconState Preset.mainnet fork}, items.foldlM step s = .ok t →
      ∀ x ∈ items, ∃ m m', SignerStep s m ∧ step m x = .ok m'
  | [], _, _, _, _, listed => by cases listed
  | y :: rest, s, t, ran, x, listed => by
    rw [List.foldlM_cons, bind_ok_iff] at ran
    obtain ⟨m, first, ran⟩ := ran
    rcases List.mem_cons.mp listed with rfl | listed
    · exact ⟨s, m, .refl s, first⟩
    · obtain ⟨n, n', kept, passed⟩ := fold_each each ran x listed
      exact ⟨n, n', (each _ _ _ first).trans kept, passed⟩

/-! ## The aggregate signatures -/

theorem keys_of_lifted {fork : Base.Fork} {s : BeaconState Preset.mainnet fork} : ∀ {indices : List ValidatorIndex} {keys : List BLSPubkey},
    indices.mapM (fun i => do return (← liftAccessor (getValidator s i)).pubkey) = .ok keys →
      indices.mapM (fun i => (·.pubkey) <$> getValidator s i) = .ok keys
  | [], _, read => by simpa [List.mapM_nil, pure, Except.pure] using read
  | i :: rest, keys, read => by
    simp only [List.mapM_cons, bind_ok_iff, Consensus.liftAccessor_ok, pure, Except.pure, Except.ok.injEq] at read ⊢
    obtain ⟨key, ⟨v, found, rfl⟩, others, readRest, rfl⟩ := read
    exact ⟨v.pubkey, by rw [found]; rfl, others, keys_of_lifted readRest, rfl⟩

variable {s m : BeaconState Preset.mainnet f.fork}

theorem signedBy_of_run {α : Type} [SszType α] {kind : DomainType} {epoch : Epoch} {indices : List ValidatorIndex} {object : α}
    {signature : BLSSignature}
    (ran : (do
      let keys ← indices.toArray.mapM fun i => do return (← liftAccessor (getValidator s i)).pubkey
      let domain ← liftAccessor (getDomain config s kind (some epoch))
      let r ← liftSsz (computeSigningRoot object domain)
      return SignatureChecks.bls.fastAggregateVerify keys (bytesOfVector r) signature : Except TransitionError Bool) = .ok true) :
    SignedBy config s kind (some epoch) indices object signature := by
  obtain ⟨keys, read, ran⟩ := bind_ok_iff.mp ran
  simp only [bind_ok_iff, Consensus.liftAccessor_ok, liftSsz_ok, pure, Except.pure, Except.ok.injEq] at ran
  obtain ⟨domain, domainOk, r, rootOk, good⟩ := ran
  rw [Array.mapM_eq_mapM_toList] at read
  rcases listed : indices.toArray.toList.mapM fun i => do return (← liftAccessor (getValidator s i)).pubkey with e | l
  · rw [listed] at read
    cases read
  · rw [listed] at read
    cases read
    exact ⟨l, domain, r, keys_of_lifted (by simpa using listed), domainOk, rootOk, good⟩

theorem signedBy_of_indexed {a : IndexedAttestation Preset.mainnet f.fork}
    (valid : isValidIndexedAttestation config .bls s a = .ok true) :
    SignedBy config s DOMAIN_BEACON_ATTESTER (some a.data.target.epoch) a.attestingIndices.data.toList a.data a.signature := by
  unfold isValidIndexedAttestation at valid
  simp only at valid
  split at valid
  · cases valid
  · exact signedBy_of_run valid

/-- Before Gloas the type has the limit, from Gloas the check does. -/
theorem few_of_indexed {a : IndexedAttestation Preset.mainnet f.fork}
    (valid : isValidIndexedAttestation config .bls s a = .ok true) :
    a.attestingIndices.data.toList.length ≤ maxAttesters Preset.mainnet f.fork := by
  by_cases gloas : .glamsterdam ≤ f.fork
  · unfold isValidIndexedAttestation at valid
    simp only at valid
    split at valid
    · cases valid
    · rename_i good
      exact Nat.le_of_not_lt fun more => good (.inr (.inr ⟨gloas, more⟩))
  · simpa using a.attestingIndices.bound (Nat.lt_of_not_le gloas)

theorem signedBy_of_payloadIndexed {a : IndexedPayloadAttestation Preset.mainnet}
    (valid : isValidIndexedPayloadAttestation config .bls s a = .ok true) :
    SignedBy config s DOMAIN_PTC_ATTESTER (some (computeEpochAtSlot Preset.mainnet a.data.slot)) a.attestingIndices.data.toList
      a.data a.signature := by
  unfold isValidIndexedPayloadAttestation at valid
  simp only at valid
  split at valid
  · cases valid
  · exact signedBy_of_run valid

/-! ## The operations -/

/-- The clauses of `BodySigned` for the operations, and that each attestation is `Countable`. -/
structure OperationsSigned (config : Config) (s : BeaconState Preset.mainnet f.fork)
    (body : BeaconBlockBody Preset.mainnet f.fork) : Prop where
  proposerSlashings : ∀ x ∈ body.proposerSlashings.data.toList, ∃ proposer,
    getValidator s x.signedHeader1.message.proposerIndex = .ok proposer ∧
    checkHeaderSignature config .bls s proposer.pubkey x.signedHeader1 = .ok () ∧
    checkHeaderSignature config .bls s proposer.pubkey x.signedHeader2 = .ok ()
  attesterSlashings : ∀ x ∈ body.attesterSlashings.data.toList, ∀ a ∈ [x.attestation1, x.attestation2],
    SignedBy config s DOMAIN_BEACON_ATTESTER (some a.data.target.epoch) a.attestingIndices.data.toList a.data a.signature
  countable : ∀ a ∈ body.attestations.data.toList, Countable s a
  attestations : ∀ a ∈ body.attestations.data.toList, ∃ indexed, getIndexedAttestation s a = .ok indexed ∧
    indexed.attestingIndices.data.toList.length ≤ maxAttesters Preset.mainnet f.fork ∧
    SignedBy config s DOMAIN_BEACON_ATTESTER (some indexed.data.target.epoch) indexed.attestingIndices.data.toList
      indexed.data indexed.signature
  exits : ∀ e ∈ body.voluntaryExits.data.toList, ∃ validator domain r,
    getValidator s e.message.validatorIndex = .ok validator ∧
    voluntaryExitDomain config s e.message.epoch = .ok domain ∧
    computeSigningRoot e.message domain = .ok r ∧
    SignatureChecks.bls.verify validator.pubkey (bytesOfVector r) e.signature = true
  changes : ∀ capella, ∀ c ∈ (body.blsToExecutionChanges capella).data.toList, ∃ domain r,
    computeDomain config DOMAIN_BLS_TO_EXECUTION_CHANGE (genesisValidatorsRoot := s.genesisValidatorsRoot) = .ok domain ∧
    computeSigningRoot c.message domain = .ok r ∧
    SignatureChecks.bls.verify c.message.fromBlsPubkey (bytesOfVector r) c.signature = true
  payloadAttestations : ∀ gloas, ∀ a ∈ (body.payloadAttestations gloas).data.toList, ∃ indexed keys domain r,
    getIndexedPayloadAttestation config s gloas a = .ok indexed ∧
    indexed.attestingIndices.data.toList.mapM (fun i => (·.pubkey) <$> getValidator s i) = .ok keys ∧
    scheduledDomain config s DOMAIN_PTC_ATTESTER indexed.data.slot = .ok domain ∧
    computeSigningRoot indexed.data domain = .ok r ∧
    SignatureChecks.bls.fastAggregateVerify keys.toArray (bytesOfVector r) indexed.signature = true

section Folds

variable {t u : BeaconState Preset.mainnet f.fork} {parentSlot : Consensus.Slot} (step : SignerStep s t)
include step

/-- What an item says on the state that it finds is true on `s` too. -/
theorem fold_back {α : Type} {run : BeaconState Preset.mainnet f.fork → α → Except TransitionError (BeaconState Preset.mainnet f.fork)}
    (each : ∀ s x t, run s x = .ok t → SignerStep s t) {items : List α} (ran : items.foldlM run t = .ok u) {Says : α → Prop}
    (holds : ∀ x m m', SignerFields s m → run m x = .ok m' → Says x) : ∀ x ∈ items, Says x := by
  intro x listed
  obtain ⟨m, m', kept, passed⟩ := fold_each each ran x listed
  exact holds x m m' (step.trans kept).toSignerFields passed

theorem slashings_back {items : List ProposerSlashing} (ran : items.foldlM (processProposerSlashing config .bls) t = .ok u) :
    ∀ x ∈ items, ∃ proposer, getValidator s x.signedHeader1.message.proposerIndex = .ok proposer ∧
      checkHeaderSignature config .bls s proposer.pubkey x.signedHeader1 = .ok () ∧
      checkHeaderSignature config .bls s proposer.pubkey x.signedHeader2 = .ok () :=
  fold_back step (fun _ _ _ ok => signerStep_processProposerSlashing ok) ran fun _ _ _ fields passed => by
    have back := fields.symm.facts (config := config)
    obtain ⟨run, -⟩ := processProposerSlashing_steps passed
    exact back.slashing ⟨run.proposer, run.proposerOk, run.firstSigned, run.secondSigned⟩

theorem attesterSlashings_back {items : List (AttesterSlashing Preset.mainnet f.fork)}
    (ran : items.foldlM (processAttesterSlashing config .bls) t = .ok u) :
    ∀ x ∈ items, ∀ a ∈ [x.attestation1, x.attestation2],
      SignedBy config s DOMAIN_BEACON_ATTESTER (some a.data.target.epoch) a.attestingIndices.data.toList a.data a.signature :=
  fold_back step (fun _ _ _ ok => signerStep_processAttesterSlashing ok) ran fun _ _ _ fields passed a one => by
    have back := fields.symm.facts (config := config)
    obtain ⟨-, first, second⟩ := processAttesterSlashing_checks passed
    rcases List.mem_cons.mp one with rfl | one
    · exact back.signedBy (signedBy_of_indexed first)
    · cases List.mem_singleton.mp one
      exact back.signedBy (signedBy_of_indexed second)

theorem attestations_back {items : List (Attestation Preset.mainnet f.fork)}
    (ran : items.foldlM (processAttestation config .bls · parentSlot ·) t = .ok u) :
    ∀ a ∈ items, Countable s a ∧ ∃ indexed, getIndexedAttestation s a = .ok indexed ∧
      indexed.attestingIndices.data.toList.length ≤ maxAttesters Preset.mainnet f.fork ∧
      SignedBy config s DOMAIN_BEACON_ATTESTER (some indexed.data.target.epoch) indexed.attestingIndices.data.toList
        indexed.data indexed.signature :=
  fold_back step (fun _ _ _ ok => signerStep_processAttestation f.altair ok) ran fun _ _ _ fields passed => by
    have back := fields.symm.facts (config := config)
    obtain ⟨target, same, -, committees, -, indexed, read, valid⟩ := processAttestation_inv config .bls _ _ f.altair _ _ passed
    have counted : Countable _ _ := ⟨target, same, committees⟩
    exact ⟨(back.countable _).mpr counted, back.attestation counted ⟨indexed, read, few_of_indexed valid, signedBy_of_indexed valid⟩⟩

theorem exits_back {items : List SignedVoluntaryExit} (ran : items.foldlM (processVoluntaryExit config .bls) t = .ok u) :
    ∀ x ∈ items, ∃ validator domain r, getValidator s x.message.validatorIndex = .ok validator ∧
      voluntaryExitDomain config s x.message.epoch = .ok domain ∧ computeSigningRoot x.message domain = .ok r ∧
      SignatureChecks.bls.verify validator.pubkey (bytesOfVector r) x.signature = true :=
  fold_back step (fun _ _ _ ok => signerStep_processVoluntaryExit ok) ran fun _ _ _ fields passed => by
    have back := fields.symm.facts (config := config)
    obtain ⟨validator, found, -, -, -, -, -, domain, r, domainOk, rootOk, good⟩ := processVoluntaryExit_checks passed
    exact back.exit ⟨validator, domain, r, found, domainOk, rootOk, good⟩

theorem changes_back {items : List SignedBLSToExecutionChange}
    (ran : items.foldlM (processBlsToExecutionChange config .bls) t = .ok u) :
    ∀ c ∈ items, ∃ domain r,
      computeDomain config DOMAIN_BLS_TO_EXECUTION_CHANGE (genesisValidatorsRoot := s.genesisValidatorsRoot) = .ok domain ∧
      computeSigningRoot c.message domain = .ok r ∧
      SignatureChecks.bls.verify c.message.fromBlsPubkey (bytesOfVector r) c.signature = true :=
  fold_back step (fun _ _ _ ok => signerStep_processBlsToExecutionChange ok) ran fun _ _ _ fields passed => by
    have back := fields.symm.facts (config := config)
    obtain ⟨run, -⟩ := processBlsToExecutionChange_ok passed
    exact ⟨run.domain, run.signingRoot, by rw [back.genesis]; exact run.domainOk, run.signingRootOk, run.verified⟩

/-- The vote is for the slot before, so the version of the state is the one of the schedule. -/
theorem payloadAttestations_back (versionsOk : Signatures.VersionsOk config s) {gloas : .glamsterdam ≤ f.fork}
    {items : List (PayloadAttestation Preset.mainnet)}
    (ran : items.foldlM (processPayloadAttestation config .bls · gloas ·) t = .ok u) :
    ∀ a ∈ items, ∃ indexed keys domain r, getIndexedPayloadAttestation config s gloas a = .ok indexed ∧
      indexed.attestingIndices.data.toList.mapM (fun i => (·.pubkey) <$> getValidator s i) = .ok keys ∧
      scheduledDomain config s DOMAIN_PTC_ATTESTER indexed.data.slot = .ok domain ∧
      computeSigningRoot indexed.data domain = .ok r ∧
      SignatureChecks.bls.fastAggregateVerify keys.toArray (bytesOfVector r) indexed.signature = true :=
  fold_back step (fun _ _ _ ok => signerStep_processPayloadAttestation ok) ran fun a m _ fields passed => by
    have back := fields.symm.facts (config := config)
    simp only [processPayloadAttestation, bind_ok_iff, ensure_ok_iff, Consensus.liftAccessor_ok] at passed
    obtain ⟨_, _, _, next, indexed, read, valid, checked, _, good, _⟩ := passed
    subst good
    obtain ⟨keys, domain, r, keysOk, domainOk, rootOk, good⟩ := signedBy_of_payloadIndexed checked
    have data : indexed.data = a.data := by
      obtain ⟨_, _, made⟩ := bind_ok_iff.mp read
      cases made
      rfl
    have now := getCurrentEpoch_toNat m
    have before := Consensus.getPreviousEpoch_toNat m
    have epoch : (computeEpochAtSlot Preset.mainnet indexed.data.slot).toNat = indexed.data.slot.toNat / 32 := by
      simp only [computeEpochAtSlot, UInt64.toNat_div]
      rfl
    have length : Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 := rfl
    rw [length] at now
    rw [← data] at next
    rw [← scheduledDomain_eq ((fields.facts (config := config)).versionsOk versionsOk)
      (by rw [UInt64.le_iff_toNat_le]; omega) (by rw [UInt64.le_iff_toNat_le]; omega)] at domainOk
    exact back.payloadAttestation ⟨indexed, keys, domain, r, read, keysOk, domainOk, rootOk, good⟩

end Folds

theorem operationsSigned (versionsOk : Signatures.VersionsOk config s) {t : BeaconState Preset.mainnet f.fork}
    {body : BeaconBlockBody Preset.mainnet f.fork} {parentSlot : Consensus.Slot}
    (ran : processOperations config .bls s body parentSlot = .ok t) : OperationsSigned config s body := by
  have capella : Fork.shapella ≤ f.fork := Nat.le_trans (by decide) (fulu_le f)
  by_cases gloas : .glamsterdam ≤ f.fork
  · obtain ⟨run, -⟩ := processOperations_steps_of_gloas gloas ran
    have one : SignerStep s _ := .foldlM (fun _ _ _ ok => signerStep_processProposerSlashing ok) run.proposerSlashedOk
    have two := one.trans (.foldlM (fun _ _ _ ok => signerStep_processAttesterSlashing ok) run.attesterSlashedOk)
    have three := two.trans (.foldlM (fun _ _ _ ok => signerStep_processAttestation f.altair ok) run.attestedOk)
    have four := three.trans (.foldlM (fun _ _ _ ok => signerStep_processVoluntaryExit ok) run.exitedOk)
    have five := four.trans (.foldlM (fun _ _ _ ok => signerStep_processBlsToExecutionChange ok) run.changedOk)
    have votes := attestations_back two run.attestedOk
    exact ⟨slashings_back (.refl s) run.proposerSlashedOk, attesterSlashings_back one run.attesterSlashedOk,
      fun a listed => (votes a listed).1, fun a listed => (votes a listed).2, exits_back three run.exitedOk,
      fun _ => changes_back four run.changedOk, fun _ => payloadAttestations_back five versionsOk run.payloadAttestedOk⟩
  · have none := deposits_empty (before := Nat.lt_trans (Nat.lt_of_not_le gloas) (by decide)) ran
    simp only [processOperations, gloas, ↓reduceDIte, none, f.electra, processBlsToExecutionChanges, capella, bind_ok_iff,
      ← Array.foldlM_toList, List.foldlM_nil, pure, Except.pure, Except.ok.injEq, exists_eq_left'] at ran
    obtain ⟨_, -, _, -, _, proposers, _, attesters, _, attested, _, exits, _, changes, -⟩ := ran
    have one : SignerStep s _ := .foldlM (fun _ _ _ ok => signerStep_processProposerSlashing ok) proposers
    have two := one.trans (.foldlM (fun _ _ _ ok => signerStep_processAttesterSlashing ok) attesters)
    have three := two.trans (.foldlM (fun _ _ _ ok => signerStep_processAttestation f.altair ok) attested)
    have four := three.trans (.foldlM (fun _ _ _ ok => signerStep_processVoluntaryExit ok) exits)
    have votes := attestations_back two attested
    exact ⟨slashings_back (.refl s) proposers, attesterSlashings_back one attesters,
      fun a listed => (votes a listed).1, fun a listed => (votes a listed).2, exits_back three exits,
      fun _ => changes_back four changes, fun late => absurd late gloas⟩

end LeanLh.Refines.Bulk
