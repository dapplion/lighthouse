module

public import LeanLh.Refines.Bulk.VerifierSets

/-!
# The bulk check: the condition of each set

For each kind of signature: the code builds a set that is good exactly when the condition of `BodySigned` or `BlockSigned`
holds, or it returns an error and the condition is false (`SetIff`). The theorems of the area `Signatures` have a found
validator or builder as a hypothesis. Here the other case is an error of the code.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result ControlFlow
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls EthLib.Serialization.Ssz EthLib.Serialization.Ssz.SszType
open LeanLh.StateAbs lean_entry LeanLh.Refines.Signatures
open state_processing.per_block_processing state_processing.per_block_processing.signature_sets

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- The code builds a set that is good exactly when `P` holds, or it returns an error and `P` is false. -/
def SetIff {E : Type} (run : Result (core.result.Result SignatureSet E)) (P : Prop) : Prop :=
  (∃ set, run = ok (.Ok set) ∧ (valid set = true ↔ P)) ∨ ∃ e, run = ok (.Err e) ∧ ¬ P

/-- The same for two sets. -/
def PairIff {E : Type} (run : Result (core.result.Result (SignatureSet × SignatureSet) E)) (P : Prop) : Prop :=
  (∃ one two, run = ok (.Ok (one, two)) ∧ (valid one = true ∧ valid two = true ↔ P)) ∨ ∃ e, run = ok (.Err e) ∧ ¬ P

theorem _root_.LeanLh.Refines.Signatures.SetCorr.iff {E : Type} {run : Result (core.result.Result SignatureSet E)} {b : Bool} {P : Prop}
    (h : SetCorr run b) (same : b = true ↔ P) : SetIff run P := by
  rcases h with ⟨set, run_eq, good⟩ | ⟨e, run_eq, no⟩
  · exact .inl ⟨set, run_eq, by rw [good]; exact same⟩
  · exact .inr ⟨e, run_eq, fun p => by rw [same.mpr p] at no; cases no⟩

/-! ## Headers, exits and changes -/

theorem header_sets_iff (setting : Setting spec config) (v : View f) (slashing : types.slashing.proposer_slashing.ProposerSlashing) :
    PairIff (proposer_slashing_signature_set.per_block_processing Keys v.state v.state slashing spec)
      (∃ proposer, getValidator v.abs (proposerSlashing slashing).signedHeader1.message.proposerIndex = .ok proposer ∧
        checkHeaderSignature config .bls v.abs proposer.pubkey (proposerSlashing slashing).signedHeader1 = .ok () ∧
        checkHeaderSignature config .bls v.abs proposer.pubkey (proposerSlashing slashing).signedHeader2 = .ok ()) := by
  have index : (proposerSlashing slashing).signedHeader1.message.proposerIndex =
    (header slashing.signed_header_1.message).proposerIndex := rfl
  cases found : getValidator v.abs (header slashing.signed_header_1.message).proposerIndex with
  | error e =>
    have key : v.validators.vals[(UScalar.cast .Usize slashing.signed_header_1.message.proposer_index).val]? = none := by
      rw [cast_index setting.h64]
      exact (getValidator_error_iff.mp found).1
    refine .inr ?_
    simp only [index, found, reduceCtorEq, false_and, exists_false, not_false_eq_true, and_true]
    simp only [proposer_slashing_signature_set.per_block_processing, lh, key, Option.bind_none]
    exact ⟨_, rfl⟩
  | ok proposer =>
    rw [header_sets_copy]
    obtain ⟨e1, e2, ⟨one, two, run, check1, check2⟩ | ⟨e, run, check1, check2⟩⟩ :=
      proposer_slashing_signature_set_corr setting v slashing found
    · refine .inl ⟨one, two, run, ?_⟩
      have same1 : checkHeaderSignature config .bls v.abs proposer.pubkey (proposerSlashing slashing).signedHeader1 = _ := check1
      have same2 : checkHeaderSignature config .bls v.abs proposer.pubkey (proposerSlashing slashing).signedHeader2 = _ := check2
      simp only [index, found, Except.ok.injEq, exists_eq_left', same1, same2]
      cases valid one <;> cases valid two <;> simp
    · refine .inr ⟨e, run, ?_⟩
      have same1 : checkHeaderSignature config .bls v.abs proposer.pubkey (proposerSlashing slashing).signedHeader1 = _ := check1
      simp only [index, found, Except.ok.injEq, exists_eq_left', same1]
      simp

theorem exit_set_iff (setting : Setting spec config) (v : View f) (signed : types.exit.signed_voluntary_exit.SignedVoluntaryExit) :
    SetIff (exit_signature_set.per_block_processing Keys v.state v.state signed spec)
      (∃ validator domain r, getValidator v.abs (signedVoluntaryExit signed).message.validatorIndex = .ok validator ∧
        voluntaryExitDomain config v.abs (signedVoluntaryExit signed).message.epoch = .ok domain ∧
        computeSigningRoot (signedVoluntaryExit signed).message domain = .ok r ∧
        SignatureChecks.bls.verify validator.pubkey (bytesOfVector r) (signedVoluntaryExit signed).signature = true) := by
  have index : (signedVoluntaryExit signed).message.validatorIndex = u64 signed.message.validator_index := rfl
  cases found : getValidator v.abs (u64 signed.message.validator_index) with
  | error e =>
    have key : v.validators.vals[(UScalar.cast .Usize signed.message.validator_index).val]? = none := by
      rw [cast_index setting.h64]
      exact (getValidator_error_iff.mp found).1
    refine .inr ?_
    simp only [index, found, reduceCtorEq, false_and, exists_false, not_false_eq_true, and_true]
    simp only [exit_signature_set.per_block_processing, lh, key, Option.bind_none]
    exact ⟨_, rfl⟩
  | ok validator =>
    rw [exit_set_copy]
    obtain ⟨domain, r, domained, signs, sets⟩ := exit_signature_set_corr setting v signed found
    refine sets.iff ⟨fun good => ⟨validator, domain, r, found, domained, signs, good⟩, ?_⟩
    rintro ⟨validator', domain', r', found', domained', signs', good⟩
    obtain rfl := Except.ok.inj (found.symm.trans found')
    obtain rfl := Except.ok.inj (domained.symm.trans domained')
    obtain rfl := Except.ok.inj (signs.symm.trans signs')
    exact good

theorem change_set_iff (setting : Setting spec config) (v : View f)
    (signed : types.execution.signed_bls_to_execution_change.SignedBlsToExecutionChange) :
    SetIff (bls_execution_change_signature_set v.state signed spec)
      (∃ domain r, computeDomain config DOMAIN_BLS_TO_EXECUTION_CHANGE
          (genesisValidatorsRoot := v.abs.genesisValidatorsRoot) = .ok domain ∧
        computeSigningRoot (signedBlsChange signed).message domain = .ok r ∧
        SignatureChecks.bls.verify (signedBlsChange signed).message.fromBlsPubkey (bytesOfVector r)
          (signedBlsChange signed).signature = true) := by
  obtain ⟨domain, r, domained, signs, sets⟩ := bls_execution_change_signature_set_corr setting v signed
  refine sets.iff ⟨fun good => ⟨domain, r, domained, signs, good⟩, ?_⟩
  rintro ⟨domain', r', domained', signs', good⟩
  obtain rfl := Except.ok.inj (domained.symm.trans domained')
  obtain rfl := Except.ok.inj (signs.symm.trans signs')
  exact good

/-! ## The proposer -/

theorem randao_set_iff (setting : Setting spec config) (v : View f) (block : MessageOf f) (i : U64)
    (slot : block.abs.slot = v.abs.slot) (drawn : getBeaconProposerIndex v.abs = .ok (u64 i)) :
    SetIff (randao_signature_set.per_block_processing Keys v.state v.state block.ref (some i) spec)
      (∃ i, getBeaconProposerIndex v.abs = .ok i ∧
        SignedBy config v.abs DOMAIN_RANDAO none [i] (getCurrentEpoch v.abs) block.body.abs.randaoReveal) := by
  cases found : getValidator v.abs (u64 i) with
  | error e =>
    have key : v.validators.vals[(UScalar.cast .Usize i).val]? = none := by
      rw [cast_index setting.h64]
      exact (getValidator_error_iff.mp found).1
    refine .inr ?_
    obtain ⟨domain, -, run⟩ := get_domain_ok (config := config) (kind := .Randao) rfl setting.fits.domain_randao v
      (toU64 (computeEpochAtSlot Preset.mainnet (u64 (blockSlot block))))
    obtain ⟨r, -, run'⟩ := signing_root_ok
      types.core.slot_epoch.Epoch.Insts.TypesCoreSigning_dataSignedRoot
      (x := toU64 (computeEpochAtSlot Preset.mainnet (u64 (blockSlot block))))
      (SszType.AlwaysSized.sized (u64 (toU64 (computeEpochAtSlot Preset.mainnet (u64 (blockSlot block)))))) domain rfl
    have code : ∃ e, randao_signature_set.per_block_processing Keys v.state v.state block.ref (some i) spec = ok (.Err e) := by
      simp only [randao_signature_set.per_block_processing, lh, run, run', key, Option.bind_none]
      exact ⟨_, rfl⟩
    obtain ⟨e', code⟩ := code
    refine ⟨e', code, ?_⟩
    rintro ⟨j, drawn', keys, -, -, looked, -⟩
    obtain rfl := Except.ok.inj (drawn.symm.trans drawn')
    simp only [List.mapM_cons, found] at looked
    cases looked
  | ok proposer =>
    rw [randao_set_copy]
    obtain ⟨domain, r, domained, signs, sets⟩ := randao_signature_set_corr setting v block i slot found
    have keys : [u64 i].mapM (fun i => (·.pubkey) <$> getValidator v.abs i) = .ok [proposer.pubkey] := by
      simp only [List.mapM_cons, List.mapM_nil, found]
      rfl
    have one (m : ByteArray) (s : BLSSignature) : SignatureChecks.bls.fastAggregateVerify [proposer.pubkey].toArray m s =
      SignatureChecks.bls.verify proposer.pubkey m s := fastAggregateVerify_single _ _ _
    refine sets.iff ⟨fun good => ⟨u64 i, drawn, _, domain, r, keys, domained, signs, by rw [one]; exact good⟩, ?_⟩
    rintro ⟨j, drawn', keys', domain', r', looked, domained', signs', good⟩
    obtain rfl := Except.ok.inj (drawn.symm.trans drawn')
    obtain rfl := Except.ok.inj (keys.symm.trans looked)
    obtain rfl := Except.ok.inj (domained.symm.trans domained')
    obtain rfl := Except.ok.inj (signs.symm.trans signs')
    rwa [one] at good

/-- The signature of the block. The code also compares the proposer that the block names with the one of the slot. -/
theorem proposal_set_iff (setting : Setting spec config) (v : View f) (block : BlockOf f) (known : B256) (i : U64)
    (slot : block.message.abs.slot = v.abs.slot) (rooted : treeRoot block.message.abs = ok known)
    (schedule : config.consensusForkAtEpoch (getCurrentEpoch v.abs) = f.fork) (drawn : getBeaconProposerIndex v.abs = .ok (u64 i)) :
    SetIff (block_proposal_signature_set.per_block_processing Keys v.state v.state block.signed (some known) (some i) spec)
      (getBeaconProposerIndex v.abs = .ok block.abs.message.proposerIndex ∧
        checkBlockSignature true config .bls v.abs block.abs = .ok ()) := by
  rw [signed_abs_message]
  by_cases named : i = blockProposer block.message
  swap
  · have code : ∃ e, block_proposal_signature_set.per_block_processing Keys v.state v.state block.signed (some known) (some i) spec =
        ok (.Err e) := by
      have other : (i != blockProposer block.message) = true := bne_iff_ne.mpr named
      simp only [block_proposal_signature_set.per_block_processing, lh, other, ↓reduceIte]
      exact ⟨_, rfl⟩
    obtain ⟨e, code⟩ := code
    refine .inr ⟨e, code, fun ⟨same, _⟩ => named ?_⟩
    rw [drawn, block_abs_proposer] at same
    exact u64_injective (Except.ok.inj same)
  subst named
  rw [← block_abs_proposer] at drawn
  rw [proposal_set_copy]
  cases found : getValidator v.abs block.message.abs.proposerIndex with
  | error fault =>
    obtain ⟨e, code⟩ := block_proposal_signature_set_unknown setting v block known slot schedule found
    refine .inr ⟨e, code, fun ⟨_, good⟩ => ?_⟩
    simp only [checkBlockSignature, ↓reduceIte, verifyBlockSignature, signed_abs_message, found, liftAccessor, Except.mapError,
      Bind.bind, Except.bind] at good
    cases good
  | ok p =>
    obtain ⟨domain, r, domained, signs, sets⟩ := block_proposal_signature_set_corr setting v block known slot rooted schedule found
    have equation : verifyBlockSignature config .bls v.abs block.abs =
        .ok (SignatureChecks.bls.verify p.pubkey (bytesOfVector r) block.abs.signature) := by
      simp only [verifyBlockSignature, signed_abs_message, found, domained, signs, liftAccessor, liftSsz, Except.mapError,
        Bind.bind, Except.bind]
      rfl
    refine sets.iff ?_
    simp only [drawn, true_and, checkBlockSignature, ↓reduceIte, equation, ensure, Bind.bind, Except.bind]
    split <;> simp_all

end LeanLh.Refines.Bulk
