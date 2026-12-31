module

public import LeanLh.Refines.Withdrawals.Eth1
public import LeanLh.Refines.Selection.ProposerIndex
public import LeanLh.Refines.Signatures.Proposal
public import LeanLh.Refines.Committees.Mixes
public import LeanLh.Spec.Randao

/-!
# The RANDAO reveal of a block

`process_randao` checks that the proposer signed the epoch, and mixes the hash of the reveal into the mix of the
epoch. The spec does the same in two parts: `randaoRevealChecked` and `randaoMixed`.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs LeanLh.Spec lean_entry
open Withdrawals Signatures
open state_processing.per_block_processing state_processing.per_block_processing.signature_sets

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

namespace Withdrawals

/-- The write of the mix, in the code and in the spec. -/
theorem randao_mixed_ok (setting : Setting spec config) (v : View f) (caches : CachesOk v) (body : BodyOf f) :
    ∃ mix, types.state.beacon_state.BeaconState.update_randao_mix v.state v.currentEpoch (reveal body) =
        ok (.Ok (), (v.withMix v.currentEpoch.val mix).state) ∧
      randaoMixed v.abs body.abs = .ok (v.withMix v.currentEpoch.val mix).abs ∧
      CachesOk (v.withMix v.currentEpoch.val mix) := by
  have here : u64 v.currentEpoch = getCurrentEpoch v.abs := by
    simp only [View.currentEpoch, u64_toU64]
  have place : v.currentEpoch.val = (getCurrentEpoch v.abs).toNat := by rw [← here, u64_toNat]
  obtain ⟨old, mix, run, read, value⟩ := update_randao_mix_ok setting v v.currentEpoch (reveal body) (by omega) (by omega)
  refine ⟨mix, run, ?_, caches.with_mix _ mix (by omega) (by omega)⟩
  obtain ⟨written, whole⟩ := withMix_abs v (getCurrentEpoch v.abs) mix
  rw [here] at read
  have same : body.abs.randaoReveal = pointSignature (reveal body) := block_abs_reveal body
  simp only [randaoMixed, read, liftAccessor, Except.mapError, Bind.bind, Except.bind, same, ← value, written]
  rw [place, whole]
  rfl

/-- The proposer and the epoch of the context do not depend on the mixes. -/
theorem context_with_mixes {v : View f} {ctxt : state_processing.consensus_context.ConsensusContext}
    (context : ContextOk v ctxt) (mixes) : ContextOk { v with randao_mixes := mixes } ctxt := by
  have same : getBeaconProposerIndex { v with randao_mixes := mixes }.abs = getBeaconProposerIndex v.abs := by
    have fulu : Fork.fusaka ≤ f.fork := by cases f <;> decide
    simp only [getBeaconProposerIndex, fulu, ↓reduceDIte]
    cases f <;> rfl
  refine ⟨context.slot, ?_, ?_, fun i cached => same.trans (context.proposer i cached)⟩
  · cases f <;> exact context.current
  · cases f <;> exact context.previous

/-- Without the proposer in the registry there is no key, so the code returns an error. -/
theorem randao_signature_set_unknown (setting : Setting spec config) (v : View f) (block : MessageOf f) (i : U64)
    {fault : AccessorError} (slot : block.abs.slot = v.abs.slot) (missing : getValidator v.abs (u64 i) = .error fault) :
    ∃ e, randao_signature_set
        process_randao.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
        v.state v.state block.ref (some i) spec = ok (.Err e) := by
  have now : computeEpochAtSlot Preset.mainnet (u64 (blockSlot block)) = getCurrentEpoch v.abs := by
    rw [← block_abs_slot, slot]; rfl
  obtain ⟨domain, -, run⟩ := get_domain_ok (config := config) (kind := .Randao) rfl setting.fits.domain_randao v
    (toU64 (getCurrentEpoch v.abs))
  obtain ⟨r, -, run'⟩ := signing_root_ok
    types.core.slot_epoch.Epoch.Insts.TypesCoreSigning_dataSignedRoot (x := toU64 (getCurrentEpoch v.abs)) (a := getCurrentEpoch v.abs)
    (SszType.AlwaysSized.sized _) domain (by
      show treeRoot (u64 (toU64 (getCurrentEpoch v.abs))) = _
      rw [u64_toU64])
  have key : v.validators.vals[(UScalar.cast .Usize i).val]? = none := by
    rw [cast_index setting.h64]
    exact (getValidator_error_iff.mp missing).1
  simp only [randao_signature_set, lh, now, run, run', key, Option.bind_none,
    process_randao.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey.call]
  exact ⟨_, rfl⟩

end Withdrawals

theorem process_randao_corr (setting : Setting spec config) (v : View f) (caches : CachesOk v) (block : MessageOf f)
    (slot : block.abs.slot = v.abs.slot) (ctxt : state_processing.consensus_context.ConsensusContext)
    (context : ContextOk v ctxt) :
    BlockStepCorr (state_processing.per_block_processing.process_randao v.state block.ref .True ctxt spec)
      (processRandao config .bls v.abs block.body.abs)
      (fun _ w ctxt' => (∃ mixes, w = { v with randao_mixes := mixes }) ∧ CachesOk w ∧
        (∃ i, ctxt' = { ctxt with proposer_index := i }) ∧ ContextOk w ctxt') := by
  obtain ⟨i, read, spec_i, context'⟩ := get_proposer_index_ok setting v ctxt context
  have checked : VerifySignatures.is_true .True = ok true := by
    simp [VerifySignatures.is_true, VerifySignatures.Insts.CoreCmpPartialEqVerifySignatures.eq]
  rw [processRandao_split]
  cases found : getValidator v.abs (u64 i) with
  | error fault =>
    obtain ⟨e, unknown⟩ := randao_signature_set_unknown setting v block i slot found
    have rejects : randaoRevealChecked config .bls v.abs block.body.abs = .error (.accessor fault) := by
      simp only [randaoRevealChecked, spec_i, found, liftAccessor, Except.mapError, Bind.bind, Except.bind]
    rw [rejects]
    simp only [state_processing.per_block_processing.process_randao, checked, read, unknown, lh, ↓reduceIte, 
      BlockProcessingError.From_state_processing_per_block_processing_signature_sets_Error.BlockProcessingError.From_state_processing_per_block_processing_signature_sets_Error.from]
    exact .stop ⟨_, rfl⟩
  | ok proposer =>
    obtain ⟨domain, r, domained, signs, sets⟩ := randao_signature_set_corr setting v block i slot found
    have equation : randaoRevealChecked config .bls v.abs block.body.abs =
        ensure (SignatureChecks.bls.verify proposer.pubkey (bytesOfVector r) block.body.abs.randaoReveal = true)
          (.invalidRandaoReveal (u64 i) (getCurrentEpoch v.abs)) := by
      simp only [randaoRevealChecked, spec_i, found, domained, signs, liftAccessor, liftSsz, Except.mapError, Bind.bind,
        Except.bind]
    rw [equation]
    rcases sets.cases with ⟨set, code, holds, same⟩ | ⟨set, code, holds, same⟩ | ⟨e, code, same⟩
    · obtain ⟨mix, run, mixed, kept⟩ := randao_mixed_ok setting v caches block.body
      have reads : types.block.beacon_block_body.BeaconBlockBodyRef.randao_reveal block.body.ref = ok (reveal block.body) := by
        cases f <;> rfl
      have bodies : types.block.beacon_block.BeaconBlockRef.body block.ref = ok block.body.ref := by cases f <;> rfl
      simp only [state_processing.per_block_processing.process_randao, checked, read, code, holds, lh, ↓reduceIte, same,
        ensure, bodies, reads, run, mixed]
      exact .both ⟨(), v.withMix v.currentEpoch.val mix, _, rfl, rfl, ⟨_, rfl⟩, kept, ⟨_, rfl⟩, context_with_mixes context' _⟩
    · simp only [state_processing.per_block_processing.process_randao, checked, read, code, holds, lh, ↓reduceIte, same,
        ensure, Bool.false_eq_true]
      exact .stop ⟨_, rfl⟩
    · simp only [state_processing.per_block_processing.process_randao, checked, read, code, lh, ↓reduceIte, same,
        ensure, 
      BlockProcessingError.From_state_processing_per_block_processing_signature_sets_Error.BlockProcessingError.From_state_processing_per_block_processing_signature_sets_Error.from, Bool.false_eq_true]
      exact .stop ⟨_, rfl⟩

/-- Without the check of the signature, the code does what the spec does with checks that accept every signature.

`found`: the header was checked before, so the proposer is in the registry. -/
theorem process_randao_unverified_corr (setting : Setting spec config) (v : View f) (caches : CachesOk v)
    (block : MessageOf f) (ctxt : state_processing.consensus_context.ConsensusContext) (context : ContextOk v ctxt)
    (checks : SignatureChecks) (accepts : ∀ key message signature, checks.verify key message signature = true)
    (found : ∃ i proposer, getBeaconProposerIndex v.abs = .ok i ∧ getValidator v.abs i = .ok proposer) :
    BlockStepCorr (state_processing.per_block_processing.process_randao v.state block.ref .False ctxt spec)
      (processRandao config checks v.abs block.body.abs)
      (fun _ w ctxt' => (∃ mixes, w = { v with randao_mixes := mixes }) ∧ CachesOk w ∧ ctxt' = ctxt ∧
        ContextOk w ctxt') := by
  obtain ⟨i, proposer, drawn, member⟩ := found
  have skipped : VerifySignatures.is_true .False = ok false := by
    simp [VerifySignatures.is_true, VerifySignatures.Insts.CoreCmpPartialEqVerifySignatures.eq,
      VerifySignatures.read_discriminant]
  obtain ⟨domain, domained⟩ := getDomain_total config v.abs DOMAIN_RANDAO none
  obtain ⟨r, signs⟩ := computeSigningRoot_total (getCurrentEpoch v.abs) (SszType.AlwaysSized.sized _) domain
  have accepted : randaoRevealChecked config checks v.abs block.body.abs = .ok () := by
    simp only [randaoRevealChecked, drawn, member, domained, signs, liftAccessor, liftSsz, Except.mapError, Bind.bind,
      Except.bind, accepts, ensure, ↓reduceIte]
  obtain ⟨mix, run, mixed, kept⟩ := randao_mixed_ok setting v caches block.body
  rw [processRandao_split, accepted]
  simp only [state_processing.per_block_processing.process_randao, skipped, lh, Bool.false_eq_true, ↓reduceIte, run, mixed]
  exact .both ⟨(), v.withMix v.currentEpoch.val mix, _, rfl, rfl, ⟨_, rfl⟩, kept, rfl, context_with_mixes context _⟩

end LeanLh.Refines
