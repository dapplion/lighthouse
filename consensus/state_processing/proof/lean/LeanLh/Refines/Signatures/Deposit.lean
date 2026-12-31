module

public import LeanLh.Refines.Signatures.Sets
public import EthLib.Consensus.Transition.BuilderRequests

/-!
# The signature of a deposit

The code decodes the key and the signature first. Where one does not decode, the spec rejects too.
-/

@[expose] public section

namespace LeanLh.Refines.Signatures

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry

open state_processing.per_block_processing state_processing.per_block_processing.signature_sets

variable {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-- No key verifies a signature that does not decode. -/
theorem verify_badSignature {s : BLSSignature} {e : BlsError} (h : G2.uncompress s = .error e) (key : BLSPubkey)
    (m : ByteArray) : SignatureChecks.bls.verify key m s = false := by
  show Signatures.coreVerify _ _ _ _ = false
  unfold Signatures.coreVerify
  rw [exactBytes?_bytesOfVector]
  dsimp only
  rw [h]

/-- The bytes of a signature decode to the same bytes, or no key verifies them. -/
theorem signature_decompress (a b) (s : bls.generic_signature_bytes.GenericSignatureBytes PublicKey PointSignature) :
    bls.generic_signature_bytes.GenericSignatureBytes.decompress a b s = ok (.Ok ⟨s.bytes⟩) ∨
      (∃ e, bls.generic_signature_bytes.GenericSignatureBytes.decompress a b s = ok (.Err e)) ∧
        ∀ key m, SignatureChecks.bls.verify key m (bytes s.bytes) = false := by
  unfold bls.generic_signature_bytes.GenericSignatureBytes.decompress
  cases read : G2.uncompress (bytes s.bytes) with
  | ok point => exact .inl rfl
  | error e => exact .inr ⟨⟨_, rfl⟩, verify_badSignature read⟩

/-- The message of a deposit, and what the spec returns for it. -/
theorem deposit_message_ok {kind : types.core.chain_spec.Domain} {constant : U32} {domainType : DomainType}
    (setting : Setting spec config) (is : types.core.chain_spec.ChainSpec.get_domain_constant spec kind = ok constant)
    (le : ByteOrder.toLE 4 constant.val = domainType) (m : types.deposit.deposit_message.DepositMessage) (s : BLSSignature) :
    ∃ domain r, types.core.chain_spec.ChainSpec.compute_domain spec kind spec.genesis_fork_version
        (Aeneas.Std.Array.repeat 32#usize 0#u8) = ok domain ∧
      types.core.signing_data.SignedRoot.signing_root
        types.deposit.deposit_message.DepositMessage.Insts.TypesCoreSigning_dataSignedRoot m domain = ok (toRoot r) ∧
      isValidDepositMessageSignature config .bls domainType (depositMessage m).pubkey (depositMessage m).withdrawalCredentials
        (depositMessage m).amount s = .ok (SignatureChecks.bls.verify (depositMessage m).pubkey (bytesOfVector r) s) := by
  obtain ⟨domain, same, run⟩ := compute_domain_ok (config := config) is le spec.genesis_fork_version (Aeneas.Std.Array.repeat 32#usize 0#u8)
  obtain ⟨r, signs, run'⟩ := signing_root_ok
    types.deposit.deposit_message.DepositMessage.Insts.TypesCoreSigning_dataSignedRoot (x := m)
    (SszType.AlwaysSized.sized (depositMessage m)) domain rfl
  refine ⟨_, r, run, run', ?_⟩
  rw [setting.fits.genesis_fork_version] at same
  have zero : root (Aeneas.Std.Array.repeat 32#usize 0#u8) = Vector.replicate 32 0 := by
    apply Vector.toArray_inj.mp
    simp only [root, bytes, Aeneas.Std.Array.repeat, Array.from_val, List.map_replicate, Vector.toArray_replicate]
    rfl
  rw [zero] at same
  have signs' : computeSigningRoot (⟨(depositMessage m).pubkey, (depositMessage m).withdrawalCredentials,
    (depositMessage m).amount⟩ : DepositMessage) domain = .ok r := signs
  unfold isValidDepositMessageSignature
  simp only [same, signs', liftSsz, Except.mapError, Bind.bind, Except.bind]
  rfl

/-- `is_valid_deposit_signature` accepts exactly when the spec does. -/
theorem is_valid_deposit_signature_corr (setting : Setting spec config) (d : types.deposit.deposit_data.DepositData) :
    ∃ b, isValidDepositSignature config .bls (depositData d).pubkey (depositData d).withdrawalCredentials
        (depositData d).amount (depositData d).signature = .ok b ∧
      ((verify_deposit.is_valid_deposit_signature d spec = ok (.Ok ()) ∧ b = true) ∨
        ∃ e, verify_deposit.is_valid_deposit_signature d spec = ok (.Err e) ∧ b = false) := by
  obtain ⟨domain, r, run, signs, same⟩ := deposit_message_ok (config := config) (kind := .Deposit) setting rfl
    setting.fits.domain_deposit ⟨d.pubkey, d.withdrawal_credentials, d.amount⟩ (depositData d).signature
  refine ⟨_, same, ?_⟩
  cases read : decoded d.pubkey with
  | none =>
    obtain ⟨_, bad⟩ := decoded_none read
    obtain ⟨e, fails⟩ := decompress_none read blst.min_pk.PublicKey.Insts.BlsGeneric_public_keyTPublicKey
    refine .inr ?_
    rw [verify_invalidKey (key := (depositMessage ⟨d.pubkey, d.withdrawal_credentials, d.amount⟩).pubkey) bad]
    simp only [verify_deposit.is_valid_deposit_signature, deposit_pubkey_signature_message, fails, lh, core.result.Result.ok,
      verify_deposit.is_valid_deposit_signature.closure.Insts.CoreOpsFunctionFnOnceTupleBlockOperationErrorDepositInvalid.call_once,
      core.option.Option.ok_or_else, verify_deposit.error, errors.BlockOperationError.invalid,
      verify_deposit.is_valid_deposit_signature.closure.Insts.CoreOpsFunctionFnOnceTupleBlockOperationErrorDepositInvalid]
    exact ⟨_, rfl, trivial⟩
  | some c =>
    obtain ⟨rfl, -⟩ := decoded_some read
    have decodes := decompress_some read blst.min_pk.PublicKey.Insts.BlsGeneric_public_keyTPublicKey
    rcases signature_decompress blst.min_pk.Signature.Insts.BlsGeneric_signatureTSignaturePublicKey
      blst.min_pk.PublicKey.Insts.BlsGeneric_public_keyTPublicKey d.signature with reads | ⟨⟨e, fails⟩, bad⟩
    · simp only [verify_deposit.is_valid_deposit_signature, deposit_pubkey_signature_message, decodes, reads, lh,
        core.result.Result.ok, types.core.chain_spec.ChainSpec.get_deposit_domain, run, signs,
        types.deposit.deposit_data.DepositData.as_deposit_message, core.option.Option.ok_or_else,
        alloy_primitives.bits.fixed.FixedBytes.Insts.Fixed_bytesFixedBytesExtended.zero, errors.BlockOperationError.invalid]
      rw [message, root_toRoot]
      cases accepts : SignatureChecks.bls.verify (specKey d.pubkey.bytes) (bytesOfVector r) (pointSignature ⟨d.signature.bytes⟩) with
      | true => exact .inl ⟨rfl, accepts⟩
      | false => exact .inr ⟨_, rfl, accepts⟩
    · refine .inr ?_
      rw [show (depositData d).signature = bytes d.signature.bytes from rfl, bad]
      simp only [verify_deposit.is_valid_deposit_signature, deposit_pubkey_signature_message, decodes, fails, lh, core.result.Result.ok,
        verify_deposit.is_valid_deposit_signature.closure.Insts.CoreOpsFunctionFnOnceTupleBlockOperationErrorDepositInvalid.call_once,
      core.option.Option.ok_or_else, verify_deposit.error, errors.BlockOperationError.invalid,
      verify_deposit.is_valid_deposit_signature.closure.Insts.CoreOpsFunctionFnOnceTupleBlockOperationErrorDepositInvalid]
      exact ⟨_, rfl, trivial⟩

theorem is_valid_builder_deposit_signature_ok (setting : Setting spec config)
    (r : types.builder.builder_deposit_request.BuilderDepositRequest) :
    ∃ b, isValidBuilderDepositSignature config .bls (builderDepositRequest r) = .ok b ∧
      types.builder.builder_deposit_request.BuilderDepositRequest.is_valid_builder_deposit_signature r spec = ok b := by
  obtain ⟨domain, root, run, signs, same⟩ := deposit_message_ok (config := config) (kind := .BuilderDeposit) setting rfl
    setting.fits.domain_builder_deposit ⟨r.pubkey, r.withdrawal_credentials, r.amount⟩ (builderDepositRequest r).signature
  refine ⟨_, same, ?_⟩
  cases read : decoded r.pubkey with
  | none =>
    obtain ⟨_, bad⟩ := decoded_none read
    obtain ⟨e, fails⟩ := decompress_none read blst.min_pk.PublicKey.Insts.BlsGeneric_public_keyTPublicKey
    rw [verify_invalidKey (key := (depositMessage ⟨r.pubkey, r.withdrawal_credentials, r.amount⟩).pubkey) bad]
    simp only [types.builder.builder_deposit_request.BuilderDepositRequest.is_valid_builder_deposit_signature, fails, lh]
  | some c =>
    obtain ⟨rfl, -⟩ := decoded_some read
    have decodes := decompress_some read blst.min_pk.PublicKey.Insts.BlsGeneric_public_keyTPublicKey
    rcases signature_decompress blst.min_pk.Signature.Insts.BlsGeneric_signatureTSignaturePublicKey
      blst.min_pk.PublicKey.Insts.BlsGeneric_public_keyTPublicKey r.signature with reads | ⟨⟨e, fails⟩, bad⟩
    · simp only [types.builder.builder_deposit_request.BuilderDepositRequest.is_valid_builder_deposit_signature, decodes, reads, lh,
        run, signs, types.builder.builder_deposit_request.BuilderDepositRequest.as_deposit_message,
        alloy_primitives.bits.fixed.FixedBytes.ZERO]
      rw [message, root_toRoot]
      rfl
    · rw [show (builderDepositRequest r).signature = bytes r.signature.bytes from rfl, bad]
      simp only [types.builder.builder_deposit_request.BuilderDepositRequest.is_valid_builder_deposit_signature, decodes, fails, lh]

end LeanLh.Refines.Signatures
