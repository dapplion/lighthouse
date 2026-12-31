module

public import LeanLh.Refines.Signatures.Checks
public import EthLib.Consensus.Transition.Block
public import EthLib.Consensus.Transition.Operations
public import EthLib.Consensus.Transition.Withdrawals
public import EthLib.Consensus.Transition.Payload
public import LeanLh.Refines.Slots.Root

/-!
# The signature sets with one key

Each theorem gives the domain and the signing root of the spec, and says that the set of the code verifies
exactly when the signature verifies in the spec.
-/

@[expose] public section

namespace LeanLh.Refines.Signatures

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry

open state_processing.per_block_processing state_processing.per_block_processing.signature_sets

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

@[lh] theorem single_pubkey_eq (a b c d e g h i j k l m n o p) (s : bls.generic_signature.GenericSignature PublicKey PointSignature)
    (key : CowKey) (r : B256) :
    bls.generic_signature_set.GenericSignatureSet.single_pubkey (T5 := bls.generic_signature.GenericSignature PublicKey PointSignature)
      a b c d e g h i (core.convert.IntoFrom
        (bls.generic_signature_set.WrappedSignature.Insts.CoreConvertFromGenericSignature j k l m n o p)) s key r =
      ok (⟨s.bytes, [Model.cowKey key], r⟩ : SignatureSet) := by
  simp only [bls.generic_signature_set.GenericSignatureSet.single_pubkey, lh,
    bls.generic_signature_set.WrappedSignature.Insts.CoreConvertFromGenericSignature.from]

@[lh] theorem fork_name_state (v : View f) :
    types.state.beacon_state.BeaconState.fork_name_unchecked v.state = ok f.forkName := by cases f <;> rfl

@[lh] theorem deneb_enabled_eq : types.fork.fork_name.ForkName.deneb_enabled f.forkName = ok true := by
  cases f <;>
  · simp only [types.fork.fork_name.ForkName.deneb_enabled,
      core.cmp.PartialOrd.ge.trait_default, core.cmp.PartialOrd.ge.default, core.cmp.PartialOrd.ge_body,
      types.fork.fork_name.ForkName.Insts.CoreCmpPartialOrdForkName,
      types.fork.fork_name.ForkName.Insts.CoreCmpPartialOrdForkName.partial_cmp,
      types.fork.fork_name.ForkName.Insts.CoreCmpOrd.cmp, core.cmp.impls.OrdIsize.cmp, bind_ok, bind_tc_ok]
    simp [compare_gt_iff_gt, compare_eq_iff_eq, types.fork.fork_name.ForkName.read_discriminant]

theorem decompress_some {k : bls.generic_public_key_bytes.GenericPublicKeyBytes PublicKey} (read : decoded k = some (.Owned ⟨k.bytes⟩))
    (a) : bls.generic_public_key_bytes.GenericPublicKeyBytes.decompress a k = ok (.Ok ⟨k.bytes⟩) := by
  obtain ⟨-, point, valid⟩ := decoded_some read
  simp only [bls.generic_public_key_bytes.GenericPublicKeyBytes.decompress, readKey_of_valid (k := k.bytes) valid]

theorem decompress_none {k : bls.generic_public_key_bytes.GenericPublicKeyBytes PublicKey} (read : decoded k = none) (a) :
    ∃ e, bls.generic_public_key_bytes.GenericPublicKeyBytes.decompress a k = ok (.Err e) := by
  unfold decoded at read
  unfold bls.generic_public_key_bytes.GenericPublicKeyBytes.decompress
  split at read
  · cases read
  · rename_i e fails
    exact ⟨e, by simp only [fails]⟩

/-! ## Block headers -/

/-- `block_header_signature_set`, with the key of a validator. -/
theorem block_header_signature_set_ok (fits : SpecFits spec config) (v : View f)
    (signed : types.block.signed_beacon_block_header.SignedBeaconBlockHeader) (key : Aeneas.Std.Array U8 48#usize) :
    ∃ domain r set,
      getDomain config v.abs DOMAIN_BEACON_PROPOSER
        (some (computeEpochAtSlot Preset.mainnet (header signed.message).slot)) = .ok domain ∧
      computeSigningRoot (header signed.message) domain = .ok r ∧
      block_header_signature_set v.state signed (.Owned ⟨key⟩) spec = ok set ∧
      valid set = SignatureChecks.bls.verify ⟨bytes key⟩ (bytesOfVector r) (signedHeader signed).signature := by
  obtain ⟨domain, same, run⟩ := get_domain_ok (config := config) (kind := .BeaconProposer) rfl fits.domain_beacon_proposer v
    (toU64 (computeEpochAtSlot Preset.mainnet (u64 signed.message.slot)))
  obtain ⟨r, signs, run'⟩ := signing_root_ok
    types.block.beacon_block_header.BeaconBlockHeader.Insts.TypesCoreSigning_dataSignedRoot (x := signed.message)
    (SszType.AlwaysSized.sized (header signed.message)) domain rfl
  refine ⟨domain, r, ⟨signed.signature.bytes, [key], toRoot r⟩, same, signs, ?_, ?_⟩
  · simp only [block_header_signature_set, lh, run, run']
    rfl
  · rw [valid_single, message, root_toRoot]
    rfl

/-- The check of the spec for one header, from the check of the code. -/
theorem checkHeaderSignature_eq (config : Config) {t : BeaconState Preset.mainnet f.fork} {key : Cryptography.Bls.BLSPubkey}
    {signed : SignedBeaconBlockHeader} {domain : Domain} {r : Root}
    (same : getDomain config t DOMAIN_BEACON_PROPOSER (some (computeEpochAtSlot Preset.mainnet signed.message.slot)) = .ok domain)
    (signs : computeSigningRoot signed.message domain = .ok r) :
    checkHeaderSignature config .bls t key signed =
      if SignatureChecks.bls.verify key (bytesOfVector r) signed.signature then .ok ()
      else .error (.invalidHeaderSignature signed.message.proposerIndex r) := by
  simp only [checkHeaderSignature, same, signs, liftAccessor, liftSsz, Except.mapError, ensure, Bind.bind, Except.bind]

/-- `proposer_slashing_signature_set`: the two sets, or an error where the spec rejects both headers. -/
theorem proposer_slashing_signature_set_corr (setting : Setting spec config) (v : View f)
    (slashing : types.slashing.proposer_slashing.ProposerSlashing) {proposer : Validator}
    (found : getValidator v.abs (header slashing.signed_header_1.message).proposerIndex = .ok proposer) :
    ∃ e1 e2,
      (∃ set1 set2, proposer_slashing_signature_set
          state_processing.per_block_processing.verify_proposer_slashing.verify_proposer_slashing.closure_1.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
          v.state v.state slashing spec = ok (.Ok (set1, set2)) ∧
        checkHeaderSignature config .bls v.abs proposer.pubkey (signedHeader slashing.signed_header_1) =
          (if valid set1 then .ok () else .error e1) ∧
        checkHeaderSignature config .bls v.abs proposer.pubkey (signedHeader slashing.signed_header_2) =
          (if valid set2 then .ok () else .error e2)) ∨
      (∃ e, proposer_slashing_signature_set
          state_processing.per_block_processing.verify_proposer_slashing.verify_proposer_slashing.closure_1.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
          v.state v.state slashing spec = ok (.Err e) ∧
        checkHeaderSignature config .bls v.abs proposer.pubkey (signedHeader slashing.signed_header_1) = .error e1 ∧
        checkHeaderSignature config .bls v.abs proposer.pubkey (signedHeader slashing.signed_header_2) = .error e2) := by
  obtain ⟨w, at_index, rfl⟩ := getValidator_ok_iff.mp found
  obtain ⟨d1, r1, set1, domain1, signs1, run1, valid1⟩ := block_header_signature_set_ok setting.fits v slashing.signed_header_1 w.pubkey.bytes
  obtain ⟨d2, r2, set2, domain2, signs2, run2, valid2⟩ := block_header_signature_set_ok setting.fits v slashing.signed_header_2 w.pubkey.bytes
  have check1 := checkHeaderSignature_eq (key := pubkey w.pubkey) (signed := signedHeader slashing.signed_header_1) config domain1 signs1
  have check2 := checkHeaderSignature_eq (key := pubkey w.pubkey) (signed := signedHeader slashing.signed_header_2) config domain2 signs2
  have key : v.validators.vals[(UScalar.cast .Usize slashing.signed_header_1.message.proposer_index).val]? = some w := by
    rw [cast_index setting.h64]
    exact at_index
  refine ⟨.invalidHeaderSignature (header slashing.signed_header_1.message).proposerIndex r1,
    .invalidHeaderSignature (header slashing.signed_header_2.message).proposerIndex r2, ?_⟩
  cases read : decoded w.pubkey with
  | some c =>
    obtain ⟨rfl, -⟩ := decoded_some read
    refine .inl ⟨set1, set2, ?_, ?_, ?_⟩
    · simp only [proposer_slashing_signature_set, lh, key, read, run1, run2, Option.bind_some,
        state_processing.per_block_processing.verify_proposer_slashing.verify_proposer_slashing.closure_1.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey.call]
    · rw [valid1]
      exact check1
    · rw [valid2]
      exact check2
  | none =>
    obtain ⟨_, bad⟩ := decoded_none read
    have fails : ∃ e, proposer_slashing_signature_set
        state_processing.per_block_processing.verify_proposer_slashing.verify_proposer_slashing.closure_1.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
        v.state v.state slashing spec = ok (.Err e) := by
      simp only [proposer_slashing_signature_set, lh, key, read, Option.bind_some,
        state_processing.per_block_processing.verify_proposer_slashing.verify_proposer_slashing.closure_1.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey.call]
      exact ⟨_, rfl⟩
    obtain ⟨e, fails⟩ := fails
    refine .inr ⟨e, fails, ?_, ?_⟩
    · exact check1.trans (ite_eq_right (by rw [verify_invalidKey (key := pubkey w.pubkey) bad]; simp))
    · exact check2.trans (ite_eq_right (by rw [verify_invalidKey (key := pubkey w.pubkey) bad]; simp))

/-! ## Exits and changes of credentials -/

/-- `exit_signature_set`, as `verify_exit` calls it. -/
theorem exit_signature_set_corr (setting : Setting spec config) (v : View f)
    (signed : types.exit.signed_voluntary_exit.SignedVoluntaryExit) {val : Validator}
    (found : getValidator v.abs (u64 signed.message.validator_index) = .ok val) :
    ∃ domain r, voluntaryExitDomain config v.abs (u64 signed.message.epoch) = .ok domain ∧
      computeSigningRoot (voluntaryExit signed.message) domain = .ok r ∧
      SetCorr (exit_signature_set
          verify_exit.verify_exit.closure_1.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
          v.state v.state signed spec)
        (SignatureChecks.bls.verify val.pubkey (bytesOfVector r) (signedVoluntaryExit signed).signature) := by
  obtain ⟨w, at_index, rfl⟩ := getValidator_ok_iff.mp found
  obtain ⟨domain, same, run⟩ := compute_domain_ok (config := config) (kind := .VoluntaryExit) rfl
    setting.fits.domain_voluntary_exit spec.capella_fork_version v.genesis_validators_root
  obtain ⟨r, signs, run'⟩ := signing_root_ok
    types.exit.voluntary_exit.VoluntaryExit.Insts.TypesCoreSigning_dataSignedRoot (x := signed.message)
    (SszType.sized_of_countsBounded (by decide) (voluntaryExit signed.message)) domain rfl
  have key : v.validators.vals[(UScalar.cast .Usize signed.message.validator_index).val]? = some w := by
    rw [cast_index setting.h64]
    exact at_index
  have deneb : .dencun ≤ f.fork := by cases f <;> decide
  refine ⟨domain, r, ?_, signs, SetCorr.single (k := w.pubkey) (s := signed.signature.bytes) (fun read => ?_) fun read => ?_⟩
  · rw [setting.fits.capella_fork_version] at same
    simp only [voluntaryExitDomain, deneb, ↓reduceIte, View.abs_genesis_validators_root, same]
    rfl
  · simp only [exit_signature_set, lh, key, read, Option.bind_some, run, run', ↓reduceIte,
      verify_exit.verify_exit.closure_1.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey.call]
    rfl
  · simp only [exit_signature_set, lh, key, read, Option.bind_some,
      verify_exit.verify_exit.closure_1.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey.call]
    exact ⟨_, rfl⟩

theorem bls_execution_change_signature_set_corr (setting : Setting spec config) (v : View f)
    (signed : types.execution.signed_bls_to_execution_change.SignedBlsToExecutionChange) :
    ∃ domain r, computeDomain config DOMAIN_BLS_TO_EXECUTION_CHANGE
        (genesisValidatorsRoot := v.abs.genesisValidatorsRoot) = .ok domain ∧
      computeSigningRoot (blsChange signed.message) domain = .ok r ∧
      SetCorr (bls_execution_change_signature_set v.state signed spec)
        (SignatureChecks.bls.verify (blsChange signed.message).fromBlsPubkey (bytesOfVector r)
          (signedBlsChange signed).signature) := by
  obtain ⟨domain, same, run⟩ := compute_domain_ok (config := config) (kind := .BlsToExecutionChange) rfl
    setting.fits.domain_bls_to_execution_change spec.genesis_fork_version v.genesis_validators_root
  obtain ⟨r, signs, run'⟩ := signing_root_ok
    types.execution.bls_to_execution_change.BlsToExecutionChange.Insts.TypesCoreSigning_dataSignedRoot (x := signed.message)
    (SszType.sized_of_countsBounded (by decide) (blsChange signed.message)) domain rfl
  refine ⟨domain, r, ?_, signs, SetCorr.single (k := signed.message.from_bls_pubkey) (s := signed.signature.bytes)
    (fun read => ?_) fun read => ?_⟩
  · rw [setting.fits.genesis_fork_version] at same
    rw [View.abs_genesis_validators_root]
    exact same
  · have decodes := decompress_some read
    simp only [bls_execution_change_signature_set, lh, run, run', decodes]
    rfl
  · obtain ⟨e, fails⟩ := decompress_none read blst.min_pk.PublicKey.Insts.BlsGeneric_public_keyTPublicKey
    simp only [bls_execution_change_signature_set, lh, run, run', fails,
      bls_execution_change_signature_set.closure.Insts.CoreOpsFunctionFnOnceTupleErrorError.call_once]
    exact ⟨_, rfl⟩

/-! ## The bid of a builder -/

theorem self_build_eq : u64 types.core.consts.gloas.BUILDER_INDEX_SELF_BUILD = BUILDER_INDEX_SELF_BUILD := by
  simp only [types.core.consts.gloas.BUILDER_INDEX_SELF_BUILD]
  decide

/-- The bid of a proposer that builds its own block has no set. -/
theorem execution_payload_bid_signature_set_self (v : View .gloas)
    (signed : types.execution.signed_execution_payload_bid.SignedExecutionPayloadBid)
    (self : (signedBid signed).message.builderIndex = BUILDER_INDEX_SELF_BUILD) :
    execution_payload_bid_signature_set
        process_execution_payload_bid.closure.Insts.CoreOpsFunctionFnTupleU64OptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
        v.state v.state signed spec = ok (.Ok none) := by
  have same : signed.message.builder_index = types.core.consts.gloas.BUILDER_INDEX_SELF_BUILD :=
    u64_injective (self.trans self_build_eq.symm)
  simp only [execution_payload_bid_signature_set, same, ↓reduceIte]

/-- The set of the bid of a builder, for the fork and the roots that the code computes. -/
theorem execution_payload_bid_signature_set_eq (v : View .gloas)
    (signed : types.execution.signed_execution_payload_bid.SignedExecutionPayloadBid)
    (builds : (signedBid signed).message.builderIndex ≠ BUILDER_INDEX_SELF_BUILD) {fork : types.fork.fork.Fork}
    {domain message : B256}
    (forked : types.core.chain_spec.ChainSpec.fork_at_epoch spec
      (toU64 (computeEpochAtSlot Preset.mainnet (u64 signed.message.slot))) = ok fork)
    (domained : types.core.chain_spec.ChainSpec.get_domain spec
      (toU64 (computeEpochAtSlot Preset.mainnet (u64 signed.message.slot))) .BeaconBuilder fork v.genesis_validators_root = ok domain)
    (signs : types.core.signing_data.SignedRoot.signing_root
      types.execution.execution_payload_bid.ExecutionPayloadBid.Insts.TypesCoreSigning_dataSignedRoot signed.message domain = ok message) :
    execution_payload_bid_signature_set
        process_execution_payload_bid.closure.Insts.CoreOpsFunctionFnTupleU64OptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
        v.state v.state signed spec =
      ok (match v.extra.builders.vals[(UScalar.cast .Usize signed.message.builder_index).val]?.bind fun b => decoded b.pubkey with
        | some key => .Ok (some ⟨signed.signature.bytes, [Model.cowKey key], message⟩)
        | none => .Err (.BuilderUnknown signed.message.builder_index)) := by
  have other : ¬ signed.message.builder_index = types.core.consts.gloas.BUILDER_INDEX_SELF_BUILD := by
    intro same
    exact builds ((congrArg u64 same).trans self_build_eq)
  simp only [execution_payload_bid_signature_set, other, ↓reduceIte, lh, forked, domained,
    process_execution_payload_bid.closure.Insts.CoreOpsFunctionFnTupleU64OptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey.call]
  cases v.extra.builders.vals[(UScalar.cast .Usize signed.message.builder_index).val]?.bind fun b => decoded b.pubkey with
  | none => simp only [lh]
  | some key => simp only [lh, signs]

theorem bid_sized (h64 : System.Platform.numBits = 64) (b : types.execution.execution_payload_bid.ExecutionPayloadBid) :
    SszType.Sized (bid b) := by
  apply sized_bid
  have := b.blob_kzg_commitments.vec.property
  have := usize_max_lt h64
  show ((b.blob_kzg_commitments.vec.val.map _).toArray).size < _
  rw [List.size_toArray, List.length_map]
  omega

theorem epoch_of_slot_near (s : U64) : u64 (toU64 (computeEpochAtSlot Preset.mainnet (u64 s))) ≠ FAR_FUTURE_EPOCH := by
  rw [u64_toU64]
  intro far
  have far := congrArg UInt64.toNat far
  have slots : Preset.mainnet.SLOTS_PER_EPOCH.toNat = 32 := by decide
  have most : FAR_FUTURE_EPOCH.toNat = 2 ^ 64 - 1 := by decide
  have := (u64 s).toNat_lt
  rw [computeEpochAtSlot, UInt64.toNat_div, slots, most] at far
  omega

/-- For each bid of a builder the code gives a set or an error. It never fails. -/
theorem execution_payload_bid_signature_set_ok (setting : Setting spec config) (v : View .gloas)
    (signed : types.execution.signed_execution_payload_bid.SignedExecutionPayloadBid)
    (builds : (signedBid signed).message.builderIndex ≠ BUILDER_INDEX_SELF_BUILD) :
    (∃ set, execution_payload_bid_signature_set
        process_execution_payload_bid.closure.Insts.CoreOpsFunctionFnTupleU64OptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
        v.state v.state signed spec = ok (.Ok (some set))) ∨
      ∃ e, execution_payload_bid_signature_set
        process_execution_payload_bid.closure.Insts.CoreOpsFunctionFnTupleU64OptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
        v.state v.state signed spec = ok (.Err e) := by
  obtain ⟨fork, forked, -⟩ := fork_at_epoch_ok setting.fits (epoch_of_slot_near signed.message.slot)
  obtain ⟨domain, -, run⟩ := compute_domain_ok (config := config) (kind := .BeaconBuilder) rfl setting.fits.domain_beacon_builder
    (if u64 (toU64 (computeEpochAtSlot Preset.mainnet (u64 signed.message.slot))) < u64 fork.epoch then fork.previous_version
      else fork.current_version) v.genesis_validators_root
  obtain ⟨r, -, run'⟩ := signing_root_ok
    types.execution.execution_payload_bid.ExecutionPayloadBid.Insts.TypesCoreSigning_dataSignedRoot (x := signed.message)
    (bid_sized setting.h64 signed.message) domain rfl
  rw [execution_payload_bid_signature_set_eq v signed builds forked
    (by simp only [types.core.chain_spec.ChainSpec.get_domain, lh, run]) run']
  cases v.extra.builders.vals[(UScalar.cast .Usize signed.message.builder_index).val]?.bind fun b => decoded b.pubkey with
  | none => exact .inr ⟨_, rfl⟩
  | some key => exact .inl ⟨_, rfl⟩

/-- The code takes the version from the schedule at the slot of the bid, and the spec from the state at its slot.
The code checks the slot of the bid after the signature, so use `_ok` when the slots differ. -/
theorem execution_payload_bid_signature_set_corr (setting : Setting spec config) (v : View .gloas)
    (gloas : .glamsterdam ≤ Live.gloas.fork)
    (signed : types.execution.signed_execution_payload_bid.SignedExecutionPayloadBid) {builder : Builder}
    (builds : (signedBid signed).message.builderIndex ≠ BUILDER_INDEX_SELF_BUILD)
    (found : getBuilder v.abs gloas (signedBid signed).message.builderIndex = .ok builder)
    (slot : (signedBid signed).message.slot = v.abs.slot)
    (version : v.abs.forkVersions.versionAt (getCurrentEpoch v.abs) = config.computeForkVersion (getCurrentEpoch v.abs)) :
    ∃ b, verifyExecutionPayloadBidSignature config .bls v.abs gloas (signedBid signed) = .ok b ∧
      ((∃ set, execution_payload_bid_signature_set
          process_execution_payload_bid.closure.Insts.CoreOpsFunctionFnTupleU64OptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
          v.state v.state signed spec = ok (.Ok (some set)) ∧ valid set = b) ∨
        ∃ e, execution_payload_bid_signature_set
          process_execution_payload_bid.closure.Insts.CoreOpsFunctionFnTupleU64OptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
          v.state v.state signed spec = ok (.Err e) ∧ b = false) := by
  obtain ⟨w, at_index, rfl⟩ := getBuilder_ok_iff.mp found
  have now : u64 (toU64 (computeEpochAtSlot Preset.mainnet (u64 signed.message.slot))) = getCurrentEpoch v.abs := by
    rw [u64_toU64, getCurrentEpoch, ← slot]
    rfl
  obtain ⟨fork, domain, forked, same, run⟩ := get_domain_fork_at_epoch_ok (config := config) (kind := .BeaconBuilder) setting.fits rfl
    setting.fits.domain_beacon_builder v (epoch_of_slot_near signed.message.slot) (by rw [now]; exact version)
  obtain ⟨r, signs, run'⟩ := signing_root_ok
    types.execution.execution_payload_bid.ExecutionPayloadBid.Insts.TypesCoreSigning_dataSignedRoot (x := signed.message)
    (bid_sized setting.h64 signed.message) domain rfl
  have key : v.extra.builders.vals[(UScalar.cast .Usize signed.message.builder_index).val]? = some w := by
    rw [cast_index setting.h64]
    exact at_index
  refine ⟨SignatureChecks.bls.verify (pubkey w.pubkey) (bytesOfVector r) (bytes signed.signature.bytes), ?_, ?_⟩
  · rw [now] at same
    have here : getDomain config v.abs DOMAIN_BEACON_BUILDER = .ok domain := same
    have signs' : computeSigningRoot (signedBid signed).message domain = .ok r := signs
    simp only [verifyExecutionPayloadBidSignature, builderSigningRoot, found, here, signs', liftAccessor, liftSsz, Except.mapError,
      Bind.bind, Except.bind]
    rfl
  · rw [execution_payload_bid_signature_set_eq v signed builds forked run run', key, Option.bind_some]
    cases read : decoded w.pubkey with
    | none =>
      obtain ⟨_, bad⟩ := decoded_none read
      exact .inr ⟨_, rfl, verify_invalidKey bad _ _⟩
    | some c =>
      obtain ⟨rfl, -⟩ := decoded_some read
      refine .inl ⟨_, rfl, ?_⟩
      show valid ⟨_, [w.pubkey.bytes], _⟩ = _
      rw [valid_single, message, root_toRoot]
      rfl

end LeanLh.Refines.Signatures
