module

public import LeanLh.Refines.Signatures.BlockRoot
public import LeanLh.Refines.Signatures.ForkAt
public import LeanLh.Refines.Signatures.Sets
public import LeanLh.Refines.Selection.ProposerIndex

/-!
# The signature of a block and its RANDAO reveal
-/

@[expose] public section

namespace LeanLh.Refines.Signatures

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Serialization.Ssz
open LeanLh.StateAbs lean_entry

open state_processing.per_block_processing state_processing.per_block_processing.signature_sets

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The fields of a block -/

def blockSlot : {f : Live} → MessageOf f → types.core.slot_epoch.Slot
  | .fulu, b => types.block.beacon_block.BeaconBlockFulu.slot b
  | .gloas, b => types.block.beacon_block.BeaconBlockGloas.slot b

def blockProposer : {f : Live} → MessageOf f → U64
  | .fulu, b => types.block.beacon_block.BeaconBlockFulu.proposer_index b
  | .gloas, b => types.block.beacon_block.BeaconBlockGloas.proposer_index b

def reveal : {f : Live} → BodyOf f → bls.generic_signature.GenericSignature PublicKey PointSignature
  | .fulu, b => types.block.beacon_block_body.BeaconBlockBodyFulu.randao_reveal b
  | .gloas, b => types.block.beacon_block_body.BeaconBlockBodyGloas.randao_reveal b

def blockSignature : {f : Live} → BlockOf f → bls.generic_signature.GenericSignature PublicKey PointSignature
  | .fulu, b => types.block.signed_beacon_block.SignedBeaconBlockFulu.signature b
  | .gloas, b => types.block.signed_beacon_block.SignedBeaconBlockGloas.signature b

@[lh] theorem block_slot_eq (m : MessageOf f) : types.block.beacon_block.BeaconBlockRef.slot m.ref = ok (blockSlot m) := by
  cases f <;> rfl

@[lh] theorem block_proposer_eq (m : MessageOf f) :
    types.block.beacon_block.BeaconBlockRef.proposer_index m.ref = ok (blockProposer m) := by cases f <;> rfl

@[lh] theorem block_body_eq (m : MessageOf f) : types.block.beacon_block.BeaconBlockRef.body m.ref = ok m.body.ref := by
  cases f <;> rfl

@[lh] theorem randao_reveal_eq (b : BodyOf f) :
    types.block.beacon_block_body.BeaconBlockBodyRef.randao_reveal b.ref = ok (reveal b) := by cases f <;> rfl

@[lh] theorem block_name_eq (m : MessageOf f) :
    types.block.beacon_block.BeaconBlockRef.fork_name_unchecked m.ref = ok f.forkName := by cases f <;> rfl

@[lh] theorem signed_message_eq (b : BlockOf f) :
    types.block.signed_beacon_block.SignedBeaconBlock.message b.signed = ok b.message.ref := by
  cases f <;>
  · simp only [types.block.signed_beacon_block.SignedBeaconBlock.message, BlockOf.signed,
      types.block.signed_beacon_block.SignedBeaconBlock.to_ref, lh]
    rfl

@[lh] theorem signed_signature_eq (b : BlockOf f) :
    types.block.signed_beacon_block.SignedBeaconBlock.signature b.signed = ok (blockSignature b) := by cases f <;> rfl

theorem block_abs_slot (m : MessageOf f) : m.abs.slot = u64 (blockSlot m) := by cases f <;> rfl

theorem block_abs_proposer (m : MessageOf f) : m.abs.proposerIndex = u64 (blockProposer m) := by cases f <;> rfl

theorem block_abs_reveal (b : BodyOf f) : b.abs.randaoReveal = bytes (reveal b).bytes := by cases f <;> rfl

theorem signed_abs_message (b : BlockOf f) : b.abs.message = b.message.abs := by cases f <;> rfl

theorem signed_abs_signature (b : BlockOf f) : b.abs.signature = bytes (blockSignature b).bytes := by cases f <;> rfl

/-! ## The RANDAO reveal -/

/-- `randao_signature_set`, as `process_randao` calls it, for the proposer `i`. -/
theorem randao_signature_set_corr (setting : Setting spec config) (v : View f) (block : MessageOf f) (i : U64)
    {proposer : Validator} (slot : block.abs.slot = v.abs.slot) (found : getValidator v.abs (u64 i) = .ok proposer) :
    ∃ domain r, getDomain config v.abs DOMAIN_RANDAO = .ok domain ∧
      computeSigningRoot (getCurrentEpoch v.abs) domain = .ok r ∧
      SetCorr (randao_signature_set
          process_randao.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
          v.state v.state block.ref (some i) spec)
        (SignatureChecks.bls.verify proposer.pubkey (bytesOfVector r) block.body.abs.randaoReveal) := by
  obtain ⟨w, at_index, rfl⟩ := getValidator_ok_iff.mp found
  have now : computeEpochAtSlot Preset.mainnet (u64 (blockSlot block)) = getCurrentEpoch v.abs := by
    rw [← block_abs_slot, slot]; rfl
  obtain ⟨domain, same, run⟩ := get_domain_ok (config := config) (kind := .Randao) rfl setting.fits.domain_randao v
    (toU64 (getCurrentEpoch v.abs))
  obtain ⟨r, signs, run'⟩ := signing_root_ok
    types.core.slot_epoch.Epoch.Insts.TypesCoreSigning_dataSignedRoot (x := toU64 (getCurrentEpoch v.abs)) (a := getCurrentEpoch v.abs)
    (SszType.AlwaysSized.sized _) domain (by
      show treeRoot (u64 (toU64 (getCurrentEpoch v.abs))) = _
      rw [u64_toU64])
  have key : v.validators.vals[(UScalar.cast .Usize i).val]? = some w := by
    rw [cast_index setting.h64]
    exact at_index
  refine ⟨domain, r, by rw [u64_toU64] at same; exact same, signs, ?_⟩
  rw [block_abs_reveal]
  refine SetCorr.single (k := w.pubkey) (fun read => ?_) (fun read => ?_)
  · simp only [randao_signature_set, lh, now, run, run', key, read, Option.bind_some,
      process_randao.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey.call]
    rfl
  · simp only [randao_signature_set, lh, now, run, run', key, read, Option.bind_some,
      process_randao.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey.call]
    exact ⟨_, rfl⟩

/-! ## The signature of the block -/

theorem forkName_eq_iff (f : Live) {called : types.fork.fork_name.ForkName} (forked : forkOf called = f.fork) : called = f.forkName := by
  cases f <;> cases called <;> first | rfl | cases forked

/-- The fork of the block is that of its slot. -/
theorem block_fork_name_ok (fits : SpecFits spec config) (m : MessageOf f)
    (schedule : config.consensusForkAtEpoch (computeEpochAtSlot Preset.mainnet m.abs.slot) = f.fork) :
    types.block.beacon_block.BeaconBlockRef.fork_name m.ref spec = ok (.Ok f.forkName) := by
  obtain ⟨called, run, forked, -, -⟩ := fork_name_at_epoch_ok fits (epoch_of_slot_near (blockSlot m))
  rw [u64_toU64, ← block_abs_slot, schedule] at forked
  obtain rfl := forkName_eq_iff f forked
  simp only [types.block.beacon_block.BeaconBlockRef.fork_name, lh, types.core.chain_spec.ChainSpec.fork_name_at_slot, run,
    types.fork.fork_name.ForkName.Insts.CoreCmpPartialEqForkName.eq, decide_true, ↓reduceIte]

/-- `block_proposal_signature_set` with the root of the block, for the proposer that the block names. -/
theorem block_proposal_signature_set_corr (setting : Setting spec config) (v : View f) (block : BlockOf f) (known : B256)
    {proposer : Validator} (slot : block.message.abs.slot = v.abs.slot)
    (rooted : treeRoot block.message.abs = ok known)
    (schedule : config.consensusForkAtEpoch (getCurrentEpoch v.abs) = f.fork)
    (found : getValidator v.abs block.message.abs.proposerIndex = .ok proposer) :
    ∃ domain r, getDomain config v.abs DOMAIN_BEACON_PROPOSER = .ok domain ∧
      computeSigningRoot block.message.abs domain = .ok r ∧
      SetCorr (block_proposal_signature_set
          verify_block_signature.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
          v.state v.state block.signed (some known) (some (blockProposer block.message)) spec)
        (SignatureChecks.bls.verify proposer.pubkey (bytesOfVector r) block.abs.signature) := by
  have at_index' := found
  rw [block_abs_proposer] at at_index'
  obtain ⟨w, at_index, rfl⟩ := getValidator_ok_iff.mp at_index'
  have now : computeEpochAtSlot Preset.mainnet (u64 (blockSlot block.message)) = getCurrentEpoch v.abs := by
    rw [← block_abs_slot, slot]; rfl
  have called : types.block.beacon_block.BeaconBlockRef.fork_name block.message.ref spec = ok (.Ok f.forkName) :=
    block_fork_name_ok setting.fits block.message (by rw [slot]; exact schedule)
  obtain ⟨domain, same, run⟩ := get_domain_ok (config := config) (kind := .BeaconProposer) rfl setting.fits.domain_beacon_proposer v
    (toU64 (getCurrentEpoch v.abs))
  have hashed : SszType.hashTreeRoot block.message.abs = .ok (root known) := by
    cases hashed : SszType.hashTreeRoot block.message.abs with
    | ok r =>
      obtain rfl : toRoot r = known := by simpa only [treeRoot, hashed, Result.ok.injEq] using rooted
      rw [root_toRoot]
    | error e =>
      simp [treeRoot, hashed] at rooted
  obtain ⟨r, signed⟩ := SszType.hashTreeRoot_total (SszType.sized_of_countsBounded (by decide) (SigningData.mk (root known) domain))
  have signs : computeSigningRoot block.message.abs domain = .ok r := by
    simp only [computeSigningRoot, hashed, Bind.bind, Except.bind, signed]
  have run' : types.core.signing_data.SigningData.Insts.Tree_hashTreeHash.tree_hash_root
      { object_root := known, domain := toRoot domain } = ok (toRoot r) := by
    show treeRoot (SigningData.mk (root known) (root (toRoot domain))) = _
    rw [root_toRoot, treeRoot_ok signed]
  have key : v.validators.vals[(UScalar.cast .Usize (blockProposer block.message)).val]? = some w := by
    rw [cast_index setting.h64]
    exact at_index
  refine ⟨domain, r, by rw [u64_toU64] at same; exact same, signs, ?_⟩
  rw [signed_abs_signature]
  refine SetCorr.single (k := w.pubkey) (fun read => ?_) (fun read => ?_)
  · simp only [block_proposal_signature_set, block_proposal_signature_set_from_parts, lh, now, run, run', key, read,
      Option.bind_some, types.block.signed_beacon_block.SignedBeaconBlock.fork_name, called, bne_self_eq_false,
      Bool.false_eq_true, ↓reduceIte, core.result.Result.map_err,
      verify_block_signature.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey.call]
    rfl
  · simp only [block_proposal_signature_set, block_proposal_signature_set_from_parts, lh, now, run, run', key, read,
      Option.bind_some, types.block.signed_beacon_block.SignedBeaconBlock.fork_name, called, bne_self_eq_false,
      Bool.false_eq_true, ↓reduceIte, core.result.Result.map_err,
      verify_block_signature.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey.call]
    exact ⟨_, rfl⟩

/-- The code rejects a proposer that is not in the registry. -/
theorem block_proposal_signature_set_unknown (setting : Setting spec config) (v : View f) (block : BlockOf f) (known : B256)
    {fault : AccessorError} (slot : block.message.abs.slot = v.abs.slot)
    (schedule : config.consensusForkAtEpoch (getCurrentEpoch v.abs) = f.fork)
    (missing : getValidator v.abs block.message.abs.proposerIndex = .error fault) :
    ∃ e, block_proposal_signature_set
          verify_block_signature.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
          v.state v.state block.signed (some known) (some (blockProposer block.message)) spec = ok (.Err e) := by
  have now : computeEpochAtSlot Preset.mainnet (u64 (blockSlot block.message)) = getCurrentEpoch v.abs := by
    rw [← block_abs_slot, slot]; rfl
  have called : types.block.beacon_block.BeaconBlockRef.fork_name block.message.ref spec = ok (.Ok f.forkName) :=
    block_fork_name_ok setting.fits block.message (by rw [slot]; exact schedule)
  obtain ⟨domain, -, run⟩ := get_domain_ok (config := config) (kind := .BeaconProposer) rfl setting.fits.domain_beacon_proposer v
    (toU64 (getCurrentEpoch v.abs))
  obtain ⟨r, signed⟩ := SszType.hashTreeRoot_total (SszType.sized_of_countsBounded (by decide) (SigningData.mk (root known) domain))
  have run' : types.core.signing_data.SigningData.Insts.Tree_hashTreeHash.tree_hash_root
      { object_root := known, domain := toRoot domain } = ok (toRoot r) := by
    show treeRoot (SigningData.mk (root known) (root (toRoot domain))) = _
    rw [root_toRoot, treeRoot_ok signed]
  have key : v.validators.vals[(UScalar.cast .Usize (blockProposer block.message)).val]? = none := by
    rw [cast_index setting.h64]
    rw [block_abs_proposer] at missing
    exact (getValidator_error_iff.mp missing).1
  simp only [block_proposal_signature_set, block_proposal_signature_set_from_parts, lh, now, run, run', key,
    Option.bind_none, types.block.signed_beacon_block.SignedBeaconBlock.fork_name, called, bne_self_eq_false,
    Bool.false_eq_true, ↓reduceIte, core.result.Result.map_err,
    verify_block_signature.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey.call]
  exact ⟨_, rfl⟩

/-- The context gives the root of the block, and stores it. -/
theorem get_current_block_root_ok (h64 : System.Platform.numBits = 64) (v : View f) (block : BlockOf f)
    (ctxt : state_processing.consensus_context.ConsensusContext) (context : ContextOk v ctxt)
    (cached : ∀ r, ctxt.current_block_root = some r → treeRoot block.message.abs = ok r)
    (sized : ∀ a ∈ block.message.body.attestations, a.Sized) (slot : block.message.abs.slot = v.abs.slot) :
    ∃ r, treeRoot block.message.abs = ok r ∧
      state_processing.consensus_context.ConsensusContext.get_current_block_root ctxt block.signed =
        ok (.Ok r, { ctxt with current_block_root := some r }) := by
  have same : blockSlot block.message = ctxt.slot := by
    rw [context.slot]
    exact UScalar.eq_of_val_eq (by
      rw [block_abs_slot, View.abs_slot] at slot
      simpa [u64_toNat] using congrArg UInt64.toNat slot)
  have code (r : B256) (h : types.block.beacon_block.BeaconBlockRef.Insts.Tree_hashTreeHash.tree_hash_root block.message.ref = ok r) :
      state_processing.consensus_context.ConsensusContext.get_current_block_root { ctxt with current_block_root := none } block.signed =
        ok (.Ok r, { ctxt with current_block_root := some r }) := by
    simp only [state_processing.consensus_context.ConsensusContext.get_current_block_root,
      state_processing.consensus_context.ConsensusContext.check_slot, types.block.signed_beacon_block.SignedBeaconBlock.slot,
      lh, same, h, ↓reduceIte]
  cases present : ctxt.current_block_root with
  | none =>
    obtain ⟨r, hashed⟩ := SszType.hashTreeRoot_total (sized_message h64 block.message sized)
    refine ⟨toRoot r, treeRoot_ok hashed, ?_⟩
    have h : types.block.beacon_block.BeaconBlockRef.Insts.Tree_hashTreeHash.tree_hash_root block.message.ref = ok (toRoot r) := by
      rw [← treeRoot_ok hashed]
      generalize block.message = m
      cases f <;> rfl
    rw [← code _ h, ← present]
  | some r =>
    refine ⟨r, cached r present, ?_⟩
    have whole : { ctxt with current_block_root := some r } = ctxt := by rw [← present]
    simp only [state_processing.consensus_context.ConsensusContext.get_current_block_root,
      state_processing.consensus_context.ConsensusContext.check_slot, types.block.signed_beacon_block.SignedBeaconBlock.slot,
      lh, same, present, ↓reduceIte, whole]

/-- `verify_block_signature`, after `process_block_header`, which checks the slot and the proposer.

`cached`: the root that the caller gives in the context is the root of the block. `sized`: the spec's types give these
lengths. `schedule`: `per_block_processing` checks it before, with `fork_name` of the block. -/
theorem verify_block_signature_corr (setting : Setting spec config) (v : View f) (block : BlockOf f)
    (ctxt : state_processing.consensus_context.ConsensusContext) (context : ContextOk v ctxt)
    (cached : ∀ r, ctxt.current_block_root = some r → treeRoot block.message.abs = ok r)
    (sized : ∀ a ∈ block.message.body.attestations, a.Sized)
    (slot : block.abs.message.slot = v.abs.slot)
    (proposer : getBeaconProposerIndex v.abs = .ok block.abs.message.proposerIndex)
    (schedule : config.consensusForkAtEpoch (getCurrentEpoch v.abs) = f.fork) :
    ∃ r ctxt', verify_block_signature v.state block.signed ctxt spec = ok (r, ctxt') ∧
      ((r = .Ok () ∧ verifyBlockSignature config .bls v.abs block.abs = .ok true) ∨
        ∃ e, r = .Err e ∧ verifyBlockSignature config .bls v.abs block.abs ≠ .ok true) ∧
      ContextOk v ctxt' ∧ ∃ i b, ctxt' = { ctxt with proposer_index := i, current_block_root := b } := by
  rw [signed_abs_message] at slot proposer
  obtain ⟨known, rooted, run⟩ := get_current_block_root_ok setting.h64 v block ctxt context cached sized slot
  have context' : ContextOk v { ctxt with current_block_root := some known } :=
    ⟨context.slot, context.current, context.previous, context.proposer⟩
  obtain ⟨i, run', drawn, kept⟩ := get_proposer_index_ok setting v _ context'
  have named : blockProposer block.message = i := by
    rw [proposer, block_abs_proposer] at drawn
    exact UScalar.eq_of_val_eq (by simpa [u64_toNat] using congrArg UInt64.toNat (Except.ok.inj drawn))
  subst named
  suffices h : ∃ r, verify_block_signature v.state block.signed ctxt spec =
      ok (r, { ctxt with proposer_index := some (blockProposer block.message), current_block_root := some known }) ∧
      ((r = .Ok () ∧ verifyBlockSignature config .bls v.abs block.abs = .ok true) ∨
        ∃ e, r = .Err e ∧ verifyBlockSignature config .bls v.abs block.abs ≠ .ok true) by
    obtain ⟨r, code, cases⟩ := h
    exact ⟨r, _, code, cases, kept, _, _, rfl⟩
  have rejects {e : signature_sets.Error} (code : block_proposal_signature_set
          verify_block_signature.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey
          v.state v.state block.signed (some known) (some (blockProposer block.message)) spec = ok (.Err e)) :
      ∃ e, verify_block_signature v.state block.signed ctxt spec =
        ok (.Err e, { ctxt with proposer_index := some (blockProposer block.message), current_block_root := some known }) := by
    simp only [verify_block_signature, run, lh, run', code,
      BlockOperationError.From_state_processing_per_block_processing_signature_sets_Error.BlockOperationError.From_state_processing_per_block_processing_signature_sets_Error.from]
    exact ⟨_, rfl⟩
  cases found : getValidator v.abs block.message.abs.proposerIndex with
  | error fault =>
    obtain ⟨e, code⟩ := block_proposal_signature_set_unknown setting v block known slot schedule found
    obtain ⟨e, code⟩ := rejects code
    refine ⟨_, code, .inr ⟨_, rfl, ?_⟩⟩
    simp only [verifyBlockSignature, signed_abs_message, found, liftAccessor, Except.mapError, Bind.bind, Except.bind]
    exact nofun
  | ok p =>
    obtain ⟨domain, r, domained, signs, sets⟩ := block_proposal_signature_set_corr setting v block known slot rooted schedule found
    have equation : verifyBlockSignature config .bls v.abs block.abs =
        .ok (SignatureChecks.bls.verify p.pubkey (bytesOfVector r) block.abs.signature) := by
      simp only [verifyBlockSignature, signed_abs_message, found, domained, signs, liftAccessor, liftSsz, Except.mapError,
        Bind.bind, Except.bind]
      rfl
    rw [equation]
    rcases sets.cases with ⟨set, code, holds, same⟩ | ⟨set, code, holds, same⟩ | ⟨e, code, same⟩
    · refine ⟨_, ?_, .inl ⟨rfl, by rw [same]⟩⟩
      simp only [verify_block_signature, run, lh, run', code, holds, ↓reduceIte]
    · refine ⟨.Err (.Invalid .ProposalSignatureInvalid), ?_, .inr ⟨_, rfl, by rw [same]; simp⟩⟩
      simp only [verify_block_signature, run, lh, run', code, holds, ↓reduceIte, Bool.false_eq_true, errors.BlockOperationError.invalid]
    · obtain ⟨e, code⟩ := rejects code
      exact ⟨_, code, .inr ⟨_, rfl, by rw [same]; simp⟩⟩

end LeanLh.Refines.Signatures
