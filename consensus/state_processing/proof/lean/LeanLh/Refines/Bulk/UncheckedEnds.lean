module

public import LeanLh.Refines.Bulk.UncheckedOperations
public import LeanLh.Refines.Signatures.Bls

/-!
# The RANDAO reveal and the sync aggregate without checks

- `process_randao_skipped_corr`: a good reveal needs no check.
- `codeSync_skipped`: the same for the sync aggregate. The block signs the root of its parent, and `ParentRead` says that it is
  the root that the state has for the slot before.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls
open LeanLh.StateAbs LeanLh.Spec lean_entry LeanLh.Refines.Signatures LeanLh.Refines.Operations
open state_processing.per_block_processing state_processing.per_block_processing.altair.sync_committee

variable {f : Live} {spec : types.core.chain_spec.ChainSpec} {config : Config}

/-! ## The RANDAO reveal -/

/-- A good reveal passes the check of the spec. -/
theorem randaoRevealChecked_good {t : BeaconState Preset.mainnet f.fork} {signed : SignedBeaconBlock Preset.mainnet f.fork}
    (good : BodySigned config t signed) : randaoRevealChecked config .bls t signed.message.body = .ok () := by
  obtain ⟨i, drawn, keys, domain, r, all, domained, signs, valid⟩ := good.randao
  simp only [List.mapM_cons, List.mapM_nil, bind_ok_iff, pure, Except.pure, Except.ok.injEq] at all
  obtain ⟨key, read, _, rfl, rfl⟩ := all
  cases found : getValidator t i with
  | error e => simp [found] at read
  | ok proposer =>
    have key_ : proposer.pubkey = key := by simpa [found] using read
    have valid : SignatureChecks.bls.verify proposer.pubkey (bytesOfVector r) signed.message.body.randaoReveal = true := by
      rw [key_]
      exact (fastAggregateVerify_single key (bytesOfVector r) signed.message.body.randaoReveal).symm.trans valid
    simp only [randaoRevealChecked, drawn, found, domained, signs, liftAccessor, liftSsz, Except.mapError, Bind.bind, Except.bind,
      valid, ensure, ↓reduceIte]

/-- With a good reveal, `process_randao` with `.False` does the step of the spec. It keeps the context. -/
theorem process_randao_skipped_corr (setting : Setting spec config) (v : View f) (caches : CachesOk v) (block : BlockOf f)
    (signed : BodySigned config v.abs block.abs) (ctxt : state_processing.consensus_context.ConsensusContext)
    (context : ContextOk v ctxt) :
    BlockStepCorr (process_randao v.state block.message.ref .False ctxt spec)
      (processRandao config .bls v.abs block.message.body.abs)
      (fun _ w ctxt' => (∃ mixes, w = { v with randao_mixes := mixes }) ∧ CachesOk w ∧ ctxt' = ctxt ∧ ContextOk w ctxt') := by
  have checked := randaoRevealChecked_good signed
  rw [body_abs] at checked
  obtain ⟨mix, run, mixed, kept⟩ := Withdrawals.randao_mixed_ok setting v caches block.message.body
  have reads : types.block.beacon_block_body.BeaconBlockBodyRef.randao_reveal block.message.body.ref = ok (reveal block.message.body) := by
    cases f <;> rfl
  have bodies : types.block.beacon_block.BeaconBlockRef.body block.message.ref = ok block.message.body.ref := by cases f <;> rfl
  rw [processRandao_split, checked]
  simp only [process_randao, verify_false, lh, Bool.false_eq_true, ↓reduceIte, bodies, reads, run, mixed]
  exact .both ⟨(), v.withMix v.currentEpoch.val mix, _, rfl, rfl, ⟨_, rfl⟩, kept, rfl, Withdrawals.context_with_mixes context _⟩

/-! ## The sync aggregate -/

/-- The root of the slot before, in the state, is the parent of the block. -/
def ParentRead (t : BeaconState Preset.mainnet f.fork) (block : BeaconBlock Preset.mainnet f.fork) : Prop :=
  getBlockRootAtSlot t (saturatingSub t.slot 1) = .ok block.parentRoot

theorem ParentRead.congr {s t : BeaconState Preset.mainnet f.fork} {block : BeaconBlock Preset.mainnet f.fork} (h : ParentRead s block)
    (same : SameSigners config s t) : ParentRead t block := same.root.trans h

theorem process_sync_aggregate_skipped (setting : Setting spec config) (v : View f) (block : BlockOf f)
    (signed : BodySigned config v.abs block.abs) (parent : ParentRead v.abs block.abs.message)
    (size : block.message.body.sync.sync_committee_bits.bits.length = 512)
    (sums : SyncKeysOk (v.abs.currentSyncCommittee f.altair).value) (proposer : U64) :
    process_sync_aggregate v.state block.message.body.sync proposer .False spec =
      process_sync_aggregate v.state block.message.body.sync proposer .True spec := by
  have aggregate : block.abs.message.body.syncAggregate f.altair = syncAggregate block.message.body.sync := by cases f <;> rfl
  have read := get_block_root_corr setting v (core.num.U64.saturating_sub v.slot 1#u64)
  rw [u64_saturating_sub, show u64 1#u64 = 1 from rfl, ← View.abs_slot] at read
  have parent : getBlockRootAtSlot v.abs (saturatingSub v.abs.slot 1) = .ok block.abs.message.parentRoot := parent
  rcases read with ⟨_, b', run, value, b, rfl, rfl⟩ | ⟨_, _, _, value, _⟩
  swap
  · rw [parent] at value; cases value
  rw [parent] at value
  have named := Except.ok.inj value
  obtain ⟨keys, domain, r, all, domained, signs, valid⟩ := signed.sync
  obtain ⟨keys', domain', r', all', domained', signs', set⟩ :=
    sync_aggregate_signature_set_corr setting v f.altair block.message.body.sync b size sums
  rw [aggregate] at all valid
  obtain rfl := Except.ok.inj (all.symm.trans all')
  obtain rfl := Except.ok.inj (domained.symm.trans domained')
  rw [← named] at signs'
  obtain rfl := Except.ok.inj (signs.symm.trans signs')
  have is_valid : ∀ x, process_sync_aggregate.closure_1.Insts.CoreOpsFunctionFnOnceTupleGenericSignatureSetPublicKeyBlstAggregatePublicKeySignatureBlstAggregateSignatureBool.call_once () x =
      ok (!Signatures.valid x) := by
    intro x
    simp only [process_sync_aggregate.closure_1.Insts.CoreOpsFunctionFnOnceTupleGenericSignatureSetPublicKeyBlstAggregatePublicKeySignatureBlstAggregateSignatureBool.call_once, lh]
    rfl
  unfold process_sync_aggregate
  refine bind_same fun _ => ?_
  refine bind_same fun step => ?_
  cases step with
  | Break => rfl
  | Continue committee =>
    refine bind_same fun _ => ?_
    rcases set with ⟨built, -⟩ | ⟨set, built, same⟩
    · simp only [verify_false, verify_true, lh, run, built, core.option.Option.is_some_and, Bool.false_eq_true, ↓reduceIte]
    · have good : Signatures.valid set = true := by rw [← same]; exact valid
      simp only [verify_false, verify_true, lh, run, built, core.option.Option.is_some_and, is_valid, good, Bool.not_true,
        Bool.false_eq_true, ↓reduceIte]

theorem codeSync_skipped (setting : Setting spec config) (v : View f) (block : BlockOf f)
    (signed : BodySigned config v.abs block.abs) (parent : ParentRead v.abs block.abs.message)
    (size : block.message.body.sync.sync_committee_bits.bits.length = 512)
    (sums : SyncKeysOk (v.abs.currentSyncCommittee f.altair).value) (proposer : U64)
    (ctxt : state_processing.consensus_context.ConsensusContext) :
    BlockCode.codeSync v.state block.message.body.ref proposer .False ctxt spec =
      BlockCode.codeSync v.state block.message.body.ref proposer .True ctxt spec := by
  have read : types.block.beacon_block_body.BeaconBlockBodyRef.sync_aggregate block.message.body.ref =
      ok (.Ok block.message.body.sync) := by cases f <;> rfl
  unfold BlockCode.codeSync
  simp only [read, lh, process_sync_aggregate_skipped setting v block signed parent size sums proposer]

end LeanLh.Refines.Bulk
