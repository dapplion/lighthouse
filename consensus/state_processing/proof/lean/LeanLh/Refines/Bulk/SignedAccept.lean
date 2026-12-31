module

public import LeanLh.Refines.Bulk.SignedOps

/-!
# A block that the spec accepts has good signatures on the state before it

`signed_of_rest` for the steps after the payload of the parent, and `signed_of_accept` for the whole block.
-/

@[expose] public section

namespace LeanLh.Refines.Bulk

open EthLib EthLib.Base EthLib.Base.Uint64 EthLib.Consensus EthLib.Cryptography.Bls EthLib.Serialization.Ssz
open LeanLh.Spec lean_entry

variable {f : Live} {config : Config}

/-! ## The bid -/

/-- What the withdrawals keep of the builders and the checkpoints: the answer of `isActiveBuilder`. -/
def ActiveBuildersKept {fork : Base.Fork} (s t : BeaconState Preset.mainnet fork) : Prop :=
  t.finalizedCheckpoint = s.finalizedCheckpoint ∧ ∀ gloas,
    (t.builders gloas).data.map (fun b => (b.depositEpoch, b.withdrawableEpoch)) =
      (s.builders gloas).data.map (fun b => (b.depositEpoch, b.withdrawableEpoch))

theorem activeBuildersKept_withdrawals {fork : Base.Fork} {s t : BeaconState Preset.mainnet fork} {capella : .shapella ≤ fork}
    {payload : Until .glamsterdam fork (ExecutionPayload Preset.mainnet fork)}
    (ran : processWithdrawals s capella payload = .ok t) : ActiveBuildersKept s t :=
  processWithdrawals_of ActiveBuildersKept ⟨rfl, fun _ => rfl⟩ (fun _ applied =>
    applyExpectedWithdrawals_of_updates ActiveBuildersKept (fun _ => ⟨rfl, fun _ => rfl⟩)
      (fun one two => ⟨two.1.trans one.1, fun gloas => (two.2 gloas).trans (one.2 gloas)⟩)
      (fun {s _ withdrawal} step => by
        obtain ⟨run, ⟨named, inside, rfl⟩ | ⟨-, lowered⟩⟩ := applyWithdrawal_cases step
        · have read := getBuilder_eq_ok_iff.mp (run.builderOk named)
          refine ⟨rfl, fun gloas => Array.ext_getElem? fun i => ?_⟩
          by_cases same : i = (convertValidatorIndexToBuilderIndex withdrawal.validatorIndex).toNat
          · subst same
            simp [BeaconState.putBuilder, read]
          · simp [BeaconState.putBuilder, Ne.symm same]
        · obtain ⟨_, rfl⟩ := decreaseBalance_eq_ok_iff.mp lowered
          exact ⟨rfl, fun _ => rfl⟩)
      (fun _ _ => ⟨rfl, fun _ => rfl⟩) (fun _ _ _ => ⟨rfl, fun _ => rfl⟩) (fun _ _ _ _ => ⟨rfl, fun _ => rfl⟩)
      (fun _ _ => ⟨rfl, fun _ => rfl⟩) (fun _ _ => ⟨rfl, fun _ => rfl⟩) (fun _ _ _ => ⟨rfl, fun _ => rfl⟩) applied) ran

theorem ActiveBuildersKept.back {fork : Base.Fork} {s t : BeaconState Preset.mainnet fork} (kept : ActiveBuildersKept s t)
    {gloas : .glamsterdam ≤ fork} {i : BuilderIndex} (active : isActiveBuilder t gloas i = .ok true) :
    isActiveBuilder s gloas i = .ok true := by
  simp only [isActiveBuilder, bind_ok_iff] at active ⊢
  obtain ⟨b, found, answer⟩ := active
  have at_ := congrArg (·[i.toNat]?) (kept.2 gloas)
  simp only [Array.getElem?_map, getBuilder_eq_ok_iff.mp found, Option.map_some] at at_
  obtain ⟨b', there, same⟩ := Option.map_eq_some_iff.mp at_.symm
  refine ⟨b', getBuilder_eq_ok_iff.mpr there, ?_⟩
  rw [← kept.1, (Prod.mk.inj same).1, (Prod.mk.inj same).2]
  exact answer

variable {s t : BeaconState Preset.mainnet f.fork}

/-- A bid that is not the proposer's own is for the current slot, and an active builder signed it. -/
theorem bid_of_execution {body : BeaconBlockBody Preset.mainnet f.fork}
    (ran : processBlockExecution config .bls (.constant true) s body f.bellatrix = .ok t) (gloas : .glamsterdam ≤ f.fork)
    (other : (body.signedExecutionPayloadBid gloas).message.builderIndex ≠ BUILDER_INDEX_SELF_BUILD) :
    ∃ m, SignerStep s m ∧ ActiveBuildersKept s m ∧
      isActiveBuilder m gloas (body.signedExecutionPayloadBid gloas).message.builderIndex = .ok true ∧
      (body.signedExecutionPayloadBid gloas).message.slot = m.slot ∧
      verifyExecutionPayloadBidSignature config .bls m gloas (body.signedExecutionPayloadBid gloas) = .ok true := by
  obtain ⟨run, -⟩ := processBlockExecution_ok ran
  have withdrawn := run.withdrawnOk (Nat.le_trans (by decide) gloas)
  obtain ⟨checked, -⟩ := processExecutionPayloadBid_ok (run.bidOk gloas)
  obtain ⟨builder, -, slot, -⟩ := checkExecutionPayloadBid_ok_iff.mp checked
  simp only [checkBidBuilder, other, ↓reduceIte, bind_ok_iff, ensure_ok_iff, Consensus.liftAccessor_ok] at builder
  obtain ⟨_, active, _, rfl, _, _, _, _, _, _, _, _, valid, good, isTrue⟩ := builder
  subst isTrue
  exact ⟨run.withdrawn, signerStep_processWithdrawals withdrawn, activeBuildersKept_withdrawals withdrawn, active, slot, good⟩

/-! ## The block -/

/-- The bid of a good block has an active builder, on the state after the payload of the parent. -/
theorem rest_active {block : BlockOf f} {t after : BeaconState Preset.mainnet f.fork} {parentSlot : Consensus.Slot}
    (accepts : (do
      let headed ← processBlockHeader t block.abs.message
      checkBlockSignature true config .bls headed block.abs
      afterHeader config headed block.abs.message.body parentSlot) = .ok after) (gloas : .glamsterdam ≤ f.fork)
    (other : (block.abs.message.body.signedExecutionPayloadBid gloas).message.builderIndex ≠ BUILDER_INDEX_SELF_BUILD) :
    isActiveBuilder t gloas (block.abs.message.body.signedExecutionPayloadBid gloas).message.builderIndex = .ok true := by
  simp only [afterHeader, bind_ok_iff] at accepts
  obtain ⟨headed, header, _, _, paid, execution, _⟩ := accepts
  obtain ⟨m, -, kept, active, -⟩ := bid_of_execution execution gloas other
  have before := kept.back active
  obtain ⟨_, _, rfl⟩ := processBlockHeader_eq header
  exact before

/-- The same for the steps after the payload of the parent, on the state `t` that it leaves. -/
theorem signed_of_rest (block : BlockOf f) {t after : BeaconState Preset.mainnet f.fork} (rooted : ParentRooted t)
    (versionsOk : Signatures.VersionsOk config t) {parentSlot : Consensus.Slot}
    (accepts : (do
      let headed ← processBlockHeader t block.abs.message
      checkBlockSignature true config .bls headed block.abs
      afterHeader config headed block.abs.message.body parentSlot) = .ok after) :
    BlockSigned config t block.abs ∧ ∀ a ∈ block.abs.message.body.attestations.data.toList, Countable t a := by
  simp only [afterHeader, bind_ok_iff] at accepts
  obtain ⟨headed, header, ⟨⟩, signed, paid, execution, revealed, randao, voted, eth1, operated, operations, sync⟩ := accepts
  obtain ⟨slot, newer, proposer, parent, -⟩ := processBlockHeader_checks header
  have one := signerStep_processBlockHeader header
  have two := one.trans (signerStep_processBlockExecution execution)
  have three := two.trans (signerStep_processRandao randao)
  have four := three.trans (signerStep_processEth1Data eth1)
  have five := four.trans (signerStep_processOperations (fulu_le f) operations)
  have ops := operationsSigned ((four.toSignerFields.facts (config := config)).versionsOk versionsOk) operations
  have back := four.symm.toSignerFields.facts (config := config)
  refine ⟨⟨{
    randao := ?_
    proposerSlashings := fun x listed => back.slashing (ops.proposerSlashings x listed)
    attesterSlashings := fun x listed a one => back.signedBy (ops.attesterSlashings x listed a one)
    attestations := fun a listed _ => back.attestation (ops.countable a listed) (ops.attestations a listed)
    exits := fun x listed => back.exit (ops.exits x listed)
    changes := by rw [back.genesis]; exact ops.changes
    sync := ?_
    bid := fun gloas other => ?_
    payloadAttestations := fun gloas a listed => back.payloadAttestation (ops.payloadAttestations gloas a listed) }, proposer, ?_⟩,
    fun a listed => (back.countable a).mpr (ops.countable a listed)⟩
  · obtain ⟨run, -⟩ := processRandao_eq randao
    have facts := two.symm.toSignerFields.facts (config := config)
    refine ⟨run.index, by rw [facts.proposer]; exact run.indexOk, ?_⟩
    rw [facts.epoch]
    refine facts.signedBy ⟨[run.proposer.pubkey], run.domain, run.signingRoot, ?_, run.domainOk, run.signingRootOk, ?_⟩
    · simp [List.mapM_cons, run.proposerOk, Bind.bind, Except.bind, pure, Except.pure, Functor.map, Except.map]
    · exact (Signatures.fastAggregateVerify_single _ _ _).trans run.verified
  · obtain ⟨keys, domain, root, r, keysOk, domainOk, read, rootOk, good⟩ := processSyncAggregate_signed sync
    have facts := five.symm.toSignerFields.facts (config := config)
    have same : getBlockRootAtSlot t (saturatingSub t.slot 1) = .ok root := by
      simpa only [getBlockRootAtSlot, five.slot, five.roots] using read
    have known := rooted _ parent (by rw [← slot]; exact newer)
    cases same.symm.trans known
    exact ⟨keys, domain, r, by rw [facts.committee]; exact keysOk, by rw [facts.domain, facts.slot]; exact domainOk, rootOk, good⟩
  · obtain ⟨m, kept, -, -, now, good⟩ := bid_of_execution execution gloas other
    have step := one.trans kept
    have onto := step.toSignerFields.facts (config := config)
    exact (step.symm.toSignerFields.facts (config := config)).bid (fun _ found => step.symm.builder gloas found)
      ((bidSignature_iff (onto.versionsOk versionsOk) now).mp good)
  · rw [(one.symm.toSignerFields.facts (config := config)).block]
    exact signed

/-- A block that the spec accepts has only good signatures, all on the state before the block. -/
theorem signed_of_accept (v : View f) (_start : BlockReadyStart v) (block : BlockOf f) (needs : BlockNeeds config v block)
    (rooted : ParentRooted v.abs) (finalized : v.abs.finalizedCheckpoint.epoch ≤ getCurrentEpoch v.abs)
    {after : BeaconState Preset.mainnet f.fork} (accepts : blockOnState config v.abs block = .ok after) :
    BlockSigned config v.abs block.abs ∧ ∀ a ∈ block.abs.message.body.attestations.data.toList, Countable v.abs a := by
  obtain ⟨u, parent, rest⟩ := bind_ok_iff.mp ((blockOnState_iff config v.abs block after).mp accepts)
  have fields := (parentStep_part parent).toSignerFields
  obtain ⟨signed, counted⟩ := signed_of_rest block (rooted.parent parent)
    ((fields.facts (config := config)).versionsOk needs.state.versions) rest
  exact ⟨(blockSigned_parent finalized parent (rest_active rest)).mpr signed,
    fun a listed => fields.symm.countable a (counted a listed)⟩

end LeanLh.Refines.Bulk
