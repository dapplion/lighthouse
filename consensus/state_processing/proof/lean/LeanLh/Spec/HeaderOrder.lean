module

public import LeanLh.Spec.HeaderFrame
public import EthLib.Consensus.Proofs.Transition.Invariants
public import EthLib.Consensus.Proofs.Transition.PayloadInputs
public import EthLib.Consensus.Proofs.Transition.Requests
public import EthLib.Consensus.Transition.StateTransition

/-!
# The payload of the parent and the header of a block commute

EthLib runs the payload of the parent, then the header of the block.
Silver runs the header first.

`parent_payload_header_swap` shows that the two orders succeed together, with one result.

Source: `Refines/HeaderOrder.lean` of the Silver proof.
-/

@[expose] public section

namespace LeanLh.Spec

open EthLib EthLib.Base EthLib.Consensus EthLib.Serialization.Ssz

variable {fork : Fork}

/-- Each position of the registry keeps its slashed flag. -/
def SlashedFlagsKept (s t : BeaconState Preset.mainnet fork) : Prop :=
  ∀ position, slashedFlagAt t position = slashedFlagAt s position

theorem slashedFlagsKept_withdrawalRequest {config : Config} {s t : BeaconState Preset.mainnet fork}
    {electra : .pectra ≤ fork} {request : WithdrawalRequest}
    (ok : processWithdrawalRequest config s electra request = .ok t) : SlashedFlagsKept s t := by
  unfold processWithdrawalRequest at ok
  simp only [bind, Except.bind, pure, Except.pure] at ok
  repeat' split at ok
  all_goals try first
    | (cases ok; exact fun _ => rfl)
    | cases ok
  · exact fun position => slashedFlagAt_initiateValidatorExit (liftAccessor_ok.mp ok) position
  · intro position
    unfold slashedFlagAt
    rw [(requestPartialWithdrawal_kept ok).1]

theorem slashedFlagsKept_consolidationRun {config : Config} {s : BeaconState Preset.mainnet fork}
    {electra : .pectra ≤ fork} {sourceIndex targetIndex : ValidatorIndex} {source : Validator}
    (run : ConsolidationRun config s electra sourceIndex source targetIndex)
    (hsource : ∃ p : Fin s.validators.data.size,
      liftAccessor (liftArith (Uint64.ofNatChecked p.val)) = .ok sourceIndex ∧ s.validators.data[p] = source) :
    SlashedFlagsKept s run.result := by
  obtain ⟨p, hp, rfl⟩ := hsource
  simp only [liftAccessor_ok, liftArith, mapError_ok_iff] at hp
  have hidx := (Uint64.ofNatChecked_ok_iff.mp hp).2
  have hset := run.writtenOk
  rw [setValidator_eq_setValidatorAt] at hset
  intro position
  show slashedFlagAt run.written position = slashedFlagAt s position
  exact slashedFlagAt_setValidatorAt (state := run.churn.result.1) (old := s.validators.data[p])
    (getValidatorAt_eq_ok_iff.mpr (by
      show s.validators.data[sourceIndex.toNat]? = _
      rw [hidx]
      exact Array.getElem?_eq_getElem p.isLt)) hset rfl position

theorem slashedFlagsKept_consolidationRequest {config : Config} {s t : BeaconState Preset.mainnet fork}
    {electra : .pectra ≤ fork} {request : ConsolidationRequest}
    (ok : processConsolidationRequest config s electra request = .ok t) : SlashedFlagsKept s t := by
  unfold processConsolidationRequest at ok
  simp only [bind, Except.bind, pure, Except.pure] at ok
  repeat' split at ok
  all_goals try first
    | (cases ok; exact fun _ => rfl)
    | cases ok
  · have ok := liftAccessor_ok.mp ok
    obtain ⟨run, rfl⟩ := switchToCompoundingValidator_steps ok
    obtain ⟨_, queued⟩ := queueExcessActiveBalance_writes run.queuedOk
    intro position
    rw [SwitchToCompoundingValidatorRun.result, queued]
    show slashedFlagAt run.switched position = _
    have hset := run.switchedOk
    rw [setValidator_eq_setValidatorAt] at hset
    have hget := run.validatorOk
    rw [getValidator_eq_getValidatorAt] at hget
    exact slashedFlagAt_setValidatorAt hget hset rfl position
  · obtain ⟨run, rfl⟩ := queueConsolidation_steps ok
    exact slashedFlagsKept_consolidationRun run ⟨_, by assumption, rfl⟩

theorem slashedFlagsKept_processParentExecutionPayload {config : Config} {checks : SignatureChecks}
    {s t : BeaconState Preset.mainnet fork} {gloas : .glamsterdam ≤ fork} {body : BeaconBlockBody Preset.mainnet fork}
    (computed : processParentExecutionPayload config checks s gloas body = .ok t) : SlashedFlagsKept s t :=
  processParentExecutionPayload_step_of SlashedFlagsKept (fun _ _ => rfl) (fun one two position =>
    (two position).trans (one position)) (fun _ same position => by unfold slashedFlagAt; rw [same])
    slashedFlagsKept_withdrawalRequest slashedFlagsKept_consolidationRequest computed

/-- The header of a block reads the slot, the latest header, the proposer and its slashed flag only. -/
theorem processBlockHeader_of_kept {s t : BeaconState Preset.mainnet fork} (block : BeaconBlock Preset.mainnet fork)
    (hslot : t.slot = s.slot) (hheader : t.latestBlockHeader = s.latestBlockHeader)
    (hproposer : getBeaconProposerIndex t = getBeaconProposerIndex s) (hslashed : SlashedFlagsKept s t) :
    processBlockHeader t block =
      (processBlockHeader s block).map (fun headed => withHeader headed.latestBlockHeader t) := by
  have hflag : (getValidator t block.proposerIndex).map (·.slashed) =
      (getValidator s block.proposerIndex).map (·.slashed) := slashedFlag_eq_of_slashed (hslashed _)
  unfold processBlockHeader
  rw [← hslot, hheader, hproposer]
  simp only [map_bind_except, map_pure_except]
  refine bind_congr fun _ => bind_congr fun _ => bind_congr fun _ => bind_congr fun _ => bind_congr fun _ =>
    bind_congr fun _ => bind_congr fun _ => ?_
  rcases hgt : getValidator t block.proposerIndex with e1 | v1 <;>
    rcases hgs : getValidator s block.proposerIndex with e2 | v2 <;>
    simp only [hgt, hgs, Except.map] at hflag
  · cases hflag
    rfl
  · cases hflag
  · cases hflag
  · have hb : v1.slashed = v2.slashed := by injection hflag
    simp only [liftAccessor, Except.mapError, bind, Except.bind, hb]
    rfl

/-- The payload of the parent then the header, and the header then the payload, succeed together.

They then give one state. The second order takes the slot of the parent from the state before the header. -/
theorem parent_payload_header_swap (config : Config) (checks : SignatureChecks)
    (s : BeaconState Preset.mainnet fork) (gloas : .glamsterdam ≤ fork) (block : BeaconBlock Preset.mainnet fork)
    (after : BeaconState Preset.mainnet fork) :
    (processParentExecutionPayload config checks s gloas block.body >>= (processBlockHeader · block)) = .ok after ↔
      (processBlockHeader s block >>= fun headed =>
        processParentExecutionPayloadAt config checks headed gloas block.body s.latestBlockHeader.slot) =
        .ok after := by
  have hself := processBlockHeader_of_kept (s := s) (t := s) block rfl rfl rfl (fun _ => rfl)
  have hat : ∀ h, processParentExecutionPayloadAt config checks (withHeader h s) gloas block.body
      s.latestBlockHeader.slot = (processParentExecutionPayload config checks s gloas block.body).map (withHeader h) :=
    fun h => processParentExecutionPayloadAt_withHeader config checks h s gloas block.body _
  rcases hparent : processParentExecutionPayload config checks s gloas block.body with e | t
  · rcases hheaded : processBlockHeader s block with e' | headed
    · exact ⟨nofun, nofun⟩
    · rw [hheaded] at hself
      have hshape : headed = withHeader headed.latestBlockHeader s := by simpa [Except.map] using hself
      rw [hshape]
      simp only [bind, Except.bind, hat, hparent, Except.map]
  · have hkept := payloadInputs_processParentExecutionPayload (after := t) hparent
    have hswap := processBlockHeader_of_kept (s := s) (t := t) block hkept.slot hkept.latestBlockHeader
      (getBeaconProposerIndex_processParentExecutionPayload hparent) (slashedFlagsKept_processParentExecutionPayload hparent)
    rcases hheaded : processBlockHeader s block with e' | headed
    · simp only [bind, Except.bind, hswap, hheaded, Except.map]
    · rw [hheaded] at hself
      have hshape : headed = withHeader headed.latestBlockHeader s := by simpa [Except.map] using hself
      rw [hshape]
      simp only [bind, Except.bind, hswap, hheaded, hat, hparent, Except.map]

theorem bind_ok_congr {ε α β : Type} {x y : Except ε α} (h : ∀ a, x = .ok a ↔ y = .ok a) (k : α → Except ε β)
    (b : β) : (x >>= k) = .ok b ↔ (y >>= k) = .ok b := by
  rcases x with e | a <;> rcases y with e' | a'
  · exact ⟨nofun, nofun⟩
  · exact absurd ((h a').2 rfl) nofun
  · exact absurd ((h a).1 rfl) nofun
  · cases (h a).1 rfl
    rfl

/-- A Gloas block succeeds exactly when its steps succeed in the order of Silver, with one result.

Silver runs the header, then the payload of the parent with the slot of the parent given. -/
theorem processBlockAltair_gloas (config : Config) (checks : SignatureChecks)
    (engine : ExecutionEngine Preset.mainnet fork) (s : BeaconState Preset.mainnet fork)
    (block : BeaconBlock Preset.mainnet fork) (gloas : .glamsterdam ≤ fork) (before : fork < .hegota)
    (after : BeaconState Preset.mainnet fork) :
    processBlockAltair config checks engine s block (Nat.le_trans (by decide) gloas) = .ok after ↔
      (processBlockHeader s block >>= fun headed =>
        processParentExecutionPayloadAt config checks headed gloas block.body s.latestBlockHeader.slot >>= fun t =>
        processBlockExecution config checks engine t block.body (Nat.le_trans (by decide) gloas) >>= fun t0 =>
        processRandao config checks t0 block.body >>= fun t1 =>
        processEth1Data before t1 block.body >>= fun t2 =>
        processOperations config checks t2 block.body s.latestBlockHeader.slot >>= fun t3 =>
        processSyncAggregate config checks t3 (Nat.le_trans (by decide) gloas)
          (block.body.syncAggregate (Nat.le_trans (by decide) gloas))) = .ok after := by
  have hbel : Fork.bellatrix ≤ fork := Nat.le_trans (by decide) gloas
  have hspec : processBlockAltair config checks engine s block (Nat.le_trans (by decide) gloas) =
      ((processParentExecutionPayload config checks s gloas block.body >>= (processBlockHeader · block)) >>= fun t =>
        processBlockExecution config checks engine t block.body (Nat.le_trans (by decide) gloas) >>= fun t0 =>
        processRandao config checks t0 block.body >>= fun t1 =>
        processEth1Data before t1 block.body >>= fun t2 =>
        processOperations config checks t2 block.body s.latestBlockHeader.slot >>= fun t3 =>
        processSyncAggregate config checks t3 (Nat.le_trans (by decide) gloas)
          (block.body.syncAggregate (Nat.le_trans (by decide) gloas))) := by
    unfold processBlockAltair stateBeforeOperations
    simp only [gloas, hbel, before, ↓reduceDIte, bind_assoc]
  rw [hspec, bind_ok_congr (parent_payload_header_swap config checks s gloas block), bind_assoc]

end LeanLh.Spec
