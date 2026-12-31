module

public import LeanLh.Refines.Step

/-!
# `per_block_processing` in parts

The text of the translation, cut in six parts. `per_block_processing_eq` says that together they are the function.
-/

@[expose] public section

namespace LeanLh.Refines.BlockCode

open Aeneas Aeneas.Std Result ControlFlow Error
open lean_entry

/-- The sync aggregate, then the metrics. -/
noncomputable def codeSync (state11 : types.state.beacon_state.BeaconState) (bbbr : types.block.beacon_block_body.BeaconBlockBodyRef) (val1 : Std.U64)
    (verify_signatures : state_processing.per_block_processing.VerifySignatures) (ctxt5 : state_processing.consensus_context.ConsensusContext)
    (spec : types.core.chain_spec.ChainSpec) : Result ((core.result.Result Unit state_processing.per_block_processing.errors.BlockProcessingError) × types.state.beacon_state.BeaconState × state_processing.consensus_context.ConsensusContext) := do
  let r13 ← types.block.beacon_block_body.BeaconBlockBodyRef.sync_aggregate bbbr
  let (state12, ctxt6, ret4) ←
    match r13 with
    | core.result.Result.Ok sync_aggregate =>
      do
      let (r14, state13) ← state_processing.per_block_processing.altair.sync_committee.process_sync_aggregate state11 sync_aggregate val1 verify_signatures spec
      let cf11 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r14
      let ret5 ←
        match cf11 with
        | core.ops.control_flow.ControlFlow.Continue _ => ok none
        | core.ops.control_flow.ControlFlow.Break residual =>
          do
          let r15 ←
            core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Unit (core.convert.FromSame state_processing.per_block_processing.errors.BlockProcessingError) residual
          ok (some r15)
      ok (state13, ctxt5, ret5)
    | core.result.Result.Err _ => ok (state11, ctxt5, none)
  match ret4 with
  | none =>
    let b3 ← types.state.progressive_balances_cache.is_progressive_balances_enabled state12
    let ret5 ←
      if b3
      then
        do
        let pbc ← types.state.beacon_state.BeaconState.progressive_balances_cache state12
        let r14 ← state_processing.common.update_progressive_balances_cache.update_progressive_balances_metrics pbc
        let cf11 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r14
        match cf11 with
        | core.ops.control_flow.ControlFlow.Continue _ => ok none
        | core.ops.control_flow.ControlFlow.Break residual =>
          let r15 ←
            core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Unit
              state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromBeaconStateError residual
          ok (some r15)
      else ok none
    match ret5 with
    | none => ok (core.result.Result.Ok (), state12, ctxt6)
    | some r14 => ok (r14, state12, ctxt6)
  | some r14 => ok (r14, state12, ctxt6)

/-- The RANDAO reveal, the eth1 data and the operations, then `codeSync`. -/
noncomputable def codeTail (state8 : types.state.beacon_state.BeaconState) (block : types.block.beacon_block.BeaconBlockRef) (bbbr : types.block.beacon_block_body.BeaconBlockBodyRef) (val1 : Std.U64)
    (parent_slot : Option types.core.slot_epoch.Slot)
    (verify_signatures verify_randao : state_processing.per_block_processing.VerifySignatures) (ctxt3 : state_processing.consensus_context.ConsensusContext)
    (spec : types.core.chain_spec.ChainSpec) : Result ((core.result.Result Unit state_processing.per_block_processing.errors.BlockProcessingError) × types.state.beacon_state.BeaconState × state_processing.consensus_context.ConsensusContext) := do
  let (r10, state9, ctxt4) ← state_processing.per_block_processing.process_randao state8 block verify_randao ctxt3 spec
  let cf8 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r10
  match cf8 with
  | core.ops.control_flow.ControlFlow.Continue _ =>
    let fn ← types.state.beacon_state.BeaconState.fork_name_unchecked state9
    let b3 ← types.fork.fork_name.ForkName.heze_enabled fn
    let (state10, ctxt5, ret4) ←
      if b3
      then ok (state9, ctxt4, none)
      else
        do
        let r11 ← types.block.beacon_block_body.BeaconBlockBodyRef.eth1_data bbbr
        let cf9 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r11
        match cf9 with
        | core.ops.control_flow.ControlFlow.Continue val2 =>
          let (r12, state11) ← state_processing.per_block_processing.process_eth1_data state9 val2
          let cf10 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r12
          let ret5 ←
            match cf10 with
            | core.ops.control_flow.ControlFlow.Continue _ => ok none
            | core.ops.control_flow.ControlFlow.Break residual =>
              do
              let r13 ←
                core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Unit
                  state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromBeaconStateError residual
              ok (some r13)
          ok (state11, ctxt4, ret5)
        | core.ops.control_flow.ControlFlow.Break residual =>
          let r12 ←
            core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Unit state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromBeaconStateError
              residual
          ok (state9, ctxt4, some r12)
    match ret4 with
    | none =>
      let (r11, state11, ctxt6) ← state_processing.per_block_processing.process_operations.process_operations state10 bbbr verify_signatures parent_slot ctxt5 spec
      let cf9 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r11
      match cf9 with
      | core.ops.control_flow.ControlFlow.Continue _ =>
        codeSync state11 bbbr val1 verify_signatures ctxt6 spec
      | core.ops.control_flow.ControlFlow.Break residual =>
        let r12 ←
          core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Unit (core.convert.FromSame state_processing.per_block_processing.errors.BlockProcessingError) residual
        ok (r12, state11, ctxt6)
    | some r11 => ok (r11, state10, ctxt5)
  | core.ops.control_flow.ControlFlow.Break residual =>
    let r11 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Unit (core.convert.FromSame state_processing.per_block_processing.errors.BlockProcessingError) residual
    ok (r11, state9, ctxt4)

/-- The withdrawals and the payload, or the bid of Gloas. -/
noncomputable def codeExecution (b2 : Bool) (state7 : types.state.beacon_state.BeaconState) (bbbr : types.block.beacon_block_body.BeaconBlockBodyRef)
    (verify_signatures : state_processing.per_block_processing.VerifySignatures) (spec : types.core.chain_spec.ChainSpec) :
    Result (types.state.beacon_state.BeaconState × Option types.core.slot_epoch.Slot × Option (core.result.Result Unit state_processing.per_block_processing.errors.BlockProcessingError)) :=
  if b2
  then
    do
    let fn ← types.state.beacon_state.BeaconState.fork_name_unchecked state7
    let b3 ← types.fork.fork_name.ForkName.gloas_enabled fn
    if b3
    then
      let (r10, state9) ← state_processing.per_block_processing.withdrawals.gloas.process_withdrawals state7 spec
      let cf8 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r10
      match cf8 with
      | core.ops.control_flow.ControlFlow.Continue _ =>
        let r11 ← types.block.beacon_block_body.BeaconBlockBodyRef.signed_execution_payload_bid bbbr
        let cf9 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r11
        match cf9 with
        | core.ops.control_flow.ControlFlow.Continue val2 =>
          let r12 ← types.state.beacon_state.BeaconState.latest_execution_payload_bid state9
          let cf10 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r12
          match cf10 with
          | core.ops.control_flow.ControlFlow.Continue val3 =>
            let (r13, state10) ← state_processing.per_block_processing.process_execution_payload_bid state9 val2 verify_signatures spec
            let cf11 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r13
            let ret4 ←
              match cf11 with
              | core.ops.control_flow.ControlFlow.Continue _ => ok none
              | core.ops.control_flow.ControlFlow.Break residual =>
                do
                let r14 ←
                  core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Unit (core.convert.FromSame state_processing.per_block_processing.errors.BlockProcessingError) residual
                ok (some r14)
            ok (state10, some val3.slot, ret4)
          | core.ops.control_flow.ControlFlow.Break residual =>
            let r13 ←
              core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Unit
                state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromBeaconStateError residual
            ok (state9, none, some r13)
        | core.ops.control_flow.ControlFlow.Break residual =>
          let r12 ←
            core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Unit state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromBeaconStateError
              residual
          ok (state9, none, some r12)
      | core.ops.control_flow.ControlFlow.Break residual =>
        let r11 ←
          core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Unit (core.convert.FromSame state_processing.per_block_processing.errors.BlockProcessingError) residual
        ok (state9, none, some r11)
    else
      let b4 ← types.fork.fork_name.ForkName.capella_enabled fn
      let (state9, ret4) ←
        if b4
        then
          do
          let r10 ← types.block.beacon_block_body.BeaconBlockBodyRef.execution_payload bbbr
          let cf8 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r10
          match cf8 with
          | core.ops.control_flow.ControlFlow.Continue val2 =>
            let (r11, state10) ← state_processing.per_block_processing.withdrawals.capella_electra.process_withdrawals state7 val2 spec
            let cf9 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r11
            let ret5 ←
              match cf9 with
              | core.ops.control_flow.ControlFlow.Continue _ => ok none
              | core.ops.control_flow.ControlFlow.Break residual =>
                do
                let r12 ←
                  core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Unit (core.convert.FromSame state_processing.per_block_processing.errors.BlockProcessingError) residual
                ok (some r12)
            ok (state10, ret5)
          | core.ops.control_flow.ControlFlow.Break residual =>
            let r11 ←
              core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Unit
                state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromBeaconStateError residual
            ok (state7, some r11)
        else ok (state7, none)
      let (state10, ret5) ←
        match ret4 with
        | none =>
          do
          let (r10, state11) ← state_processing.per_block_processing.process_execution_payload state9 bbbr spec
          let cf8 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r10
          let ret6 ←
            match cf8 with
            | core.ops.control_flow.ControlFlow.Continue _ => ok none
            | core.ops.control_flow.ControlFlow.Break residual =>
              do
              let r11 ←
                core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Unit (core.convert.FromSame state_processing.per_block_processing.errors.BlockProcessingError) residual
              ok (some r11)
          ok (state11, ret6)
        | some _ => ok (state9, ret4)
      ok (state10, none, ret5)
  else ok (state7, none, none)

/-- From the header of the block on. -/
noncomputable def codeRest (state4 : types.state.beacon_state.BeaconState) (signed_block : types.block.signed_beacon_block.SignedBeaconBlock) (block : types.block.beacon_block.BeaconBlockRef)
    (verify_block_root : state_processing.per_block_processing.VerifyBlockRoot)
    (verify_signatures : state_processing.per_block_processing.VerifySignatures)
    (block_signature_strategy : state_processing.per_block_processing.BlockSignatureStrategy) (ctxt1 : state_processing.consensus_context.ConsensusContext)
    (spec : types.core.chain_spec.ChainSpec) : Result ((core.result.Result Unit state_processing.per_block_processing.errors.BlockProcessingError) × types.state.beacon_state.BeaconState × state_processing.consensus_context.ConsensusContext) := do
  let bbh ← types.block.beacon_block.BeaconBlockRef.temporary_block_header block
  let (r7, state5, ctxt2) ← state_processing.per_block_processing.process_block_header state4 bbh verify_block_root ctxt1 spec
  let cf5 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r7
  match cf5 with
  | core.ops.control_flow.ControlFlow.Continue val1 =>
    let b1 ← state_processing.per_block_processing.VerifySignatures.is_true verify_signatures
    let (ctxt3, ret2) ←
      if b1
      then
        do
        let (r8, ctxt4) ← state_processing.per_block_processing.verify_block_signature state5 signed_block ctxt2 spec
        let cf6 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r8
        let ret3 ←
          match cf6 with
          | core.ops.control_flow.ControlFlow.Continue _ => ok none
          | core.ops.control_flow.ControlFlow.Break residual =>
            do
            let r9 ←
              core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Unit
                state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromBlockOperationErrorHeaderInvalid residual
            ok (some r9)
        ok (ctxt4, ret3)
      else ok (ctxt2, none)
    match ret2 with
    | none =>
      let verify_randao ←
        match block_signature_strategy with
        | state_processing.per_block_processing.BlockSignatureStrategy.NoVerification => ok verify_signatures
        | state_processing.per_block_processing.BlockSignatureStrategy.VerifyIndividual => ok verify_signatures
        | state_processing.per_block_processing.BlockSignatureStrategy.VerifyRandao => ok state_processing.per_block_processing.VerifySignatures.True
        | state_processing.per_block_processing.BlockSignatureStrategy.VerifyBulk => ok verify_signatures
      let (r8, state6) ← types.state.beacon_state.BeaconState.build_committee_cache state5 types.core.relative_epoch.RelativeEpoch.Previous spec
      let cf6 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r8
      match cf6 with
      | core.ops.control_flow.ControlFlow.Continue _ =>
        let (r9, state7) ← types.state.beacon_state.BeaconState.build_committee_cache state6 types.core.relative_epoch.RelativeEpoch.Current spec
        let cf7 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r9
        match cf7 with
        | core.ops.control_flow.ControlFlow.Continue _ =>
          let bbbr ← types.block.beacon_block.BeaconBlockRef.body block
          let b2 ← state_processing.per_block_processing.is_execution_enabled state7 bbbr
          let (state8, parent_slot, ret3) ←
            codeExecution b2 state7 bbbr verify_signatures spec
          match ret3 with
          | none =>
            codeTail state8 block bbbr val1 parent_slot verify_signatures verify_randao ctxt3 spec
          | some r10 => ok (r10, state8, ctxt3)
        | core.ops.control_flow.ControlFlow.Break residual =>
          let r10 ←
            core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Unit state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromBeaconStateError residual
          ok (r10, state7, ctxt3)
      | core.ops.control_flow.ControlFlow.Break residual =>
        let r9 ←
          core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Unit state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromBeaconStateError residual
        ok (r9, state6, ctxt3)
    | some r8 => ok (r8, state5, ctxt3)
  | core.ops.control_flow.ControlFlow.Break residual =>
    let r8 ←
      core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Unit state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromBlockOperationErrorHeaderInvalid
        residual
    ok (r8, state5, ctxt2)

/-- The caches of the current epoch and of the slashings, then `codeRest`. -/
noncomputable def codeStart (state1 : types.state.beacon_state.BeaconState) (signed_block : types.block.signed_beacon_block.SignedBeaconBlock) (block : types.block.beacon_block.BeaconBlockRef)
    (block_signature_strategy : state_processing.per_block_processing.BlockSignatureStrategy)
    (verify_block_root : state_processing.per_block_processing.VerifyBlockRoot) (ctxt : state_processing.consensus_context.ConsensusContext)
    (spec : types.core.chain_spec.ChainSpec) : Result ((core.result.Result Unit state_processing.per_block_processing.errors.BlockProcessingError) × types.state.beacon_state.BeaconState × state_processing.consensus_context.ConsensusContext) := do
  let (r4, state2) ← state_processing.epoch_cache.initialize_epoch_cache state1 spec
  let cf2 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r4
  match cf2 with
  | core.ops.control_flow.ControlFlow.Continue _ =>
    let (r5, state3) ← state_processing.common.update_progressive_balances_cache.initialize_progressive_balances_cache state2 spec
    let cf3 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r5
    match cf3 with
    | core.ops.control_flow.ControlFlow.Continue _ =>
      let (r6, state4) ← types.state.beacon_state.BeaconState.build_slashings_cache state3
      let cf4 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r6
      match cf4 with
      | core.ops.control_flow.ControlFlow.Continue _ =>
        let (ctxt1, ret1) ←
          match block_signature_strategy with
          | state_processing.per_block_processing.BlockSignatureStrategy.NoVerification => ok (ctxt, core.ops.control_flow.ControlFlow.Continue state_processing.per_block_processing.VerifySignatures.False)
          | state_processing.per_block_processing.BlockSignatureStrategy.VerifyIndividual => ok (ctxt, core.ops.control_flow.ControlFlow.Continue state_processing.per_block_processing.VerifySignatures.True)
          | state_processing.per_block_processing.BlockSignatureStrategy.VerifyRandao => ok (ctxt, core.ops.control_flow.ControlFlow.Continue state_processing.per_block_processing.VerifySignatures.False)
          | state_processing.per_block_processing.BlockSignatureStrategy.VerifyBulk =>
            do
            let (r7, ctxt2) ←
              state_processing.per_block_processing.block_signature_verifier.BlockSignatureVerifier.verify_entire_block
                state_processing.per_block_processing.per_block_processing.closure.Insts.CoreOpsFunctionFnTupleUsizeOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey (BuiltinClone
                state_processing.per_block_processing.per_block_processing.closure)
                state_processing.per_block_processing.per_block_processing.closure_1.Insts.CoreOpsFunctionFnTupleGenericPublicKeyBytesPublicKeyOptionCowGenericPublicKeyPublicKeyGenericPublicKeyPublicKey state4
                state4 () signed_block ctxt spec
            let b1 ← core.result.Result.is_ok r7
            let ret2 ←
              (if b1
               then ok (core.ops.control_flow.ControlFlow.Continue state_processing.per_block_processing.VerifySignatures.False)
               else ok (core.ops.control_flow.ControlFlow.Break (core.result.Result.Err state_processing.per_block_processing.errors.BlockProcessingError.BulkSignatureVerificationFailed)) : Result
                (core.ops.control_flow.ControlFlow (core.result.Result Unit state_processing.per_block_processing.errors.BlockProcessingError) state_processing.per_block_processing.VerifySignatures))
            ok (ctxt2, ret2)
        match ret1 with
        | core.ops.control_flow.ControlFlow.Continue verify_signatures =>
          codeRest state4 signed_block block verify_block_root verify_signatures block_signature_strategy ctxt1 spec
        | core.ops.control_flow.ControlFlow.Break r7 => ok (r7, state4, ctxt1)
      | core.ops.control_flow.ControlFlow.Break residual =>
        let r7 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Unit state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromBeaconStateError residual
        ok (r7, state4, ctxt)
    | core.ops.control_flow.ControlFlow.Break residual =>
      let r6 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Unit state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromBeaconStateError residual
      ok (r6, state3, ctxt)
  | core.ops.control_flow.ControlFlow.Break residual =>
    let r5 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Unit state_processing.per_block_processing.errors.BlockProcessingError.Insts.CoreConvertFromEpochCacheError residual
    ok (r5, state2, ctxt)

/-- The fork names and the payload of the parent, then `codeStart`. -/
noncomputable def codeBlock (state : types.state.beacon_state.BeaconState) (signed_block : types.block.signed_beacon_block.SignedBeaconBlock)
    (block_signature_strategy : state_processing.per_block_processing.BlockSignatureStrategy)
    (verify_block_root : state_processing.per_block_processing.VerifyBlockRoot) (ctxt : state_processing.consensus_context.ConsensusContext)
    (spec : types.core.chain_spec.ChainSpec) : Result ((core.result.Result Unit state_processing.per_block_processing.errors.BlockProcessingError) × types.state.beacon_state.BeaconState × state_processing.consensus_context.ConsensusContext) := do
  let block ← types.block.signed_beacon_block.SignedBeaconBlock.message signed_block
  let r ← types.block.signed_beacon_block.SignedBeaconBlock.fork_name signed_block spec
  let r1 ←
    core.result.Result.map_err state_processing.per_block_processing.errors.BlockProcessingError.InconsistentBlockFork.as_FnOnce r
      (state_processing.per_block_processing.errors.BlockProcessingError.InconsistentBlockFork.constructor)
  let cf ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r1
  match cf with
  | core.ops.control_flow.ControlFlow.Continue val =>
    let r2 ← types.state.beacon_state.BeaconState.fork_name state spec
    let r3 ←
      core.result.Result.map_err state_processing.per_block_processing.errors.BlockProcessingError.InconsistentStateFork.as_FnOnce r2
        (state_processing.per_block_processing.errors.BlockProcessingError.InconsistentStateFork.constructor)
    let cf1 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r3
    match cf1 with
    | core.ops.control_flow.ControlFlow.Continue _ =>
      let b ← types.fork.fork_name.ForkName.gloas_enabled val
      let (state1, ret) ←
        if b
        then
          do
          let (r4, state2) ← state_processing.per_block_processing.process_parent_execution_payload state block spec
          let cf2 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r4
          let ret1 ←
            match cf2 with
            | core.ops.control_flow.ControlFlow.Continue _ => ok none
            | core.ops.control_flow.ControlFlow.Break residual =>
              do
              let r5 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Unit (core.convert.FromSame state_processing.per_block_processing.errors.BlockProcessingError) residual
              ok (some r5)
          ok (state2, ret1)
        else ok (state, none)
      match ret with
      | none =>
        codeStart state1 signed_block block block_signature_strategy verify_block_root ctxt spec
      | some r4 => ok (r4, state1, ctxt)
    | core.ops.control_flow.ControlFlow.Break residual =>
      let r4 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Unit (core.convert.FromSame state_processing.per_block_processing.errors.BlockProcessingError) residual
      ok (r4, state, ctxt)
  | core.ops.control_flow.ControlFlow.Break residual =>
    let r2 ← core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual Unit (core.convert.FromSame state_processing.per_block_processing.errors.BlockProcessingError) residual
    ok (r2, state, ctxt)

theorem per_block_processing_eq : @state_processing.per_block_processing.per_block_processing = @codeBlock := rfl

end LeanLh.Refines.BlockCode
