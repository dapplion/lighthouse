module

public import LeanLh.Refines.EpochQueues.After
import all Aeneas.Std.Core.Cmp

/-!
# The text of the single pass, in parts

`process_epoch_single_pass` is one function of 780 lines. These are copies of its text: `beforeLoop` is what comes before
the loop, with the loop itself, `loopRest` is what comes after, and `closing` is the end of it: the caches of the next
epoch, the lookahead of the proposers and the window of the payload committees. `afterLoop` of the area `EpochQueues` is
the part of `loopRest` before `closing`.
-/

@[expose] public section

namespace LeanLh.Refines.SinglePass

open Aeneas Aeneas.Std Result
open lean_entry
open state_processing.per_epoch_processing.single_pass

/-- What the single pass returns. -/
abbrev PassResult := core.result.Result SinglePassEpochResult state_processing.per_epoch_processing.errors.EpochProcessingError ×
  types.state.beacon_state.BeaconState

/-- What the loop returns. -/
abbrev LoopOut := types.state.beacon_state.BeaconState × SinglePassConfig × state_processing.epoch_cache.PreEpochCache ×
  Option types.core.slot_epoch.Epoch × Option Std.U64 ×
  Option (alloc.collections.btree.set.BTreeSet Std.Usize alloc.alloc.Global × types.state.activation_queue.ActivationQueue) ×
  Option (core.result.Result SinglePassEpochResult state_processing.per_epoch_processing.errors.EpochProcessingError)

abbrev IndexSet := alloc.collections.btree.set.BTreeSet Std.Usize alloc.alloc.Global
abbrev Summary := state_processing.per_epoch_processing.epoch_processing_summary.ParticipationEpochSummary

/-- The end of the function. -/
noncomputable def closing (spec : types.core.chain_spec.ChainSpec) (conf2 : SinglePassConfig) (summary : Summary)
    (fork_name : types.fork.fork_name.ForkName) (val : types.core.slot_epoch.Epoch)
    (activation_queues1 : Option (IndexSet × types.state.activation_queue.ActivationQueue))
    (state16 : types.state.beacon_state.BeaconState) (next_epoch_cache2 : state_processing.epoch_cache.PreEpochCache) :
    Result PassResult := do
  let b2 ← types.fork.fork_name.ForkName.gloas_enabled fork_name
  let (state17, ret10) ←
    if conf2.effective_balance_updates
    then
      do
      let next_epoch_total_active_balance ← state_processing.epoch_cache.PreEpochCache.get_total_active_balance next_epoch_cache2
      let state18 ← types.state.beacon_state.BeaconState.set_total_active_balance state16 val next_epoch_total_active_balance spec
      let next_epoch_activation_queue ←
        core.option.Option.map_or_else types.state.activation_queue.ActivationQueue.default.as_FnOnce
          state_processing.per_epoch_processing.single_pass.process_epoch_single_pass.closure_2.Insts.CoreOpsFunctionFnOnceTuplePairBTreeSetUsizeGlobalActivationQueueActivationQueue
          activation_queues1 (types.state.activation_queue.ActivationQueue.Insts.CoreDefaultDefault.default) ()
      let r23 ← state_processing.epoch_cache.PreEpochCache.into_epoch_cache next_epoch_cache2 next_epoch_activation_queue spec
      let cf18 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r23
      match cf18 with
      | core.ops.control_flow.ControlFlow.Continue val11 =>
        let (_, epoch_cache_mut_back) ← types.state.beacon_state.BeaconState.epoch_cache_mut state18
        let state19 := epoch_cache_mut_back val11
        ok (state19, none)
      | core.ops.control_flow.ControlFlow.Break residual =>
        let r24 ←
          core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
            state_processing.per_epoch_processing.errors.EpochProcessingError.Insts.CoreConvertFromEpochCacheError residual
        ok (state18, some r24)
    else ok (state16, none)
  match ret10 with
  | none =>
    let (state18, ret11) ←
      if conf2.proposer_lookahead
      then
        do
        let b3 ← types.fork.fork_name.ForkName.fulu_enabled fork_name
        if b3
        then
          let (r23, state19) ← state_processing.per_epoch_processing.single_pass.process_proposer_lookahead state17 spec
          let cf18 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r23
          let ret12 ←
            match cf18 with
            | core.ops.control_flow.ControlFlow.Continue _ => ok none
            | core.ops.control_flow.ControlFlow.Break residual =>
              do
              let r24 ←
                core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
                  state_processing.per_epoch_processing.single_pass.SinglePassEpochResult (core.convert.FromSame
                  state_processing.per_epoch_processing.errors.EpochProcessingError) residual
              ok (some r24)
          ok (state19, ret12)
        else ok (state17, none)
      else ok (state17, none)
    match ret11 with
    | none =>
      let (state19, ret12) ←
        if conf2.ptc_window
        then
          if b2
          then
            do
            let (r23, state20) ← state_processing.per_epoch_processing.single_pass.process_ptc_window state18 spec
            let cf18 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r23
            let ret13 ←
              match cf18 with
              | core.ops.control_flow.ControlFlow.Continue val11 => ok (core.ops.control_flow.ControlFlow.Continue (some val11))
              | core.ops.control_flow.ControlFlow.Break residual =>
                do
                let r24 ←
                  core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual
                    state_processing.per_epoch_processing.single_pass.SinglePassEpochResult (core.convert.FromSame
                    state_processing.per_epoch_processing.errors.EpochProcessingError) residual
                ok (core.ops.control_flow.ControlFlow.Break r24)
            ok (state20, ret13)
          else ok (state18, core.ops.control_flow.ControlFlow.Continue none)
        else ok (state18, core.ops.control_flow.ControlFlow.Continue none)
      match ret12 with
      | core.ops.control_flow.ControlFlow.Continue lookahead_committee_cache => ok (core.result.Result.Ok { summary, lookahead_committee_cache }, state19)
      | core.ops.control_flow.ControlFlow.Break r23 => ok (r23, state19)
    | some r23 => ok (r23, state18)
  | some r23 => ok (r23, state17)

/-- What comes after the loop. -/
noncomputable def loopRest (spec : types.core.chain_spec.ChainSpec) (summary : Summary)
    (pending_deposits_ctxt : Option PendingDepositsContext) (validators_in_consolidations : IndexSet)
    (val8 : EffectiveBalancesContext) (ctx : StateContext) (out : LoopOut) : Result PassResult := do
  let ⟨current_epoch, val, finalized_checkpoint, val1, val2, val3, fork_name⟩ := ctx
  let (state9, conf2, next_epoch_cache, earliest_exit_epoch1, exit_balance_to_consume1, activation_queues1, ret2) := out
  match ret2 with
  | none =>
    let (state10, ret3) ←
      if conf2.registry_updates
      then
        do
        let b1 ← types.fork.fork_name.ForkName.electra_enabled fork_name
        if b1
        then
          let (r18, earliest_exit_epoch_mut_back) ← types.state.beacon_state.BeaconState.earliest_exit_epoch_mut state9
          let (state11, ret4) ←
            match r18 with
            | core.result.Result.Ok _ =>
              do
              let r19 ← core.option.Option.ok_or earliest_exit_epoch1 state_processing.per_epoch_processing.errors.EpochProcessingError.MissingEarliestExitEpoch
              let cf15 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r19
              match cf15 with
              | core.ops.control_flow.ControlFlow.Continue val9 => let state12 := earliest_exit_epoch_mut_back (core.result.Result.Ok val9)
                                                                   ok (state12, none)
              | core.ops.control_flow.ControlFlow.Break residual =>
                let r20 ←
                  core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
                    (core.convert.FromSame state_processing.per_epoch_processing.errors.EpochProcessingError) residual
                let state12 := earliest_exit_epoch_mut_back r18
                ok (state12, some r20)
            | core.result.Result.Err _ => let state12 := earliest_exit_epoch_mut_back r18
                                          ok (state12, none)
          match ret4 with
          | none =>
            let (r19, exit_balance_to_consume_mut_back) ← types.state.beacon_state.BeaconState.exit_balance_to_consume_mut state11
            match r19 with
            | core.result.Result.Ok _ =>
              let r20 ← core.option.Option.ok_or exit_balance_to_consume1 state_processing.per_epoch_processing.errors.EpochProcessingError.MissingExitBalanceToConsume
              let cf15 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r20
              match cf15 with
              | core.ops.control_flow.ControlFlow.Continue val9 => let state12 := exit_balance_to_consume_mut_back (core.result.Result.Ok val9)
                                                                   ok (state12, none)
              | core.ops.control_flow.ControlFlow.Break residual =>
                let r21 ←
                  core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
                    (core.convert.FromSame state_processing.per_epoch_processing.errors.EpochProcessingError) residual
                let state12 := exit_balance_to_consume_mut_back r19
                ok (state12, some r21)
            | core.result.Result.Err _ => let state12 := exit_balance_to_consume_mut_back r19
                                          ok (state12, none)
          | some _ => ok (state11, ret4)
        else ok (state9, none)
      else ok (state9, none)
    match ret3 with
    | none =>
      match pending_deposits_ctxt with
      | none =>
        let b1 ← types.fork.fork_name.ForkName.electra_enabled fork_name
        let (state11, next_epoch_cache1, ret4) ←
          if b1
          then
            if conf2.pending_consolidations
            then
              do
              let (r18, state12, next_epoch_cache2) ←
                state_processing.per_epoch_processing.single_pass.process_pending_consolidations state10 validators_in_consolidations next_epoch_cache val8
                  conf2.effective_balance_updates
                  { current_epoch, next_epoch := val, finalized_checkpoint, is_in_inactivity_leak := val1, total_active_balance := val2, churn_limit := val3, fork_name } spec
              let cf15 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r18
              let ret5 ←
                match cf15 with
                | core.ops.control_flow.ControlFlow.Continue _ => ok none
                | core.ops.control_flow.ControlFlow.Break residual =>
                  do
                  let r19 ←
                    core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
                      (core.convert.FromSame state_processing.per_epoch_processing.errors.EpochProcessingError) residual
                  ok (some r19)
              ok (state12, next_epoch_cache2, ret5)
            else ok (state10, next_epoch_cache, none)
          else ok (state10, next_epoch_cache, none)
        match ret4 with
        | none =>
          let b2 ← types.fork.fork_name.ForkName.gloas_enabled fork_name
          let (state12, ret5) ←
            if b2
            then
              if conf2.builder_pending_payments
              then
                do
                let (r18, state13) ←
                  state_processing.per_epoch_processing.single_pass.process_builder_pending_payments state11
                    { current_epoch, next_epoch := val, finalized_checkpoint, is_in_inactivity_leak := val1, total_active_balance := val2, churn_limit := val3, fork_name } spec
                let cf15 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r18
                let ret6 ←
                  match cf15 with
                  | core.ops.control_flow.ControlFlow.Continue _ => ok none
                  | core.ops.control_flow.ControlFlow.Break residual =>
                    do
                    let r19 ←
                      core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
                        (core.convert.FromSame state_processing.per_epoch_processing.errors.EpochProcessingError) residual
                    ok (some r19)
                ok (state13, ret6)
              else ok (state11, none)
            else ok (state11, none)
          match ret5 with
          | none =>
            let (state13, ret6) ←
              if conf2.effective_balance_updates
              then
                do
                let next_epoch_total_active_balance ← state_processing.epoch_cache.PreEpochCache.get_total_active_balance next_epoch_cache1
                let state14 ← types.state.beacon_state.BeaconState.set_total_active_balance state12 val next_epoch_total_active_balance spec
                let next_epoch_activation_queue ←
                  core.option.Option.map_or_else types.state.activation_queue.ActivationQueue.default.as_FnOnce
                    state_processing.per_epoch_processing.single_pass.process_epoch_single_pass.closure_2.Insts.CoreOpsFunctionFnOnceTuplePairBTreeSetUsizeGlobalActivationQueueActivationQueue
                    activation_queues1 (types.state.activation_queue.ActivationQueue.Insts.CoreDefaultDefault.default) ()
                let r18 ← state_processing.epoch_cache.PreEpochCache.into_epoch_cache next_epoch_cache1 next_epoch_activation_queue spec
                let cf15 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r18
                match cf15 with
                | core.ops.control_flow.ControlFlow.Continue val9 =>
                  let (_, epoch_cache_mut_back) ← types.state.beacon_state.BeaconState.epoch_cache_mut state14
                  let state15 := epoch_cache_mut_back val9
                  ok (state15, none)
                | core.ops.control_flow.ControlFlow.Break residual =>
                  let r19 ←
                    core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
                      state_processing.per_epoch_processing.errors.EpochProcessingError.Insts.CoreConvertFromEpochCacheError residual
                  ok (state14, some r19)
              else ok (state12, none)
            match ret6 with
            | none =>
              let (state14, ret7) ←
                if conf2.proposer_lookahead
                then
                  do
                  let b3 ← types.fork.fork_name.ForkName.fulu_enabled fork_name
                  if b3
                  then
                    let (r18, state15) ← state_processing.per_epoch_processing.single_pass.process_proposer_lookahead state13 spec
                    let cf15 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r18
                    let ret8 ←
                      match cf15 with
                      | core.ops.control_flow.ControlFlow.Continue _ => ok none
                      | core.ops.control_flow.ControlFlow.Break residual =>
                        do
                        let r19 ←
                          core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
                            (core.convert.FromSame state_processing.per_epoch_processing.errors.EpochProcessingError) residual
                        ok (some r19)
                    ok (state15, ret8)
                  else ok (state13, none)
                else ok (state13, none)
              match ret7 with
              | none =>
                let (state15, ret8) ←
                  if conf2.ptc_window
                  then
                    if b2
                    then
                      do
                      let (r18, state16) ← state_processing.per_epoch_processing.single_pass.process_ptc_window state14 spec
                      let cf15 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r18
                      let ret9 ←
                        match cf15 with
                        | core.ops.control_flow.ControlFlow.Continue val9 => ok (core.ops.control_flow.ControlFlow.Continue (some val9))
                        | core.ops.control_flow.ControlFlow.Break residual =>
                          do
                          let r19 ←
                            core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
                              (core.convert.FromSame state_processing.per_epoch_processing.errors.EpochProcessingError) residual
                          ok (core.ops.control_flow.ControlFlow.Break r19)
                      ok (state16, ret9)
                    else ok (state14, core.ops.control_flow.ControlFlow.Continue none)
                  else ok (state14, core.ops.control_flow.ControlFlow.Continue none)
                match ret8 with
                | core.ops.control_flow.ControlFlow.Continue lookahead_committee_cache => ok (core.result.Result.Ok { summary, lookahead_committee_cache }, state15)
                | core.ops.control_flow.ControlFlow.Break r18 => ok (r18, state15)
              | some r18 => ok (r18, state14)
            | some r18 => ok (r18, state13)
          | some r18 => ok (r18, state12)
        | some r18 => ok (r18, state11)
      | some ctxt =>
        afterLoop (fun spec => closing spec conf2 summary fork_name val activation_queues1) state10 spec conf2 ctxt fork_name current_epoch val
          finalized_checkpoint val1 val2 val3 next_epoch_cache val8 validators_in_consolidations
    | some r18 => ok (r18, state10)
  | some r18 => ok (r18, state9)

/-- What comes before the loop, and the loop. -/
noncomputable def beforeLoop
    (k : Summary → Option PendingDepositsContext → IndexSet → EffectiveBalancesContext → StateContext → LoopOut → Result PassResult)
    (state : types.state.beacon_state.BeaconState) (spec : types.core.chain_spec.ChainSpec) (conf : SinglePassConfig) :
    Result PassResult := do
  let (r, state1) ← state_processing.epoch_cache.initialize_epoch_cache state spec
  let cf ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r
  match cf with
  | core.ops.control_flow.ControlFlow.Continue _ =>
    let (r1, state2) ← state_processing.common.update_progressive_balances_cache.initialize_progressive_balances_cache state1 spec
    let cf1 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r1
    match cf1 with
    | core.ops.control_flow.ControlFlow.Continue _ =>
      let (r2, state3) ← types.state.beacon_state.BeaconState.build_exit_cache state2 spec
      let cf2 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r2
      match cf2 with
      | core.ops.control_flow.ControlFlow.Continue _ =>
        let (r3, state4) ← types.state.beacon_state.BeaconState.build_committee_cache state3 types.core.relative_epoch.RelativeEpoch.Previous spec
        let cf3 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r3
        match cf3 with
        | core.ops.control_flow.ControlFlow.Continue _ =>
          let (r4, state5) ← types.state.beacon_state.BeaconState.build_committee_cache state4 types.core.relative_epoch.RelativeEpoch.Current spec
          let cf4 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r4
          match cf4 with
          | core.ops.control_flow.ControlFlow.Continue _ =>
            let (r5, state6) ← types.state.beacon_state.BeaconState.update_pubkey_cache state5
            let cf5 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r5
            match cf5 with
            | core.ops.control_flow.ControlFlow.Continue _ =>
              let previous_epoch ← types.state.beacon_state.BeaconState.previous_epoch state6
              let current_epoch ← types.state.beacon_state.BeaconState.current_epoch state6
              let r6 ← types.state.beacon_state.BeaconState.next_epoch state6
              let cf6 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r6
              match cf6 with
              | core.ops.control_flow.ControlFlow.Continue val =>
                let r7 ← types.state.beacon_state.BeaconState.is_in_inactivity_leak state6 previous_epoch spec
                let cf7 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r7
                match cf7 with
                | core.ops.control_flow.ControlFlow.Continue val1 =>
                  let r8 ← types.state.beacon_state.BeaconState.get_total_active_balance state6
                  let cf8 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r8
                  match cf8 with
                  | core.ops.control_flow.ControlFlow.Continue val2 =>
                    let r9 ← types.state.beacon_state.BeaconState.get_validator_churn_limit state6 spec
                    let cf9 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r9
                    match cf9 with
                    | core.ops.control_flow.ControlFlow.Continue val3 =>
                      let r10 ← types.state.beacon_state.BeaconState.get_activation_churn_limit state6 spec
                      let cf10 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r10
                      match cf10 with
                      | core.ops.control_flow.ControlFlow.Continue val4 =>
                        let finalized_checkpoint ← types.state.beacon_state.BeaconState.finalized_checkpoint state6
                        let fork_name ← types.state.beacon_state.BeaconState.fork_name_unchecked state6
                        let r11 ←
                          state_processing.per_epoch_processing.single_pass.SlashingsContext.new state6
                            { current_epoch, next_epoch := val, finalized_checkpoint, is_in_inactivity_leak := val1, total_active_balance := val2, churn_limit := val3, fork_name } spec
                        let cf11 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r11
                        match cf11 with
                        | core.ops.control_flow.ControlFlow.Continue val5 =>
                          let (r12, state7) ← state_processing.epoch_cache.PreEpochCache.new_for_next_epoch state6
                          let cf12 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r12
                          match cf12 with
                          | core.ops.control_flow.ControlFlow.Continue val6 =>
                            let b ← types.fork.fork_name.ForkName.electra_enabled fork_name
                            let (state8, conf1, ret) ←
                              if b
                              then
                                do
                                let ret1 ←
                                  if conf.pending_deposits
                                  then
                                    do
                                    let r13 ← state_processing.per_epoch_processing.single_pass.PendingDepositsContext.new state7 spec conf
                                    let cf13 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r13
                                    match cf13 with
                                    | core.ops.control_flow.ControlFlow.Continue val7 => ok (core.ops.control_flow.ControlFlow.Continue (some val7))
                                    | core.ops.control_flow.ControlFlow.Break residual =>
                                      let r14 ←
                                        core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult (core.convert.FromSame
                                          state_processing.per_epoch_processing.errors.EpochProcessingError) residual
                                      ok (core.ops.control_flow.ControlFlow.Break r14)
                                  else ok (core.ops.control_flow.ControlFlow.Continue none)
                                ok (state7, conf, ret1)
                              else ok (state7, conf, core.ops.control_flow.ControlFlow.Continue none)
                            match ret with
                            | core.ops.control_flow.ControlFlow.Continue pending_deposits_ctxt =>
                              let r13 ← types.state.beacon_state.BeaconState.earliest_exit_epoch state8
                              let earliest_exit_epoch ← core.result.Result.ok r13
                              let r14 ← types.state.beacon_state.BeaconState.exit_balance_to_consume state8
                              let exit_balance_to_consume ← core.result.Result.ok r14
                              let validators_in_consolidations ← state_processing.per_epoch_processing.single_pass.get_validators_in_consolidations state8
                              let (r15, mutable_validator_fields_back) ← types.state.beacon_state.BeaconState.mutable_validator_fields state8
                              match r15 with
                              | core.result.Result.Ok t =>
                                let (validators, balances, previous_epoch_participation, current_epoch_participation, inactivity_scores, progressive_balances, exit_cache, epoch_cache) := t
                                let num_validators ← milhouse.any_list.AnyListMut.len.U1099511627776 validators
                                let u ← milhouse.any_list.AnyListMut.as_ref.U1099511627776 validators
                                let u1 ← milhouse.any_list.AnyListRef.to_owned_list.U1099511627776 u
                                let u2 ← milhouse.any_list.AnyListRef.to_owned_list.U1099511627776 previous_epoch_participation
                                let u3 ← milhouse.any_list.AnyListRef.to_owned_list.U1099511627776 current_epoch_participation
                                let summary ← state_processing.per_epoch_processing.epoch_processing_summary.ParticipationEpochSummary.new u1 u2 u3 previous_epoch current_epoch
                                let r16 ←
                                  state_processing.per_epoch_processing.single_pass.RewardsAndPenaltiesContext.new progressive_balances
                                    { current_epoch, next_epoch := val, finalized_checkpoint, is_in_inactivity_leak := val1, total_active_balance := val2, churn_limit := val3, fork_name } spec
                                let cf13 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r16
                                match cf13 with
                                | core.ops.control_flow.ControlFlow.Continue val7 =>
                                  let ret1 ←
                                    if b
                                    then ok (core.ops.control_flow.ControlFlow.Continue none)
                                    else
                                      do
                                      let r17 ← types.state.epoch_cache.EpochCache.activation_queue epoch_cache
                                      let cf14 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r17
                                      match cf14 with
                                      | core.ops.control_flow.ControlFlow.Continue val8 =>
                                        let i ← lift (UScalar.cast .Usize val4)
                                        let activation_queue ← types.state.activation_queue.ActivationQueue.get_validators_eligible_for_activation val8 finalized_checkpoint.epoch i
                                        let next_epoch_activation_queue ← types.state.activation_queue.ActivationQueue.Insts.CoreDefaultDefault.default
                                        ok (core.ops.control_flow.ControlFlow.Continue (some (activation_queue, next_epoch_activation_queue)))
                                      | core.ops.control_flow.ControlFlow.Break residual =>
                                        let r18 ←
                                          core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
                                            state_processing.per_epoch_processing.errors.EpochProcessingError.Insts.CoreConvertFromEpochCacheError residual
                                        ok (core.ops.control_flow.ControlFlow.Break r18)
                                  match ret1 with
                                  | core.ops.control_flow.ControlFlow.Continue activation_queues =>
                                    let r17 ← state_processing.per_epoch_processing.single_pass.EffectiveBalancesContext.new spec
                                    let cf14 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r17
                                    match cf14 with
                                    | core.ops.control_flow.ControlFlow.Continue val8 =>
                                      let (validators_iter, U1099511627776_back) ← milhouse.any_list.AnyListMut.iter_cow.U1099511627776 validators
                                      let (balances_iter, U1099511627776_back1) ← milhouse.any_list.AnyListMut.iter_cow.U1099511627776 balances
                                      let (inactivity_scores_iter, U1099511627776_back2) ← milhouse.any_list.AnyListMut.iter_cow.U1099511627776 inactivity_scores
                                      let ali ← milhouse.any_list.AnyListRef.iter.U1099511627776 previous_epoch_participation
                                      let iter ←
                                        core.iter.traits.iterator.Iterator.zip.trait_default (core.iter.traits.iterator.IteratorRange core.iter.range.StepUsize) (core.iter.traits.collect.IntoIterator.Blanket
                                          (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator types.attestation.participation_flags.ParticipationFlags (milhouse.update_map.MaxMap (vec_map.VecMap
                                          types.attestation.participation_flags.ParticipationFlags)))) { start := 0#usize, «end» := num_validators } ali
                                      let ali1 ← milhouse.any_list.AnyListRef.iter.U1099511627776 current_epoch_participation
                                      let iter1 ←
                                        core.iter.traits.iterator.Iterator.zip.trait_default (core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair (core.iter.traits.iterator.IteratorRange
                                          core.iter.range.StepUsize) (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator types.attestation.participation_flags.ParticipationFlags
                                          (milhouse.update_map.MaxMap (vec_map.VecMap types.attestation.participation_flags.ParticipationFlags)))) (core.iter.traits.collect.IntoIterator.Blanket
                                          (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator types.attestation.participation_flags.ParticipationFlags (milhouse.update_map.MaxMap (vec_map.VecMap
                                          types.attestation.participation_flags.ParticipationFlags)))) iter ali1
                                      let iter2 ←
                                        core.iter.traits.iterator.Iterator.map (core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair (core.iter.adapters.zip.Zip.Insts.CoreIterTraitsIteratorIteratorPair
                                          (core.iter.traits.iterator.IteratorRange core.iter.range.StepUsize) (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator
                                          types.attestation.participation_flags.ParticipationFlags (milhouse.update_map.MaxMap (vec_map.VecMap types.attestation.participation_flags.ParticipationFlags))))
                                          (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator types.attestation.participation_flags.ParticipationFlags (milhouse.update_map.MaxMap (vec_map.VecMap
                                          types.attestation.participation_flags.ParticipationFlags))))
                                          state_processing.per_epoch_processing.single_pass.process_epoch_single_pass.closure_3.Insts.CoreOpsFunctionFnMutTuplePairPairUsizeParticipationFlagsParticipationFlagsTupleUsizeParticipationFlagsParticipationFlags
                                          iter1 ()
                                      let out ←
                                        state_processing.per_epoch_processing.single_pass.process_epoch_single_pass_loop0 mutable_validator_fields_back previous_epoch_participation current_epoch_participation
                                          U1099511627776_back U1099511627776_back1 U1099511627776_back2 iter2 (fun u4 => u4) (fun u4 => u4) (fun u4 => u4) spec conf1 previous_epoch current_epoch current_epoch val
                                          finalized_checkpoint val1 val2 val3 fork_name val5 val6 pending_deposits_ctxt earliest_exit_epoch exit_balance_to_consume validators_in_consolidations progressive_balances
                                          exit_cache epoch_cache val7 activation_queues val8 validators_iter balances_iter inactivity_scores_iter
                                      k summary pending_deposits_ctxt validators_in_consolidations val8 { current_epoch, next_epoch := val, finalized_checkpoint, is_in_inactivity_leak := val1, total_active_balance := val2, churn_limit := val3, fork_name } out
                                    | core.ops.control_flow.ControlFlow.Break residual =>
                                      let r18 ←
                                        core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult (core.convert.FromSame
                                          state_processing.per_epoch_processing.errors.EpochProcessingError) residual
                                      let state9 := mutable_validator_fields_back r15
                                      ok (r18, state9)
                                  | core.ops.control_flow.ControlFlow.Break r17 => let state9 := mutable_validator_fields_back r15
                                                                                   ok (r17, state9)
                                | core.ops.control_flow.ControlFlow.Break residual =>
                                  let r17 ←
                                    core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult (core.convert.FromSame
                                      state_processing.per_epoch_processing.errors.EpochProcessingError) residual
                                  let state9 := mutable_validator_fields_back r15
                                  ok (r17, state9)
                              | core.result.Result.Err bse =>
                                let r16 ←
                                  core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
                                    state_processing.per_epoch_processing.errors.EpochProcessingError.Insts.CoreConvertFromBeaconStateError (core.result.Result.Err bse)
                                let state9 := mutable_validator_fields_back r15
                                ok (r16, state9)
                            | core.ops.control_flow.ControlFlow.Break r13 => ok (r13, state8)
                          | core.ops.control_flow.ControlFlow.Break residual =>
                            let r13 ←
                              core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
                                state_processing.per_epoch_processing.errors.EpochProcessingError.Insts.CoreConvertFromEpochCacheError residual
                            ok (r13, state7)
                        | core.ops.control_flow.ControlFlow.Break residual =>
                          let r12 ←
                            core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult (core.convert.FromSame
                              state_processing.per_epoch_processing.errors.EpochProcessingError) residual
                          ok (r12, state6)
                      | core.ops.control_flow.ControlFlow.Break residual =>
                        let r11 ←
                          core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
                            state_processing.per_epoch_processing.errors.EpochProcessingError.Insts.CoreConvertFromBeaconStateError residual
                        ok (r11, state6)
                    | core.ops.control_flow.ControlFlow.Break residual =>
                      let r10 ←
                        core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
                          state_processing.per_epoch_processing.errors.EpochProcessingError.Insts.CoreConvertFromBeaconStateError residual
                      ok (r10, state6)
                  | core.ops.control_flow.ControlFlow.Break residual =>
                    let r9 ←
                      core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
                        state_processing.per_epoch_processing.errors.EpochProcessingError.Insts.CoreConvertFromBeaconStateError residual
                    ok (r9, state6)
                | core.ops.control_flow.ControlFlow.Break residual =>
                  let r8 ←
                    core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
                      state_processing.per_epoch_processing.errors.EpochProcessingError.Insts.CoreConvertFromArithError residual
                  ok (r8, state6)
              | core.ops.control_flow.ControlFlow.Break residual =>
                let r7 ←
                  core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
                    state_processing.per_epoch_processing.errors.EpochProcessingError.Insts.CoreConvertFromBeaconStateError residual
                ok (r7, state6)
            | core.ops.control_flow.ControlFlow.Break residual =>
              let r6 ←
                core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
                  state_processing.per_epoch_processing.errors.EpochProcessingError.Insts.CoreConvertFromBeaconStateError residual
              ok (r6, state6)
          | core.ops.control_flow.ControlFlow.Break residual =>
            let r5 ←
              core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
                state_processing.per_epoch_processing.errors.EpochProcessingError.Insts.CoreConvertFromBeaconStateError residual
            ok (r5, state5)
        | core.ops.control_flow.ControlFlow.Break residual =>
          let r4 ←
            core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
              state_processing.per_epoch_processing.errors.EpochProcessingError.Insts.CoreConvertFromBeaconStateError residual
          ok (r4, state4)
      | core.ops.control_flow.ControlFlow.Break residual =>
        let r3 ←
          core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
            state_processing.per_epoch_processing.errors.EpochProcessingError.Insts.CoreConvertFromBeaconStateError residual
        ok (r3, state3)
    | core.ops.control_flow.ControlFlow.Break residual =>
      let r2 ←
        core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
          state_processing.per_epoch_processing.errors.EpochProcessingError.Insts.CoreConvertFromBeaconStateError residual
      ok (r2, state2)
  | core.ops.control_flow.ControlFlow.Break residual =>
    let r1 ←
      core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
        state_processing.per_epoch_processing.errors.EpochProcessingError.Insts.CoreConvertFromEpochCacheError residual
    ok (r1, state1)

open types.fork.fork_name in
theorem gloas_enabled_total (n : ForkName) : ∃ b, ForkName.gloas_enabled n = ok b := by
  cases n <;>
  · simp only [ForkName.gloas_enabled, core.cmp.PartialOrd.ge.trait_default, core.cmp.PartialOrd.ge.default,
      core.cmp.PartialOrd.ge_body, ForkName.Insts.CoreCmpPartialOrdForkName,
      ForkName.Insts.CoreCmpPartialOrdForkName.partial_cmp, ForkName.Insts.CoreCmpOrd.cmp, bind_ok, bind_tc_ok]
    simp [ForkName.read_discriminant, core.cmp.impls.OrdIsize.cmp]

set_option maxRecDepth 20000 in
set_option maxHeartbeats 2000000 in
theorem process_epoch_single_pass_eq (state : types.state.beacon_state.BeaconState) (spec : types.core.chain_spec.ChainSpec)
    (conf : SinglePassConfig) : process_epoch_single_pass state spec conf = beforeLoop (loopRest spec) state spec conf := by
  obtain ⟨b, fork⟩ : ∃ b : types.fork.fork_name.ForkName → Bool, ∀ n, types.fork.fork_name.ForkName.gloas_enabled n = ok (b n) :=
    ⟨fun n => (gloas_enabled_total n).choose, fun n => (gloas_enabled_total n).choose_spec⟩
  unfold process_epoch_single_pass beforeLoop loopRest afterLoop closing
  simp only [fork, bind_ok]
  rfl

end LeanLh.Refines.SinglePass
