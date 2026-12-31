module

public import LeanLh.Refines.EpochQueues.Defs

/-!
# The code after the loop of the single pass

`process_epoch_single_pass` is one function. `afterLoop` is a copy of the part of its text that comes after the
loop over the validators, when there is a `PendingDepositsContext`: the new queue of deposits, the deposits to new
keys, the pending consolidations and the payments of the builders. `k` is the rest of the function: the caches of
the next epoch, the proposer lookahead and the window of the payload committees.

To use a theorem about `afterLoop` on the function, unfold `afterLoop` in the theorem: the texts are the same.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open lean_entry
open state_processing.per_epoch_processing.single_pass

noncomputable def afterLoop
    (k : types.core.chain_spec.ChainSpec → types.state.beacon_state.BeaconState → state_processing.epoch_cache.PreEpochCache →
      Result (core.result.Result SinglePassEpochResult state_processing.per_epoch_processing.errors.EpochProcessingError ×
        types.state.beacon_state.BeaconState))
    (state10 : types.state.beacon_state.BeaconState) (spec : types.core.chain_spec.ChainSpec) (conf2 : SinglePassConfig)
    (ctxt : PendingDepositsContext) (fork_name : types.fork.fork_name.ForkName)
    (current_epoch val : types.core.slot_epoch.Epoch) (finalized_checkpoint : types.attestation.checkpoint.Checkpoint)
    (val1 : Bool) (val2 val3 : Std.U64) (next_epoch_cache : state_processing.epoch_cache.PreEpochCache)
    (val8 : EffectiveBalancesContext)
    (validators_in_consolidations : alloc.collections.btree.set.BTreeSet Std.Usize alloc.alloc.Global) :
    Result (core.result.Result SinglePassEpochResult state_processing.per_epoch_processing.errors.EpochProcessingError ×
      types.state.beacon_state.BeaconState) := do
    let r18 ← types.state.beacon_state.BeaconState.pending_deposits state10
    let cf15 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r18
    match cf15 with
    | core.ops.control_flow.ControlFlow.Continue val9 =>
      let r19 ← milhouse.any_list.AnyListRef.iter_from.U134217728 val9 ctxt.next_deposit_index
      let cf16 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r19
      match cf16 with
      | core.ops.control_flow.ControlFlow.Continue val10 =>
        let c ←
          core.iter.traits.iterator.Iterator.cloned (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator types.deposit.pending_deposit.PendingDeposit
            (milhouse.update_map.MaxMap (vec_map.VecMap types.deposit.pending_deposit.PendingDeposit))) types.deposit.pending_deposit.PendingDeposit.Insts.CoreCloneClone
            (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator types.deposit.pending_deposit.PendingDeposit (milhouse.update_map.MaxMap (vec_map.VecMap
            types.deposit.pending_deposit.PendingDeposit))) val10
        let new_balance_deposits ←
          core.iter.traits.iterator.Iterator.collect.default (core.iter.adapters.cloned.Cloned.Insts.CoreIterTraitsIteratorIterator
            (milhouse.any_list.AnyListIter.Insts.CoreIterTraitsIteratorIterator types.deposit.pending_deposit.PendingDeposit (milhouse.update_map.MaxMap (vec_map.VecMap
            types.deposit.pending_deposit.PendingDeposit))) types.deposit.pending_deposit.PendingDeposit.Insts.CoreCloneClone) (core.iter.traits.collect.FromIteratorVec
            types.deposit.pending_deposit.PendingDeposit) c
        let iter3 ← alloc.vec.IntoIteratorVec.into_iter ctxt.deposits_to_postpone
        let new_balance_deposits1 ← state_processing.per_epoch_processing.single_pass.process_epoch_single_pass_loop1 iter3 new_balance_deposits
        let (r20, state11) ←
          types.state.beacon_state.BeaconState.set_pending_deposits_from_iter alloc.alloc.Global (core.iter.traits.collect.IntoIteratorVec
            types.deposit.pending_deposit.PendingDeposit) state10 new_balance_deposits1
        let cf17 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r20
        match cf17 with
        | core.ops.control_flow.ControlFlow.Continue _ =>
          let (r21, deposit_balance_to_consume_mut_back) ← types.state.beacon_state.BeaconState.deposit_balance_to_consume_mut state11
          match r21 with
          | core.result.Result.Ok _ =>
            let iter4 ← alloc.vec.IntoIteratorVec.into_iter ctxt.new_validator_deposits
            let state12 := deposit_balance_to_consume_mut_back (core.result.Result.Ok ctxt.deposit_balance_to_consume)
            let (state13, spec1, added_validators, ret4) ←
              state_processing.per_epoch_processing.single_pass.process_epoch_single_pass_loop2 iter4 state12 spec fork_name (alloc.vec.Vec.new
                ((bls.generic_public_key_bytes.GenericPublicKeyBytes blst.min_pk.PublicKey) × Std.Usize))
            match ret4 with
            | none =>
              if conf2.effective_balance_updates
              then
                let (r22, mutable_validator_fields_back1) ← types.state.beacon_state.BeaconState.mutable_validator_fields state13
                match r22 with
                | core.result.Result.Ok t1 =>
                  let (validators1, balances1, u4, current_epoch_participation1, u5, progressive_balances1, ec, ec1) := t1
                  let s := alloc.vec.Vec.deref added_validators
                  let iter5 ← core.slice.Slice.iter s
                  let (state14, next_epoch_cache1, ret5) ←
                    state_processing.per_epoch_processing.single_pass.process_epoch_single_pass_loop3 mutable_validator_fields_back1 u4 current_epoch_participation1 u5 ec ec1
                      iter5 spec1 current_epoch val finalized_checkpoint val1 val2 val3 fork_name next_epoch_cache val8 validators1 balances1 current_epoch_participation1
                      progressive_balances1
                  let ret6 ← match ret5 with
                               | none => ok none
                               | some _ => ok ret5
                  let ret7 ← match ret6 with
                               | none => ok none
                               | some _ => ok ret6
                  match ret7 with
                  | none =>
                    let b1 ← types.fork.fork_name.ForkName.electra_enabled fork_name
                    let (state15, next_epoch_cache2, ret8) ←
                      if b1
                      then
                        if conf2.pending_consolidations
                        then
                          do
                          let (r23, state16, next_epoch_cache3) ←
                            state_processing.per_epoch_processing.single_pass.process_pending_consolidations state14 validators_in_consolidations next_epoch_cache1 val8
                              conf2.effective_balance_updates
                              { current_epoch, next_epoch := val, finalized_checkpoint, is_in_inactivity_leak := val1, total_active_balance := val2, churn_limit := val3, fork_name
                              } spec1
                          let cf18 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r23
                          let ret9 ←
                            match cf18 with
                            | core.ops.control_flow.ControlFlow.Continue _ => ok none
                            | core.ops.control_flow.ControlFlow.Break residual =>
                              do
                              let r24 ←
                                core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
                                  (core.convert.FromSame state_processing.per_epoch_processing.errors.EpochProcessingError) residual
                              ok (some r24)
                          ok (state16, next_epoch_cache3, ret9)
                        else ok (state14, next_epoch_cache1, none)
                      else ok (state14, next_epoch_cache1, none)
                    match ret8 with
                    | none =>
                      let b2 ← types.fork.fork_name.ForkName.gloas_enabled fork_name
                      let (state16, ret9) ←
                        if b2
                        then
                          if conf2.builder_pending_payments
                          then
                            do
                            let (r23, state17) ←
                              state_processing.per_epoch_processing.single_pass.process_builder_pending_payments state15
                                {
                                  current_epoch,
                                  next_epoch := val,
                                  finalized_checkpoint,
                                  is_in_inactivity_leak := val1,
                                  total_active_balance := val2,
                                  churn_limit := val3,
                                  fork_name
                                } spec1
                            let cf18 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r23
                            let ret10 ←
                              match cf18 with
                              | core.ops.control_flow.ControlFlow.Continue _ => ok none
                              | core.ops.control_flow.ControlFlow.Break residual =>
                                do
                                let r24 ←
                                  core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
                                    (core.convert.FromSame state_processing.per_epoch_processing.errors.EpochProcessingError) residual
                                ok (some r24)
                            ok (state17, ret10)
                          else ok (state15, none)
                        else ok (state15, none)
                      match ret9 with
                      | none =>
                        k spec1 state16 next_epoch_cache2
                      | some r23 => ok (r23, state16)
                    | some r23 => ok (r23, state15)
                  | some r23 => ok (r23, state14)
                | core.result.Result.Err bse =>
                  let r23 ←
                    core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
                      state_processing.per_epoch_processing.errors.EpochProcessingError.Insts.CoreConvertFromBeaconStateError (core.result.Result.Err bse)
                  let state14 := mutable_validator_fields_back1 r22
                  ok (r23, state14)
              else
                let b1 ← types.fork.fork_name.ForkName.electra_enabled fork_name
                let (state14, next_epoch_cache1, ret5) ←
                  if b1
                  then
                    if conf2.pending_consolidations
                    then
                      do
                      let (r22, state15, next_epoch_cache2) ←
                        state_processing.per_epoch_processing.single_pass.process_pending_consolidations state13 validators_in_consolidations next_epoch_cache val8
                          conf2.effective_balance_updates
                          { current_epoch, next_epoch := val, finalized_checkpoint, is_in_inactivity_leak := val1, total_active_balance := val2, churn_limit := val3, fork_name }
                          spec1
                      let cf18 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r22
                      let ret6 ←
                        match cf18 with
                        | core.ops.control_flow.ControlFlow.Continue _ => ok none
                        | core.ops.control_flow.ControlFlow.Break residual =>
                          do
                          let r23 ←
                            core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
                              (core.convert.FromSame state_processing.per_epoch_processing.errors.EpochProcessingError) residual
                          ok (some r23)
                      ok (state15, next_epoch_cache2, ret6)
                    else ok (state13, next_epoch_cache, none)
                  else ok (state13, next_epoch_cache, none)
                match ret5 with
                | none =>
                  let b2 ← types.fork.fork_name.ForkName.gloas_enabled fork_name
                  let (state15, ret6) ←
                    if b2
                    then
                      if conf2.builder_pending_payments
                      then
                        do
                        let (r22, state16) ←
                          state_processing.per_epoch_processing.single_pass.process_builder_pending_payments state14
                            { current_epoch, next_epoch := val, finalized_checkpoint, is_in_inactivity_leak := val1, total_active_balance := val2, churn_limit := val3, fork_name }
                            spec1
                        let cf18 ← core.result.Result.Insts.CoreOpsTry_traitTryTResultNeverE.branch r22
                        let ret7 ←
                          match cf18 with
                          | core.ops.control_flow.ControlFlow.Continue _ => ok none
                          | core.ops.control_flow.ControlFlow.Break residual =>
                            do
                            let r23 ←
                              core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
                                (core.convert.FromSame state_processing.per_epoch_processing.errors.EpochProcessingError) residual
                            ok (some r23)
                        ok (state16, ret7)
                      else ok (state14, none)
                    else ok (state14, none)
                  match ret6 with
                  | none =>
                    k spec1 state15 next_epoch_cache1
                  | some r22 => ok (r22, state15)
                | some r22 => ok (r22, state14)
            | some r22 => ok (r22, state13)
          | core.result.Result.Err bse =>
            let r22 ←
              core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
                state_processing.per_epoch_processing.errors.EpochProcessingError.Insts.CoreConvertFromBeaconStateError (core.result.Result.Err bse)
            let state12 := deposit_balance_to_consume_mut_back r21
            ok (r22, state12)
        | core.ops.control_flow.ControlFlow.Break residual =>
          let r21 ←
            core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
              state_processing.per_epoch_processing.errors.EpochProcessingError.Insts.CoreConvertFromBeaconStateError residual
          ok (r21, state11)
      | core.ops.control_flow.ControlFlow.Break residual =>
        let r20 ←
          core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
            EpochProcessingError.From_milhouse_error_Error residual
        ok (r20, state10)
    | core.ops.control_flow.ControlFlow.Break residual =>
      let r19 ←
        core.result.Result.Insts.CoreOpsTry_traitFromResidualResult.from_residual state_processing.per_epoch_processing.single_pass.SinglePassEpochResult
          state_processing.per_epoch_processing.errors.EpochProcessingError.Insts.CoreConvertFromBeaconStateError residual
      ok (r19, state10)

end LeanLh.Refines
