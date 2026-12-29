module

public import LeanLh.Refines.Block
public import LeanLh.Refines.Registry.Ready
public import LeanLh.Refines.Withdrawals.Defs
public import LeanLh.Spec.QueuesFit

/-!
# Block operations: the conditions, and what a step keeps

`RequestsReady` is what the requests of a payload need of a state, and they keep it. `RequestsKeep` says which
fields the requests write.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs LeanLh.Spec lean_entry

variable {f : Live}

/-- What the requests of a payload need of a state.

- `registry`: the caches agree with the state, the total active balance is built, and the registry has its shape.
  At Gloas the requests run before the block builds the progressive balances and the cache of the slashed
  validators. They do not read these two.
- `cached`: the key cache has every validator. Before the requests, `process_operations` fills it at Fulu.
- `queues`: the queues are within the limits that the spec checks. At Fulu the types give it. -/
structure RequestsReady (v : View f) : Prop where
  registry : RegistryReady v
  cached : v.pubkey_cache.len.val = v.validators.vals.length
  queues : ∀ electra, QueuesFit v.abs electra

/-- The fields that only one fork has, after the requests: only the builders can be different. -/
def BuildersOnly : {f : Live} → View f → View f → Prop
  | .fulu, v, w => w.extra = v.extra
  | .gloas, v, w => ∃ builders, w.extra = { v.extra with builders := builders }

/-- What the requests of a payload leave as it was: every field that is not named here. -/
structure RequestsKeep (v w : View f) : Prop where
  same : ∃ validators balances exitBalance exitEpoch consolidationBalance consolidationEpoch deposits partials
      consolidations exitCache extra,
    w = { v with
      validators := validators, balances := balances, exit_balance_to_consume := exitBalance,
      earliest_exit_epoch := exitEpoch, consolidation_balance_to_consume := consolidationBalance,
      earliest_consolidation_epoch := consolidationEpoch, pending_deposits := deposits,
      pending_partial_withdrawals := partials, pending_consolidations := consolidations,
      exit_cache := exitCache, extra := extra }
  extra : BuildersOnly v w
  ready : RequestsReady w
  partials : PartialsHaveAddress v.abs → PartialsHaveAddress w.abs

end LeanLh.Refines
