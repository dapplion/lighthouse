# Guide to the proofs

## The files

`LeanLh/Extracted/` is generated. `Funs.lean` is the translated Rust. `FunsExternal.lean` has the models of library functions
and an `opaque` constant for each function out of scope. `LeanLh/StateAbs.lean` maps Rust values to spec values.

`LeanLh/Spec/` has lemmas about EthLib alone. `TransitionKeeps.lean` and `CarriedFacts.lean` there list the facts about the state that each
slot and each block keep. `BalanceFloor.lean` is one of them: how far a balance can fall below the effective balance. The idea to prove it
is from [formalhouse](https://github.com/eserilev/formalhouse) (Apache-2.0).
`FromGenesis.lean` proves those facts for each state that a run of the spec reaches from genesis.

`LeanLh/Refines/` has the proofs about Lighthouse. Read these first, in this order:

- `Corr.lean`: `Corr` says that both sides succeed with related values, or both reject, and that the code does not panic.
  It has the lemmas for one step after another, and for a loop against a fold.
- `View.lean`: `View f` is one record with the fields of a state of either fork (`f` is Fulu or Gloas). `v.state` is the
  Lighthouse state and `v.abs` the spec state.
- `Step.lean`: `Setting spec config` (a 64-bit machine, and constants that match), `StepCorr`, `BlockStepCorr`, `ReadCorr`.
- `Caches.lean`: `CachesOk v`, what the caches must hold. It is true between the steps of a block, not inside an epoch.
- `Access.lean`, `Lists.lean`: the accessors of the state, and the lists.
- `Run.lean`: the simp set `lh`. `simp only [<function>, lh]` runs the mechanical steps of a translated function.
- `Arith.lean`, `Saturating.lean`, `Compare.lean`: machine arithmetic as the checked operations of the spec.
- `Epochs.lean`, `SpecFits.lean`: epochs and slots, and each constant of `ChainSpec` against the spec.
- `Balances.lean`: a short, complete example.

Then one directory for each part:

| Directory | Part |
|---|---|
| `Committees` | shuffling, committees, the proposer, sync committee caches |
| `Selection` | sampling by balance: proposers, the sync committee, the payload committee |
| `Registry` | exits, slashing, activations, pending deposits |
| `EpochRest`, `EpochLoop`, `EpochQueues` | the epoch: justification and resets, the single pass, its queues |
| `Signatures` | the signature sets |
| `Attestations`, `Operations`, `Payload`, `Withdrawals` | the parts of a block |
| `Slots` | one slot, the upgrade to Gloas, `build_caches`, the block as a whole |
| `Bulk` | the signatures all at once: the bulk check, the block with no check, the cheap state, `importBlock` |
| `Final` | the theorems about the whole transition and the import |
| `Segment` | range sync: many blocks with one check of their signatures |

Two files have definitions that are written by hand after `beacon_chain`, which is not translated: `Bulk/ImportDefs.lean` and
`Segment/Defs.lean`. Their comments list each difference from the Rust. `scripts/followed.py` tells when the Rust changes.
`Final/Example.lean` proves the conditions of `lighthouse_mainnet` for one state and one block. The idea is from formalhouse too.

What a state must have besides right caches is `StateKeep` (`Slots/BlockDefs.lean`), and for a state from the store `LoadedKeep`
(`Final/ImportStart.lean`).

`View.lean`, `Access.lean`, `Lists.lean`, `SpecFits.lean`, `Frame.lean`, `Run.lean` and `Final/MainnetSpec.lean` are written by
`gen/`. Do not edit them.

## Statements

- A theorem says what the code does. If a statement is false, find the input that breaks it. Do not weaken it in silence.
- A condition is about the spec state, the block or the configuration, not about how Lighthouse works, except for what an
  earlier step gives (`CachesOk`). It must hold on each state that mainnet can reach.
- The theorem of a step also gives what the next step needs.
- No `sorry`, no `axiom`, no `native_decide`. `#print axioms` lists only `propext`, `Classical.choice` and `Quot.sound`.

## Style

- Names: `<rust function>_ok` when a function returns a value, `_eq` for what it equals, `_corr` for a `Corr`.
- Give a long function several lemmas, one for each part, and join them.
- Prove about the shape of the code, not about the names of its local variables. The translation can be made again.
- `Result` is coinductive. Use `Result.ok.injEq`, not `cases`, on an equation between results.
