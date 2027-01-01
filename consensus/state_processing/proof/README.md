# Proof that Lighthouse's state transition refines EthLib

Goal: the state transition of Lighthouse (`per_slot_processing`, `process_epoch`, `per_block_processing`), at the
mainnet preset for Fulu and Gloas, accepts what [EthLib](https://github.com/ethereum/EthLib) accepts, rejects what it
rejects, and gives the same state. The proof reads the Rust code itself, translated by Charon and Aeneas.

## The theorems

The spec side is EthLib's `stateTransitionAcross`. There are two functions on the side of Lighthouse.

**The plain transition**, in `lean/LeanLh/Refines/Final/Main.lean`. `state_transition_mainnet` in `entry/` advances the state to
the slot of the block (`complete_state_advance`), builds the caches, runs the block with `VerifyIndividual` signature checks,
and compares the state root.

- `lighthouse_transition`: for one block, both sides succeed with the same state, or both return an error. Lighthouse does
  not panic.
- `lighthouse_accepts_iff`: the same as one equivalence, for any execution engine.
- `lighthouse_chain`: the same for a list of blocks. What the theorem needs of a state holds again after each block.
- `lighthouse_mainnet`: one block, with the constants that `ChainSpec::mainnet()` returns.

**The import**, in `Final/Import.lean`. A node checks all the signatures of a block at once, on a cheap state of the epoch of
the block, and then runs the block with `NoVerification`. `importBlock` (`Bulk/ImportDefs.lean`) calls the translated functions in
the order of `beacon_chain/src/block_verification.rs`.

- `lighthouse_import`: the import accepts the block exactly when the spec does, with the same state, and does not panic. The side of the
  spec is `specImport`: the rule of EIP-8560 (`attesterSlashingsAllowed`, from `on_block` of the fork choice) and then
  `stateTransitionAcross`. It covers one block with every signature checked (from the API or the lookup of a single block), and a
  block from gossip, whose own signature was checked before. The state from the database can be the one of the parent, or that one after
  some or all of the slots before the block. The cache of builder deposit signatures can hold anything that is right.
- `lighthouse_import_refused`: the error for a block that EIP-8560 refuses. The import does not read the state for it.
- `lighthouse_import_chain` (`Final/ImportChain.lean`): a list of imports, each from the result of the one before.
- `lighthouse_segment` and `lighthouse_segment_epochs` (`Segment/Segment.lean`): range sync, for one epoch and for a segment of many. It
  checks the signatures of all the blocks of an epoch at once, on a state from before the first one. The segment is accepted exactly
  when the spec accepts each block, with the same last state. Some of the blocks can come by another route while it runs.
- `lighthouse_segment_refused`: with one block that EIP-8560 refuses, no block of the segment is imported.
- Each has a version with the constants of mainnet (`..._mainnet`).
- `Bulk/Unchecked.lean` also has `per_block_processing` with the strategy `VerifyBulk`.

## What the theorems assume

Each condition is about the spec state, the block or the configuration, not about how Lighthouse works. The only facts
about Lighthouse's own data are that the caches which are built are right (`StateKeep`, `LoadedKeep`). Empty caches satisfy that,
except two at Gloas: the slashings cache, and for the import the cache of the keys. `Final/ImportCaches.lean` shows what goes wrong
without them. The store builds both when it loads a state. Each block gives the condition again. `StateKeep` also has the lengths of
three fields in the types of the spec (`BitsShaped`): 4 justification bits, and at Gloas 8192 availability bits and at most 16
withdrawals for the next payload. The upgrade to Gloas, each slot and each block give them again.

- `ConfigReady`: the configuration is sensible. `configReady_mainnet` proves it for mainnet.
- `ChainSpecState`: invariants of the spec state. The slots and the block prove them again. Among them:
  - Fulu has started, and the state has the fork of the schedule.
  - No key is twice in the registry, and each balance, flag and score list has one entry for each validator.
  - `BalanceFloor`: no balance is far below the effective balance, or below 32 ETH if that is less. From this the proof gets that
    each validator can pay its penalties at the end of an epoch. This was a condition before. Lighthouse adds the rewards and penalties
    before it stops at zero, and the spec stops at zero after each one. A validator that can withdraw in full is not in `BalanceFloor`.
    The step from `BalanceFloor` to the penalties needs the limit on the stake below: with more than about 140.5 million ETH, a
    validator of 1 ETH that has all 512 seats of the sync committee and misses each slot of an epoch could end below its base reward.
  - `ActivatedWereQueued`: each validator with an activation epoch has an activation eligibility epoch. Lighthouse tests whether
    a validator joins the activation queue and whether it is ejected with two separate `if`s, and the spec with `else if`. A
    validator that can join the queue has no eligibility epoch, so with this it is not active and neither side ejects it. The
    proof needs no order between `EJECTION_BALANCE` and `MIN_ACTIVATION_BALANCE` for this.
  - `DepositsEnded`: the deposits of the eth1 chain are all in the state, as on mainnet. The theorems say nothing about a state
    that still waits for one.
- Instead of `ChainSpecState`: a run of the spec from genesis to the first state (`lighthouse_transition_from_genesis` in
  `Final/FromGenesis.lean`, for one block). `chainSpecState_of_genesis_run` proves `ChainSpecState` from the run, with Altair after
  epoch 0. What it still needs of the first state is in `GenesisRunNeeds`:
  - the state is of Fulu or Gloas, and at Gloas there are at most `2^40` validators and `2^40` builders;
  - three times the sum of the effective balances fits in 64 bits (`EffectiveFits`);
  - `DepositsEnded`, because it depends on what people deposited;
  - only in the first epoch of Fulu: some validator was active in the epoch before.
  `StateKeep` stays too, because it is about the caches of Lighthouse. Nobody has checked in Lean that the state of mainnet comes from
  such a run.
- `SlotsNeeds`: the validators and the pending deposits together are at most `2^24` (mainnet has 2.43 million), a slot below `2^61`,
  and a time that fits in 64 bits.
- `Supplies`, a part of `SlotsNeeds`: at each epoch end before the block (`EpochSupply`)
  - the balances, the effective balances, the pending deposits, the slashed balance and the inactivity scores are far from 64 bits.
    The bound on the stake (`supplied`) has one gap: a registry of more than about 1.4 million ETH with only 1 ETH active;
  - all effective balances together are at most 140 million ETH (mainnet has 44.5 million);
  - the list of historical summaries has room.
  Nothing is assumed about who votes, or how many validators are active.
- `BlockWellFormed`: the lengths of the bitfields in the types of the spec (each attestation has at most 131072 aggregation bits), and
  no SHA-256 collision between the attestations of the block, or between its two lists of withdrawals. At Gloas also at most `2^40`
  builders in the state before it, and three lists of requests with less than `2^60` entries.
- `HandsOn`, for the chain only: at most `2^40` builders after each block.
- For the import only:
  - `ImportFrom`: the state from the database is the state of the spec after the parent, or after some slots more. The root in
    the block of the parent is the root of its state, and it is not zero.
  - The root of the block is right, and for a block from gossip its proposer and its own signature too (`ProposalChecked`).
  - `BlockShaped`: the part of `BlockWellFormed` that is about the block alone.
  - The epoch of EIP-8560 is the one that the node uses, as an operator can set it. The versions for mainnet have 501248, as EthLib.
- For range sync only (`Segment/Conditions.lean`): each block comes with its right root, and the store gives the state that the import of
  the parent has left, or that one after some slots (`Loads`). For a block that the node has already, the store has the state that its
  import has left (`Stored`, which `lighthouse_import` gives). So each such block meets the rule of EIP-8560.

The conditions of `lighthouse_mainnet` do not exclude each other: `Final/Example.lean` proves all of them for one state with one
validator and one block after the end of an epoch. That block has no valid signature, so the example does not show an accepted block.

The conditions on the spec state hold on mainnet. `lean/scripts/check_state.py` and `check_keys.py` read a finalized state
of a beacon node and check each one. The state at slot 15995808 (2027-01-01, 2,428,976 validators) has them all. That is one state:
the conditions at later epoch ends are checked with the values of that day.

## Where Lighthouse and the spec are not the same

- EIP-8560. From epoch 501248 on mainnet until Izar, the import refuses each block with an attester slashing
  (`check_block_attester_slashings`). EthLib has the same rule in `on_block`. In range sync, one such block fails the whole segment, also
  the good epochs before it, and the spec imports the blocks before it. The plain transition does not have the rule, on both sides.
- The order of some checks, so the error can be another one. The theorem compares only success and the state.
- The engine. Lighthouse asks the execution engine outside of the state transition.

## What the theorems do not cover

- The crate `beacon_chain`: the database, the fork choice, the network and the checks of gossip. It is not translated.
  `importBlock` is a definition in Lean that follows it by hand. `signature_state_mainnet` in `entry/` is a copy of
  `cheap_state_advance_to_obtain_committees`. The comment of `ImportDefs.lean` lists each difference:
  - The import takes the keys from `ValidatorPubkeyCache`, and here they come from the state. If that cache has a wrong key, the
    theorem says nothing.
  - The cache of builder deposit signatures (`builder_onboarding_cache`) is taken to hold only right answers.
- What the import does around the state: the clock, the fork choice, the data columns, the database, and the call of the engine.
  Each of these can only refuse a block. `ImportDefs.lean` and `Segment/Defs.lean` name them. For range sync also the payload envelopes
  and the checkpoint block.
- The strategy `VerifyRandao`, and `VerifyBlockRoot::False`.
- Other forks than Fulu and Gloas, and other presets than mainnet. Also a chain config with a date for Heze or Izar (`SpecFits`).
- `VerifyBulk` with committee caches that are not built: Lighthouse then rejects a good block with attestations. Only tests use
  that strategy, and it is the default of `BlockReplayer`, whose two users turn the signature checks off.

## How it works

1. `entry/` calls the functions under proof at the mainnet preset. The translation starts from these calls.
2. `lean/extract.sh` runs Charon and Aeneas. It writes `Types.lean` and `Funs.lean` in `lean/LeanLh/Extracted/`, and puts
   the models of `lean/models/` in the templates for what is not translated.
3. `lean/LeanLh/StateAbs.lean` maps a Lighthouse state and block to the state and block of the spec.
4. `lean/gen/` writes the lemmas about each accessor, list and constant. The other files in `LeanLh/Refines/` are proofs.

## What is trusted

The theorem speaks about the Lean translation. It says something about the Rust only as far as these are right:

- Lean, Charon and Aeneas.
- The patches to Charon and Aeneas in `lean/patches/`. They change the program before the translation:
  - Shared borrows become the values that they point to. Rust forbids writes behind a shared borrow, but for the types with interior
    mutability. Here that is only the hash that a node of a milhouse tree keeps (see the models).
  - Drops and what happens during a panic's unwinding are left out. A panic is a failure of the model, and the
    theorems exclude it.
  - Milhouse's mutable views (`Cow`, `AnyListMut`) become plain mutable borrows of the list or element.
  - Calls to `metrics` and `tracing` are removed, with what only computes their arguments. No log macro is enabled.
  - `Result::branch` (the `?` operator) and closures behind a function pointer are inlined.
  - Default methods of `Iterator` are used even where an implementation has a faster one.
  - Trait clauses of items without a body are removed. Generic items are specialized to the mainnet preset and to full
    payloads. Types and functions that become equal are merged, and items with equal names get longer names.
  - Early returns share one exit, and dead variables are dropped before branches join.
- The models in `lean/models/`: the standard library, `milhouse`, `ssz_types`, `alloy_primitives`, `rpds`, `rayon`, and
  the wrappers of `bls`. Each has a comment that starts with "Trusted". Some points to know:
  - SHA-256, `hash_tree_root` and BLS are EthLib's own functions on the mapped values. A key or signature is its bytes.
    The kind of a BLS error is not exact.
  - The bulk check of `blst` accepts when each signature is good. The real one uses random weights of 64 bits, so it accepts a bad
    signature with a probability of about `2^-64`. The model leaves that out.
  - A clone of a `BeaconState` is equal to it.
  - A milhouse list is its values. Milhouse's check that no updates are pending is not modelled. Nor is the hash that each node of its
    tree keeps: the model computes the root from the values. A wrong hash there would give a wrong state root.
  - A `Signature` is its bytes. The Rust also keeps a flag `is_infinity`. `deserialize` sets it from the bytes, but `from_point` takes it
    from the caller.
  - The start of the thread pool of `rayon` and of the random numbers for the bulk check can panic when the operating system fails.
    The models leave that out.
  - A `HashMap` or `HashSet` keeps its insertion order. No theorem may depend on that order.
  - `rayon` runs in order, and `try_for_each` returns the first error in that order.
  - A signature set made from one signature with only zero bytes: Rust makes it the point at infinity, and the model keeps
    the bytes. Both reject it, unless the message hashes to the point at infinity.
- The translation is of a build with overflow checks. There an overflow is a panic, and the theorems say that no panic occurs. So the
  release build, which has no such checks, computes the same.
- `StateAbs.lean`: that the map from Lighthouse's types to the spec's is the intended one.
- The small changes of the Rust that the translation needs (the diff of this branch outside `proof/`).

The proof needs EthLib's BLS to be what `blst` computes, and a 64-bit machine.

An item without a model is an `opaque` constant: no theorem can depend on its value. That holds for phase 0 code, the
upgrades to and from other forks, and the tree hash caches. `ModelTypes.lean` checks that each model has the type that the Rust
declares.

## What was checked beside the proof

- The Rust itself against EthLib (`fuzz/`), on the same bytes, for the plain transition and for the import. This also tests what the
  proof trusts: the translation, the models, `StateAbs.lean` and EthLib's compiled code.
  - All 2,489 blocks of the official tests (`sanity`, `random`, `finality` and `transition` at mainnet, Fulu and Gloas): the same
    answer, and the same bytes of the state after each block.
  - 5,954 random blocks on random changes of these states. For 3,644 the state had all the conditions of the theorem: the same
    answer and the same state for each. Of the others, one gave another state. It had votes of a validator that is not active, which
    no chain can have. The tester names the conditions that a state does not have.
  - After the move to the present commits of Lighthouse and EthLib, the official blocks again and 5,239 new random ones. No difference
    for the 3,189 with all the conditions. Of the others, two gave another state, for the same reason as above.
  - All 18 bugs planted in the Rust are found, each within a minute. The first version of the generator missed four of them, so it was
    changed to aim at these limits. Bugs of another kind can still be missed.
- Planted bugs in the hand-written import and range sync: the proof failed for each of 14.
- Planted bugs in the translation: 30 changes in the translated code, one at a time or in small groups, in all parts. Examples are a wrong
  comparison, epoch, weight or signature domain, and a bulk check that forgets a signature. The proof of the changed code failed
  for each of the 30. Two more were in code that only runs before Electra. The proof does not see those.
- The proofs: `leanchecker` gave each compiled file to the kernel of Lean again. It finds a false proof that `#print axioms`
  does not show. It needs a large stack (`ulimit -s unlimited`).
- The models: an AI agent that did not write them read each of the 336 that Fulu and Gloas use against its Rust source, and
  ran the Rust for some. One was different: the signature of only zero bytes. It is fixed. The clone of a state and
  `FixedBytes::zero` came later and are not in that audit.
- The bulk check of `bls` against single checks: 16 kinds of bad sets and 4,000 random batches gave the same answer.
- The Rust with the small changes: 426 unit tests of `state_processing` and `types`, and the spec tests (88 with real
  signatures, 154 with fake ones) pass. Clippy is clean on the two crates.
- A second AI model (Codex, GPT-6.3) reviewed the statements, the models and the translation. It found conditions and limits that this file did
  not name, and no difference between the Rust and the proof on a decoded block. They are named now, or gone.

No person has reviewed Charon, Aeneas and the patches for this proof. That the small changes keep the behaviour is tested, not
proved.

The Rust is `sigp/unstable` at `b9ae5ac5eb`. The planted bugs, the audit of the models and the review are from earlier commits.

## Run it again

- `lean/extract.sh` translates the Rust again, in 20 to 40 minutes and with 20 to 23 GB of memory. With
  `OCAMLRUNPARAM=b,s=8M,o=60` it needs 16 GB and more time. It needs the tools at the pins of `lean/lake-manifest.json`
  with `lean/patches/` applied.
- `lake build` in `lean/` checks all proofs. It fails if a definition or a theorem of the proof uses another axiom than
  the three of Lean (`Axioms.lean`).
- `fuzz/setup.sh` builds EthLib for the tester. `fuzz/fuzz.py <test vectors> --bin <lean_fuzz> --out <directory>` runs the official
  blocks, and with `--seeds <first> <count>` random ones. It fails for a difference on a state with all the conditions.
- `cargo run --example mainnet_spec` in `entry/` prints the constants of mainnet. `lean/gen/mainnet_spec.py` writes
  `Final/MainnetSpec.lean` from that output.

## When the Rust changes

`.github/workflows/state-transition-proof.yml` runs for a pull request that changes a crate that the transition uses
(`lean/scripts/changed.py`). It checks the proofs, translates the Rust again and compares, and runs the tester.

- If only the translation changed: run `lean/extract.sh` and `lake build`, and commit the new files.
- If a proof fails: the code does something else than before, or has another shape. The error names the function. If the spec did
  not change, look at the Rust first.
- `beacon_chain` is not translated, so `lean/scripts/followed.txt` has a hash of each of its functions that the proof follows by hand.
  After a change there, compare `ImportDefs.lean` and `entry/src/lib.rs` with the new code, then run `followed.py --write`.
- If the translation fails: a new function for another fork goes in `opaque.txt`. Else the tools cannot read the new Rust, for example a
  `vec!` with `?` inside. Then write that Rust in a simpler way.

Two examples from `unstable`:

- EIP-8483 needed two lines in `opaque.txt`, one Rust function without its `vec!`, and about 30 lines in two proof files.
- EIP-8015 takes the eth1 data and the deposits out of the blocks of Heze. It changed 27 functions of the translation, because the
  accessors can now fail and each fork check is new code for Fulu and Gloas too. The repair was about 190 lines in 20 proof files. The
  final theorems and their conditions did not change.

The translation takes about 35 minutes on 8 cores, and the build of the proofs 4 minutes on 20. A build from
scratch, with EthLib but not Mathlib, takes 27 minutes on 4 cores and 8 GB of memory.

## Where it comes from

The method, and many of the lemmas about EthLib, are from Michael Sproul's proof of the state transition of Silver. About
150 files in `lean/LeanLh/` are from there, some of them changed. They name the Silver proof as their source. `lean/LICENSE-SILVER` is
the license of that code.

[formalhouse](https://github.com/eserilev/formalhouse) (Apache-2.0) is another proof about Lighthouse: the epoch
processing, the caches of the state and the slashing protection. The idea to prove that validators can pay their penalties is from there, and the idea of `Final/Example.lean`. The proofs are ours. `WithdrawalsFloor.lean` follows
private lemmas of EthLib.

## Conventions

- `lean/PROOFS.md` is a guide to the proof files, with the rules for statements and style.
- `View f` is the state of either fork. `v.state` is the Lighthouse state and `v.abs` the spec state.
- `StepCorr run spec Keep`: both sides succeed with related states, or both reject. `Balances.lean` is an example.
- `CachesOk v` says what the caches of the state hold.
- No `sorry`, no `axiom`, no `native_decide`.
