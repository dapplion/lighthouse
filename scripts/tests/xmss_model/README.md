# Model check of XMSS leaves, signatures and restarts

`model.py` explores every order of the steps below, within small bounds, and checks the
properties below in every state that it reaches. It models the code of this branch, not an ideal
protocol: each step of the model is one step of the code, and its label gives the lines. It needs
Python 3.8 or later and no packages.

## How to run it

    python3 scripts/tests/xmss_model/model.py                # the code
    python3 scripts/tests/xmss_model/model.py --all          # the code, then every mutation
    python3 scripts/tests/xmss_model/model.py --mutation import-lowers --trace

- `--trace` prints the steps to the first violation of each property.
- A mutation run stops at the violation that it expects. Use `--full` to explore it all.
- `--crashes 1` makes a run four to five times faster. `--help` gives the other bounds.
- The exit status is 0 if each run gives the expected result.

On one core of an i5-13500, with the default bounds, the run of the code reaches 27,649,173
states in 14 minutes, needs 6.6 GiB of memory and finds no violation. With `--crashes 1` it
reaches 6,424,809 states in 3 minutes and needs 1.7 GiB. Each mutation stops at its violation in
8 s or less. The two controls that should find nothing explore everything: `--all` takes 1 hour
13 minutes and needs 14.2 GiB.

## What it models

The model has one key. Keys share only the locks and the transactions, and no step of one key
reads the rows of another.

- **Signing calls.** At most 3 calls in all, and at most 2 at the same time in a process. Each
  call signs 1 signing root (`--messages 2` gives 2). A root is a new one, or one that a call
  signed before, which is a retry.
- **The start of a process.** It opens the database and takes its lock. It loads the key from its
  tree file, or hashes the tree and writes the tree file. It reads the state file. It raises the
  counter to `--xmss-leaf-counter-floor`, if the operator gives one. It loads the counter and the
  records, reserves leaves, prepares the key and saves the state file.
- **After each call.** The top-up (`write_xmss_leaves`), then the save of the state file.
- **Import** of an interchange file, 1 time: through the keymanager API while a process runs, or
  with the account manager while no process runs. Its counter is an old export (the key's first
  leaf) or a floor one past the counter. A floor, from an import or from the operator, tells that
  the leaves below it which this client did not hand out can have signed elsewhere.
- **Copy and restore**, 1 time each, while no process runs. The copy is a copy of the file, or an
  export. The restore puts the copy back. The operator then gives the floor that the flag's help
  asks for: past each leaf that was ever used.
- **Power loss**, at any time, at most 2 times. All processes stop. A committed transaction
  stays. A file write that is not synced can be lost or kept, and its content can be torn.
- **A second process.** It can start only when no process holds the database lock.
- **Faults**, 1 time: the signing library returns a signature that verifies, at another leaf.

A power loss can come between any two steps. These steps are durable:

- **A commit.** It is one step. In exclusive locking mode, SQLite commits by writing a zeroed
  journal header and syncing it (`sqlite3.c` of libsqlite3-sys 0.39.1, lines 61098-61102 and
  60395-60411). Its default is `synchronous=FULL` (lines 18662-18664), and the code does not
  change it.
- **A file write.** Write the `.partial` file, sync it, rename it, sync the directory: four steps.

The model leaves these out of the state, because no step reads them:

- **The signature bytes.** Signing is deterministic in the leaf and the root
  (`traversal.rs:896-898`), so a signature is its leaf and its root. The traversal gives only
  the path. A wrong path does not verify, and leanVM rebuilds the traversal and takes the path
  again (`traversal.rs:946-952`).
- **The content of the state file.** It costs time only. The model keeps whether the file is
  there, good or torn.

These constants are small: 2 leaves for each write (32 in the code), 2 remembered roots (128 in
the code), 64 leaves. A step that only takes a lock goes with the next step under that lock.

## Properties

1. **One root per leaf.** No two released signatures of different roots are at one leaf. Leaf 0
   signs the registration, and a floor counts as a signature elsewhere at the leaves below it
   that this client did not hand out.
2. **One root per hand-out.** No leaf is handed out for two different roots, whether it signs or
   not, as `xmss_leaves.rs:305-307` says. This is stronger than property 1.
3. **Same signature on retry.** A root gets the leaf that it had while the key must remember it.
   The key remembers the last 2 roots of this process, and after a restart the records of each
   write that committed, within 2 leaves of the newest record.
4. **Released signatures verify.**
5. **Counters never go down.** `next_leaf` on disk, except at a restore.
6. **Signs again after a restart.** From each state where no process runs, a start and one call
   with a new root release a signature. The model checks properties 1 to 4 on the steps of that
   start and call too.
7. **No deadlock.** While a thread exists, a thread can move.

## Mutations

Each mutation changes the model as a real bug would change the code. A mutation without an
expected violation is a control that should find nothing. The table gives the property that the
run expects; a run can find others too.

| Mutation | What changes | Code | Expected violation |
|---|---|---|---|
| load-before-commit | The batch goes into memory, and its leaves go out, before the commit | `xmss_leaves.rs:417-428` before `:377-415`; the `Committed` type forbids it, `xmss_leaf_counter/src/lib.rs:56-66` | one root per leaf |
| topup-frees-leaves | The top-up gives the leaves left in memory back, and reserves again from the first of them | `xmss_signing.rs:132` | one root per leaf |
| import-lowers | An import, or the floor, sets the counter to its value | `xmss_leaves.rs:180, 186` | one root per leaf |
| lock-lost | A second process opens the database while the first runs. Each process keeps the pages that it read, as SQLite does in exclusive locking mode | `slashing_database.rs:175-181, 192-199` | one root per leaf |
| restore-without-floor | The known hole: a restore of an old copy, and a start without the floor | `cli.rs:90-101` | one root per leaf |
| commit-without-sync | `synchronous=OFF`: a power loss can undo a commit | `slashing_database.rs:192-199` | one root per leaf |
| counters-lock-early | `write_xmss_leaves` releases the counters lock after its commit, before it loads the batch, so an import can run between them | `xmss_leaves.rs:361`, the guard lives to `:430` | one root per leaf |
| no-leaf-check | The signer releases a signature that verifies, at any leaf | `xmss_signer.rs:125` | one root per leaf |
| no-verify | Neither leanVM nor the signer verifies before the release | `traversal.rs:946-952`, `xmss_signer.rs:126` | released signatures verify |
| tree-without-sync | The tree file is renamed into place without a sync | `xmss_keys.rs:127` | signs again after a restart |
| lock-shared | A second process opens the database while the first runs, and SQLite reads again at each transaction (`locking_mode` NORMAL) | `slashing_database.rs:194` | one root per leaf |
| frontier-without-sync | The state file is renamed into place without a sync | `xmss_signer.rs:82` | none |
| no-dir-sync | No directory sync after the rename of the state file or the tree file | `xmss_signer.rs:85-87`, `xmss_keys.rs:130-131` | none |

## Step map

Paths are from the repository root. `xmss_leaves.rs` is in
`validator_client/slashing_protection/src/`, `xmss_signing.rs` in
`validator_client/lighthouse_validator_store/src/`, `xmss_signer.rs` in
`validator_client/signing_method/src/`, `xmss_keys.rs` in
`validator_client/initialized_validators/src/`, and `traversal.rs` in `crates/lean_xmss/src/` of
the leanVM revision that `Cargo.toml` pins.

| Step in the model | Code |
|---|---|
| start a process; open the database and take its lock | `validator_client/src/lib.rs:247-262`, `slashing_database.rs:128-135, 171-199` |
| no second start while a process runs | `slashing_database.rs:175-181, 192-199`; test `xmss_leaf_tests.rs:364` |
| load the key from its tree file; the tree file does not load; no tree file: hash the tree | `xmss_keys.rs:84-115` |
| write, sync and rename `tree.partial`, sync the directories | `xmss_keys.rs:121-132` |
| read the state file | `xmss_signer.rs:34-44`, `traversal.rs:860-871` |
| raise the counter to the floor | `xmss_signing.rs:33-39`, `xmss_leaves.rs:157-207` |
| load the key | `xmss_signing.rs:40-51`, `xmss_leaves.rs:257-303` |
| the write of the start; prepare the key; the key signs | `xmss_signing.rs:52-66` |
| call | `xmss_signing.rs:81-102` |
| hand out leaves | `xmss_leaves.rs:91-111, 308-338` |
| lock the counters, collect | `xmss_leaves.rs:361-376` |
| commit | `xmss_leaves.rs:377-415, 433-452`; `xmss_leaf_counter/src/lib.rs:71-103` |
| drain the records, load the batch | `xmss_leaves.rs:417-430`; `xmss_leaf_counter/src/lib.rs:106-110` |
| a refused key ends its messages | `xmss_leaves.rs:340-353` |
| sign and release | `xmss_signing.rs:104-129`, `xmss_signer.rs:108-135`, `traversal.rs:896-955` |
| the top-up | `xmss_signing.rs:131-134` |
| prepare leaf | `xmss_signing.rs:135-139, 172-179` |
| save: no save; lock; write, sync and rename `frontier.partial`; sync the directory | `xmss_signer.rs:70-92` |
| import | `lighthouse_validator_store/src/lib.rs:439-446`, `account_manager/src/validator/slashing_protection.rs:114`, `slashing_database.rs:824-890`, `xmss_leaves.rs:171-207` |
| copy (export) | `account_manager/src/validator/slashing_protection.rs:209`, `slashing_database.rs:966-1031` |
| power loss | files: `xmss_keys.rs:121-132`, `xmss_signer.rs:79-87`; database: the SQLite lines above |

## What it leaves out

- The keymanager API disables a validator before it exports its records
  (`lighthouse_validator_store/src/lib.rs:453-479`). The export of the model does not.
- More keys, more than 2 processes, epochs (the model can skip any save instead), and a copy of
  the file while a process writes it.
- SQLite and the file system below the commit point. `scripts/tests/xmss_crash_test.py power`
  tests them on a real disk.
- A bug that needs more calls, power losses or imports than the bounds.
- The model keeps a 64-bit fingerprint of each state, as TLC does. A collision can hide a state.
  For 10^7 states the chance is below 10^-5.
