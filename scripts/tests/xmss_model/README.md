# Model check of XMSS leaf reservation

An XMSS leaf is a one-time key. If a leaf signs two different messages, anyone can forge
signatures with it. `model.py` explores every order of the steps below, within small bounds, and
checks that this never happens. It models the code of this branch: each step of the model is one
step of the code, and its label gives the lines. It needs Python 3.8 or later and no packages.

## How to run it

    python3 scripts/tests/xmss_model/model.py                # the code
    python3 scripts/tests/xmss_model/model.py --all          # the code, then every mutation
    python3 scripts/tests/xmss_model/model.py --mutation import-lowers --trace

- `--trace` prints the steps to the first violation of each property.
- A mutation run stops at the violation that it expects. Use `--full` to explore it all.
- `--help` gives the bounds. With `--calls 5` the run of the code takes about 2 minutes.
- The exit status is 0 if each run gives the expected result.

At the default bounds, the run of the code explores 26,739,181 states and 124,237,520 transitions,
and breaks no property. It takes 10 minutes and 3.8 GiB of memory, or 30 minutes on a busy machine.
`--all` then needs 2 to 6 more minutes, and each of its 31 other runs gives the expected result.

## What it models

The database holds one `counter` for each key: it never handed out a leaf from the counter on. A
counter can also be `stale`: the key can have signed in another client, so it does
not sign here until an import or a floor. The model has one key. Keys share only the database
connection and the floor.

- **Signing calls.** At most 7 in all, and 3 at the same time. A call has two steps:
  1. One transaction checks that the validator is enabled and that the counter is not stale, reads
     the counter and moves it past one leaf. The call has the leaf only after the commit.
  2. The call signs, checks the signature and releases it.
- **Faults**, any number of times. A commit fails, and is on disk or not. The signing library
  panics, returns an error, or returns a signature that is wrong. The call then ends without a
  signature, and its leaf is wasted.
- **The start of a process.** It opens the database and takes its lock. It loads the key from its
  tree file, or hashes the tree and writes the file. If the operator gives
  `--xmss-leaf-counter-floor`, one transaction raises the counter to the floor. A stale mark is
  cleared only if the floor is above the counter. If it is not, the transaction and the start fail.
  The start also fails if the key then has no counter, or a stale one. The operator then gives a
  correct floor: past each leaf that was ever used, and past the old counter. The operator removes
  the flag after one run.
- **Leaf 0** signs the registration, elsewhere. A floor and an import start a counter at leaf 1 or
  later. The reservation takes the leaf at the counter and does not look at this. The first start of
  the model gives the floor 0, although the help asks for 1.
- **A low floor.** The operator can also start with the floor 1, for a new key, whether the counter
  of this key is good or stale.
- **A floor run without this key.** The operator can disable the validator in its definitions during
  the one run with the floor. That run does not load the key. It raises the counter, and leaves a
  stale mark.
- **Import** of an interchange file, 2 times: through the keymanager API while a process runs, or
  with the account manager while no process runs. Its counter is an old export (0) or
  past each leaf that was ever used. The leaves below it that were not handed out here can have
  signed elsewhere. An import clears the stale mark, unless its counter is lower than the one here.
- **Move to another client and back**, 2 times, while a process runs or while none does. One
  transaction disables the validator and exports its counter, unless that is stale. The other client
  signs at one leaf from there on, or at none. Then the validator is registered again, which marks
  the counter stale. This comes with an import of the other client's counter, or without one. A
  running process keeps the loaded key in memory all the time.
- **Restore**, 2 times, while no process runs. An old copy puts back any lower counter, without a
  mark. A new database has no counter. The operator gives a correct floor at the next run.
- **Power loss**, 3 times, between any two steps. All processes stop. A committed transaction
  stays. A file write that is not synced can be lost, or kept with torn content. A killed process
  is a power loss that loses nothing.
- **A second process.** It can start only when no process holds the database lock.

The key has 8 leaves after leaf 0, so some runs use them all.

These steps are durable:

- **A commit** is one step. In exclusive locking mode, SQLite commits by zeroing the header of the
  journal and syncing it (`sqlite3.c` of libsqlite3-sys 0.39.1, lines 61098-61102 and 60395-60411).
  This needs `synchronous=FULL`, which the code sets (`slashing_database.rs:214`).
- **The tree file** takes four steps: write `tree.partial`, sync it, rename it, sync the
  directories.

The model leaves these out of the state, and loses nothing:

- **The signing root.** No step compares roots, so a call that signs a root again is a call like
  any other. It gets a new leaf and gives a different signature. The model gives each call its own
  root, which is the worst case: the second use of a leaf is always a violation.
- **The identity of a call.** Calls differ only in their step and their leaf.
- **A call that waits, is refused, or has its commit rolled back.** It changes nothing.
- **A floor run without this key that only moves a stale counter by one.** It wastes a leaf, as a
  failed call does.

## Properties

1. **One root per leaf.** No leaf has two released signatures. Leaf 0 signs the registration. A
   leaf that can have signed elsewhere counts as signed. An export does not give another client a
   leaf that signed here.
2. **One root per hand-out.** No leaf is handed out twice, whether it signs or not, and an export
   gives another client no leaf that was handed out here. This is stronger than property 1.
3. **Released signatures verify.**
4. **Counters never go down**, except at a restore.
5. **Signs again after a restart.** From each state where no process runs, a start and one call
   release a signature. The exceptions are a key that is in another client and a key without a leaf
   left. The model checks properties 1 to 3 on the steps of that start and call too.
6. **No deadlock.** While a thread exists, a thread can move. This is easy here: a call holds only
   the connection, and only for its transaction.

There is no property "a root that is signed again gets the same signature". This code keeps no
record of signed roots: a retry costs a new leaf.

## Mutations

Each mutation changes the model as a real bug would change the code. The table gives the property
that the run expects to break. A run can break others too.

| Mutation | What changes | Code | Breaks |
|---|---|---|---|
| sign-before-commit | A call signs and releases inside its transaction, before the commit | `xmss_leaves.rs:73-83`. The signer takes only a `ReservedLeaf` (`xmss_leaves.rs:17-37`), which is made after the commit | one root per leaf |
| split-transaction | A call reads the counter in one transaction and writes it in another. Two calls race | `xmss_leaves.rs:74-77`, `slashing_database.rs:317-321` | one root per leaf |
| split-transaction-checked | The same, and the write fails if another call moved the counter. Two calls do not race, but a delete can run in between | `xmss_leaves.rs:74-77` | one root per leaf |
| commit-error-ignored | A call signs although its commit failed and was rolled back | `slashing_database.rs:238` | one root per leaf |
| failure-gives-back | A call that fails sets the counter back to its leaf | none: nothing gives a leaf back | one root per leaf |
| failure-gives-last-back | The same, only if no later leaf was reserved | none | one root per hand-out |
| counter-cached | The process reads the counter at its start, then counts in memory. It does not see an import | `slashing_database.rs:317` | one root per leaf |
| import-lowers | An import sets the counter to its value | `xmss_leaves.rs:172` | one root per leaf |
| first-leaf-not-clamped | A floor of 0 starts the counter at leaf 0, which signed the registration | `xmss_leaves.rs:121, 176` | one root per leaf |
| floor-lowers | The floor sets the counter, and the operator gives a low floor for a new key | `xmss_leaves.rs:149, 172` | one root per leaf |
| missing-counter-starts | A key without a counter starts at its first leaf | `xmss_leaves.rs:97` | one root per leaf |
| registered-without-mark | A validator that is registered again does not mark its counter stale | `slashing_database.rs:386` | one root per leaf |
| mark-in-second-transaction | The validator is registered in one transaction, and the counter is marked in the next. A call can run in between | `slashing_database.rs:385-386` | one root per leaf |
| mark-checked-at-start | Only the start refuses a stale counter. The loaded key signs | `xmss_leaves.rs:101-104` | one root per leaf |
| low-floor-clears-mark | A floor clears the stale mark also if it does not raise the counter, such as 1 for a new key | `xmss_leaves.rs:124-139` | one root per leaf |
| low-import-clears-mark | An import clears the stale mark also if its counter is lower than the one here | `xmss_leaves.rs:171` | one root per leaf |
| floor-raises-all-first | The floor raises every counter before it looks at the stale ones. No floor is then above a stale counter, so the key never signs again | `xmss_leaves.rs:147-151` | signs again after a restart |
| stale-exported | An export holds stale counters too, and gives used leaves to another client | `xmss_leaves.rs:202` | one root per leaf |
| floor-skips-unloaded-keys | The floor raises only the counters of the keys that the start loads | `xmss_leaves.rs:147-151` | one root per leaf |
| enabled-checked-early | A call checks that the validator is enabled before its transaction. A delete can run in between | `xmss_leaves.rs:88` | one root per leaf |
| leaf-wraps | Nothing refuses a key without a leaf left, and the leaf index wraps to 0 | `xmss_leaves.rs:78`, `xmss_leaf_counter/src/lib.rs:47-56` | one root per leaf |
| lock-lost | A second process opens the database while the first runs. Each keeps the pages that it read, as SQLite does in exclusive locking mode | `slashing_database.rs:127, 210-218` | one root per leaf |
| normal-locking | `locking_mode` NORMAL, see below | `slashing_database.rs:212` | one root per leaf |
| commit-without-sync | `synchronous=OFF`: a power loss can undo commits | `slashing_database.rs:214` | one root per leaf |
| no-leaf-check | The signer releases a signature that verifies, at any leaf | `xmss_signer.rs:41` | one root per leaf |
| no-verify | The signer does not verify before the release | `xmss_signer.rs:42` | released signatures verify |
| tree-without-sync | The tree file is renamed into place without a sync | `xmss_keys.rs:129` | signs again after a restart |

Two mutations are known holes. They do not change the code. The operator does not do what the help
of the flag asks for (`validator_client/src/cli.rs:90-105`), and nothing detects it.

| Known hole | What the operator does | Code | Breaks |
|---|---|---|---|
| restore-without-floor | Restores an old copy, or starts a new database, with a floor that does not cover the key | `xmss_leaves.rs:120-154` | one root per leaf |
| old-import-clears-mark | The counter is stale, and the operator imports an interchange that is older than the last signature in the other client, but not lower than the counter here. The export of the delete is one: its counter is equal | `xmss_leaves.rs:171` | one root per leaf |

An equal counter clears the mark on purpose. Without that, a delete and a new registration in the
same client, with the export of the delete, would need a floor.

Two controls show the limits of a change. Their runs explore everything, and expect that the
properties in the table break, and no other. They have more states than the code, so
`CONTROL_BOUNDS` in `model.py` limits them.

| Control | What changes | Code | Breaks |
|---|---|---|---|
| no-dir-sync | No directory is synced after the rename. A lost tree file is hashed again | `xmss_keys.rs:132-133` | nothing |
| lock-released | The pool closes its connection while the process runs, so the lock goes with it. A second process works between the transactions of the first | `slashing_database.rs:196-198` | signs again after a restart |

What the locking mutations show:

- **A second process alone reuses no leaf**, if it reads the database again in each transaction. No
  process keeps a counter or a leaf in memory. `lock-released` shows this.
- **It can stop the next start.** Two processes that hash the tree write the same `tree.partial`.
  One can rename the file while the other writes it, and a power loss then leaves a torn tree file.
- **`locking_mode` NORMAL is not safe for another reason.** SQLite then commits by deleting the
  journal, and does not sync the directory with `synchronous=FULL` (lines 61103-61118 and
  62638-62650). A power loss can bring the journal back, which undoes the last commit. This needs no
  second process. `synchronous=EXTRA` syncs the directory.

## Step map

Paths are from the repository root. `xmss_leaves.rs` and `slashing_database.rs` are in
`validator_client/slashing_protection/src/`, `xmss_signing.rs` in
`validator_client/lighthouse_validator_store/src/`, `xmss_signer.rs` in
`validator_client/signing_method/src/`, and `xmss_keys.rs` in
`validator_client/initialized_validators/src/`. `xmss_leaf_counter/` and
`lighthouse_validator_store/` are in `validator_client/`.

| Step in the model | Code |
|---|---|
| a process starts: open the database, take its lock | `validator_client/src/lib.rs:247-262`, `slashing_database.rs:124-129, 189-218` |
| no second start while a process runs | `slashing_database.rs:127, 196-198, 212`; test `a_second_process_cannot_open_the_database` |
| load the key from its tree file; a torn file stops the start | `validator_client/src/lib.rs:468-471`, `xmss_keys.rs:105-109` |
| hash the tree, write `tree.partial` | `xmss_keys.rs:110-128` |
| sync `tree.partial`; rename it; sync the directories | `xmss_keys.rs:129`; `:130`; `:132-133` |
| raise the counter to the floor, clear the mark; or the start fails | `xmss_signing.rs:32-35`, `xmss_leaves.rs:120-180` |
| a run without this key raises the counter to the floor | `xmss_keys.rs:67-74`, `xmss_leaves.rs:147-151` |
| the key has a counter: it signs; it has none, or a stale one: the start fails | `xmss_signing.rs:36-41`, `xmss_leaves.rs:87-114` |
| a call reserves a leaf | `xmss_signing.rs:63-68`, `xmss_leaves.rs:68-106`, `slashing_database.rs:228-240, 242-266, 285-298, 311-323`, `xmss_leaf_counter/src/lib.rs:47-56` |
| release the signature; the call fails | `xmss_signing.rs:69`, `xmss_signer.rs:32-48`, `crypto/xmss/src/lib.rs:226-243` |
| import | `lighthouse_validator_store/src/lib.rs:438-445`, `account_manager/src/validator/slashing_protection.rs:114`, `slashing_database.rs:956-1010`, `xmss_leaves.rs:158-180` |
| delete the validator, export the counter | `lighthouse_validator_store/src/lib.rs:452-478`, `slashing_database.rs:1120-1131`, `xmss_leaves.rs:196-209` |
| register the validator again, with an import | `slashing_database.rs:1019`, then as import |
| register the validator again, without an import | `lighthouse_validator_store/src/lib.rs:205-207`, `slashing_database.rs:384-387`, `xmss_leaves.rs:184-193` |
| the operator gives the floor | `validator_client/src/cli.rs:90-105` |
| power loss | files: `xmss_keys.rs:123-134`; database: the SQLite lines above |

## What it leaves out

Accepted limits of the code. The model does not cover them:

- **A move without a delete.** Only the delete of the keymanager API disables a validator in the
  database (`lighthouse_validator_store/src/lib.rs:465-468`). If the operator moves the key in
  another way, nothing marks its counter stale when it comes back. An export of the account manager
  does not disable the validator.
- **One floor for all keys.** A floor that a large key needs can move the counter of a small key
  past its last leaf. The start does not detect this (`xmss_leaves.rs:109-114`). The small key then
  never signs again.
- **One key can stop the start.** If one enabled validator has a key with a missing or stale
  counter, the validator client does not start, and no validator signs (`xmss_leaves.rs:109-114`).
- **An import starts a missing counter** (`xmss_leaves.rs:166-172`). If the operator imports an old
  export into a new database, the key starts at used leaves, and no start asks for a floor.
- **Other mistakes of the operator**, such as a floor above the counter that does not cover the
  other client, and one key that signs in two clients at the same time.

Not in the model:

- **A counter without a record of its validator** in the interchange. Its import does not register
  the validator (`slashing_database.rs:994`), so a later registration marks it stale. The key then
  needs one more import or a floor.
- **The owner of a key.** The model has one validator, so it does not check that a key signs only
  for its validator. A key has one counter, whatever its owner. A key without an owner does not sign
  until a floor or an import gives it one (`xmss_leaves.rs:98-100`).
- **The functions without these checks**: `reserve_xmss_leaf`, `register_xmss_key`,
  `raise_xmss_leaf_counter` and their `_in_txn` forms (`slashing_database.rs:271-351`). Only tests
  call them, except that the checked path calls `reserve_xmss_leaf_in_txn` after its checks
  (`xmss_leaves.rs:75-76`). None of them lowers a counter or clears a stale mark. The signer does
  not take the leaf of `reserve_xmss_leaf`. A caller that signs at it with the secret key can reuse
  a leaf, if the key is stale or is in another client.
- **A second key.** The floor is the only step that touches the counters of other keys. The step
  "a run without this key" stands for it.
- **The checks before the transaction**: doppelganger protection and the list of loaded keys
  (`xmss_signing.rs:52-58`). The model lets a call pass them always.
- **Time.** A call waits at most 5 seconds for the connection (`slashing_database.rs:28, 195`). It
  then fails, and uses no leaf.
- **SQLite and the file system** below the commit point, and an I/O error that a later sync hides.
- **A copy of the database that is torn.** A restore puts back a counter that is whole.
- **An I/O error in `write_tree`**, which stops the start.
- A bug that needs more calls, power losses or imports than the bounds, or more than 2 processes.
- The model keeps a 64-bit fingerprint of each state, as TLC does. A collision can hide a state.
  The chance is about 2 in 100,000 for the default run. `--exact` keeps whole states instead.
