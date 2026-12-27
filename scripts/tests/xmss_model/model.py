#!/usr/bin/env python3
"""Exhaustive model of how the validator client reserves XMSS leaves, signs, and restarts.

It explores every order of concurrent signing calls, imports, moves of the key to another client
and back, restores, restarts and power losses, within small bounds, and checks the properties of
README.md in each state it reaches. Each step names the code it stands for.

    python3 scripts/tests/xmss_model/model.py               # the code as it is
    python3 scripts/tests/xmss_model/model.py --all         # and every mutation
    python3 scripts/tests/xmss_model/model.py --mutation import-lowers --trace
"""

import argparse
import gc
import resource
import sys
import time
from collections import deque
from typing import NamedTuple, Optional

# Leaf 0 signs the registration, which the validator client does not make.
FIRST_LEAF = 1

# The code that each step stands for. README.md has the paths.
CODE = {
    "open": "validator_client/src/lib.rs:247-262, slashing_database.rs:124-129",
    "tree load": "xmss_keys.rs:105-109",
    "tree write": "xmss_keys.rs:110-128",
    "tree sync": "xmss_keys.rs:129",
    "tree rename": "xmss_keys.rs:130",
    "tree dsync": "xmss_keys.rs:132-133",
    "floor": "xmss_signing.rs:32-35, xmss_leaves.rs:120-180",
    "check": "xmss_signing.rs:36-41, xmss_leaves.rs:87-114",
    "reserve": "xmss_signing.rs:63-68, xmss_leaves.rs:68-106, slashing_database.rs:311-323",
    "sign": "xmss_signing.rs:69, xmss_signer.rs:32-48, crypto/xmss/src/lib.rs:226-243",
    "import": "slashing_database.rs:956-1010, xmss_leaves.rs:158-180",
    "register": "slashing_database.rs:384-387, xmss_leaves.rs:184-193",
    "delete": "lighthouse_validator_store/src/lib.rs:452-478",
}

LEAF, HAND_OUT, VERIFY, COUNTER, RESTART, DEADLOCK = PROPERTIES = (
    "one root per leaf",
    "one root per hand-out",
    "released signatures verify",
    "counters never go down",
    "signs again after a restart",
    "no deadlock",
)

# name: (what changes, the property that the run expects to break). A run stops there.
MUTATIONS = {
    "sign-before-commit": (
        "a call signs, and releases, inside its transaction, before the commit",
        LEAF,
    ),
    "split-transaction": (
        "a call reads the counter in one transaction and writes it in another",
        LEAF,
    ),
    "split-transaction-checked": (
        "the same, and the write fails if another call moved the counter: two calls no longer "
        "race, but a delete can run in between",
        LEAF,
    ),
    "commit-error-ignored": (
        "a call signs although the commit of its reservation failed and was rolled back",
        LEAF,
    ),
    "failure-gives-back": (
        "a call that fails sets the counter back to its leaf",
        LEAF,
    ),
    "failure-gives-last-back": (
        "a call that fails sets the counter back to its leaf, if no later leaf was reserved",
        HAND_OUT,
    ),
    "counter-cached": (
        "the process reads the counter at its start, then counts in memory and writes that count",
        LEAF,
    ),
    "import-lowers": (
        "an import sets the counter to its value instead of raising it",
        LEAF,
    ),
    "first-leaf-not-clamped": (
        "a floor of 0 starts the counter at leaf 0, which signed the registration",
        LEAF,
    ),
    "floor-lowers": (
        "--xmss-leaf-counter-floor sets the counter instead of raising it, and the operator "
        "gives a lower floor for a new key",
        LEAF,
    ),
    "missing-counter-starts": (
        "a key without a counter starts at its first leaf instead of stopping the start",
        LEAF,
    ),
    "registered-without-mark": (
        "a deleted validator that is registered again does not mark its counters stale",
        LEAF,
    ),
    "mark-in-second-transaction": (
        "a deleted validator is registered again in one transaction, and its counters are marked "
        "stale in the next",
        LEAF,
    ),
    "mark-checked-at-start": (
        "only the start refuses a stale counter, not a call",
        LEAF,
    ),
    "low-floor-clears-mark": (
        "a floor clears the stale mark also if it does not raise the counter, such as 1 for a new "
        "key",
        LEAF,
    ),
    "low-import-clears-mark": (
        "an import clears the stale mark also if its counter is lower than the one here",
        LEAF,
    ),
    "floor-raises-all-first": (
        "the floor raises every counter before it looks at the stale ones, so none is below it",
        RESTART,
    ),
    "stale-exported": (
        "an export holds stale counters too",
        LEAF,
    ),
    "floor-skips-unloaded-keys": (
        "the floor raises only the counters of the keys that the start loads",
        LEAF,
    ),
    "enabled-checked-early": (
        "a call checks that the validator is enabled before its transaction, not in it",
        LEAF,
    ),
    "leaf-wraps": (
        "nothing refuses a key without a leaf left, and the leaf index wraps to 0",
        LEAF,
    ),
    "lock-lost": (
        "a second process opens the database while the first runs, and each keeps the pages "
        "that it read, as SQLite does in exclusive locking mode",
        LEAF,
    ),
    "normal-locking": (
        "locking_mode NORMAL: a second process works between the transactions of the first, and "
        "a commit deletes the journal without a sync of the directory",
        LEAF,
    ),
    "commit-without-sync": (
        "synchronous=OFF: a power loss can undo commits",
        LEAF,
    ),
    "restore-without-floor": (
        "a known hole: the operator restores an old copy, or starts a new database, with a "
        "floor that does not cover the key",
        LEAF,
    ),
    "old-import-clears-mark": (
        "a known hole: the key comes back stale, and the operator imports an interchange that is "
        "older than its last signature in the other client, but not below the counter here, such "
        "as the export of the delete",
        LEAF,
    ),
    "no-leaf-check": (
        "the signer releases a signature that verifies without a check of its leaf",
        LEAF,
    ),
    "no-verify": (
        "the signer does not verify a signature before the release",
        VERIFY,
    ),
    "tree-without-sync": (
        "the tree file is renamed into place without a sync",
        RESTART,
    ),
}

# Controls: the same for two changes whose limits matter. A run explores every state, and expects
# that these properties break, and no other.
CONTROLS = {
    "no-dir-sync": (
        "no directory is synced after the rename of the tree file: a lost file is hashed again",
        (),
    ),
    "lock-released": (
        "the pool closes its connection while the process runs, which lets a second process work "
        "between its transactions; each transaction reads the database again, but two starts can "
        "write one tree.partial",
        (RESTART,),
    ),
}


# A control has to explore everything, and has more states than the code. These bounds limit it.
CONTROL_BOUNDS = {
    "calls": 5,
    "concurrent": 3,
    "crashes": 3,
    "imports": 1,
    "moves": 1,
    "restores": 1,
    "leaves": 6,
}


class Config(NamedTuple):
    calls: int  # signing calls in all
    concurrent: int  # signing calls of one process at once
    crashes: int
    imports: int
    moves: int  # deletes of the validator, whose key then signs in another client
    restores: int  # restores of an old copy, and starts of a new database
    leaves: int  # the leaves of the key after leaf 0
    mutation: Optional[str]

    def mutated(self, *names):
        return self.mutation in names

    def limit(self):
        return FIRST_LEAF + self.leaves

    def processes(self):
        return 2 if self.mutated("lock-lost", "normal-locking", "lock-released") else 1


class Db(NamedTuple):
    """The rows of the key."""

    counter: Optional[int]  # xmss_leaf_counters.counter, None if the key has no row
    stale: bool  # xmss_leaf_counters.stale
    enabled: bool  # validators.enabled


class Disk(NamedTuple):
    db: Db
    db_durable: Optional[Db]  # if a power loss can undo a commit: what it leaves
    tree: str  # the tree file: "none", "good", "torn", or "unsynced": named, content not synced
    partial: Optional[tuple]  # (content synced, renamed) while the tree file is written


class Proc(NamedTuple):
    pc: str  # the step of the start, then "up"
    calls: tuple  # ((step, leaf), ...) sorted: calls differ only in these
    view: Optional[Db]  # the rows as this process keeps them, where it does not read the disk


class Ghost(NamedTuple):
    """What the properties need, and what the bounds count. No step of the code reads it."""

    handed: int  # a bit for each leaf handed out here, or that may have signed elsewhere
    signed: int  # a bit for each leaf of a released signature, or that may have signed elsewhere
    away: Optional[int]  # the first leaf of the other client while it has the key
    floor: Optional[int]  # --xmss-leaf-counter-floor that the operator gives to the next start
    calls: int
    crashes: int
    imports: int
    moves: int
    restores: int


class State(NamedTuple):
    disk: Disk
    procs: tuple  # Proc, or None, for each process
    ghost: Ghost


# The checks. Every call signs a root of its own, so the second use of a leaf is a violation.


def hand_out(ghost, leaf):
    bad = None
    if ghost.handed >> leaf & 1 or (ghost.away is not None and leaf >= ghost.away):
        bad = (HAND_OUT, f"leaf {leaf} is handed out, and it was handed out before or elsewhere")
    return ghost._replace(handed=ghost.handed | 1 << leaf), bad


def release(ghost, leaf):
    bad = None
    if ghost.signed >> leaf & 1 or (ghost.away is not None and leaf >= ghost.away):
        bad = (LEAF, f"leaf {leaf} signs, and it signed another root before or elsewhere")
    return ghost._replace(signed=ghost.signed | 1 << leaf), bad


def claim_below(ghost, floor):
    """An import tells that the leaves below its counter that were not handed out here can have
    signed elsewhere."""
    elsewhere = ((1 << floor) - 1) & ~ghost.handed
    return ghost._replace(handed=ghost.handed | elsewhere, signed=ghost.signed | elsewhere)


def correct_floor(ghost):
    """What the operator must give after a restore: past every leaf that was ever used."""
    return ghost.handed.bit_length()


# The database.


def read_db(state, slot, cfg):
    view = None if slot is None else state.procs[slot].view
    if view is None:
        return state.disk.db
    if cfg.mutated("counter-cached"):
        return state.disk.db._replace(counter=view.counter)
    return view


def commit(state, slot, cfg, **rows):
    """A committed transaction that writes `rows`. It is one durable step: in exclusive locking
    mode SQLite commits by zeroing the journal's header and syncing it."""
    disk = state.disk
    durable = disk.db_durable
    if slot is not None and state.procs[slot].view is not None:
        proc = state.procs[slot]
        view = proc.view._replace(**rows)
        state = set_proc(state, slot, proc._replace(view=view))
        if cfg.mutated("lock-lost") and rows.keys() & {"counter", "stale"}:
            rows.update(counter=view.counter, stale=view.stale)  # They share a page.
    if cfg.mutated("normal-locking"):
        durable = disk.db  # The next transaction creates the journal again and syncs the directory.
    return state._replace(disk=disk._replace(db=disk.db._replace(**rows), db_durable=durable))


def in_transaction(state):
    """sign-before-commit: whether a call holds its transaction open, so that no other can start."""
    return any(step.startswith("open:") for proc in state.procs if proc for step, _ in proc.calls)


def set_proc(state, slot, proc):
    procs = list(state.procs)
    procs[slot] = proc
    return state._replace(procs=tuple(procs))


def set_pc(state, slot, pc):
    return set_proc(state, slot, state.procs[slot]._replace(pc=pc))


def change_call(state, slot, old, new):
    """Replaces the call `old` with `new`. None is a call that starts or ends."""
    proc = state.procs[slot]
    calls = list(proc.calls)
    if old is not None:
        calls.remove(old)
    if new is not None:
        calls.append(new)
    return set_proc(state, slot, proc._replace(calls=tuple(sorted(calls))))


# The steps. Each yields (label, state, violation).


def start_steps(state, slot, cfg):
    """The start of a process, after it took the database lock and looked for the tree file."""
    disk, ghost = state.disk, state.ghost
    pc = state.procs[slot].pc
    if pc == "tree write":
        nxt = "tree rename" if cfg.mutated("tree-without-sync") else "tree sync"
        state = state._replace(disk=disk._replace(partial=(False, False)))
        yield f"hash the tree, write tree.partial [{CODE[pc]}]", set_pc(state, slot, nxt), None
    elif pc == "tree sync":
        state = state._replace(disk=disk._replace(partial=(True, False)))
        yield f"sync tree.partial [{CODE[pc]}]", set_pc(state, slot, "tree rename"), None
    elif pc == "tree rename":
        nexts = after_tree(state) if cfg.mutated("no-dir-sync") else ["tree dsync"]
        state = state._replace(disk=disk._replace(partial=(partial_of(disk)[0], True)))
        for nxt in nexts:
            yield f"rename tree.partial to the tree file [{CODE[pc]}]", set_pc(state, slot, nxt), None
    elif pc == "tree dsync":
        tree = "good" if partial_of(disk)[0] else "unsynced"
        state = state._replace(disk=disk._replace(tree=tree, partial=None))
        for nxt in after_tree(state):
            yield f"sync the directories [{CODE[pc]}]", set_pc(state, slot, nxt), None
    elif in_transaction(state):
        return
    elif pc == "floor":
        state = load_view(state, slot, cfg, "lock-lost")
        floor = clamp(cfg, FIRST_LEAF if ghost.floor is None else ghost.floor)
        db = read_db(state, slot, cfg)
        old = db.counter
        new = floor if cfg.mutated("floor-lowers") else max(old or 0, floor)
        # The operator removes the flag after one run.
        state = state._replace(ghost=ghost._replace(floor=None))
        above = floor > (old or 0) and not cfg.mutated("floor-raises-all-first")
        if db.stale and not above and not cfg.mutated("low-floor-clears-mark"):
            label = f"the floor {floor} does not raise the stale counter {old}: the start fails [{CODE[pc]}]"
            yield label, set_proc(state, slot, None), None
            return
        state = commit(state, slot, cfg, counter=new, stale=False)
        label = f"raise the counter to the floor {floor}: {old} -> {new} [{CODE[pc]}]"
        yield label, set_pc(state, slot, "check"), None
    elif pc == "check":
        state = load_view(state, slot, cfg, "lock-lost", "counter-cached")
        db = read_db(state, slot, cfg)
        counter = db.counter
        if counter is None and cfg.mutated("missing-counter-starts"):
            counter = FIRST_LEAF
            state = commit(state, slot, cfg, counter=counter)
        if counter is None or db.stale:
            what = "no counter" if counter is None else "a stale counter"
            yield f"the key has {what}: the start fails [{CODE[pc]}]", set_proc(state, slot, None), None
        else:
            yield f"the key has a counter, {counter}: it signs [{CODE[pc]}]", set_pc(state, slot, "up"), None


def clamp(cfg, value):
    """A floor and an import move a counter past leaf 0. The reservation does not look at it."""
    return value if cfg.mutated("first-leaf-not-clamped") else max(value, FIRST_LEAF)


def after_tree(state):
    """The next step of a start: with a floor, or without. The operator can also give the floor 1
    for a new key while this key has a counter."""
    db = state.disk.db
    if state.ghost.floor is not None:
        return ["floor"]
    if db.counter is None:
        return ["check"]
    return ["check", "floor"]


def partial_of(disk):
    """The write under way. Two processes, in the lock mutations, write the same `.partial` file:
    if the other has finished it, its content was synced."""
    return disk.partial or (True, False)


def load_view(state, slot, cfg, *mutations):
    proc = state.procs[slot]
    if proc.view is None and cfg.mutated(*mutations):
        return set_proc(state, slot, proc._replace(view=state.disk.db))
    return state


def new_call_steps(state, slot, cfg):
    """A new signing call, up to the commit of its reservation. A call that waits for the
    connection changes nothing, so it is not a state. Nor is a call that is refused, or whose
    commit fails and is rolled back."""
    ghost = state.ghost
    if not read_db(state, slot, cfg).enabled:
        return
    state = state._replace(ghost=ghost._replace(calls=ghost.calls + 1))
    if cfg.mutated("enabled-checked-early"):
        state = change_call(state, slot, None, ("reserve", 0))
        yield "a call finds the validator enabled [mutation]", state, None
    else:
        yield from reserve_steps(state, slot, None, cfg)


def reserve_steps(state, slot, call, cfg):
    """The transaction of a signing call."""
    if in_transaction(state):
        return
    db = read_db(state, slot, cfg)
    counter = db.counter
    leaf = counter
    if leaf >= cfg.limit() and cfg.mutated("leaf-wraps"):
        yield from hand_out_steps(state, slot, call, leaf % cfg.limit(), "sign", "[mutation]")
        return
    if leaf >= cfg.limit() or (db.stale and not cfg.mutated("mark-checked-at-start")):
        if call is not None:
            yield "the call is refused [mutation]", change_call(state, slot, call, None), None
        return
    if cfg.mutated("split-transaction", "split-transaction-checked"):
        state = change_call(state, slot, call, ("write", leaf))
        yield f"a call reads the counter {leaf}, and commits [mutation]", state, None
        return
    if cfg.mutated("sign-before-commit"):
        yield from hand_out_steps(state, slot, call, leaf, "open: sign", "before the commit [mutation]")
        return
    if cfg.mutated("commit-error-ignored"):
        note = "although its commit fails [mutation]"
        yield from hand_out_steps(state, slot, call, leaf, "sign", note)
    committed = commit(state, slot, cfg, counter=leaf + 1)
    note = f"counter {counter} -> {leaf + 1} [{CODE['reserve']}]"
    yield from hand_out_steps(committed, slot, call, leaf, "sign", note)
    # The commit reports an error, and is on disk all the same.
    failed = change_call(committed, slot, call, None)
    yield f"a call fails at its commit, which moved the {note}", failed, None


def hand_out_steps(state, slot, call, leaf, step, note):
    ghost, bad = hand_out(state.ghost, leaf)
    state = change_call(state._replace(ghost=ghost), slot, call, (step, leaf))
    yield f"a call reserves leaf {leaf}, {note}", state, bad


def call_steps(state, slot, call, cfg):
    """A step of a call that runs."""
    step, leaf = call
    if step == "reserve":  # enabled-checked-early
        yield from reserve_steps(state, slot, call, cfg)
    elif step == "write":  # split-transaction
        counter = read_db(state, slot, cfg).counter
        if cfg.mutated("split-transaction-checked") and counter > leaf:
            yield f"the call at leaf {leaf} fails [mutation]", change_call(state, slot, call, None), None
            return
        state = commit(state, slot, cfg, counter=leaf + 1)
        note = f"counter {counter} -> {leaf + 1} [mutation]"
        yield from hand_out_steps(state, slot, call, leaf, "sign", note)
    elif step == "open: commit":  # sign-before-commit
        state = change_call(commit(state, slot, cfg, counter=leaf + 1), slot, call, None)
        yield f"the call at leaf {leaf} commits: counter {leaf + 1} [mutation]", state, None
    elif step == "give back":
        counter = read_db(state, slot, cfg).counter
        state = change_call(state, slot, call, None)
        if cfg.mutated("failure-gives-back") or counter == leaf + 1:
            state = commit(state, slot, cfg, counter=leaf)
        label = f"the failed call gives leaf {leaf} back: counter {state.disk.db.counter} [mutation]"
        yield label, state, None
    elif step == "mark":  # mark-in-second-transaction: not a call, but the API's thread
        state = change_call(commit(state, slot, cfg, stale=True), slot, call, None)
        yield "mark the counter stale [mutation]", state, None
    else:
        yield from sign_steps(state, slot, call, cfg)


def sign_steps(state, slot, call, cfg):
    """The call signs, checks the signature and releases it, or fails. The signing library can
    panic, return an error, or return a signature at another leaf or one that does not verify."""
    step, leaf = call
    nxt = ("open: commit", leaf) if step == "open: sign" else None
    ended = change_call(state, slot, call, nxt)
    code = f"[{CODE['sign']}]"
    ghost, bad = release(state.ghost, leaf)
    yield f"release the signature at leaf {leaf} {code}", ended._replace(ghost=ghost), bad
    if cfg.mutated("failure-gives-back", "failure-gives-last-back"):
        ended = change_call(state, slot, call, ("give back", leaf))
    yield f"the call at leaf {leaf} fails: no signature {code}", ended, None
    if cfg.mutated("no-leaf-check"):
        ghost, bad = release(state.ghost, leaf - 1)
        label = f"release a signature at leaf {leaf - 1} for the call at leaf {leaf} [mutation]"
        yield label, ended._replace(ghost=ghost), bad
    if cfg.mutated("no-verify"):
        bad = (VERIFY, f"the signature at leaf {leaf} does not verify")
        yield f"release a bad signature at leaf {leaf} [mutation]", ended, bad


def process_steps(state, slot, cfg):
    """The steps of the threads of a process."""
    proc = state.procs[slot]
    if proc.pc != "up":
        yield from start_steps(state, slot, cfg)
    for i, call in enumerate(proc.calls):
        if i == 0 or call != proc.calls[i - 1]:
            yield from call_steps(state, slot, call, cfg)


def new_process_steps(state, cfg):
    """A process starts: it opens the database, takes its lock and loads the key from its tree
    file. It stops there if another process has the lock or the file is torn."""
    live = [proc for proc in state.procs if proc is not None]
    if len(live) == cfg.processes() or not state.disk.db.enabled or state.disk.tree == "torn":
        return
    slot = state.procs.index(None)
    if state.disk.tree == "none":
        nexts, note = ["tree write"], "there is no tree file"
    else:
        nexts, note = after_tree(state), "load the key from its tree file"
    label = f"a {'second ' if live else ''}process starts: {note} [{CODE['open']}, {CODE['tree load']}]"
    for nxt in nexts:
        yield label, set_proc(state, slot, Proc(nxt, (), None)), None


def needs_floor(state):
    """Whether a start fails until the operator gives a floor."""
    db = state.disk.db
    return db.enabled and state.ghost.floor is None and (db.counter is None or db.stale)


def needed_floor(state):
    """The floor that the operator then gives. The help asks for one past the old counter too."""
    db = state.disk.db
    return max(correct_floor(state.ghost), db.counter + 1 if db.stale else 0)


def operator_steps(state, cfg):
    """After a start that failed because the counter is missing or stale, the operator gives the
    floor."""
    if any(state.procs) or not needs_floor(state) or (state.disk.db.counter or 0) >= cfg.limit():
        return
    floor = needed_floor(state)
    state = state._replace(ghost=state.ghost._replace(floor=floor))
    yield f"the operator gives the floor {floor}", state, None


def import_steps(state, slot, cfg):
    """An import of an interchange file: through the keymanager API of a process, or offline."""
    ghost = state.ghost
    db = read_db(state, slot, cfg)
    if ghost.away is not None or ghost.imports >= cfg.imports:
        return
    # An export of the other client or of this one, past every leaf that was used, or an old one,
    # which is below a stale counter. The known hole is one that is equal to it.
    values = [max(db.counter + 1, correct_floor(ghost))]
    if not db.stale or db.counter > FIRST_LEAF:
        values.append(0)
    if db.stale and cfg.mutated("old-import-clears-mark"):
        values.append(db.counter)
    state = state._replace(ghost=ghost._replace(imports=ghost.imports + 1))
    for value in values:
        yield import_step(state, slot, cfg, value, value, "import")


def import_step(state, slot, cfg, value, used, what, **rows):
    """The transaction of an import. The leaves below `used` can have signed elsewhere. If it also
    registers the validator again, that comes first, and marks the counter stale. The import clears
    the mark, unless its counter is lower than the one here."""
    db = read_db(state, slot, cfg)
    counter, value = db.counter, clamp(cfg, value)
    new = value if cfg.mutated("import-lowers") else max(counter, value)
    stale = db.stale or ("enabled" in rows and not cfg.mutated("registered-without-mark"))
    stale = stale and counter > value and not cfg.mutated("low-import-clears-mark")
    state = state._replace(ghost=claim_below(state.ghost, used))
    # counter-cached: the import does not tell the calls.
    writer = None if cfg.mutated("counter-cached") else slot
    state = commit(state, writer, cfg, counter=new, stale=stale, **rows)
    note = f"{counter} -> {new}{', still stale' if stale else ''}"
    return f"{what} the counter {value}: {note} [{CODE['import']}]", state, None


def delete_steps(state, slot, cfg):
    """One transaction disables the validator and exports its counter, unless that is stale. Another
    client then signs with the key, from that counter on. Without one, its operator has to give the
    correct floor."""
    ghost, db = state.ghost, read_db(state, slot, cfg)
    if ghost.moves >= cfg.moves or not db.enabled:
        return
    exported = None if db.stale and not cfg.mutated("stale-exported") else db.counter
    bad = None
    if exported is not None and ghost.signed >> exported:
        bad = (LEAF, f"another client signs from leaf {exported} on, where the key signed")
    elif exported is not None and ghost.handed >> exported:
        bad = (HAND_OUT, f"another client signs from leaf {exported} on, where leaves were handed out")
    away = correct_floor(ghost) if exported is None else exported
    state = state._replace(ghost=ghost._replace(moves=ghost.moves + 1, away=away))
    label = f"delete the validator, export the counter {exported} [{CODE['delete']}]"
    yield label, commit(state, slot, cfg, enabled=False), bad


def return_steps(state, slot, cfg):
    """The validator is registered again, which marks its counter stale. The other client signed at
    one leaf, or at none. The loaded key stays in memory all the time."""
    away = state.ghost.away
    if away is None:
        return
    state = state._replace(ghost=state.ghost._replace(away=None))
    note = "register the validator again"
    for used in (away, away + 1):
        # The import of the other client's counter, in the same transaction.
        yield import_step(state, slot, cfg, used, used, f"{note}, import", enabled=True)
    if cfg.mutated("old-import-clears-mark"):
        yield import_step(state, slot, cfg, away, away + 1, f"{note}, import", enabled=True)
    state = state._replace(ghost=claim_below(state.ghost, away + 1))
    if cfg.mutated("mark-in-second-transaction") and slot is not None:
        state = change_call(commit(state, slot, cfg, enabled=True), slot, None, ("mark", 0))
    elif cfg.mutated("registered-without-mark"):
        state = commit(state, slot, cfg, enabled=True)
    else:
        state = commit(state, slot, cfg, enabled=True, stale=True)
    yield f"{note}, without an import [{CODE['register']}]", state, None


def run_without_key(state, cfg):
    """The one run with the floor does not load this key, because the operator has disabled its
    validator. The floor raises the counter all the same, but does not clear the mark. The rest of
    that run does not touch the key. A run that only wastes one leaf of a stale key is left out: it
    could repeat until no leaf is left."""
    ghost, db = state.ghost, state.disk.db
    if ghost.floor is None or (db.stale and correct_floor(ghost) <= db.counter):
        return
    state = state._replace(ghost=ghost._replace(floor=None))
    if db.counter is not None and not cfg.mutated("floor-skips-unloaded-keys"):
        state = commit(state, None, cfg, counter=max(db.counter, ghost.floor))
    note = f"{db.counter} -> {state.disk.db.counter}"
    label = f"a run without this key raises the counter to the floor {ghost.floor}: {note}"
    yield f"{label} [{CODE['floor']}]", state, None


def named(slot, steps):
    return [(f"p{slot} {label}", nxt, bad) for label, nxt, bad in steps]


def world_steps(state, cfg):
    """What happens to a process and its disk from outside."""
    ghost, disk = state.ghost, state.disk
    db = disk.db
    yield from new_process_steps(state, cfg)
    live = [slot for slot, proc in enumerate(state.procs) if proc is not None]
    for slot in live:
        proc = state.procs[slot]
        if proc.pc != "up":
            continue
        if ghost.calls < cfg.calls and len(proc.calls) < cfg.concurrent:
            yield from named(slot, new_call_steps(state, slot, cfg))
        if not in_transaction(state):
            for steps in (import_steps, delete_steps, return_steps):
                yield from named(slot, steps(state, slot, cfg))
    if live and ghost.crashes < cfg.crashes:
        yield from crash_steps(state)
    if disk.db_durable is not None and disk.db_durable != db:
        synced = state._replace(disk=disk._replace(db_durable=db))
        yield "the last writes reach the disk [mutation]", synced, None
    if live:
        return
    yield from run_without_key(state, cfg)
    if db.counter is None:
        return
    yield from import_steps(state, None, cfg)
    yield from return_steps(state, None, cfg)
    if ghost.floor is None:  # The operator gives it before anything else.
        yield from delete_steps(state, None, cfg)
    if ghost.restores < cfg.restores and ghost.away is None:
        # A copy from any time in the past, or an old export in a new database. Then a new database,
        # started without the floor, and with it once the start has failed.
        for old in [*range(FIRST_LEAF, db.counter), None]:
            floor = None if old is None else correct_floor(ghost)
            if cfg.mutated("restore-without-floor"):
                floor = FIRST_LEAF
            new_db = Db(old, False, True)
            new_disk = disk._replace(db=new_db, db_durable=None if disk.db_durable is None else new_db)
            what = "a new database" if old is None else f"an old copy, counter {old}"
            new = ghost._replace(restores=ghost.restores + 1, floor=floor)
            yield f"restore {what}, with floor {floor}", State(new_disk, state.procs, new), None


def crash_steps(state):
    """A power loss: every process stops. Synced writes stay. A rename that is not synced can be
    lost, and content that is not synced can be torn."""
    disk = state.disk
    ghost = state.ghost._replace(crashes=state.ghost.crashes + 1)
    trees = {"good", "torn"} if disk.tree == "unsynced" else {disk.tree}
    if disk.partial is not None and disk.partial[1]:
        trees |= {"good"} if disk.partial[0] else {"good", "torn"}
    dbs = [disk.db] if disk.db_durable in (None, disk.db) else [disk.db, disk.db_durable]
    for db in dbs:
        for tree in sorted(trees):
            new = Disk(db, None if disk.db_durable is None else db, tree, None)
            label = f"power loss: counter {db.counter}, tree file {tree}"
            yield label, State(new, (None,) * len(state.procs), ghost), None


def initial_state(cfg):
    """A key that never signed: no counter, no tree file. Leaf 0 signs the registration elsewhere.
    The operator gives the floor 0, although the help asks for 1."""
    db = Db(None, False, True)
    durable = db if cfg.mutated("commit-without-sync", "normal-locking") else None
    ghost = Ghost(1, 1, None, 0, 0, 0, 0, 0, 0)
    return State(Disk(db, durable, "none", None), (None,) * cfg.processes(), ghost)


def signs_again(start, cfg):
    """From a state where nothing runs, can a start and one call release a signature? Their steps
    are checked like any other, so this is also one more call after every restart. Returns whether
    one released, the first violation of each property on the way, with its steps, and the count
    of the states."""
    queue, parents = deque([start]), {start: None}
    released, violations = False, {}

    def steps_to(state, label):
        steps = [label]
        while parents[state] is not None:
            state, step = parents[state]
            steps.append(step)
        return steps[::-1]

    while queue:
        state = queue.popleft()
        steps = []
        if not any(state.procs):
            steps += [*operator_steps(state, cfg), *new_process_steps(state, cfg)]
        for slot, proc in enumerate(state.procs):
            if proc is None:
                continue
            steps += named(slot, process_steps(state, slot, cfg))
            if proc.pc == "up" and state.ghost.calls < cfg.calls:
                steps += named(slot, new_call_steps(state, slot, cfg))
        for label, nxt, bad in steps:
            released |= label.startswith("p0 release")
            if bad is not None and bad[0] not in violations:
                violations[bad[0]] = (bad[1], steps_to(state, label))
            if nxt not in parents:
                parents[nxt] = (state, label)
                queue.append(nxt)
    return released, violations, len(parents)


def restart_of(state, cfg):
    """The start of `signs_again`, or None if the key is away or has no leaf left."""
    ghost, db = state.ghost, state.disk.db
    floor = needed_floor(state) if needs_floor(state) else ghost.floor or 0
    if not db.enabled or max(db.counter or 0, floor) >= cfg.limit():
        return None
    ghost = ghost._replace(calls=cfg.calls - 1, crashes=0, imports=0, moves=0, restores=0)
    return state._replace(ghost=ghost)


def explore(cfg, args, stop_on):
    """Breadth first over every state within the bounds. Returns the counts and, per property, the
    first violation and the steps to it."""
    began = time.monotonic()
    key = (lambda state: state) if args.exact else hash
    init = initial_state(cfg)
    # With --trace: the parent of each state, and the step from it.
    parents = {key(init): None} if args.trace else None
    seen = parents if args.trace else {key(init)}
    labels, label_index = [], {}
    queue = deque([init])
    found, restarts = {}, set()
    transitions = restart_states = 0

    def trace_to(state, last):
        if parents is None:
            return None
        steps, at = [last], key(state)
        while parents[at] is not None:
            at, label = parents[at]
            steps.append(labels[label])
        return steps[::-1]

    while queue:
        state = queue.popleft()
        threads, moved = False, False
        steps = []
        for slot, proc in enumerate(state.procs):
            if proc is not None and (proc.pc != "up" or proc.calls):
                threads = True
                own = named(slot, process_steps(state, slot, cfg))
                moved |= bool(own)
                steps += own
        steps += world_steps(state, cfg)
        steps += operator_steps(state, cfg)
        counter = state.disk.db.counter
        for label, nxt, bad in steps:
            transitions += 1
            after = nxt.disk.db.counter
            if bad is None and after != counter and counter is not None and not label.startswith("restore"):
                if after is None or after < counter:
                    bad = (COUNTER, f"the counter goes from {counter} to {after}")
            if bad is not None and bad[0] not in found:
                found[bad[0]] = (bad[1], trace_to(state, label))
            child = key(nxt)
            if child not in seen:
                if parents is None:
                    seen.add(child)
                else:
                    index = label_index.setdefault(label, len(labels))
                    if index == len(labels):
                        labels.append(label)
                    parents[child] = (key(state), index)
                queue.append(nxt)
        if threads and not moved and DEADLOCK not in found:
            found[DEADLOCK] = ("no thread can move", trace_to(state, "(stuck)"))
        if not any(state.procs):
            start = restart_of(state, cfg)
            if start is not None and key(start) not in restarts:
                restarts.add(key(start))
                released, violations, count = signs_again(start, cfg)
                restart_states += count
                if not released and RESTART not in found:
                    message = "no start and call releases a signature from here"
                    found[RESTART] = (message, trace_to(state, "(a start and a call: nothing released)"))
                for prop, (message, steps) in violations.items():
                    if prop not in found:
                        trace = trace_to(state, steps[0])
                        found[prop] = (message, trace and trace + steps[1:])
        if (args.state_limit and len(seen) > args.state_limit) or stop_on in found:
            break
        if args.progress and transitions % 5_000_000 < len(steps):
            line = f"  {len(seen)} states, {len(queue)} queued, {time.monotonic() - began:.0f} s"
            print(line, file=sys.stderr, flush=True)
    return {
        "states": len(seen),
        "transitions": transitions,
        "restarts": len(restarts),
        "restart states": restart_states,
        "seconds": time.monotonic() - began,
        "found": found,
        "stopped": "" if not queue else "at the violation" if stop_on in found else "at the state limit",
    }


def report(name, expected, only, result):
    found = result["found"]
    ok = set(found) == set(expected) if only else expected in found
    ok &= result["stopped"] != "at the state limit"
    status = "as expected" if ok else "UNEXPECTED"
    if result["stopped"]:
        status += f", stopped {result['stopped']}"
    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 2**20
    print(
        f"{name}: {result['states']} states, {result['transitions']} transitions, "
        f"{result['restarts']} restarts checked in {result['restart states']} more states, "
        f"{result['seconds']:.1f} s, peak so far {peak:.1f} GiB; "
        f"violated: {', '.join(p for p in PROPERTIES if p in found) or 'none'}; {status}"
    )
    for prop in PROPERTIES:
        if prop in found:
            message, steps = found[prop]
            print(f"  {prop}: {message}")
            for i, step in enumerate(steps or [], 1):
                print(f"    {i:2}. {step}")
    sys.stdout.flush()
    return ok


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    names = sorted({**MUTATIONS, **CONTROLS})
    parser.add_argument("--mutation", choices=names, help="check one mutation of the code")
    parser.add_argument("--all", action="store_true", help="check the code and every mutation")
    parser.add_argument("--trace", action="store_true", help="print the steps to each violation")
    parser.add_argument("--full", action="store_true", help="explore each mutation in full")
    parser.add_argument("--calls", type=int, default=7)
    parser.add_argument("--concurrent", type=int, default=3)
    parser.add_argument("--crashes", type=int, default=3)
    parser.add_argument("--imports", type=int, default=2)
    parser.add_argument("--moves", type=int, default=2)
    parser.add_argument("--restores", type=int, default=2)
    parser.add_argument("--leaves", type=int, default=8, help="the leaves of the key after leaf 0")
    parser.add_argument("--exact", action="store_true", help="keep whole states, not fingerprints")
    parser.add_argument("--state-limit", type=int, default=0, help="stop after this many states")
    parser.add_argument("--progress", action="store_true", help="print the count as it runs")
    args = parser.parse_args()

    runs = [None]
    if args.all:
        runs += [*MUTATIONS, *CONTROLS]
    elif args.mutation:
        runs = [args.mutation]
    # The queue holds millions of tuples and no cycles, so a collection finds nothing.
    gc.disable()
    ok, printed = True, None
    for mutation in runs:
        bounds = {name: getattr(args, name) for name in CONTROL_BOUNDS}
        if mutation in CONTROLS:
            bounds = {name: min(bound, CONTROL_BOUNDS[name]) for name, bound in bounds.items()}
        if bounds != printed:
            print("bounds:", ", ".join(f"{name} {bound}" for name, bound in bounds.items()), flush=True)
            printed = bounds
        cfg = Config(**bounds, mutation=mutation)
        only = mutation not in MUTATIONS
        expected = {**MUTATIONS, **CONTROLS, None: ("", ())}[mutation][1]
        stop_on = "" if only or args.full else expected
        ok &= report(mutation or "the code", expected, only, explore(cfg, args, stop_on))
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
