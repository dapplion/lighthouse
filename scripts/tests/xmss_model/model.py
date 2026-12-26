#!/usr/bin/env python3
"""Exhaustive model of how the validator client hands out XMSS leaves, signs, saves and restarts.

It explores every interleaving of concurrent signing calls, top-ups, imports, copies of the
database, restores, restarts, crashes and a second process, within small bounds, and checks the
properties of README.md in each state it reaches. Each step names the code it stands for.

    python3 scripts/tests/xmss_model/model.py               # the code as it is
    python3 scripts/tests/xmss_model/model.py --all         # and every mutation
    python3 scripts/tests/xmss_model/model.py --mutation import-lowers --trace
"""

import argparse
import sys
import time
from collections import deque
from typing import NamedTuple, Optional

# Leaf 0 signs the registration, which the validator client does not make
# (lighthouse_validator_store/src/xmss_signing.rs:15).
FIRST_LEAF = 1
# The root of a leaf that may have signed outside this client: leaf 0, or one below a floor.
EXTERNAL = -1
FRESH_ROOT = 99

PROPERTIES = (
    "one root per leaf",
    "one root per hand-out",
    "same signature on retry",
    "released signatures verify",
    "counters never go down",
    "signs again after a restart",
    "no deadlock",
)

MUTATIONS = {
    "load-before-commit": (
        "write_xmss_leaves loads the batch, and hands its leaves out, before the transaction "
        "that moves the counter commits",
        "one root per leaf",
    ),
    "topup-frees-leaves": (
        "the top-up after a batch gives the leaves left in memory back, and reserves again "
        "from the first of them",
        "one root per leaf",
    ),
    "import-lowers": (
        "an import, or the floor, sets the counter to its value instead of raising it",
        "one root per leaf",
    ),
    "lock-lost": (
        "a second process opens the database while the first runs, and each keeps the pages "
        "it read, as SQLite does in exclusive locking mode",
        "one root per leaf",
    ),
    "restore-without-floor": (
        "the known hole: the database is restored from an old copy and started without "
        "--xmss-leaf-counter-floor",
        "one root per leaf",
    ),
    "commit-without-sync": (
        "the database runs with synchronous=OFF: a power loss can undo a commit",
        "one root per leaf",
    ),
    "counters-lock-early": (
        "write_xmss_leaves lets go of the counters lock after its commit, before it loads the "
        "batch, so an import can run in between",
        "one root per leaf",
    ),
    "no-leaf-check": (
        "the signer releases a signature that verifies without checking its leaf",
        "one root per leaf",
    ),
    "no-verify": (
        "neither leanVM nor the signer verifies a signature before releasing it",
        "released signatures verify",
    ),
    "tree-without-sync": (
        "the tree file is renamed into place without syncing it first",
        "signs again after a restart",
    ),
    "lock-shared": (
        "a second process opens the database while the first runs, with SQLite reading "
        "afresh in each transaction (locking_mode NORMAL)",
        "one root per leaf",
    ),
    "no-dir-sync": (
        "neither the state file nor the tree file syncs its directory after the rename: a lost "
        "tree file is hashed again, which costs time only",
        None,
    ),
}


class Config(NamedTuple):
    calls: int  # signing calls in all
    concurrent: int  # signing calls of one process at once
    messages: int  # signing roots in one call
    crashes: int
    imports: int
    copies: int
    restores: int
    faults: int  # signatures that the signing library gets wrong
    per_write: int  # XMSS_LEAVES_PER_WRITE, xmss_leaves.rs:26
    remembered: int  # REMEMBERED_LEAVES, xmss_leaves.rs:28
    limit: int  # one past the key's last leaf
    mutation: Optional[str]

    def mutated(self, name):
        return self.mutation == name

    def processes(self):
        return 2 if self.mutation in ("lock-lost", "lock-shared") else 1


class Db(NamedTuple):
    """The rows of one key: xmss_leaf_counters.next_leaf and signed_leaves, xmss_leaves.rs:130-151."""

    next_leaf: int
    signed: tuple  # ((leaf, root), ...) by leaf


class File(NamedTuple):
    """A file written as `.partial`, synced, renamed into place and its directory synced."""

    durable: str  # "none", "good", "torn", or "unsynced": named, content not synced
    pending: Optional[tuple]  # (content synced, renamed) while a write is under way


class Disk(NamedTuple):
    db: Db
    db_durable: Optional[Db]  # with synchronous=OFF: what a power loss keeps for sure
    tree: File  # xmss/<key>.tree, xmss_keys.rs:83
    # xmss/<key>.frontier, xmss_keys.rs:116. Written, never read: a state taken, refused or missing
    # changes no leaf and no signature (see sign_steps), so its content is left out.
    frontier: File


class Mem(NamedTuple):
    """KeyLeaves, xmss_leaves.rs:77-87."""

    batches: tuple  # ((next, end), ...)
    signed: tuple  # ((leaf, root), ...) oldest first
    unrecorded: tuple


class Write(NamedTuple):
    """The locals of one write_xmss_leaves, xmss_leaves.rs:360-430."""

    low: bool
    unrecorded: tuple
    handed: int  # ghost: hand-outs of this life before the collect
    give_back: Optional[int]
    counter: Optional[int]
    reservation: Optional[int]
    failed: bool
    pending_db: Optional[Db]  # load-before-commit: the commit still to come


class Thread(NamedTuple):
    tid: int
    kind: str  # "start" or "call"
    pc: str
    roots: tuple
    leaves: tuple  # per root: None before a leaf, -1 if refused
    write: Optional[Write]
    ret: str  # where write_xmss_leaves or save_frontier returns
    next_leaf: int


class Proc(NamedTuple):
    view: Optional[Db]  # lock-lost: the pages this process read; else it reads the disk
    mem: Optional[Mem]
    counters: Optional[int]  # tid holding XmssLeaves::counters, xmss_leaves.rs:73
    saving: Optional[int]  # tid holding XmssSigner::saved_frontier, xmss_signer.rs:19
    up: bool
    threads: tuple
    handouts: tuple  # ghost: new (leaf, root) of this life, in order
    remembered: tuple  # ghost: what the key must remember, for "same signature on retry"


class Ghost(NamedTuple):
    handed: tuple  # ((leaf, root), ...) by leaf: the root each leaf was handed out for
    signed: tuple  # ((leaf, root), ...) by leaf: the root of each released signature
    fresh_released: bool  # the liveness check's call released its signature
    must_record: tuple  # (leaf, root) whose record a committed write carried
    snapshot: Optional[tuple]  # (kind, Db, must_record) of the last copy
    floor: Optional[int]  # --xmss-leaf-counter-floor at the next start
    roots: int
    calls: int
    crashes: int
    imports: int
    copies: int
    restores: int
    faults: int
    lives: int


class State(NamedTuple):
    disk: Disk
    procs: tuple  # Proc or None per process slot
    ghost: Ghost


def root_name(root):
    if root == EXTERNAL:
        return "elsewhere"
    return "z" if root == FRESH_ROOT else "abcdefgh"[root]


# The arithmetic, as in validator_client/xmss_leaf_counter/src/lib.rs and xmss_leaves.rs.


def effective(db):
    """xmss_leaf_counter: the counter, past every recorded leaf. xmss_leaves.rs:210-231."""
    past = max((leaf for leaf, _ in db.signed), default=-1) + 1
    return max(db.next_leaf, past)


def record(db, pairs, cfg):
    """record_signed_leaves, xmss_leaves.rs:433-452."""
    rows = dict(db.signed)
    for leaf, root in pairs:
        rows.setdefault(leaf, root)  # INSERT OR IGNORE, :440-445
    if rows:
        top = max(rows)
        rows = {leaf: root for leaf, root in rows.items() if leaf > top - cfg.remembered}  # :446-450
    return db._replace(signed=tuple(sorted(rows.items())))


def reserve_batch(counter, cfg):
    """xmss_leaf_counter/src/lib.rs:91-103."""
    start = max(counter, FIRST_LEAF)
    if start >= cfg.limit:
        return None
    return min(start + cfg.per_write, cfg.limit)


def load_batch(counter, committed):
    """load_batch(&empty_batch(counter), counter, committed), xmss_leaf_counter/src/lib.rs:82-110."""
    start = max(counter, FIRST_LEAF)
    return (start, max(committed, start))


def raise_counter(counter, floor, cfg):
    """raise_counter, xmss_leaf_counter/src/lib.rs:123-125; import-lowers takes the floor."""
    return floor if cfg.mutated("import-lowers") else max(counter, floor)


def leaf_for(mem, root, cfg):
    """KeyLeaves::leaf_for, xmss_leaves.rs:91-104: the remembered leaf, or the next one."""
    for leaf, known in mem.signed:
        if known == root:
            return mem, leaf, False
    batches = list(mem.batches)
    while batches:
        start, end = batches[0]
        if start < end:
            batches[0] = (start + 1, end)
            signed = (mem.signed + ((start, root),))[-cfg.remembered :]  # remember, :106-111
            return Mem(tuple(batches), signed, mem.unrecorded + ((start, root),)), start, True
        batches.pop(0)
    return mem._replace(batches=()), None, False


def runs_low(mem, cfg):
    """KeyLeaves::runs_low, xmss_leaves.rs:113-115."""
    return sum(end - start for start, end in mem.batches) < cfg.per_write // 2


# Ghost checks.


def hand_out(ghost, leaf, root):
    """Records that `leaf` is handed out for `root`. The violation of "one root per hand-out"."""
    handed = dict(ghost.handed)
    other = handed.setdefault(leaf, root)
    if other != root:
        return ghost, f"leaf {leaf} is handed out for root {root_name(root)} after root {root_name(other)}"
    return ghost._replace(handed=tuple(sorted(handed.items()))), None


def release(ghost, leaf, root):
    """Records a released signature of `root` at `leaf`. The violation of "one root per leaf"."""
    signed = dict(ghost.signed)
    other = signed.setdefault(leaf, root)
    if other != root:
        return ghost, f"leaf {leaf} signs root {root_name(root)} after root {root_name(other)}"
    return ghost._replace(signed=tuple(sorted(signed.items()))), None


def claim_floor(ghost, floor):
    """A floor, from an import or from the operator: the leaves below it that this client has not
    handed out may have signed elsewhere, before the floor came."""
    handed, signed = dict(ghost.handed), dict(ghost.signed)
    for leaf in range(floor):
        if leaf not in handed:
            handed[leaf] = signed[leaf] = EXTERNAL
    return ghost._replace(handed=tuple(sorted(handed.items())), signed=tuple(sorted(signed.items())))


def correct_floor(ghost):
    """What an operator must give after a restore: past every leaf ever handed out or claimed."""
    return max(leaf for leaf, _ in ghost.handed) + 1


def spec_remembered(must_record, cfg):
    """The leaves a key remembers at a start: the newest records, within REMEMBERED of the
    newest, as record_signed_leaves keeps them and load_xmss_keys reads them."""
    if not must_record:
        return ()
    top = max(leaf for leaf, _ in must_record)
    kept = sorted(pair for pair in must_record if pair[0] > top - cfg.remembered)
    return tuple(kept[-cfg.remembered :])


# Database access of a process.


def read_db(state, proc):
    return proc.view if proc.view is not None else state.disk.db


def commit_db(state, slot, proc, new, counter, signed):
    """A committed transaction: durable at once (exclusive locking mode commits by syncing the
    zeroed journal header, sqlite3.c:61098-61102 and 60395-60411). In lock-lost the process
    writes back the pages it changed from its own view."""
    disk = state.disk
    if proc is not None and proc.view is not None:
        db = Db(
            new.next_leaf if counter else disk.db.next_leaf,
            new.signed if signed else disk.db.signed,
        )
        proc = proc._replace(view=new)
    else:
        db = new
    state = state._replace(disk=disk._replace(db=db))
    if proc is not None:
        state = set_proc(state, slot, proc)
    return state


def set_proc(state, slot, proc):
    procs = list(state.procs)
    procs[slot] = proc
    return state._replace(procs=tuple(procs))


def set_thread(proc, thread):
    threads = tuple(thread if t.tid == thread.tid else t for t in proc.threads)
    return proc._replace(threads=threads)


def drop_thread(proc, tid):
    return proc._replace(threads=tuple(t for t in proc.threads if t.tid != tid))


# The steps of threads. Each yields (label, state, violation).


def thread_steps(state, slot, thread, cfg):
    proc = state.procs[slot]
    pc = thread.pc
    if pc.startswith("w_"):
        yield from write_steps(state, slot, proc, thread, cfg)
    elif pc.startswith("f_"):
        yield from save_steps(state, slot, proc, thread, cfg)
    elif thread.kind == "start":
        yield from start_steps(state, slot, proc, thread, cfg)
    else:
        yield from call_steps(state, slot, proc, thread, cfg)


def start_steps(state, slot, proc, thread, cfg):
    disk = state.disk
    pc = thread.pc
    if pc == "open":
        # validator_client/src/lib.rs:247-262 opens the database before any key; the first
        # transaction takes the lock, which locking_mode=EXCLUSIVE keeps (slashing_database.rs:
        # 128-135, 192-199) on the one connection the pool never drops (:171-184).
        view = disk.db if cfg.mutated("lock-lost") else None
        proc = set_thread(proc._replace(view=view), thread._replace(pc="tree"))
        yield "open the database and take its lock [lib.rs:247-262]", set_proc(state, slot, proc), None
    elif pc == "tree":
        # open_signer, xmss_keys.rs:83-117, then XmssSigner::new reads the state file, whose tag
        # decides whether it is taken (xmss_signer.rs:34-44, traversal.rs:868-880).
        if disk.tree.durable in ("good", "unsynced"):
            proc = set_thread(proc, thread._replace(pc="floor"))
            yield (
                "load the key from its tree file, read the state file [xmss_keys.rs:85-105, 116-117]",
                set_proc(state, slot, proc),
                None,
            )
        elif disk.tree.durable == "torn":
            label = "the tree file does not load: the start fails [xmss_keys.rs:95-100]"
            yield label, set_proc(state, slot, None), None
        else:
            proc = set_thread(proc, thread._replace(pc="tree_write"))
            yield "no tree file: hash the tree [xmss_keys.rs:106-112]", set_proc(state, slot, proc), None
    elif pc == "tree_write":
        tree = disk.tree._replace(pending=(False, False))
        nxt = "tree_rename" if cfg.mutated("tree-without-sync") else "tree_sync"
        state = state._replace(disk=disk._replace(tree=tree))
        yield (
            "write tree.partial [xmss_keys.rs:124-126]",
            set_proc(state, slot, set_thread(proc, thread._replace(pc=nxt))),
            None,
        )
    elif pc == "tree_sync":
        tree = disk.tree._replace(pending=(True, False))
        state = state._replace(disk=disk._replace(tree=tree))
        yield (
            "sync tree.partial [xmss_keys.rs:127]",
            set_proc(state, slot, set_thread(proc, thread._replace(pc="tree_rename"))),
            None,
        )
    elif pc == "tree_rename":
        tree = disk.tree._replace(pending=(pending_of(disk.tree)[0], True))
        nxt = "floor" if cfg.mutated("no-dir-sync") else "tree_dsync"
        state = state._replace(disk=disk._replace(tree=tree))
        yield (
            "rename tree.partial to the tree file [xmss_keys.rs:128]",
            set_proc(state, slot, set_thread(proc, thread._replace(pc=nxt))),
            None,
        )
    elif pc == "tree_dsync":
        synced = pending_of(disk.tree)[0]
        tree = File("good" if synced else "unsynced", None)
        state = state._replace(disk=disk._replace(tree=tree))
        yield (
            "sync the xmss directory and its parent [xmss_keys.rs:130-131]",
            set_proc(state, slot, set_thread(proc, thread._replace(pc="floor"))),
            None,
        )
    elif pc == "floor":
        ghost = state.ghost
        nxt = set_thread(proc, thread._replace(pc="load"))
        if ghost.floor is None:
            yield "no --xmss-leaf-counter-floor [xmss_signing.rs:33]", set_proc(state, slot, nxt), None
            return
        # raise_xmss_leaf_counters in change_xmss_counters, xmss_signing.rs:33-39 and
        # xmss_leaves.rs:157-207; nothing is in memory yet.
        db = read_db(state, proc)
        raised = raise_counter(effective(db), ghost.floor, cfg)
        new = db._replace(next_leaf=raised if cfg.mutated("import-lowers") else max(db.next_leaf, raised))
        state = commit_db(state, slot, nxt, new, True, False)
        ghost = claim_floor(ghost._replace(floor=None), ghost.floor)
        label = (
            f"raise the counter to the floor {state.ghost.floor}: {db.next_leaf} -> {new.next_leaf} "
            "[xmss_leaves.rs:157-194]"
        )
        yield label, state._replace(ghost=ghost), None
    elif pc == "load":
        # load_xmss_keys, xmss_leaves.rs:257-303: the counter and the newest records.
        db = read_db(state, proc)
        counter = effective(db)
        signed = db.signed[-cfg.remembered :]
        mem = Mem((), signed, ())
        remembered = spec_remembered(state.ghost.must_record, cfg)
        proc = proc._replace(mem=mem, handouts=(), remembered=remembered)
        nxt = max(counter, FIRST_LEAF)
        thread = thread._replace(pc="w_lock", ret="prepare", next_leaf=nxt)
        label = f"load the key: counter {counter}, records {fmt_pairs(signed)} [xmss_leaves.rs:257-303]"
        yield label, set_proc(state, slot, set_thread(proc, thread)), None


def call_steps(state, slot, proc, thread, cfg):
    pc = thread.pc
    if pc == "reserve":
        # One pass of reserve_xmss_leaves under the keys lock, xmss_leaves.rs:316-338.
        mem, ghost = proc.mem, state.ghost
        leaves = list(thread.leaves)
        notes = []
        violation = None
        for i, root in enumerate(thread.roots):
            if leaves[i] is not None:
                continue
            mem, leaf, new = leaf_for(mem, root, cfg)
            if leaf is None:
                continue
            leaves[i] = leaf
            notes.append(f"{leaf} for {root_name(root)}{'' if new else ' (remembered)'}")
            for known, known_root in proc.remembered:
                if known_root == root and known != leaf and violation is None:
                    violation = (
                        "same signature on retry",
                        f"root {root_name(root)} signed at leaf {known} is given leaf {leaf}",
                    )
            ghost, bad = hand_out(ghost, leaf, root)
            if bad and violation is None:
                violation = ("one root per hand-out", bad)
            if new:
                proc = proc._replace(
                    handouts=proc.handouts + ((leaf, root),),
                    remembered=(proc.remembered + ((leaf, root),))[-cfg.remembered :],
                )
        proc = proc._replace(mem=mem)
        if all(leaf is not None for leaf in leaves):
            thread = thread._replace(pc="sign", leaves=tuple(leaves))
            label = f"hand out leaves {', '.join(notes)} [xmss_leaves.rs:316-337]"
        else:
            thread = thread._replace(pc="w_lock", ret="reserve", leaves=tuple(leaves))
            label = f"hand out leaves {', '.join(notes) or 'none'}; none left: write [xmss_leaves.rs:331-340]"
        yield label, set_proc(state._replace(ghost=ghost), slot, set_thread(proc, thread)), violation
    elif pc == "sign":
        yield from sign_steps(state, slot, proc, thread, cfg)


def sign_steps(state, slot, proc, thread, cfg):
    """sign_reserved_leaves and the release, xmss_signer.rs:113-140, xmss_signing.rs:120-129.

    The batch signs through scheme.rs:402-445. Signatures are deterministic in the leaf and the
    root (the grind's input and the opening, traversal.rs:1019-1039), so a signature is its (leaf,
    root). The signing library may get one wrong, up to `faults` times: a signature that verifies
    at another leaf, which the signer refuses (xmss_signer.rs:130), or, in no-verify, a path that
    does not verify. With the checks, such a path is the same as a good one: leanVM rebuilds the
    traversal and takes the path again (traversal.rs:967-973), and the signer verifies too
    (xmss_signer.rs:131)."""
    jobs = [(i, leaf) for i, leaf in enumerate(thread.leaves) if leaf >= 0]
    kinds = ("good", "wrong leaf") + (("bad path",) if cfg.mutated("no-verify") else ())
    outcomes = [()]
    for _ in jobs:
        outcomes = [o + (kind,) for o in outcomes for kind in kinds]
    seen = set()
    for outcome in outcomes:
        faults = sum(kind != "good" for kind in outcome)
        if state.ghost.faults + faults > cfg.faults:
            continue
        ghost = state.ghost._replace(faults=state.ghost.faults + faults)
        violation = None
        notes = []
        for (i, leaf), kind in zip(jobs, outcome):
            root = thread.roots[i]
            if kind == "good":
                release_at = (leaf, root, True)
            elif kind == "bad path":
                release_at = (leaf, root, False)
            elif leaf - 1 >= 0 and cfg.mutated("no-leaf-check"):
                release_at = (leaf - 1, root, True)
            else:
                release_at = None
            if release_at is None:
                notes.append(f"leaf {leaf} for {root_name(root)}: {kind}, not released")
                continue
            notes.append(
                f"leaf {release_at[0]} for {root_name(root)}" + ("" if kind == "good" else f" ({kind})")
            )
            if root == FRESH_ROOT:
                ghost = ghost._replace(fresh_released=True)
            if not release_at[2] and violation is None:
                violation = ("released signatures verify", f"the signature at leaf {leaf} does not verify")
            ghost, bad = release(ghost, release_at[0], root)
            if bad and violation is None:
                violation = ("one root per leaf", bad)
        key = (ghost, violation)
        if key in seen:
            continue
        seen.add(key)
        next_leaf = max((leaf + 1 for _, leaf in jobs), default=0)  # xmss_signing.rs:112-115
        nxt = thread._replace(pc="w_lock", ret="topup", next_leaf=next_leaf)
        label = f"sign and release {'; '.join(notes) or 'nothing'} [xmss_signing.rs:120-129]"
        yield label, set_proc(state._replace(ghost=ghost), slot, set_thread(proc, nxt)), violation


def write_steps(state, slot, proc, thread, cfg):
    """write_xmss_leaves, xmss_leaves.rs:360-430, at xmss_leaves.rs:340 (out of leaves),
    xmss_signing.rs:52 (start) and xmss_signing.rs:132 (the top-up after a batch)."""
    pc, w = thread.pc, thread.write
    topup = thread.ret == "topup"
    if pc == "w_lock":
        # Taking the counters lock (:361) changes nothing that another step reads but the lock,
        # so it goes with the collect under the keys lock (:364-371).
        if proc.counters is not None:
            return
        proc = proc._replace(counters=thread.tid)
        mem = proc.mem
        low = runs_low(mem, cfg)
        give_back = None
        if topup and cfg.mutated("topup-frees-leaves"):
            left = [start for start, end in mem.batches if start < end]
            if left:
                give_back, low = left[0], True
        if not low and not mem.unrecorded:
            proc = proc._replace(counters=None)
            yield from write_done(
                state,
                slot,
                proc,
                thread,
                Write(False, (), 0, None, None, None, False, None),
                cfg,
                "lock the counters: nothing to write [xmss_leaves.rs:361-376]",
            )
            return
        w = Write(low, mem.unrecorded, len(proc.handouts), give_back, None, None, False, None)
        label = (
            f"lock the counters, collect: {'low, ' if low else ''}records {fmt_pairs(mem.unrecorded)} "
            "[xmss_leaves.rs:361-371]"
        )
        yield label, set_proc(state, slot, set_thread(proc, thread._replace(pc="w_txn", write=w))), None
    elif pc == "w_txn":
        # One transaction, xmss_leaves.rs:377-415: the records first (:379-381), then the counter
        # of a key that runs low (:383-412).
        db = read_db(state, proc)
        new = record(db, w.unrecorded, cfg)
        counter = reservation = None
        failed = False
        if w.low:
            counter = effective(new)
            if w.give_back is not None:
                counter = w.give_back
            reservation = reserve_batch(counter, cfg)
            if reservation is not None:
                if w.give_back is None and not new.next_leaf < reservation:
                    failed = True  # UPDATE ... WHERE next_leaf < ?1 changed no row, :399-410
                else:
                    new = new._replace(next_leaf=reservation)
        w = w._replace(counter=counter, reservation=reservation, failed=failed)
        if failed:
            proc = proc._replace(counters=None)
            yield from write_done(
                state, slot, proc, thread, w, cfg, "the transaction fails [xmss_leaves.rs:408-409]"
            )
            return
        ghost = state.ghost._replace(
            must_record=tuple(sorted(set(state.ghost.must_record) | set(proc.handouts[: w.handed])))
        )
        what = f"counter {db.next_leaf} -> {new.next_leaf}, records {fmt_pairs(new.signed)}"
        if cfg.mutated("load-before-commit"):
            # The batch is in memory, and its leaves go out, before the commit.
            proc = load_into_memory(proc, w)
            w = w._replace(pending_db=new)
            thread = thread._replace(pc="w_commit", write=w)
            yield (
                f"load the batch before the commit ({what}) [mutation]",
                set_proc(state, slot, set_thread(proc, thread)),
                None,
            )
            return
        state = commit_db(state, slot, proc, new, w.low, bool(w.unrecorded))
        proc = state.procs[slot]
        state = state._replace(ghost=ghost)
        if cfg.mutated("counters-lock-early"):
            proc = proc._replace(counters=None)
        label = f"commit: {what} [xmss_leaves.rs:377-415]"
        yield label, set_proc(state, slot, set_thread(proc, thread._replace(pc="w_load", write=w))), None
    elif pc == "w_commit":
        ghost = state.ghost._replace(
            must_record=tuple(sorted(set(state.ghost.must_record) | set(proc.handouts[: w.handed])))
        )
        state = commit_db(state, slot, proc, w.pending_db, w.low, bool(w.unrecorded))
        proc = state.procs[slot]._replace(counters=None)
        yield from write_done(
            state._replace(ghost=ghost),
            slot,
            proc,
            thread,
            w,
            cfg,
            f"commit: counter {w.pending_db.next_leaf} [mutation]",
        )
    elif pc == "w_load":
        # Under the keys lock, xmss_leaves.rs:417-428; the counters lock goes at :430.
        proc = load_into_memory(proc, w)
        if not cfg.mutated("counters-lock-early"):
            proc = proc._replace(counters=None)
        label = "drain the records, load the batch"
        if w.reservation is not None:
            label += f" {load_batch(w.counter, w.reservation)}"
        yield from write_done(state, slot, proc, thread, w, cfg, label + " [xmss_leaves.rs:417-428]")


def load_into_memory(proc, w):
    mem = proc.mem
    mem = mem._replace(unrecorded=mem.unrecorded[len(w.unrecorded) :])
    batches = mem.batches
    if w.give_back is not None:
        batches = ()
    if w.reservation is not None:
        batches = batches + (load_batch(w.counter, w.reservation),)
    return proc._replace(mem=mem._replace(batches=batches))


def write_done(state, slot, proc, thread, w, cfg, label):
    if thread.ret == "reserve":
        # Keys refused leaves, or a failed write, end their messages, xmss_leaves.rs:340-353.
        refused = w.failed or (w.low and w.reservation is None)
        leaves = tuple(-1 if leaf is None and refused else leaf for leaf in thread.leaves)
        thread = thread._replace(pc="reserve", leaves=leaves, write=None)
    elif thread.ret == "prepare":
        if w.failed:
            # `database.write_xmss_leaves()?` at xmss_signing.rs:52 stops the start.
            yield label + "; the start fails", set_proc(state, slot, None), None
            return
        # prepare_xmss_signers, xmss_signing.rs:56-61, then save_frontier.
        thread = thread._replace(pc="f_lock", ret="up", write=None)
        label += "; prepare the key [xmss_signing.rs:56-61]"
    elif thread.next_leaf == 0:
        yield (
            label + "; no leaf to prepare [xmss_signing.rs:135-139]",
            set_proc(state, slot, drop_thread(proc, thread.tid)),
            None,
        )
        return
    else:
        # prepare_xmss_signer, xmss_signing.rs:135-139 and 172-175, then save_frontier.
        thread = thread._replace(pc="f_lock", ret="done", write=None)
        label += f"; prepare leaf {thread.next_leaf} [xmss_signing.rs:135-139]"
    yield label, set_proc(state, slot, set_thread(proc, thread)), None


def save_steps(state, slot, proc, thread, cfg):
    """XmssSigner::save_frontier, xmss_signer.rs:75-97."""
    disk = state.disk
    pc = thread.pc
    if pc == "f_lock":
        if proc.saving is not None:
            return
        done = finish_save(proc, thread)
        yield (
            "no save: saved this epoch, or unchanged [xmss_signer.rs:76-83]",
            set_proc(state, slot, done),
            None,
        )
        proc = proc._replace(saving=thread.tid)
        yield (
            "lock the saved state [xmss_signer.rs:76]",
            set_proc(state, slot, set_thread(proc, thread._replace(pc="f_write"))),
            None,
        )
    elif pc == "f_write":
        frontier = disk.frontier._replace(pending=(False, False))
        state = state._replace(disk=disk._replace(frontier=frontier))
        yield (
            "write frontier.partial [xmss_signer.rs:84-86]",
            set_proc(state, slot, set_thread(proc, thread._replace(pc="f_sync"))),
            None,
        )
    elif pc == "f_sync":
        frontier = disk.frontier._replace(pending=(True, False))
        state = state._replace(disk=disk._replace(frontier=frontier))
        yield (
            "sync frontier.partial [xmss_signer.rs:87]",
            set_proc(state, slot, set_thread(proc, thread._replace(pc="f_rename"))),
            None,
        )
    elif pc == "f_rename":
        frontier = disk.frontier._replace(pending=(pending_of(disk.frontier)[0], True))
        state = state._replace(disk=disk._replace(frontier=frontier))
        if cfg.mutated("no-dir-sync"):
            proc = finish_save(proc._replace(saving=None), thread)
            yield (
                "rename frontier.partial to the state file [mutation: no directory sync]",
                set_proc(state, slot, proc),
                None,
            )
            return
        yield (
            "rename frontier.partial to the state file [xmss_signer.rs:88]",
            set_proc(state, slot, set_thread(proc, thread._replace(pc="f_dsync"))),
            None,
        )
    elif pc == "f_dsync":
        synced = pending_of(disk.frontier)[0]
        frontier = File("good" if synced else "unsynced", None)
        state = state._replace(disk=disk._replace(frontier=frontier))
        proc = finish_save(proc._replace(saving=None), thread)
        yield "sync the directory [xmss_signer.rs:90-92]", set_proc(state, slot, proc), None


def pending_of(file):
    """The write under way. Two processes (in the lock mutations) write the same `.partial`
    file: if the other has finished it, its content was synced."""
    return file.pending or (True, False)


def finish_save(proc, thread):
    """The end of save_frontier. At the start, the key then signs (xmss_signing.rs:62-66)."""
    if thread.ret == "up":
        proc = proc._replace(up=True)
    return drop_thread(proc, thread.tid)


# What the world does: start, call, crash, import, copy, restore.


def world_steps(state, cfg, live_only=False):
    ghost = state.ghost
    live = [slot for slot, proc in enumerate(state.procs) if proc is not None]
    free = [slot for slot, proc in enumerate(state.procs) if proc is None]
    # A start: only when no process holds the database lock, unless a mutation lets a second in.
    # Starts are bounded like crashes: one that fails is not tried again and again.
    if free and (not live or cfg.processes() > 1) and ghost.lives < cfg.crashes + cfg.processes():
        slot = free[0]
        life = ghost.lives + 1
        start = Thread(0, "start", "open", (), (), None, "", 0)
        proc = Proc(None, None, None, None, False, (start,), (), ())
        label = "start a process" if not live else "start a second process [mutation]"
        yield label, set_proc(state._replace(ghost=ghost._replace(lives=life)), slot, proc), None
    if live_only:
        return
    for slot in live:
        proc = state.procs[slot]
        calls = sum(t.kind == "call" for t in proc.threads)
        if proc.up and ghost.calls < cfg.calls and calls < cfg.concurrent:
            for roots in root_choices(ghost.roots, cfg.messages):
                tid = ghost.calls + 1
                thread = Thread(tid, "call", "reserve", roots, (None,) * len(roots), None, "", 0)
                used = max([ghost.roots - 1] + list(roots)) + 1
                new_ghost = ghost._replace(calls=tid, roots=used)
                new = set_proc(
                    state._replace(ghost=new_ghost), slot, proc._replace(threads=proc.threads + (thread,))
                )
                yield (
                    f"p{slot} call {tid}: sign {', '.join(map(root_name, roots))} [xmss_signing.rs:81-102]",
                    new,
                    None,
                )
        if proc.up and ghost.imports < cfg.imports and proc.counters is None:
            yield from import_steps(state, slot, proc, cfg)
    if not live and ghost.imports < cfg.imports:
        yield from import_steps(state, None, None, cfg)
    if live and ghost.crashes < cfg.crashes:
        yield from crash_steps(state, cfg)
    # Copies are taken while nothing runs: a copy of the file, or an export by the account manager.
    if not live and ghost.copies < cfg.copies:
        db = state.disk.db
        for kind in ("file", "export"):
            if kind == "file":
                snapshot = (kind, db, ghost.must_record)
            else:
                # export_interchange_info: the counters, past every record, slashing_database.rs:995-1005.
                snapshot = (kind, Db(effective(db), ()), ())
            new = ghost._replace(copies=ghost.copies + 1, snapshot=snapshot)
            yield (
                f"copy the database ({kind}: counter {snapshot[1].next_leaf})",
                state._replace(ghost=new),
                None,
            )
    if not live and ghost.snapshot is not None and ghost.restores < cfg.restores:
        kind, db, must_record = ghost.snapshot
        floor = None if cfg.mutated("restore-without-floor") else correct_floor(ghost)
        disk = state.disk._replace(db=db, db_durable=db if state.disk.db_durable is not None else None)
        new = ghost._replace(restores=ghost.restores + 1, must_record=must_record, floor=floor)
        label = f"restore the {kind} copy: counter {db.next_leaf}, floor {floor}"
        yield label, State(disk, state.procs, new), None
    if state.disk.db_durable is not None and state.disk.db_durable != state.disk.db:
        disk = state.disk._replace(db_durable=state.disk.db)
        yield "the database reaches the disk [mutation: synchronous=OFF]", state._replace(disk=disk), None


def root_choices(roots, messages):
    """A root is one signed before, or the next new one: new roots are all alike."""
    choices = [()]
    for _ in range(messages):
        grown = []
        for choice in choices:
            seen = max([roots - 1] + list(choice)) + 1
            grown += [choice + (root,) for root in range(seen + 1)]
        choices = grown
    return [c for c in choices if len(c) == messages]


def import_steps(state, slot, proc, cfg):
    """import_interchange_info in change_xmss_counters: slashing_database.rs:824-890 and
    xmss_leaves.rs:171-207. In-process through the keymanager API, or offline with the account
    manager while no process runs."""
    db = state.disk.db if proc is None else read_db(state, proc)
    current = effective(db)
    # An old export, from before the key signed, or a floor past the counter.
    for floor in sorted({FIRST_LEAF, current + 1}):
        raised = raise_counter(current, floor, cfg)
        new = db._replace(next_leaf=raised if cfg.mutated("import-lowers") else max(db.next_leaf, raised))
        ghost = claim_floor(state.ghost._replace(imports=state.ghost.imports + 1), floor)
        nxt = state._replace(ghost=ghost)
        if proc is None:
            nxt = commit_db(nxt, None, None, new, True, False)
            where = "offline"
        else:
            cleared = proc._replace(mem=proc.mem._replace(batches=()))  # xmss_leaves.rs:205
            nxt = commit_db(nxt, slot, cleared, new, True, False)
            where = f"p{slot}"
        label = (
            f"{where} import counter {floor}: {db.next_leaf} -> {new.next_leaf}, batches dropped "
            "[xmss_leaves.rs:198-207]"
        )
        yield label, nxt, None


def resolve(file):
    """What a power loss leaves of a file: an unsynced rename may be lost, unsynced content torn."""
    durable = [file.durable] if file.durable != "unsynced" else ["good", "torn"]
    if file.pending is not None and file.pending[1]:
        durable += ["good"] if file.pending[0] else ["good", "torn"]
    return sorted({File(d, None) for d in durable})


def crash_steps(state, cfg):
    """A power loss: every process stops; synced writes and committed transactions stay."""
    ghost = state.ghost._replace(crashes=state.ghost.crashes + 1)
    disk = state.disk
    dbs = [disk.db]
    if disk.db_durable is not None and disk.db_durable != disk.db:
        dbs.append(disk.db_durable)
    for db in dbs:
        for tree in resolve(disk.tree):
            for frontier in resolve(disk.frontier):
                durable = db if disk.db_durable is not None else None
                new_disk = Disk(db, durable, tree, frontier)
                procs = (None,) * len(state.procs)
                label = (
                    f"power loss: counter {db.next_leaf}, tree {tree.durable}, state file {frontier.durable}"
                )
                yield label, State(new_disk, procs, ghost), None


def fmt_pairs(pairs):
    return "[" + " ".join(f"{leaf}:{root_name(root)}" for leaf, root in pairs) + "]"


def successors(state, cfg):
    for slot, proc in enumerate(state.procs):
        if proc is None:
            continue
        for thread in proc.threads:
            for label, nxt, violation in thread_steps(state, slot, thread, cfg):
                yield f"p{slot} t{thread.tid} {label}", nxt, violation, True
    for label, nxt, violation in world_steps(state, cfg):
        yield label, nxt, violation, False


def initial_state(cfg):
    """The key's counter started at its first leaf, no tree file, no state file, nothing running."""
    db = Db(FIRST_LEAF, ())
    durable = db if cfg.mutated("commit-without-sync") else None
    disk = Disk(db, durable, File("none", None), File("none", None))
    # Leaf 0 signs the registration, outside the validator client.
    ghost = Ghost(((0, EXTERNAL),), ((0, EXTERNAL),), False, (), None, None, 0, 0, 0, 0, 0, 0, 0, 0)
    return State(disk, (None,) * cfg.processes(), ghost)


def signs_again(state, cfg):
    """From a state where nothing runs: can a start, then one call with a new root, release a
    signature, without crashes, imports, copies or faults? Its steps are checked like any other,
    so this is also one more call after every restart. Returns whether one released, and the
    first violation of each property on the way, with its steps."""
    start = state._replace(ghost=state.ghost._replace(faults=cfg.faults, calls=0, roots=0, lives=0))
    queue, parents = deque([start]), {start: None}
    released, violations = False, {}

    def steps_to(s, label):
        steps = [label]
        while parents[s] is not None:
            s, step = parents[s]
            steps.append(step)
        return steps[::-1]

    while queue:
        s = queue.popleft()
        if s.ghost.fresh_released:
            released = True
            continue
        nexts = []
        for slot, proc in enumerate(s.procs):
            if proc is None:
                continue
            for thread in proc.threads:
                nexts += [
                    (f"p{slot} t{thread.tid} {label}", n, v)
                    for label, n, v in thread_steps(s, slot, thread, cfg)
                ]
            if proc.up and not any(t.kind == "call" for t in proc.threads) and s.ghost.calls == 0:
                thread = Thread(1, "call", "reserve", (FRESH_ROOT,), (None,), None, "", 0)
                ghost = s.ghost._replace(calls=1)
                new = set_proc(s._replace(ghost=ghost), slot, proc._replace(threads=proc.threads + (thread,)))
                nexts.append((f"p{slot} call: sign z", new, None))
        if all(p is None for p in s.procs) and s.ghost.lives == 0:
            nexts += world_steps(s, cfg, live_only=True)
        for label, n, v in nexts:
            if v is not None and v[0] not in violations:
                violations[v[0]] = (v[1], steps_to(s, label))
            if n not in parents:
                parents[n] = (s, label)
                queue.append(n)
    return released, violations


def explore(cfg, want_trace, limit, progress=None, stop_on=None):
    """Breadth first over every state within the bounds. Returns the counts and, per property,
    the first violation and the steps to it."""
    began = time.monotonic()
    init = initial_state(cfg)
    parents = {hash(init): None}
    labels = []
    label_index = {}
    queue = deque([(init, hash(init))])
    found = {}
    transitions = 0
    live_memo = {}
    down_states = 0

    def trace_to(fingerprint, last_label):
        steps = [last_label]
        while parents[fingerprint] is not None:
            parent, label = parents[fingerprint]
            steps.append(labels[label])
            fingerprint = parent
        return steps[::-1]

    while queue:
        state, fingerprint = queue.popleft()
        progressed = False
        has_threads = any(p is not None and p.threads for p in state.procs)
        for label, nxt, violation, thread_step in successors(state, cfg):
            transitions += 1
            progressed |= thread_step
            if (
                violation is None
                and nxt.disk.db.next_leaf < state.disk.db.next_leaf
                and not label.startswith("restore")
            ):
                violation = (
                    "counters never go down",
                    f"the counter goes from {state.disk.db.next_leaf} to {nxt.disk.db.next_leaf}",
                )
            if violation is not None and violation[0] not in found:
                found[violation[0]] = (violation[1], trace_to(fingerprint, label) if want_trace else None)
            child = hash(nxt)
            if child not in parents:
                if label not in label_index:
                    label_index[label] = len(labels)
                    labels.append(label)
                parents[child] = (fingerprint, label_index[label])
                queue.append((nxt, child))
        if has_threads and not progressed and "no deadlock" not in found:
            found["no deadlock"] = (
                "no thread can move",
                trace_to(fingerprint, "(stuck)") if want_trace else None,
            )
        if all(p is None for p in state.procs):
            down_states += 1
            ghost = state.ghost
            key = (state.disk, ghost.floor, ghost.handed, ghost.signed, ghost.must_record)
            if key not in live_memo:
                live_memo[key] = signs_again(state, cfg)
            released, violations = live_memo[key]
            if not released and "signs again after a restart" not in found:
                found["signs again after a restart"] = (
                    "no start and call releases a signature from here",
                    trace_to(fingerprint, "(a start and a call: nothing released)") if want_trace else None,
                )
            for prop, (message, steps) in violations.items():
                if prop not in found:
                    found[prop] = (
                        message,
                        trace_to(fingerprint, steps[0]) + steps[1:] if want_trace else None,
                    )
        if (limit and len(parents) > limit) or (stop_on is not None and stop_on in found):
            break
        if progress and len(parents) >= progress[0]:
            print(
                f"  {len(parents)} states, {len(queue)} queued, {time.monotonic() - began:.0f} s",
                file=sys.stderr,
            )
            progress[0] += 1_000_000
    return {
        "states": len(parents),
        "transitions": transitions,
        "stopped states": down_states,
        "liveness checks": len(live_memo),
        "seconds": time.monotonic() - began,
        "found": found,
        "complete": not queue,
        "stopped at the violation": stop_on is not None and stop_on in found,
    }


def config_from(args, mutation):
    return Config(
        calls=args.calls,
        concurrent=args.concurrent,
        messages=args.messages,
        crashes=args.crashes,
        imports=args.imports,
        copies=args.copies,
        restores=args.restores,
        faults=args.faults,
        per_write=args.per_write,
        remembered=args.remembered,
        limit=args.leaves + FIRST_LEAF,
        mutation=mutation,
    )


def report(name, expected, result, trace):
    found = result["found"]
    ok = (expected is None and not found) or (expected is not None and expected in found)
    status = "as expected" if ok else "UNEXPECTED"
    if result["stopped at the violation"]:
        status += ", stopped there"
    elif not result["complete"]:
        status += " (stopped at the state limit)"
    violated = ", ".join(sorted(found)) or "none"
    print(
        f"{name}: {result['states']} states, {result['transitions']} transitions, "
        f"{result['liveness checks']} restarts checked, {result['seconds']:.1f} s; "
        f"violated: {violated}; {status}"
    )
    for prop in PROPERTIES:
        if prop in found:
            message, steps = found[prop]
            print(f"  {prop}: {message}")
            if trace and steps:
                for i, step in enumerate(steps, 1):
                    print(f"    {i:2}. {step}")
    return ok


def main():
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--mutation", choices=sorted(MUTATIONS), help="check one mutation of the code")
    parser.add_argument("--all", action="store_true", help="check the code and every mutation")
    parser.add_argument("--trace", action="store_true", help="print the steps to each violation")
    parser.add_argument("--calls", type=int, default=3)
    parser.add_argument("--concurrent", type=int, default=2)
    parser.add_argument("--messages", type=int, default=1)
    parser.add_argument("--crashes", type=int, default=2)
    parser.add_argument("--imports", type=int, default=1)
    parser.add_argument("--copies", type=int, default=1)
    parser.add_argument("--restores", type=int, default=1)
    parser.add_argument("--faults", type=int, default=1)
    parser.add_argument("--per-write", type=int, default=2)
    parser.add_argument("--remembered", type=int, default=2)
    parser.add_argument("--leaves", type=int, default=64)
    parser.add_argument("--state-limit", type=int, default=0, help="stop after this many states")
    parser.add_argument("--progress", action="store_true", help="print the count every million states")
    parser.add_argument("--full", action="store_true", help="explore each mutation in full")
    parser.add_argument("--stop-on", choices=PROPERTIES, help="stop at the first violation of this property")
    args = parser.parse_args()

    runs = [(None, None)]
    if args.all:
        runs += [(name, expected) for name, (_, expected) in MUTATIONS.items()]
    elif args.mutation:
        runs = [(args.mutation, MUTATIONS[args.mutation][1])]
    ok = True
    for mutation, expected in runs:
        cfg = config_from(args, mutation)
        stop_on = args.stop_on or (expected if not args.full else None)
        result = explore(cfg, args.trace, args.state_limit, [1_000_000] if args.progress else None, stop_on)
        ok &= report(mutation or "the code", expected, result, args.trace)
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
