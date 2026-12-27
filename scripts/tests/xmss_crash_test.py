#!/usr/bin/env python3
"""Crash the XMSS signing path at random, and check that no leaf was handed out twice.

A leaf signs once: a root that is signed again gets a new leaf. So one leaf of a key in two released
signatures is a violation, whatever they sign.

Build the worker, the ignored test `xmss_evidence::crash_worker::xmss_crash_worker`:

    cargo test --release -p lighthouse_validator_store --lib --no-run

`kill` runs it over and over on one database, and ends each run with SIGKILL at a random time:

    python3 scripts/tests/xmss_crash_test.py kill <test binary> <empty dir> --runs 300 --seed 1

`power` runs it once with its database on ext4 over a dm-log-writes device, then rebuilds the disk
as a power cut at each flush would leave it, and checks that the database there never hands out a
leaf whose signature was released before. It needs root, the dm-log-writes module and `replay-log`
(https://github.com/josefbacik/log-writes) on the PATH:

    python3 scripts/tests/xmss_crash_test.py power <test binary> <empty dir> --seconds 30

Both must report violations for a build that is broken on purpose: one that does not write its
reservations (`kill`), or whose database runs with `synchronous=OFF` (`power`, with
`--first-binary`). That is how to know that they can see one.
"""

import argparse
import contextlib
import os
import random
import shutil
import signal
import sqlite3
import subprocess
import sys
import time

WORKER = "xmss_evidence::crash_worker::xmss_crash_worker"
FS_BYTES = 16 << 20
RAW_BYTES = 4 << 20
SECTOR = 512


def start_worker(args, env):
    command = [args.binary, "--ignored", "--exact", WORKER]
    env = dict(os.environ, XMSS_CRASH_DIR=args.dir, **env)
    with open(os.path.join(args.dir, "worker.err"), "ab") as err:
        return subprocess.Popen(command, env=env, stdout=err, stderr=err)


def wait_until_it_signs(args, proc):
    """The first run on an empty directory makes the keys, which takes longer than a run may last."""
    deadline = time.monotonic() + 300
    log = os.path.join(args.dir, "released.log")
    while not os.path.exists(log) and proc.poll() is None and time.monotonic() < deadline:
        time.sleep(0.1)


def kill_after(proc, seconds):
    """Whether the worker still ran: it stops by itself only on a failed check."""
    try:
        proc.wait(timeout=seconds)
        return False
    except subprocess.TimeoutExpired:
        proc.send_signal(signal.SIGKILL)
        proc.wait()
        return True


def kill(args):
    seed = random.randrange(1 << 32) if args.seed is None else args.seed
    rng = random.Random(seed)
    log = os.path.join(args.dir, "released.log")
    first = start_worker(args, {})
    wait_until_it_signs(args, first)
    kill_after(first, 0)
    released_in = {}
    last_leaf = {}
    roots = set()
    killed = runs_that_released = lines = roots_again = 0
    violations = []
    for run in range(args.runs):
        killed += kill_after(start_worker(args, {}), rng.uniform(args.min_s, args.max_s))
        released = open(log).read().splitlines() if os.path.exists(log) else []
        runs_that_released += len(released) > lines
        for line in released[lines:]:
            key, leaf, root = line.split()
            leaf = int(leaf)
            if (key, leaf) in released_in:
                violations.append((key, leaf, *released_in[key, leaf], root, run))
            else:
                released_in[key, leaf] = (root, run)
            last_leaf[key] = max(last_leaf.get(key, 0), leaf)
            roots_again += (key, root) in roots
            roots.add((key, root))
        lines = len(released)
    # Leaves start at 1. A leaf that is missing was reserved, and its signature not released.
    unreleased = sum(last_leaf.values()) - len(released_in)
    print(f"seed: {seed}, runs: {args.runs}, killed: {killed}, that released signatures: {runs_that_released}")
    print(f"signatures: {lines}, leaves: {len(released_in)}, a root again with the same key: {roots_again}")
    print(f"leaves spent without a released signature: {unreleased}")
    print(f"violations between two runs: {sum(v[3] != v[5] for v in violations)}")
    return killed == args.runs and runs_that_released > args.runs / 2, violations


def run(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout.strip()


def power(args):
    path = lambda name: os.path.join(args.dir, name)
    name = f"xmss-crash-{os.getpid()}"
    logged, fs, raw = (f"/dev/mapper/{name}{suffix}" for suffix in ("", "-fs", "-raw"))
    mount, snapshot_mount = path("mnt"), path("snapshot_mnt")
    for directory in (mount, snapshot_mount):
        os.makedirs(directory, exist_ok=True)
    for image, size in (("data", FS_BYTES + RAW_BYTES), ("replay", FS_BYTES + RAW_BYTES), ("log", 8 << 30)):
        run("truncate", "-s", str(size), path(image))
    loops = {image: run("losetup", "-f", "--show", path(image)) for image in ("data", "replay", "log")}
    fs_sectors, raw_sectors = FS_BYTES // SECTOR, RAW_BYTES // SECTOR
    checks = path("checks.log")
    try:
        try:
            table = f"0 {fs_sectors + raw_sectors} log-writes {loops['data']} {loops['log']}"
            run("dmsetup", "create", name, "--table", table)
            run("dmsetup", "create", f"{name}-fs", "--table", f"0 {fs_sectors} linear {logged} 0")
            run("dmsetup", "create", f"{name}-raw", "--table", f"0 {raw_sectors} linear {logged} {fs_sectors}")
            run("mkfs.ext4", "-q", fs)
            run("mount", fs, mount)
            env = {"XMSS_CRASH_DB_DIR": mount, "XMSS_CRASH_RAW_LOG": raw}
            if args.first_binary:
                # Start the database durably, then go on with the build under test.
                first = argparse.Namespace(binary=args.first_binary, dir=args.dir)
                worker = start_worker(first, env)
                wait_until_it_signs(args, worker)
                kill_after(worker, args.seconds)
                run("dd", "if=/dev/zero", f"of={raw}", "bs=1M", f"count={RAW_BYTES >> 20}", "oflag=sync")
            run("sync", "-f", mount)
            run("dmsetup", "message", name, "0", "mark", "start")
            worker = start_worker(args, env)
            wait_until_it_signs(args, worker)
            alive = kill_after(worker, args.seconds)
        finally:
            subprocess.run(["umount", mount])
            for device in (raw, fs, logged):
                subprocess.run(["dmsetup", "remove", "--retry", device])

        replay = ["replay-log", "--log", loops["log"], "--replay", loops["replay"]]
        run(*replay, "--end-mark", "start")
        check = f"{sys.executable} {os.path.abspath(__file__)} check {args.dir} {loops['replay']}"
        run(*replay, "--start-mark", "start", "--check", "flush", "--fsck", check)
    finally:
        for loop in loops.values():
            subprocess.run(["losetup", "-d", loop])
    results = [line.split(" ", 2) for line in open(checks).read().splitlines()]
    released = [int(count) for _, count, _ in results]
    print(f"states: {len(results)}, with released signatures: {sum(map(bool, released))}")
    print(f"signatures released in the last: {released[-1]}")
    return alive and released[-1] > 0, [line for line in results if line[0] == "bad"]


def check(args):
    """One state of the disk: appends "ok|bad <released> <what is wrong>" to checks.log."""
    snapshot, mount = os.path.join(args.dir, "snapshot"), os.path.join(args.dir, "snapshot_mnt")
    shutil.copyfile(args.device, snapshot)
    with open(snapshot, "rb") as f:
        f.seek(FS_BYTES)
        raw = f.read()
    sectors = (raw[i : i + SECTOR] for i in range(0, RAW_BYTES, SECTOR))
    released = [s.split(b"\n")[0].decode().split() for s in sectors if s[0]]
    os.truncate(snapshot, FS_BYTES)
    problems = []
    if len({(key, leaf) for key, leaf, _ in released}) != len(released):
        problems.append("a leaf was released twice")
    try:
        run("mount", "-o", "loop", snapshot, mount)
        try:
            with contextlib.closing(sqlite3.connect(os.path.join(mount, "slashing.sqlite"))) as db:
                counters = dict(db.execute("SELECT xmss_public_key, next_leaf FROM xmss_leaf_counters"))
        finally:
            run("umount", mount)
        keys = open(os.path.join(args.dir, "keys.txt")).read().split()
        for key, leaf, _ in released:
            if int(leaf) >= counters[bytes.fromhex(keys[int(key) - 1][2:])]:
                problems.append(f"leaf {leaf} of key {key} is free again")
    except (subprocess.CalledProcessError, sqlite3.Error, KeyError) as error:
        # Before the first release there is nothing to lose.
        if released:
            problems.append(f"database lost: {error!r}")
    with open(os.path.join(args.dir, "checks.log"), "a") as log:
        log.write(f"{'bad' if problems else 'ok'} {len(released)} {'; '.join(problems[:3])}\n")
    return True, []


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    modes = parser.add_subparsers(required=True)
    mode = modes.add_parser("kill")
    mode.set_defaults(mode=kill)
    mode.add_argument("binary")
    mode.add_argument("dir")
    mode.add_argument("--runs", type=int, default=300)
    mode.add_argument("--min-s", type=float, default=0.1)
    mode.add_argument("--max-s", type=float, default=1.5)
    mode.add_argument("--seed", type=int)
    mode = modes.add_parser("power")
    mode.set_defaults(mode=power)
    mode.add_argument("binary")
    mode.add_argument("dir")
    mode.add_argument("--seconds", type=float, default=30)
    mode.add_argument("--first-binary", help="a build that creates the database before the run")
    mode = modes.add_parser("check", help="used by power")
    mode.set_defaults(mode=check)
    mode.add_argument("dir")
    mode.add_argument("device")
    args = parser.parse_args()
    args.dir = os.path.abspath(args.dir)
    os.makedirs(args.dir, exist_ok=True)
    complete, violations = args.mode(args)
    if args.mode is not check:
        print(f"violations: {len(violations)}")
        if not complete:
            print("INCOMPLETE: a worker stopped by itself, or too few runs released a signature")
        for violation in violations[:10]:
            print("  ", violation)
    sys.exit(0 if complete and not violations else 1)


if __name__ == "__main__":
    main()
