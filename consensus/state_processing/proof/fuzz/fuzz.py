#!/usr/bin/env python3
"""Differential test: the real Lighthouse code against EthLib, on the same bytes.

The proof says that the translated code and EthLib agree. This test runs what the proof trusts: the translator, the models of
the libraries, and the reading of a state. `lean_fuzz` is the Rust side. EthLib runs as compiled Lean through its Python package.

  fuzz.py VECTORS                     the official blocks, not changed
  fuzz.py VECTORS --seeds 0 1000      1000 random cases that start from the official states
"""
import argparse, collections, glob, hashlib, json, multiprocessing, os, random, struct, subprocess, sys, time

import cramjam, yaml
from ethlib import consensus

FAR = 2**64 - 1
EPOCH = 32
MAINNET_GLOAS = 505600
SUITES = ("sanity/blocks", "random/random", "finality/finality", "transition/core")
NAMES = {"fulu": "fusaka", "gloas": "glamsterdam"}
ARGS = None
RUST = None
BASES = []


def snappy(path):
    with open(path, "rb") as f:
        return bytes(cramjam.snappy.decompress_raw(f.read()))


def slot_of(state):
    # genesis_time (8 bytes), genesis_validators_root (32 bytes), slot.
    return int.from_bytes(state[40:48], "little")


def block_slot(block):
    # A signed block: the offset of the message (4 bytes), the signature (96 bytes), the message, which starts with the slot.
    return int.from_bytes(block[100:108], "little")


def cases(root):
    """(name, epoch of Gloas, first state, blocks, last state or None)"""
    for fork in NAMES:
        for suite in SUITES:
            for path in sorted(glob.glob(f"{root}/tests/mainnet/{fork}/{suite}/pyspec_tests/*")):
                with open(path + "/meta.yaml") as f:
                    meta = yaml.safe_load(f)
                if suite == "transition/core":
                    if fork != "gloas":
                        continue  # The state is of Electra.
                    gloas = meta["fork_epoch"]
                else:
                    gloas = 0 if fork == "gloas" else FAR
                blocks = [snappy(f"{path}/blocks_{i}.ssz_snappy") for i in range(meta["blocks_count"])]
                post = path + "/post.ssz_snappy"
                name = f"{fork}/{suite}/{os.path.basename(path)}"
                yield name, gloas, snappy(path + "/pre.ssz_snappy"), blocks, snappy(post) if os.path.exists(post) else None


def ethlib(gloas, pre, block):
    """`gloas` is the epoch of Gloas. The other forks are at epoch 0, or at their epochs of mainnet."""
    config = {} if gloas == MAINNET_GLOAS else {
        f"{f}_FORK_EPOCH": 0 for f in ("ALTAIR", "BELLATRIX", "CAPELLA", "DENEB", "ELECTRA", "FULU")}
    if config:
        # Its entries must not be before Gloas. The state transition does not read it.
        config["GAS_LIMIT_SCHEDULE"] = []
    config["GLOAS_FORK_EPOCH"] = gloas
    fork = lambda slot: NAMES["gloas" if slot // EPOCH >= gloas else "fulu"]
    try:
        post = consensus.state_transition_across(
            "mainnet", fork(slot_of(pre)), pre, fork(block_slot(block)), block, True, config)
        return True, post, ""
    except consensus.TransitionError as error:
        return False, b"", str(error)


def rust(gloas, pre, block, seed=None, mainnet=False):
    global RUST
    if RUST is None:
        RUST = subprocess.Popen([ARGS.bin], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    head = json.dumps({"gloas": gloas, "pre": len(pre), "block": len(block), "seed": seed, "mainnet": mainnet}).encode()
    try:
        RUST.stdin.write(struct.pack("<I", len(head)) + head + pre + block)
        RUST.stdin.flush()
        size, = struct.unpack("<I", RUST.stdout.read(4))
        answer = json.loads(RUST.stdout.read(size))
        pre, block = RUST.stdout.read(answer["pre"]), RUST.stdout.read(answer["block"])
        for run in answer["runs"]:
            run["state"] = RUST.stdout.read(run["post"])
    except (struct.error, BrokenPipeError):
        RUST = None
        raise RuntimeError("the Rust process died")
    return answer, pre, block


def short(text):
    """The kind of an error, with no numbers and no roots."""
    text = "".join(" " if c in "(){}[],:\"" else c for c in text)
    return " ".join(w for w in text.split() if not any(c.isdigit() for c in w))[:90]


def compare(name, gloas, pre, block, seed=None, mainnet=False):
    start = time.time()
    answer, pre, block = rust(gloas, pre, block, seed, mainnet)
    if answer["mainnet"]:
        gloas = MAINNET_GLOAS
    middle = time.time()
    ok, post, error = ethlib(gloas, pre, block)
    result = {"name": name, "seed": seed, "log": answer["log"], "ok": ok, "ethlib": error, "post": post, "bad": None, "broken": answer["broken"]}
    result["seconds"] = middle - start, time.time() - middle
    result["rust"] = [r.get("error") or r.get("decode") or ("panic" if r.get("panic") else "") for r in answer["runs"]]
    undecoded = "input rejected" in error or "no fork named" in error
    if undecoded or "decode" in answer["runs"][0]:
        result["bad"] = None if undecoded and "decode" in answer["runs"][0] else "decoding"
        result["undecoded"] = True
    # Two rejections can hide a difference: one side can reject what the other side has passed.
    first = result["rust"][0]
    if not ok and not answer["runs"][0]["ok"]:
        if ("wrongStateRoot" in error) != (first == "state root mismatch"):
            result["bad"] = "only one side reaches the state root"
        if first.startswith(("advance:", "caches:", "slashings cache:")) and "invalidBlockSignature" in error:
            result["bad"] = "only EthLib reaches the block"
    if "DepositsEnded" in answer["broken"] and not ok and not answer["runs"][0]["ok"]:
        # The theorem says nothing about a state without this condition.
        result["bad"], result["known"] = None, True
    for route, run in zip(("plain", "import"), answer["runs"]):
        if run.get("panic"):
            result["bad"] = f"{route}: panic"
        elif run["ok"] != ok:
            result["bad"] = f"{route}: Lighthouse {'accepts' if run['ok'] else 'rejects'}, EthLib does not agree"
        elif ok and run["state"] != post:
            result["bad"] = f"{route}: other state after the block"
    if result["bad"]:
        result["bad"] = ("OUTSIDE" if answer["broken"] else "INSIDE") + " the theorem. " + result["bad"]
        where = f"{ARGS.out}/{hashlib.sha256(pre + block).hexdigest()[:12]}"
        os.makedirs(where, exist_ok=True)
        files = {"pre.ssz": pre, "block.ssz": block, "ethlib.ssz": post}
        files |= {f"rust{i}.ssz": r["state"] for i, r in enumerate(answer["runs"])}
        for file, data in files.items():
            with open(f"{where}/{file}", "wb") as f:
                f.write(data)
        with open(where + "/case.json", "w") as f:
            json.dump({k: v for k, v in result.items() if k != "post"} | {"gloas": gloas}, f, indent=1)
        result["bad"] += f" ({where})"
    return result


def official(case):
    name, gloas, state, blocks, last = case
    results = []
    for i, block in enumerate(blocks):
        result = compare(f"{name} block {i}", gloas, state, block)
        results.append(result)
        if not result["ok"]:
            break
        state = result["post"]
    if results and not results[-1]["bad"] and (results[-1]["ok"] and state) != (last or False):
        results[-1]["bad"] = "not the result of the official test"
    return [{k: v for k, v in r.items() if k != "post"} for r in results]


def changed(seed):
    rng = random.Random(seed)
    name, gloas, state, blocks, _ = BASES[rng.randrange(len(BASES))]
    # Start from the state before one of the blocks.
    block = blocks[0]
    for i in range(rng.randrange(min(len(blocks), 4))):
        ok, post, _ = ethlib(gloas, state, blocks[i])
        if not ok:
            break
        state, block = post, blocks[min(i + 1, len(blocks) - 1)]
    mainnet = gloas in (0, FAR) and rng.random() < 0.8
    if not mainnet and gloas == FAR and rng.random() < 0.25:
        # Change to Gloas in the next epochs.
        gloas = slot_of(state) // EPOCH + rng.randrange(1, 3)
    result = compare(name, gloas, state, block, rng.getrandbits(63), mainnet)
    result["seed"] = seed
    return [{k: v for k, v in result.items() if k != "post"}]


def pin():
    """One core for each worker: a case runs on one thread at a time, and more threads only disturb the other workers."""
    os.sched_setaffinity(0, {multiprocessing.current_process()._identity[0] % os.cpu_count()})


def guarded(job):
    run, value = job
    try:
        return run(value)
    except Exception as error:  # A failure of the test itself. It must not look like an equal result.
        name = value[0] if run is official else f"seed {value}"
        return [{"name": name, "seed": None, "log": [], "ok": False, "ethlib": "", "rust": [], "bad": f"test failed: {error!r}"}]


def main():
    global ARGS, BASES
    parser = argparse.ArgumentParser()
    parser.add_argument("vectors")
    parser.add_argument("--bin", required=True)
    parser.add_argument("--out", required=True, help="where to write the cases that differ")
    parser.add_argument("--seeds", nargs=2, type=int, metavar=("FIRST", "COUNT"))
    parser.add_argument("--workers", type=int, default=8)
    parser.add_argument("--seconds", type=float, default=FAR, help="stop after this time and say how much was done")
    parser.add_argument("--part", nargs=2, type=int, default=(0, 1), metavar=("I", "N"), help="only each N-th official case")
    parser.add_argument("--stop", action="store_true", help="stop at the first difference that the theorem excludes")
    parser.add_argument("--show", action="store_true", help="print each case")
    ARGS = parser.parse_args()
    BASES = [c for c in cases(ARGS.vectors) if c[3]]
    if ARGS.seeds:
        jobs = [(changed, s) for s in range(ARGS.seeds[0], sum(ARGS.seeds))]
    else:
        jobs = [(official, c) for c in sorted(BASES, key=lambda c: -len(c[3]))[ARGS.part[0]::ARGS.part[1]]]
    start, count, bad, kinds, undecoded = time.time(), collections.Counter(), 0, collections.Counter(), 0
    done, known, seconds = 0, 0, [0.0, 0.0]
    inside, conditions, outside, unchanged = collections.Counter(), collections.Counter(), 0, 0
    with multiprocessing.get_context("fork").Pool(ARGS.workers, pin) as pool:
        for results in pool.imap_unordered(guarded, jobs):
            done += 1
            for r in results:
                seconds = [a + b for a, b in zip(seconds, r.get("seconds", (0, 0)))]
                count["accepted" if r["ok"] else "rejected"] += 1
                undecoded += bool(r.get("undecoded"))
                known += bool(r.get("known"))
                if not r["ok"]:
                    kinds[f"{short(r['ethlib'])}  |  {short((r['rust'] or [''])[0])}"] += 1
                inside["accepted" if r["ok"] else "rejected"] += not r.get("broken")
                conditions.update(r.get("broken", []))
                unchanged += any(line.startswith("not changed") for line in r["log"])
                if r["bad"]:
                    bad += 1
                    outside += r["bad"].startswith("OUTSIDE")
                if r["bad"] or ARGS.show:
                    print(r["bad"] or "same", "|", r.get("broken"), "|", r["name"], "| seed", r["seed"], "| EthLib:", r["ethlib"][:150], "| Rust:", [x[:150] for x in r["rust"]])
                    for line in r["log"]:
                        print("     ", line)
            sys.stdout.flush()
            if time.time() - start > ARGS.seconds or (ARGS.stop and bad > outside):
                break
    print(f"\n{sum(count.values())} blocks in {time.time() - start:.0f} s: {dict(count)}, not decoded {undecoded}, without `DepositsEnded` {known}, DIFFERENT {bad}, and {outside} of these outside of the theorem")
    print(f"  states with all the conditions of the theorem: {dict(inside)}; conditions missing: {dict(conditions.most_common())}")
    print(f"  {done} of {len(jobs)} cases done, {unchanged} of them not changed. Rust {seconds[0]:.0f} s, EthLib {seconds[1]:.0f} s")
    for kind, n in kinds.most_common():
        print(f"  {n:5}  {kind}")
    sys.exit(bad > outside)


if __name__ == "__main__":
    main()
