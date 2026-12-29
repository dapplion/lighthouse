"""changed.py <base commit>
Says `true` if the commits after the base change something that the proof depends on: a file of a workspace crate that
`lean_entry` or `lean_fuzz` uses, one of these crates' external dependencies in Cargo.lock, the toolchain or the workflow.
With no readable base it says `true`, so that the proof runs."""
import json, os, subprocess, sys, tomllib

ROOTS = ("lean_entry", "lean_fuzz")
FILES = (".github/workflows/state-transition-proof.yml", "Cargo.toml", "rust-toolchain.toml", ".cargo/")


def run(*command):
    return subprocess.run(command, check=True, capture_output=True, text=True).stdout


def main(base):
    try:
        old = tomllib.loads(run("git", "show", f"{base}:Cargo.lock"))
        files = run("git", "diff", "--name-only", base, "HEAD").splitlines()
    except subprocess.CalledProcessError:
        return "the base commit cannot be read"
    metadata = json.loads(run("cargo", "metadata", "--format-version", "1", "--locked"))
    packages = {p["id"]: p for p in metadata["packages"]}
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    waiting = [i for i, p in packages.items() if p["name"] in ROOTS]
    assert len(waiting) == len(ROOTS), "a crate of the proof is not in the workspace"
    used = set()
    while waiting:
        package = waiting.pop()
        if package not in used:
            used.add(package)
            # Not the dependencies of tests.
            waiting += [d["pkg"] for d in nodes[package]["deps"] if any(k["kind"] != "dev" for k in d["dep_kinds"])]
    root = metadata["workspace_root"]
    local = [os.path.relpath(os.path.dirname(packages[i]["manifest_path"]), root) + "/" for i in used if packages[i]["source"] is None]
    for file in files:
        if file.startswith((*local, *FILES)):
            return file
    known = {(p["name"], p["version"], p.get("source")) for p in old["package"]}
    for i in used:
        package = packages[i]
        if package["source"] and not any((package["name"], package["version"]) == k[:2] for k in known):
            return f"{package['name']} {package['version']}"
        # The commit of a git dependency is a part of its source in Cargo.lock and of its id here.
        if package["source"] and package["source"].startswith("git+") and (package["name"], package["version"], package["source"]) not in known:
            return f"{package['name']} {package['source']}"


why = main(sys.argv[1])
print(why or "nothing that the proof depends on", file=sys.stderr)
print("true" if why else "false")
