"""followed.py [--write]
The import theorems follow some functions of `beacon_chain` by hand, because that crate is not translated. This compares the
text of each one with its hash in followed.txt. After a change, read the function again, correct `Bulk/ImportDefs.lean` or
`entry/src/lib.rs`, and run it with `--write`."""
import hashlib, pathlib, re, sys

here = pathlib.Path(__file__).parent
root = here.parents[4]


def text(file, name):
    """The function with this name, from its line with `fn` to the closing brace. The code is formatted by rustfmt.

    `Type::name` is the first one after the start of an `impl` of the type."""
    source = (root / file).read_text()
    owner, _, function = name.rpartition("::")
    if owner:
        source = source[re.search(rf"^impl\b[^{{]*?\b{owner}<", source, re.M).start():]
    found = list(re.finditer(rf"^( *)(?:pub(?:\([a-z]+\))? )?(?:async )?fn {function}\b.*?^\1}}$", source, re.M | re.S))
    if not found or (len(found) > 1 and not owner):
        sys.exit(f"{file} has {len(found)} functions with the name {name}")
    return found[0][0]


lines = [line.split() for line in (here / "followed.txt").read_text().splitlines()]
new = [(file, name, hashlib.sha256(text(file, name).encode()).hexdigest()) for file, name, *_ in lines]
if "--write" in sys.argv:
    (here / "followed.txt").write_text("".join(" ".join(line) + "\n" for line in new))
changed = [name for (_, name, now), old in zip(new, lines) if old[2:] != [now]]
if changed and "--write" not in sys.argv:
    sys.exit("The proof follows these functions by hand, and they changed: " + ", ".join(changed))
print(f"{len(new)} functions are as the proof follows them")
