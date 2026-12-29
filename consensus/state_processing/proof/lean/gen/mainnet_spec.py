"""Makes LeanLh/Refines/Final/MainnetSpec.lean from the output of the example `mainnet_spec` of the entry crate.

usage: cargo run --example mainnet_spec | python3 mainnet_spec.py SpecFits.lean Types.lean > MainnetSpec.lean
"""

import re
import sys


def parse(text):
    """The fields of the pretty printed `ChainSpec`: name -> number, list of numbers, None, or raw text."""
    fields = {}
    for match in re.finditer(r"^    (\w+): (.*?)(?=^    \w+: |^\})", text, re.S | re.M):
        name, raw = match.group(1), " ".join(match.group(2).split()).rstrip(",")
        number = re.fullmatch(r"(?:Some\( ?)?(?:Slot|Epoch)?\(?(\d+),?\)?,? ?\)?", raw)
        if raw == "None":
            fields[name] = None
        elif number:
            fields[name] = int(number.group(1))
        elif re.fullmatch(r"\[[\d, ]*\]", raw):
            fields[name] = [int(x) for x in re.findall(r"\d+", raw)]
        else:
            fields[name] = raw
    return fields


def main():
    fits, types = (open(path).read() for path in sys.argv[1:3])
    fields = parse(sys.stdin.read())
    body = fits[fits.index("structure SpecFits") :]
    used = sorted(set(re.findall(r"\bspec\.(\w+)", body)))
    record = types[types.index("structure types.core.chain_spec.ChainSpec ") :]
    lines = []
    for name in used:
        kind = re.search(rf"^  {name} : (.*?) *$", record, re.M).group(1)
        value = fields[name]
        if name == "blob_schedule":
            entries = re.findall(r"epoch: Epoch\((\d+)\), max_blobs_per_block: (\d+)", value)
            rows = ", ".join(f"⟨{e}#u64, {m}#u64⟩" for e, m in entries)
            text = f"{{ rest.blob_schedule with schedule := .from [{rows}] (by scalar_tac) }}"
        elif kind.startswith("Option"):
            text = "none" if value is None else f"some {value}#u64"
        elif kind.startswith("Array Std.U8"):
            text = f"Array.make {len(value)}#usize [" + ", ".join(f"{x}#u8" for x in value) + "]"
        else:
            suffix = {"Std.U64": "u64", "Std.U32": "u32", "Std.U8": "u8", "Std.Usize": "usize"}.get(kind, "u64")
            text = f"{value}#{suffix}"
        lines.append(f"  {name} := {text}")
    print(HEAD + "\n".join(lines) + TAIL.replace("GLOAS", str(fields["gloas_fork_epoch"])))


HEAD = """module

public import LeanLh.Refines.SpecFits
public import LeanLh.Refines.Final.Mainnet

/-!
# `ChainSpec::mainnet()` has the constants of the spec

`gen/mainnet_spec.py` made this file from the output of Lighthouse: see the example `mainnet_spec` of the entry crate.
It has each constant that the proof reads. The others, such as those of the network, are in `rest`.
-/

@[expose] public section

namespace LeanLh.Refines

open Aeneas Aeneas.Std Result
open EthLib EthLib.Base EthLib.Consensus
open LeanLh.StateAbs lean_entry

/-- `ChainSpec::mainnet()`, with any value in the fields that the state transition does not read. -/
def mainnetSpec (rest : types.core.chain_spec.ChainSpec) : types.core.chain_spec.ChainSpec := { rest with
"""

TAIL = """ }

/-- This version of Lighthouse has a date for Gloas on mainnet, and the version of EthLib does not. -/
theorem specFits_mainnet (rest : types.core.chain_spec.ChainSpec) :
    SpecFits (mainnetSpec rest) (mainnetWithGloas GLOAS) := by
  constructor <;> first
    | rfl
    | (dsimp only [mainnetSpec]; decide)

end LeanLh.Refines"""

if __name__ == "__main__":
    main()
