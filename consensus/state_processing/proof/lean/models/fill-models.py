"""Replace each axiom of an Aeneas *External_Template.lean file by its model, or by an `opaque`.

Usage: fill-models.py <models.lean> <template> <output> [<import>]...
`U[N]` in the name of a model stands for `U1`, `U2`, ..; `[N]` and `N` become the size.
`U[A]_U[B]` stands for the pairs `U1_U0`, `U2_U1`, ..; `A` and `B` become the two numbers.
Blocks named `Model.*`, or missing from the Aeneas library, are helpers, placed before every other block.
A model `def name := body` takes its signature from the template.
Fails if a model names an item that the template does not declare.
"""
import re
import sys

models_path, template, output, *imports = sys.argv[1:]
DECL = re.compile(r"(?m)^(?:@\[[^\n]*\]\s*)?(?:noncomputable\s+)?(?:def|structure|abbrev|inductive|opaque)\s+(\S+)")
helpers, models, generic = [], {}, {}
START = r"(?m)^(?=open Classical in\n/--)|(?<!open Classical in\n)^(?=/--)"
for block in re.split(START, open(models_path).read()):
    m = DECL.search(block)
    if not m:
        continue
    block = block.rstrip() + "\n\n"
    if m[1].startswith("Model.") or "Missing from the Aeneas library" in block:
        helpers.append(block)
    elif "[" in m[1]:
        generic[m[1]] = block
    else:
        models[m[1]] = block
used, opaque, out, filled = set(), [], [], {}
text = open(template).read()
for block in re.split(r"(?m)^(?=/--)", text):
    m = re.search(r"(?ms)^(?:@\[[^\n]*\]\s*)?axiom\s+(\S+)(.*?)(?=\n\n|\Z)", block)
    if not m:
        out.append(block)
        continue
    name = m[1]
    pair = re.search(r"\bU(\d+)_U(\d+)$", name)
    sizes = dict(zip("AB", pair.groups())) if pair else {"N": n for n in re.findall(r"\.U(\d+)\b", name)}
    base = name[: pair.start()] + "U[A]_U[B]" if pair else re.sub(r"(?<=[.q])U\d+\b", "U[N]", name)
    if name in models:
        used.add(name)
        model = models[name]
    elif base in generic:
        used.add(base)
        doc, model = generic[base].split("-/", 1)
        for var, size in sizes.items():
            doc = doc.replace(f"`{var}`", f"`{size}`")
            model = re.sub(rf"\b{var}\b", size, model.replace(f"[{var}]", size))
        model = doc + "-/" + model
    else:
        opaque.append(name)
        model = re.sub(r"(?m)^((?:@\[[^\n]*\]\s*)?)axiom", r"\1opaque", block)
        out.append(model)
        continue
    model = re.sub(rf"(?m)^((?:noncomputable )?def {re.escape(name)})\s*:=", lambda d: d[1] + m[2] + " :=", model)
    tail = re.search(r"(?ms)^(end|namespace) \S+.*\Z", block)
    filled[name] = len(out)
    out.append(model + (tail[0] if tail else ""))
# A model can use another one that the template declares later: put that one first.
order, placed = [], set()
def place(i):
    if i in placed:
        return
    placed.add(i)
    for name in re.findall(r"[\w.]+", re.sub(r"(?s)/--.*?-/|@\[.*?\n", "", out[i])):
        if name in filled and filled[name] != i:
            place(filled[name])
    order.append(out[i])
for i in range(len(out)):
    place(i)
text = "".join(order).replace("-- This is a template file", "-- Generated from a template file")
# Aeneas has a trait with this name too.
text = re.sub(r"(?<![\w.])core\.iter\.traits\.exact_size\.ExactSizeIterator (?=\w)", "lean_entry.core.iter.traits.exact_size.ExactSizeIterator ", text)
for name in imports:
    text = text.replace("public import Aeneas\n", f"public import Aeneas\npublic import {name}\n", 1)
first = text.index("\n/--")
text = text[:first] + "\nset_option synthInstance.maxSize 1024\nset_option synthInstance.maxHeartbeats 200000\nuniverse u v w x y z\n\n" + "".join(helpers).rstrip() + "\n" + text[first:]
open(output, "w").write(text)
unused = sorted((models.keys() | generic.keys()) - used)
print(f"{len(used)} models, {len(opaque)} opaque: " + ", ".join(opaque))
if unused:
    sys.exit("models for undeclared items: " + ", ".join(unused))
