"""check.py <FunsExternal_Template.lean> <FunsExternal.lean> <out.lean>
Writes one `example` per model: the model has the type that the template declares. A model that repeats its
signature could otherwise drift from the code without an error."""
import re, sys
template, filled, out = (open(p).read() if i < 2 else p for i, p in enumerate(sys.argv[1:4]))
models = set(re.findall(r'(?m)^(?:noncomputable )?def (\S+)', filled))
head = template[:template.index('/-- [')]
head = head.replace('.TypesExternal', '.FunsExternal') if 'FunsExternal' not in head else head
head = re.sub(r'(?m)^(public )?import (\S+)\.Types\s*$', r'\g<0>\npublic import \2.FunsExternal', head)
lines, checked = [], set()
template = re.sub(r"(?<![\w.])core\.iter\.traits\.exact_size\.ExactSizeIterator (?=\w)", "lean_entry.core.iter.traits.exact_size.ExactSizeIterator ", template)
for m in re.finditer(r'(?m)^(?:@\[[^\n]*\] )?axiom (\S+)((?:[^\n]|\n(?!\n))*)', template):
    name, rest = m[1], m[2]
    if name not in models: continue
    checked.add(name)
    # the colon that ends the binders is the first one outside brackets
    depth, i = 0, 0
    while i < len(rest):
        c = rest[i]
        if c in '({[⦃': depth += 1
        elif c in ')}]⦄': depth -= 1
        elif c == ':' and depth == 0: break
        i += 1
    binders, ty = rest[:i].strip(), rest[i+1:].strip()
    lines.append(f"noncomputable example : {'∀ ' + binders + ', ' if binders else ''}{ty} :=\n  @{name}\n")
end = re.search(r'(?m)^end \S+\s*$', template)
open(out, 'w').write(head + '\n'.join(lines) + '\n' + (end[0] if end else ''))
print(len(lines), 'models checked')
missed = [n for n in models if n not in checked and re.search(rf'(?m)axiom {re.escape(n)}(?!\S)', template)]
if missed: sys.exit('Not checked: ' + ', '.join(missed))
