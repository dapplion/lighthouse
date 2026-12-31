#!/usr/bin/env bash
# Build EthLib as a Python package, at the commit that the proof uses.
# DIR: an empty directory for the checkout and the Python environment. It needs elan and uv.
set -euo pipefail
: "${DIR:?}"
here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
commit=$(python3 -I -c 'import json, sys
print(next(p["rev"] for p in json.load(open(sys.argv[1]))["packages"] if p["name"] == "EthLib"))' "$here/../lean/lake-manifest.json")
git clone -q https://github.com/ethereum/EthLib "$DIR/EthLib"
cd "$DIR/EthLib"
git checkout -q "$commit"
lake exe cache get
lake build Exports
# The version of Python that uv brings has the headers of C.
uv venv -q --python-preference only-managed --python 3.12 "$DIR/venv"
ETHLIB_SKIP_LAKE=1 uv pip install -q --python "$DIR/venv/bin/python" . cramjam==2.15.1 pyyaml==6.0.5
