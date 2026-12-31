#!/usr/bin/env bash
# Translate the Lighthouse functions under proof to Lean with Charon and Aeneas, into LeanLh/Extracted.
# AENEAS_DIR: Aeneas checkout at the pin in lake-manifest.json, with patches/ applied to it and to its charon/.
# OUT: a directory for the output of the tools.
set -euo pipefail
: "${AENEAS_DIR:?}" "${OUT:?}"
lean_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
extracted=$lean_dir/LeanLh/Extracted
args=()
add() { while read -r p; do args+=("$1" "$p"); done < <(grep -vE '^(#|$)' "$2"); }
cd "$lean_dir"
add --start-from start-from.txt
add --include include.txt
add --opaque opaque.txt
add --exclude exclude.txt
mkdir -p "$OUT"
cd "$lean_dir/../entry"
# Generic items applied to these types are specialized: the proofs are for the mainnet preset.
export CHARON_SPECIALIZE=types::core::eth_spec::MainnetEthSpec,typenum::uint::UInt,typenum::uint::UTerm,typenum::bit::B0,typenum::bit::B1
export CHARON_SPECIALIZE_EARLY=types::core::eth_spec::MainnetEthSpec,types::execution::payload::FullPayload
# Milhouse's mutable views are borrows of the list or of the element that they point to.
export CHARON_BORROWED_VIEWS=milhouse::cow::Cow,milhouse::any_list::AnyListMut,milhouse::any_list::AnyListIterCow
# Nothing reads the trait clauses of these opaque crates.
export CHARON_REMOVE_CLAUSES=milhouse,ssz,ssz_types,integer_sqrt,rpds,archery
# Metrics and logs have no effect on the state.
export CHARON_SKIP_CALLS=metrics,tracing,tracing_core
# The macros `map_foo_ref!` call a closure through a function pointer.
export CHARON_INLINE_FN_POINTERS=1
# An iterator only overrides the provided methods to be faster, so we use their default versions.
export CHARON_DEFAULT_METHODS=core::iter::traits::iterator::Iterator
# Without the spans of `#[instrument]`, whose code uses `dyn` traits. Cargo writes the patch to
# Cargo.lock, so put that back.
lock=$(git rev-parse --show-toplevel)/Cargo.lock
cp "$lock" "$OUT/Cargo.lock"
trap 'cp "$OUT/Cargo.lock" "$lock"' EXIT
CARGO_PROFILE_DEV_DEBUG_ASSERTIONS=false CARGO_PROFILE_DEV_OVERFLOW_CHECKS=true \
  "$AENEAS_DIR/charon/bin/charon" cargo --preset aeneas --monomorphize-mut=except-types \
  "${args[@]}" --dest-file "$OUT/lighthouse.llbc" -- \
  --config "patch.crates-io.tracing-attributes.path='$lean_dir/no-instrument'"
# With the default minor heap, the domains of OCaml spend most of the time to wait for each other.
OCAMLRUNPARAM=${OCAMLRUNPARAM:-b,s=16M} "$AENEAS_DIR/bin/aeneas" -no-progress-bar -erase-shared-borrows \
  -strict-joins -filter-trait-methods -backend lean -split-files -subdir LeanLh/Extracted \
  -dest "$OUT/lean" "$OUT/lighthouse.llbc"
new=$OUT/lean/LeanLh/Extracted
python3 -I "$lean_dir/gen/names.py" "$new"
# Aeneas can leave a function out without an error.
grep -vE '^(#|$)' "$lean_dir/start-from.txt" | while read -r path; do
  name=${path##*::}
  grep -qE "(^|[ .])$name\$" "$new/Funs.lean" || { echo "Missing from Funs.lean: $path" >&2; exit 1; }
done
cp "$new/Types.lean" "$new/Funs.lean" "$extracted/"
# Put the models in the templates of the opaque types and functions, then check their types.
models=$lean_dir/models
python3 -I "$models/fill-models.py" "$models/types.lean" "$new/TypesExternal_Template.lean" "$extracted/TypesExternal.lean"
cat "$models"/funs-{milhouse,core,rest,more}.lean > "$OUT/funs.lean"
python3 -I "$models/fill-models.py" "$OUT/funs.lean" "$new/FunsExternal_Template.lean" "$extracted/FunsExternal.lean" LeanLh.StateAbs
sed -i 's/^open lean_entry$/open lean_entry LeanLh/' "$extracted/FunsExternal.lean"
python3 -I "$models/check.py" "$new/FunsExternal_Template.lean" "$extracted/FunsExternal.lean" "$extracted/ModelTypes.lean"
# The lemmas about each accessor, each list and each constant follow the translation.
refines=$lean_dir/LeanLh/Refines
ethlib=$lean_dir/.lake/packages/EthLib/EthLib/Consensus
python3 -I "$lean_dir/gen/view.py" "$extracted/Types.lean" "$lean_dir/LeanLh/StateAbs.lean" "$refines/View.lean"
python3 -I "$lean_dir/gen/access.py" "$extracted/Funs.lean" "$extracted/Types.lean" "$refines/Access.lean"
python3 -I "$lean_dir/gen/lists.py" "$refines/Lists.lean"
python3 -I "$lean_dir/gen/specfits.py" "$extracted/Types.lean" "$ethlib" "$refines/SpecFits.lean"
python3 -I "$lean_dir/gen/frame.py" "$refines/View.lean" "$refines/Frame.lean"
python3 -I "$lean_dir/gen/run.py" "$extracted/Funs.lean" "$refines/Access.lean" "$refines/Lists.lean" "$refines/Run.lean"
