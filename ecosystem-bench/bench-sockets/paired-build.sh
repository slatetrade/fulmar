#!/usr/bin/env bash
set -euo pipefail

workspace="${1:?prepared source directory required}"
out="${2:?artifact directory required}"
workspace="$(cd "$workspace" && pwd -P)"
mkdir -p "$out/bin" "$out/provenance"
out="$(cd "$out" && pwd -P)"
active_log=""
on_error() {
  status=$?
  if [ -n "$active_log" ] && [ -f "$active_log" ]; then
    printf 'Build failed; last 80 lines of %s\n' "$active_log" >&2
    tail -n 80 "$active_log" >&2
  fi
  exit "$status"
}
trap on_error ERR
export RUSTFLAGS=""
unset CARGO_ENCODED_RUSTFLAGS
export CARGO_TERM_COLOR=never
rustc -vV > "$out/provenance/rustc.txt"
cargo --version > "$out/provenance/cargo.txt"
printf 'RUSTFLAGS=%s\nCARGO_ENCODED_RUSTFLAGS=unset\nCARGO_TERM_COLOR=%s\n' "$RUSTFLAGS" "$CARGO_TERM_COLOR" > "$out/provenance/flags.txt"

verify_recompiled() {
  python3 - "$1" "$2" <<'PY'
from pathlib import Path
import re
import sys

text = Path(sys.argv[1]).read_text()
packages = ["fulmar-http", "server-fulmar"]
packages += {"A": ["fulmar-proto"], "B": ["fulmar-h1"], "C": ["fulmar-proto", "fulmar-h2"], "D": ["fulmar-proto", "fulmar-h2"], "legacy": []}[sys.argv[2]]
missing = [name for name in packages
           if not re.search(r"(?m)^\s*Compiling\s+" + re.escape(name) + r"\s+v", text)]
if missing:
    raise SystemExit("missing compilation evidence for " + ", ".join(missing))
PY
}

relative="ecosystem-bench/bench-sockets/server-fulmar"
comparison="$(python3 - "$out/provenance/source.json" <<'PY'
import json, sys
source = json.load(open(sys.argv[1]))
comparison = source.get("comparison", "legacy")
expected = {"legacy": {"base", "16", "32", "64"}, "A": {"base", "32"}, "B": {"base", "h1"}, "C": {"base", "32"}, "D": {"base", "32"}}
if comparison not in expected or set(source["variants"]) != expected[comparison]:
    raise SystemExit("invalid source variant manifest")
print(comparison)
PY
)"
case "$comparison" in
  legacy) variants=(base 16 32 64) ;;
  A|C|D) variants=(base 32) ;;
  B) variants=(base h1) ;;
  *) exit 1 ;;
esac
cargo generate-lockfile --manifest-path "$workspace/base/$relative/Cargo.toml"
cp "$workspace/base/$relative/Cargo.lock" "$out/provenance/Cargo.lock"
for variant in "${variants[@]}"; do
  source="$workspace/$variant"
  export CARGO_TARGET_DIR="$workspace/cargo-target-$variant"
  manifest="$source/$relative/Cargo.toml"
  if [ "$variant" != base ]; then
    cp "$out/provenance/Cargo.lock" "$source/$relative/Cargo.lock"
  fi
  mkdir -p "$out/bin/$variant"
  touch "$source/fulmar-http/src/server/serve.rs"
  if [ "$comparison" = A ]; then
    touch "$source/fulmar-proto/src/mux.rs"
  elif [ "$comparison" = B ]; then
    touch "$source/fulmar-h1/src/driver/server/core.rs"
  elif [ "$comparison" = C ] || [ "$comparison" = D ]; then
    touch "$source/fulmar-proto/src/head.rs" "$source/fulmar-h2/src/engine.rs"
  fi
  active_log="$out/provenance/build-$variant.log"
  cargo build --release --locked --manifest-path "$manifest" > "$active_log" 2>&1
  verify_recompiled "$active_log" "$comparison"
  active_log=""
  cp "$CARGO_TARGET_DIR/release/server-fulmar" "$out/bin/$variant/server-fulmar"
  cargo tree --locked --manifest-path "$manifest" --edges normal,build --prefix depth --format '{p} [{f}]' \
    | sed "s|$source|<source>|g" > "$out/provenance/graph-$variant.txt"
  touch "$source/fulmar-http/src/server/serve.rs"
  if [ "$comparison" = A ]; then
    touch "$source/fulmar-proto/src/mux.rs"
  elif [ "$comparison" = B ]; then
    touch "$source/fulmar-h1/src/driver/server/core.rs"
  elif [ "$comparison" = C ] || [ "$comparison" = D ]; then
    touch "$source/fulmar-proto/src/head.rs" "$source/fulmar-h2/src/engine.rs"
  fi
  active_log="$out/provenance/count-$variant.log"
  cargo build --release --locked --features count --manifest-path "$manifest" > "$active_log" 2>&1
  verify_recompiled "$active_log" "$comparison"
  active_log=""
  cp "$CARGO_TARGET_DIR/release/server-fulmar" "$out/bin/$variant/server-fulmar-count"
  cargo tree --locked --features count --manifest-path "$manifest" --edges normal,build --prefix depth --format '{p} [{f}]' \
    | sed "s|$source|<source>|g" > "$out/provenance/count-graph-$variant.txt"
  cmp "$out/provenance/Cargo.lock" "$source/$relative/Cargo.lock"
  cmp "$out/provenance/graph-base.txt" "$out/provenance/graph-$variant.txt"
  cmp "$out/provenance/count-graph-base.txt" "$out/provenance/count-graph-$variant.txt"
done

python3 - "$out" "${variants[@]}" <<'PY'
import hashlib
import json
from pathlib import Path
import sys

root = Path(sys.argv[1])
variants = sys.argv[2:]
hashes = {variant: hashlib.sha256((root / "bin" / variant / "server-fulmar").read_bytes()).hexdigest()
          for variant in variants}
if len(set(hashes.values())) != len(variants):
    raise SystemExit("timing binaries are not all distinct")
(root / "provenance" / "timing-sha256.json").write_text(json.dumps(hashes, indent=2, sort_keys=True) + "\n")
PY
find "$out/bin" -type f -print0 | sort -z | xargs -0 sha256sum > "$out/provenance/binaries.sha256"
sha256sum "$out/provenance/Cargo.lock" "$out/provenance/graph-base.txt" \
  "$out/provenance/count-graph-base.txt" > "$out/provenance/inputs.sha256"
